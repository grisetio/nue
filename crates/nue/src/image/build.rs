use super::kernel::{SourceKind, UnwrappedKernel, unwrap_kernel};
use super::manifest::Architecture;
use super::plan::{Artifacts, BuildPlan, MKOSI};
use super::version::KernelVersion;
use crate::files::{sha256_hex, write_atomically};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_KERNEL_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const GUEST_BINARY_VARIABLE: &str = "NUE_GUEST_BIN";
const MISSING_GUEST_BINARY_VARIABLE: &str = "NUE_ALLOW_MISSING_GUEST_BIN";
const KERNEL_PACKAGE_PREFIX: &str = "linux-image-";

#[derive(Debug, PartialEq, Eq)]
pub struct BuildReport {
    pub kernel_package: String,
    pub kernel_version: String,
    pub raw_kernel: Option<RawKernelReport>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RawKernelReport {
    pub path: PathBuf,
    pub source_kind: SourceKind,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
struct Metadata {
    architecture: String,
    kernel: MetadataKernel,
    artifacts: MetadataArtifacts,
}

#[derive(Debug, Deserialize)]
struct MetadataKernel {
    package: String,
    version: String,
    release: String,
}

#[derive(Debug, Deserialize)]
struct MetadataArtifacts {
    vmlinuz: MetadataFile,
    initrd: MetadataFile,
    boot_kernel: MetadataFile,
}

#[derive(Debug, Deserialize)]
struct MetadataFile {
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct PackageList {
    packages: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
}

pub fn build(plan: &BuildPlan) -> Result<BuildReport, String> {
    check_guest_binary(
        plan.architecture,
        env::var_os(GUEST_BINARY_VARIABLE).map(PathBuf::from),
        env::var_os(MISSING_GUEST_BINARY_VARIABLE).is_some_and(|allowed| allowed == "1"),
    )?;
    check_mkosi_version(plan.mkosi_min_version)?;
    fs::create_dir_all(&plan.output_directory)
        .map_err(|error| format!("cannot create {}: {error}", plan.output_directory.display()))?;
    let staging = StagingDirectory::create_in(&plan.output_directory)?;
    let staged_plan = plan.with_output_directory(staging.path().to_owned())?;
    run_mkosi(&staged_plan.command)?;
    let mut report = verify_artifacts(&staged_plan)?;
    publish_artifacts(&staged_plan.artifacts, &plan.artifacts)?;
    if let (Some(raw), Some(target)) = (&mut report.raw_kernel, &plan.artifacts.raw_kernel) {
        raw.path = target.clone();
    }
    Ok(report)
}

struct StagingDirectory {
    path: PathBuf,
}

impl StagingDirectory {
    fn create_in(parent: &Path) -> Result<Self, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let pid = std::process::id();
        for _ in 0..100 {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".nue-staging-{pid}-{stamp}-{sequence}"));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(format!(
                        "cannot create staging directory {}: {error}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "cannot allocate a unique staging directory in {}",
            parent.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn publish_artifacts(staged: &Artifacts, target: &Artifacts) -> Result<(), String> {
    let pairs = [
        (&staged.disk, &target.disk),
        (&staged.kernel, &target.kernel),
        (&staged.initrd, &target.initrd),
        (&staged.packages, &target.packages),
        (&staged.metadata, &target.metadata),
    ];
    for (source, destination) in pairs {
        fs::rename(source, destination).map_err(|error| {
            format!(
                "cannot publish {} to {}: {error}",
                source.display(),
                destination.display()
            )
        })?;
    }
    if let (Some(source), Some(destination)) = (&staged.raw_kernel, &target.raw_kernel) {
        fs::rename(source, destination).map_err(|error| {
            format!(
                "cannot publish {} to {}: {error}",
                source.display(),
                destination.display()
            )
        })?;
    }
    Ok(())
}

fn check_guest_binary(
    architecture: Architecture,
    binary: Option<PathBuf>,
    may_be_missing: bool,
) -> Result<(), String> {
    match binary.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) if path.is_absolute() && path.is_file() => Ok(()),
        Some(path) => Err(format!(
            "{GUEST_BINARY_VARIABLE}={} must be the absolute path of a file",
            path.display()
        )),
        None if may_be_missing && architecture == Architecture::Arm64 => Err(format!(
            "arm64 requires {GUEST_BINARY_VARIABLE} to unwrap the kernel; {MISSING_GUEST_BINARY_VARIABLE}=1 is supported on amd64 only"
        )),
        None if may_be_missing => Ok(()),
        None => Err(format!(
            "{GUEST_BINARY_VARIABLE} must name the nue binary for the guest; on amd64, set {MISSING_GUEST_BINARY_VARIABLE}=1 for an image that cannot be promoted"
        )),
    }
}

fn check_mkosi_version(minimum: u64) -> Result<(), String> {
    let output = Command::new(MKOSI)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot run {MKOSI}: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!("{MKOSI} --version failed: {}", output.status));
    }
    let version = text.trim();
    let major = mkosi_major_version(version)
        .ok_or_else(|| format!("cannot read the mkosi version from {version:?}"))?;
    if major < minimum {
        return Err(format!("{version} is older than mkosi {minimum}"));
    }
    Ok(())
}

fn mkosi_major_version(text: &str) -> Option<u64> {
    let version = text.strip_prefix("mkosi ")?;
    let digits = version
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(version.len());
    match version[digits..].chars().next() {
        None | Some('.' | '~' | ' ') => version[..digits].parse().ok(),
        Some(_) => None,
    }
}

fn run_mkosi(command: &[String]) -> Result<(), String> {
    let (program, arguments) = command.split_first().ok_or("the build command is empty")?;
    let status = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::from(io::stderr()))
        .status()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} build failed: {status}"))
    }
}

fn verify_artifacts(plan: &BuildPlan) -> Result<BuildReport, String> {
    let artifacts = &plan.artifacts;
    for path in [&artifacts.disk, &artifacts.kernel, &artifacts.initrd] {
        let length = fs::metadata(path)
            .map_err(|error| format!("mkosi did not produce {}: {error}", path.display()))?
            .len();
        if length == 0 {
            return Err(format!("{} is empty", path.display()));
        }
    }
    let metadata: Metadata = read_json(&artifacts.metadata)?;
    let packages: PackageList = read_json(&artifacts.packages)?;
    if metadata.architecture != plan.architecture.as_str() {
        return Err(format!(
            "{} describes {}, not {}",
            artifacts.metadata.display(),
            metadata.architecture,
            plan.architecture
        ));
    }
    check_kernel_package(plan, &metadata.kernel, &packages.packages)?;

    let kernel = read_kernel_file(&artifacts.kernel)?;
    check_digest(&artifacts.kernel, &kernel, &metadata.artifacts.vmlinuz)?;
    let initrd = read_kernel_file(&artifacts.initrd)?;
    check_digest(&artifacts.initrd, &initrd, &metadata.artifacts.initrd)?;

    let boot_kernel = &metadata.artifacts.boot_kernel;
    let raw_kernel = match &artifacts.raw_kernel {
        None => {
            check_digest(&artifacts.kernel, &kernel, boot_kernel)?;
            None
        }
        Some(path) => {
            let unwrapped = unwrap_kernel(&kernel)
                .map_err(|error| format!("{}: {error}", artifacts.kernel.display()))?;
            check_digest(path, &unwrapped.image, boot_kernel)?;
            write_image(path, &unwrapped)?;
            Some(RawKernelReport {
                path: path.clone(),
                source_kind: unwrapped.source_kind,
                sha256: unwrapped.sha256,
            })
        }
    };
    Ok(BuildReport {
        kernel_package: metadata.kernel.package,
        kernel_version: metadata.kernel.version,
        raw_kernel,
    })
}

fn check_kernel_package(
    plan: &BuildPlan,
    recorded: &MetadataKernel,
    packages: &[Package],
) -> Result<(), String> {
    if recorded.package != format!("{KERNEL_PACKAGE_PREFIX}{}", recorded.release) {
        return Err(format!(
            "kernel package {} does not match release {}",
            recorded.package, recorded.release
        ));
    }
    let installed: Vec<&Package> = packages
        .iter()
        .filter(|package| is_versioned_kernel(&package.name))
        .collect();
    let [installed] = installed.as_slice() else {
        let names: Vec<&str> = installed
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        return Err(format!(
            "the image must contain exactly one kernel package, not {names:?}"
        ));
    };
    if (&installed.name, &installed.version) != (&recorded.package, &recorded.version) {
        return Err(format!(
            "the image contains {} {}, but the exported kernel is {} {}",
            installed.name, installed.version, recorded.package, recorded.version
        ));
    }
    KernelVersion::parse(&installed.version)?.check_minimum(&plan.minimum_kernel()?)
}

fn is_versioned_kernel(package: &str) -> bool {
    package
        .strip_prefix(KERNEL_PACKAGE_PREFIX)
        .map(|rest| rest.strip_prefix("unsigned-").unwrap_or(rest))
        .is_some_and(|release| release.starts_with(|first: char| first.is_ascii_digit()))
}

fn check_digest(path: &Path, bytes: &[u8], recorded: &MetadataFile) -> Result<(), String> {
    let actual = sha256_hex(bytes);
    if actual == recorded.sha256 {
        Ok(())
    } else {
        Err(format!(
            "{} has SHA-256 {actual}, but the metadata records {}",
            path.display(),
            recorded.sha256
        ))
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("mkosi did not produce {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{} is invalid: {error}", path.display()))
}

pub fn read_kernel_file(path: &Path) -> Result<Vec<u8>, String> {
    let describe = |error: io::Error| format!("cannot read {}: {error}", path.display());
    let mut file = File::open(path).map_err(describe)?;
    let metadata = file.metadata().map_err(describe)?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > MAX_KERNEL_FILE_BYTES {
        return Err(format!(
            "{} exceeds {MAX_KERNEL_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut file, &mut bytes).map_err(describe)?;
    Ok(bytes)
}

pub fn write_image(path: &Path, kernel: &UnwrappedKernel) -> Result<(), String> {
    write_atomically(path, &kernel.image)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::super::kernel::fixtures::{FLAGS_4K, Zboot, raw_image};
    use super::super::manifest::{Architecture, fixtures::canonical};
    use super::super::plan::{BuildPlan, Definition, Source};
    use super::{check_guest_binary, is_versioned_kernel, mkosi_major_version, verify_artifacts};
    use crate::files::sha256_hex;
    use serde_json::{Value as Json, json};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    struct Outputs {
        directory: TempDir,
        plan: BuildPlan,
        metadata: Json,
        packages: Json,
    }

    impl Outputs {
        fn new(architecture: Architecture) -> Self {
            let directory = tempfile::tempdir().expect("temporary directory");
            let definition = Definition {
                manifest: canonical(),
                warnings: Vec::new(),
            };
            let output = Some(directory.path().to_owned());
            let plan = BuildPlan::new(
                &Source::new(None, None),
                &definition,
                architecture,
                output,
                None,
            )
            .expect("plan");
            let image = raw_image(FLAGS_4K, 4096);
            let vmlinuz = Zboot::canonical(&image).build();
            let boot = match architecture {
                Architecture::Arm64 => &image,
                Architecture::Amd64 => &vmlinuz,
            };
            fs::write(&plan.artifacts.disk, b"disk").expect("disk");
            fs::write(&plan.artifacts.kernel, &vmlinuz).expect("kernel");
            fs::write(&plan.artifacts.initrd, b"initrd").expect("initrd");
            let metadata = json!({
                "architecture": architecture.as_str(),
                "kernel": {
                    "package": "linux-image-7.0.0-56-generic",
                    "version": "7.0.0-56.56",
                    "release": "7.0.0-56-generic",
                },
                "artifacts": {
                    "vmlinuz": {"sha256": sha256_hex(&vmlinuz)},
                    "initrd": {"sha256": sha256_hex(b"initrd")},
                    "boot_kernel": {"sha256": sha256_hex(boot)},
                },
            });
            let packages = json!({"packages": [
                {"name": "bash", "version": "5.3-1"},
                {"name": "linux-image-generic", "version": "7.0.0-56.56"},
                {"name": "linux-image-7.0.0-56-generic", "version": "7.0.0-56.56"},
            ]});
            Self {
                directory,
                plan,
                metadata,
                packages,
            }
        }

        fn verify(&self) -> Result<super::BuildReport, String> {
            let artifacts = &self.plan.artifacts;
            fs::write(&artifacts.metadata, self.metadata.to_string()).expect("metadata");
            fs::write(&artifacts.packages, self.packages.to_string()).expect("packages");
            verify_artifacts(&self.plan)
        }

        #[track_caller]
        fn assert_rejected(&self, expected: &str) {
            let error = self.verify().expect_err(expected);
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn arm64_builds_publish_the_unwrapped_kernel() {
        let outputs = Outputs::new(Architecture::Arm64);
        let report = outputs.verify().expect("valid artifacts");
        let raw = report.raw_kernel.expect("raw kernel");
        assert_eq!(
            fs::read(&raw.path).expect("image"),
            raw_image(FLAGS_4K, 4096)
        );
        assert_eq!(
            raw.path,
            outputs.directory.path().join("nue-wild-arm64.Image")
        );
        assert_eq!(report.kernel_version, "7.0.0-56.56");
    }

    #[test]
    fn amd64_builds_keep_the_packaged_kernel() {
        let report = Outputs::new(Architecture::Amd64).verify().expect("valid");
        assert_eq!(report.raw_kernel, None);
    }

    #[test]
    fn missing_or_empty_artifacts_fail() {
        let outputs = Outputs::new(Architecture::Arm64);
        fs::write(&outputs.plan.artifacts.disk, b"").expect("truncate");
        outputs.assert_rejected("is empty");
        fs::remove_file(&outputs.plan.artifacts.disk).expect("remove");
        outputs.assert_rejected("did not produce");
    }

    #[test]
    fn outdated_kernels_fail() {
        for version in ["7.0.0-31.30", "7.0.0-31.31~24.04.1", "6.17.0-99.99"] {
            let mut outputs = Outputs::new(Architecture::Arm64);
            outputs.metadata["kernel"]["version"] = json!(version);
            outputs.packages["packages"][2]["version"] = json!(version);
            outputs.assert_rejected("older than");
        }
    }

    #[test]
    fn the_exported_kernel_must_be_the_only_installed_one() {
        let mut outputs = Outputs::new(Architecture::Arm64);
        outputs.packages["packages"][2]["version"] = json!("7.0.0-56.57");
        outputs.assert_rejected("but the exported kernel is");
        outputs.packages["packages"][0] =
            json!({"name": "linux-image-7.0.0-31-generic", "version": "7.0.0-31.31"});
        outputs.assert_rejected("exactly one kernel package");
        outputs.packages["packages"] = json!([]);
        outputs.assert_rejected("exactly one kernel package");
        outputs.metadata["kernel"]["release"] = json!("7.0.0-31-generic");
        outputs.assert_rejected("does not match release");
    }

    #[test]
    fn digests_and_architecture_are_bound_to_the_metadata() {
        for artifact in ["vmlinuz", "initrd", "boot_kernel"] {
            for architecture in Architecture::ALL {
                let mut outputs = Outputs::new(architecture);
                outputs.metadata["artifacts"][artifact]["sha256"] = json!("00");
                outputs.assert_rejected("but the metadata records 00");
                assert!(
                    !outputs
                        .directory
                        .path()
                        .join("nue-wild-arm64.Image")
                        .exists()
                );
            }
        }
        let mut outputs = Outputs::new(Architecture::Arm64);
        outputs.metadata["architecture"] = json!("amd64");
        outputs.assert_rejected("describes amd64, not arm64");
    }

    #[test]
    fn mkosi_versions_parse_strictly() {
        for (text, expected) in [
            ("mkosi 27", Some(27)),
            ("mkosi 27.1", Some(27)),
            ("mkosi 28~devel", Some(28)),
            ("mkosi 27 (abc)", Some(27)),
            ("mkosi 27x", None),
            ("mkosi", None),
            ("27.1", None),
            ("", None),
        ] {
            assert_eq!(mkosi_major_version(text), expected, "{text}");
        }
    }

    #[test]
    fn the_guest_binary_is_checked_before_a_build() {
        let binary = std::env::current_exe().expect("test binary");
        assert!(check_guest_binary(Architecture::Arm64, Some(binary.clone()), false).is_ok());
        assert!(check_guest_binary(Architecture::Amd64, Some(binary), false).is_ok());
        assert!(check_guest_binary(Architecture::Amd64, None, true).is_ok());
        assert!(
            check_guest_binary(Architecture::Arm64, None, true)
                .expect_err("arm64 needs guest binary")
                .contains("supported on amd64 only")
        );
        assert!(check_guest_binary(Architecture::Amd64, None, false).is_err());
        assert!(check_guest_binary(Architecture::Amd64, Some("/absent/nue".into()), true).is_err());
        assert!(
            check_guest_binary(Architecture::Amd64, Some("relative/nue".into()), true).is_err()
        );
        assert!(
            check_guest_binary(Architecture::Amd64, Some(Path::new("").into()), false).is_err()
        );
    }

    #[test]
    fn versioned_kernel_packages_are_recognized() {
        for (name, expected) in [
            ("linux-image-7.0.0-31-generic", true),
            ("linux-image-unsigned-7.0.0-31-generic", true),
            ("linux-image-generic", false),
            ("linux-image-generic-hwe-26.04", false),
            ("linux-modules-7.0.0-31-generic", false),
        ] {
            assert_eq!(is_versioned_kernel(name), expected, "{name}");
        }
    }
}
