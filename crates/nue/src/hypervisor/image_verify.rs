use super::disk::{DiskIdentity, identify};
use crate::files::{parent_directory, sha256_hex};
use crate::host::config::Hypervisor;
use crate::image::build::read_kernel_file;
use crate::image::kernel::{PageSize, SourceKind, unwrap_kernel};
use crate::image::manifest::Architecture;
use crate::image::version::{KernelVersion, MinimumKernel};
use serde::Deserialize;
use std::fs;
use std::path::{Component, Path};

const METADATA_SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Deserialize)]
struct Metadata {
    schema_version: u64,
    architecture: String,
    kernel: MetadataKernel,
    artifacts: MetadataArtifacts,
}

#[derive(Debug, Deserialize)]
struct MetadataKernel {
    version: String,
}

#[derive(Debug, Deserialize)]
struct MetadataArtifacts {
    disk: MetadataDisk,
    boot_kernel: MetadataDigest,
    initrd: MetadataDigest,
}

#[derive(Debug, Deserialize)]
struct MetadataDisk {
    file: String,
}

#[derive(Debug, Deserialize)]
struct MetadataDigest {
    sha256: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImageReport {
    pub detail: String,
    pub warning: Option<String>,
}

pub fn verify_image(
    architecture: Architecture,
    hypervisor: &Hypervisor,
) -> Result<ImageReport, String> {
    let kernel_path = hypervisor
        .kernel_path
        .as_ref()
        .ok_or("hypervisor.kernel_path is not set")?
        .as_path();
    let kernel_sha256 = verify_kernel(architecture, kernel_path)?;
    let initrd = match &hypervisor.initrd_path {
        None => None,
        Some(path) => {
            let bytes = read_kernel_file(path.as_path())?;
            if bytes.is_empty() {
                return Err(format!("initrd {path} is empty"));
            }
            Some((path.as_path(), sha256_hex(&bytes)))
        }
    };
    let Some(metadata_path) = &hypervisor.image_metadata_path else {
        return Ok(ImageReport {
            detail: format!("{} boots {architecture}", kernel_path.display()),
            warning: Some(
                "hypervisor.image_metadata_path is not set, so the kernel version is unverified"
                    .to_owned(),
            ),
        });
    };

    let metadata = read_metadata(metadata_path.as_path())?;
    if metadata.architecture != architecture.as_str() {
        return Err(format!(
            "{metadata_path} describes {}, not {architecture}",
            metadata.architecture
        ));
    }
    KernelVersion::parse(&metadata.kernel.version)?.check_minimum(&MinimumKernel::floor())?;
    require_digest(
        kernel_path,
        &kernel_sha256,
        &metadata.artifacts.boot_kernel.sha256,
    )?;
    if let Some((path, sha256)) = &initrd {
        require_digest(path, sha256, &metadata.artifacts.initrd.sha256)?;
    }
    refuse_golden_disk(
        hypervisor.disk_path.as_path(),
        metadata_path.as_path(),
        &metadata.artifacts.disk.file,
    )?;
    Ok(ImageReport {
        detail: format!(
            "{} is the verified {architecture} kernel {}",
            kernel_path.display(),
            metadata.kernel.version
        ),
        warning: None,
    })
}

fn verify_kernel(architecture: Architecture, path: &Path) -> Result<String, String> {
    let bytes = read_kernel_file(path)?;
    if bytes.is_empty() {
        return Err(format!("kernel {} is empty", path.display()));
    }
    if architecture == Architecture::Amd64 {
        return Ok(sha256_hex(&bytes));
    }
    let kernel = unwrap_kernel(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    if kernel.source_kind != SourceKind::Raw {
        return Err(format!(
            "{} is a {} kernel; run nue image unwrap-kernel and boot the raw Image",
            path.display(),
            kernel.source_kind.as_str()
        ));
    }
    if kernel.page_size != PageSize::FourKib {
        return Err(format!(
            "{} declares {} pages, not 4k",
            path.display(),
            kernel.page_size.as_str()
        ));
    }
    Ok(kernel.sha256)
}

fn read_metadata(path: &Path) -> Result<Metadata, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let metadata: Metadata = serde_json::from_str(&text)
        .map_err(|error| format!("{} is invalid: {error}", path.display()))?;
    if metadata.schema_version == METADATA_SCHEMA_VERSION {
        Ok(metadata)
    } else {
        Err(format!(
            "{} has schema version {}, not {METADATA_SCHEMA_VERSION}",
            path.display(),
            metadata.schema_version
        ))
    }
}

fn require_digest(path: &Path, actual: &str, recorded: &str) -> Result<(), String> {
    if actual == recorded {
        Ok(())
    } else {
        Err(format!(
            "{} has SHA-256 {actual}, but the image metadata records {recorded}",
            path.display()
        ))
    }
}

fn refuse_golden_disk(disk: &Path, metadata: &Path, file: &str) -> Result<(), String> {
    let mut components = Path::new(file).components();
    let (Some(Component::Normal(name)), None) = (components.next(), components.next()) else {
        return Err(format!(
            "{} names an invalid disk file {file:?}",
            metadata.display()
        ));
    };
    let golden = parent_directory(metadata).join(name);
    let is_golden = golden == disk
        || matches!(
            (identify(&golden), identify(disk)),
            (Ok(golden), Ok(disk)) if DiskIdentity::is_same_file(&golden, &disk)
        );
    if is_golden {
        Err(format!(
            "disk {} is the golden image {}; clone it and use the clone",
            disk.display(),
            golden.display()
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::Sandbox;
    use super::verify_image;
    use crate::host::config::Hypervisor;
    use crate::image::kernel::fixtures::Section;
    use crate::image::kernel::fixtures::{FLAGS_4K, Zboot, outer_pe, raw_image};
    use crate::image::manifest::Architecture;
    use serde_json::json;
    use std::fs;

    const ARM64: Architecture = Architecture::Arm64;
    const PE_ARM64: u16 = 0xaa64;

    #[track_caller]
    fn assert_refused(architecture: Architecture, hypervisor: &Hypervisor, reason: &str) {
        let problem = verify_image(architecture, hypervisor).expect_err(reason);
        assert!(problem.contains(reason), "{problem}");
    }

    #[test]
    fn a_matching_image_is_verified_end_to_end() {
        let sandbox = Sandbox::linux();
        let report = verify_image(ARM64, &sandbox.config.hypervisor).expect("verified");
        assert!(report.detail.contains("7.0.0-56.56"), "{}", report.detail);
        assert_eq!(report.warning, None);
    }

    #[test]
    fn an_unrecorded_image_only_warns() {
        let mut sandbox = Sandbox::linux();
        sandbox.config.hypervisor.image_metadata_path = None;
        let report = verify_image(ARM64, &sandbox.config.hypervisor).expect("bootable");
        assert!(report.warning.expect("warning").contains("unverified"));
    }

    #[test]
    fn arm64_guests_need_a_raw_four_kib_image() {
        let sandbox = Sandbox::linux();
        let raw = raw_image(FLAGS_4K, 4096);
        for (kernel, reason) in [
            (Zboot::canonical(&raw).build(), "is a zboot kernel"),
            (
                outer_pe(PE_ARM64, &[Section::linux(Zboot::canonical(&raw).build())]),
                "is a outer-pe-zboot kernel",
            ),
            (
                outer_pe(PE_ARM64, &[Section::linux(raw.clone())]),
                "is a outer-pe-raw kernel",
            ),
            (raw_image(0b1000, 4096), "declares unspecified pages"),
            (raw_image(0b1100, 4096), "16k"),
            (b"not a kernel".to_vec(), "not an ARM64"),
            (Vec::new(), "is empty"),
        ] {
            fs::write(sandbox.path("images/nue-wild-arm64.Image"), kernel).expect("kernel");
            assert_refused(ARM64, &sandbox.config.hypervisor, reason);
        }
    }

    #[test]
    fn metadata_must_match_every_artifact() {
        let sandbox = Sandbox::linux();
        let path = sandbox.path("images/nue-wild-arm64.meta.json");
        let valid = sandbox.metadata();
        for (pointer, value, reason) in [
            ("/schema_version", json!(2), "schema version"),
            ("/architecture", json!("amd64"), "describes amd64"),
            ("/kernel/version", json!("7.0.0-31.30"), "older than"),
            ("/kernel/version", json!("7.0.0-1019-nvidia"), "unsupported"),
            ("/artifacts/boot_kernel/sha256", json!("00"), "SHA-256"),
            ("/artifacts/initrd/sha256", json!("00"), "SHA-256"),
            ("/artifacts/disk/file", json!("../wild.raw"), "invalid disk"),
        ] {
            let mut metadata = valid.clone();
            *metadata.pointer_mut(pointer).expect("field") = value;
            fs::write(&path, metadata.to_string()).expect("metadata");
            assert_refused(ARM64, &sandbox.config.hypervisor, reason);
        }
        fs::write(&path, b"{}").expect("metadata");
        assert_refused(ARM64, &sandbox.config.hypervisor, "is invalid");
        fs::remove_file(&path).expect("remove");
        assert_refused(ARM64, &sandbox.config.hypervisor, "cannot read");
    }

    #[test]
    fn the_golden_disk_is_refused_even_through_a_hard_link() {
        let sandbox = Sandbox::linux();
        fs::hard_link(
            sandbox.path("wild.raw"),
            sandbox.path("images/nue-wild-arm64.raw"),
        )
        .expect("hard link");
        assert_refused(ARM64, &sandbox.config.hypervisor, "golden image");
    }

    #[test]
    fn a_missing_or_empty_initrd_is_refused() {
        let sandbox = Sandbox::linux();
        let initrd = sandbox.path("images/nue-wild-arm64.initrd.img");
        fs::write(&initrd, b"").expect("truncate");
        assert_refused(ARM64, &sandbox.config.hypervisor, "is empty");
        fs::remove_file(&initrd).expect("remove");
        assert_refused(ARM64, &sandbox.config.hypervisor, "cannot read");
    }
}
