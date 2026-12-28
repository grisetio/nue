use super::manifest::{Architecture, Manifest};
use super::mkosi;
use super::version::MinimumKernel;
use serde::Serialize;
use std::path::{Path, PathBuf, absolute};

pub const DEFAULT_CONFIG: &str = "image/wild-vm.toml";
pub const DEFAULT_MKOSI_DIRECTORY: &str = "image/mkosi";
pub const DEFAULT_OUTPUT_DIRECTORY: &str = "out";
pub const MKOSI: &str = "mkosi";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub config: PathBuf,
    pub mkosi_directory: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Definition {
    pub manifest: Manifest,
    pub warnings: Vec<String>,
}

impl Source {
    pub fn new(config: Option<PathBuf>, mkosi_directory: Option<PathBuf>) -> Self {
        Self {
            config: config.unwrap_or_else(|| DEFAULT_CONFIG.into()),
            mkosi_directory: mkosi_directory.unwrap_or_else(|| DEFAULT_MKOSI_DIRECTORY.into()),
        }
    }

    pub fn validate(&self) -> Result<Definition, Vec<String>> {
        let manifest = Manifest::load(&self.config)?;
        let findings = mkosi::cross_validate(&self.mkosi_directory, &manifest);
        if findings.problems.is_empty() {
            Ok(Definition {
                manifest,
                warnings: findings.warnings,
            })
        } else {
            Err(findings.problems)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSize {
    pub ram_gib: u64,
    pub disk_gib: u64,
}

impl HostSize {
    pub fn from_flags(ram_gib: Option<u64>, disk_gib: Option<u64>) -> Result<Option<Self>, String> {
        match (ram_gib, disk_gib) {
            (None, None) => Ok(None),
            (Some(0), _) | (_, Some(0)) => {
                Err("--ram-gib and --disk-gib must be greater than zero".to_owned())
            }
            (Some(ram_gib), Some(disk_gib)) => Ok(Some(Self { ram_gib, disk_gib })),
            _ => Err("--ram-gib and --disk-gib must be given together".to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwapPlan {
    pub path: String,
    pub ram_gib: u64,
    pub disk_gib: u64,
    pub swap_gib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Artifacts {
    pub disk: PathBuf,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub packages: PathBuf,
    pub metadata: PathBuf,
    pub raw_kernel: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildPlan {
    pub architecture: Architecture,
    pub output_directory: PathBuf,
    pub command: Vec<String>,
    pub mkosi_min_version: u64,
    pub min_kernel_version: String,
    pub filesystem: String,
    pub reflink: bool,
    pub artifacts: Artifacts,
    pub swap: Option<SwapPlan>,
    pub warnings: Vec<String>,
}

impl BuildPlan {
    pub fn new(
        source: &Source,
        definition: &Definition,
        architecture: Architecture,
        output_directory: Option<PathBuf>,
        host: Option<HostSize>,
    ) -> Result<Self, String> {
        let manifest = &definition.manifest;
        let output_directory = resolve(
            &output_directory
                .unwrap_or_else(|| source.mkosi_directory.join(DEFAULT_OUTPUT_DIRECTORY)),
        )?;
        let mkosi_directory = resolve(&source.mkosi_directory)?;
        let command = mkosi_command(&mkosi_directory, architecture, &output_directory)?;
        let name = manifest.output_name(architecture);
        let artifacts = artifacts_in(&output_directory, &name, architecture);
        Ok(Self {
            architecture,
            command,
            mkosi_min_version: manifest.image.mkosi_min_version,
            min_kernel_version: manifest.image.min_kernel_version.clone(),
            filesystem: manifest.storage.filesystem.clone(),
            reflink: manifest.storage.reflink,
            artifacts,
            swap: host.map(|host| plan_swap(manifest, host)).transpose()?,
            warnings: definition.warnings.clone(),
            output_directory,
        })
    }

    pub fn with_output_directory(&self, directory: PathBuf) -> Result<Self, String> {
        let output_directory = resolve(&directory)?;
        let mkosi_directory = self
            .command
            .get(2)
            .map(PathBuf::from)
            .ok_or_else(|| "the build command is missing the mkosi directory".to_owned())?;
        let name = self
            .artifacts
            .disk
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| "cannot read artifact name from plan".to_owned())?;
        Ok(Self {
            architecture: self.architecture,
            command: mkosi_command(&mkosi_directory, self.architecture, &output_directory)?,
            mkosi_min_version: self.mkosi_min_version,
            min_kernel_version: self.min_kernel_version.clone(),
            filesystem: self.filesystem.clone(),
            reflink: self.reflink,
            artifacts: artifacts_in(&output_directory, name, self.architecture),
            swap: self.swap.clone(),
            warnings: self.warnings.clone(),
            output_directory,
        })
    }

    pub fn minimum_kernel(&self) -> Result<MinimumKernel, String> {
        MinimumKernel::parse(&self.min_kernel_version)
    }

    pub fn describe(&self) -> String {
        let mut lines = vec![
            format!("architecture   {}", self.architecture),
            format!("command        {}", self.command.join(" ")),
            format!("mkosi          {} or newer", self.mkosi_min_version),
            format!("kernel         {} or newer", self.min_kernel_version),
            format!(
                "root           {} with reflink={}",
                self.filesystem,
                u8::from(self.reflink)
            ),
            format!("disk           {}", self.artifacts.disk.display()),
            format!("kernel file    {}", self.artifacts.kernel.display()),
            format!("initrd         {}", self.artifacts.initrd.display()),
            format!("metadata       {}", self.artifacts.metadata.display()),
        ];
        if let Some(raw_kernel) = &self.artifacts.raw_kernel {
            lines.push(format!("raw kernel     {}", raw_kernel.display()));
        }
        if let Some(swap) = &self.swap {
            lines.push(format!(
                "swap           {} GiB at {} for {} GiB RAM and a {} GiB disk",
                swap.swap_gib, swap.path, swap.ram_gib, swap.disk_gib
            ));
        }
        lines.extend(
            self.warnings
                .iter()
                .map(|warning| format!("warning        {warning}")),
        );
        lines.join("\n") + "\n"
    }
}

fn mkosi_command(
    mkosi_directory: &Path,
    architecture: Architecture,
    output_directory: &Path,
) -> Result<Vec<String>, String> {
    Ok(vec![
        MKOSI.to_owned(),
        "--directory".to_owned(),
        utf8(mkosi_directory)?,
        "--profile".to_owned(),
        architecture.to_string(),
        "--output-directory".to_owned(),
        utf8(output_directory)?,
        "build".to_owned(),
    ])
}

fn artifacts_in(output_directory: &Path, name: &str, architecture: Architecture) -> Artifacts {
    let artifact = |suffix: &str| output_directory.join(format!("{name}.{suffix}"));
    Artifacts {
        disk: artifact("raw"),
        kernel: artifact("vmlinuz"),
        initrd: artifact("initrd.img"),
        packages: artifact("manifest"),
        metadata: artifact("meta.json"),
        raw_kernel: (architecture == Architecture::Arm64).then(|| artifact("Image")),
    }
}

fn plan_swap(manifest: &Manifest, host: HostSize) -> Result<SwapPlan, String> {
    let HostSize { ram_gib, disk_gib } = host;
    let swap_gib = manifest.swap_rule().size_gib(ram_gib, disk_gib);
    if swap_gib == 0 {
        return Err(format!("a {disk_gib} GiB disk is too small for swap"));
    }
    Ok(SwapPlan {
        path: manifest.storage.swapfile_path.clone(),
        ram_gib,
        disk_gib,
        swap_gib,
    })
}

fn resolve(path: &Path) -> Result<PathBuf, String> {
    absolute(path).map_err(|error| format!("cannot resolve {}: {error}", path.display()))
}

fn utf8(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{BuildPlan, Definition, HostSize, Source};
    use crate::image::manifest::{Architecture, fixtures::canonical};
    use std::path::{Path, PathBuf};

    fn plan(architecture: Architecture, host: Option<HostSize>) -> Result<BuildPlan, String> {
        let source = Source::new(None, Some("/repo/image/mkosi".into()));
        let definition = Definition {
            manifest: canonical(),
            warnings: Vec::new(),
        };
        BuildPlan::new(&source, &definition, architecture, None, host)
    }

    #[test]
    fn the_plan_names_every_artifact() {
        let arm64 = plan(Architecture::Arm64, None).expect("plan");
        let out = Path::new("/repo/image/mkosi/out");
        assert_eq!(arm64.artifacts.disk, out.join("nue-wild-arm64.raw"));
        assert_eq!(
            arm64.artifacts.raw_kernel,
            Some(out.join("nue-wild-arm64.Image"))
        );
        assert_eq!(
            arm64.command.join(" "),
            "mkosi --directory /repo/image/mkosi --profile arm64 --output-directory /repo/image/mkosi/out build"
        );
        let amd64 = plan(Architecture::Amd64, None).expect("plan");
        assert_eq!(amd64.artifacts.raw_kernel, None);
        assert_eq!(amd64.artifacts.kernel, out.join("nue-wild-amd64.vmlinuz"));
    }

    #[test]
    fn swap_is_planned_from_the_host_size() {
        let host = HostSize {
            ram_gib: 128,
            disk_gib: 3700,
        };
        let swap = plan(Architecture::Arm64, Some(host))
            .expect("plan")
            .swap
            .expect("swap");
        assert_eq!(
            (swap.swap_gib, swap.path.as_str()),
            (128, "/var/swap/nue.swap")
        );
        let tiny = HostSize {
            ram_gib: 16,
            disk_gib: 7,
        };
        assert!(plan(Architecture::Arm64, Some(tiny)).is_err());
    }

    #[test]
    fn host_sizes_come_in_pairs() {
        assert_eq!(HostSize::from_flags(None, None), Ok(None));
        assert!(HostSize::from_flags(Some(64), Some(512)).is_ok_and(|host| host.is_some()));
        for (ram, disk) in [
            (Some(64), None),
            (None, Some(512)),
            (Some(0), Some(512)),
            (Some(64), Some(0)),
        ] {
            assert!(HostSize::from_flags(ram, disk).is_err());
        }
    }

    #[test]
    fn relative_directories_become_absolute() {
        let source = Source::new(None, None);
        let definition = Definition {
            manifest: canonical(),
            warnings: Vec::new(),
        };
        let output = Some(PathBuf::from("artifacts"));
        let plan =
            BuildPlan::new(&source, &definition, Architecture::Amd64, output, None).expect("plan");
        assert!(plan.output_directory.is_absolute());
        assert!(plan.artifacts.disk.starts_with(&plan.output_directory));
    }
}
