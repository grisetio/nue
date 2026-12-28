use crate::doctor::backend::{DoctorBackend, Invocation};
use crate::doctor::system::SystemBackend;
use crate::files::parent_directory;
use serde::Serialize;
use std::fs::OpenOptions;
use std::path::Path;

const KVM_DEVICE: &str = "/dev/kvm";
const IO_URING_SYSCTL: &str = "/proc/sys/kernel/io_uring_disabled";
const KERNEL_RELEASE: &str = "/proc/sys/kernel/osrelease";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostKernelVersion {
    major: u64,
    minor: u64,
    patch: u64,
}

impl HostKernelVersion {
    pub const MINIMUM: Self = Self {
        major: 6,
        minor: 8,
        patch: 0,
    };

    pub fn parse(release: &str) -> Result<Self, String> {
        let invalid = || format!("cannot read a kernel version from {release:?}");
        let mut parts = release.trim().splitn(3, '.');
        let mut whole = || leading_number(parts.next()?).filter(|(_, rest)| rest.is_empty());
        let major = whole().map(|(number, _)| number).ok_or_else(invalid)?;
        let (minor, suffix) = parts.next().and_then(leading_number).ok_or_else(invalid)?;
        let patch = if suffix.is_empty() {
            parts.next().and_then(leading_number)
        } else {
            None
        };
        if !suffix.is_empty() && !suffix.starts_with(['-', '+', '_', ' ']) {
            return Err(invalid());
        }
        Ok(Self {
            major,
            minor,
            patch: patch.map_or(0, |(number, _)| number),
        })
    }
}

fn leading_number(text: &str) -> Option<(u64, &str)> {
    let end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, rest) = text.split_at(end);
    Some((digits.parse().ok()?, rest))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IoUringStatus {
    Available,
    DisabledBySysctl,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskFsInfo {
    pub fs_type: String,
    pub nocow: Option<bool>,
    pub o_direct_supported: bool,
}

pub trait LinuxHostProbe: Send + Sync {
    fn kernel_release(&self) -> Result<String, String>;
    fn kvm_accessible(&self) -> Result<(), String>;
    fn page_size(&self) -> Result<u64, String>;
    fn probe_disk_fs(&self, path: &Path) -> Result<DiskFsInfo, String>;
    fn probe_io_uring(&self) -> IoUringStatus;
    fn cloud_hypervisor_version(&self, binary: &str) -> Result<String, String>;
}

pub struct SystemLinuxHostProbe;

impl LinuxHostProbe for SystemLinuxHostProbe {
    fn kernel_release(&self) -> Result<String, String> {
        SystemBackend
            .read(Path::new(KERNEL_RELEASE))
            .map(|release| release.trim().to_owned())
            .map_err(|error| format!("cannot read {KERNEL_RELEASE}: {error}"))
    }

    fn kvm_accessible(&self) -> Result<(), String> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(KVM_DEVICE)
            .map(drop)
            .map_err(|error| format!("cannot open {KVM_DEVICE}: {error}"))
    }

    fn page_size(&self) -> Result<u64, String> {
        SystemBackend
            .page_size()
            .map_err(|error| format!("cannot read the page size: {error}"))
    }

    fn probe_disk_fs(&self, path: &Path) -> Result<DiskFsInfo, String> {
        platform::disk_fs(path).map_err(|error| {
            format!(
                "cannot inspect the filesystem of {} in {}: {error}",
                path.display(),
                parent_directory(path).display()
            )
        })
    }

    fn probe_io_uring(&self) -> IoUringStatus {
        let release = self.kernel_release().unwrap_or_default();
        let sysctl = SystemBackend.read(Path::new(IO_URING_SYSCTL)).ok();
        match io_uring_policy(&release, sysctl.as_deref()) {
            IoUringStatus::Available if !platform::io_uring_works() => IoUringStatus::Unsupported,
            status => status,
        }
    }

    fn cloud_hypervisor_version(&self, binary: &str) -> Result<String, String> {
        let invocation = Invocation::new(binary, ["--version"]);
        SystemBackend
            .run(&invocation)
            .required(&invocation.command_line())
            .map(|execution| execution.text())
    }
}

fn io_uring_policy(release: &str, sysctl: Option<&str>) -> IoUringStatus {
    let is_recent = HostKernelVersion::parse(release)
        .is_ok_and(|version| version >= HostKernelVersion::MINIMUM);
    match sysctl.map(str::trim) {
        Some("0") if is_recent => IoUringStatus::Available,
        Some(_) if is_recent => IoUringStatus::DisabledBySysctl,
        _ => IoUringStatus::Unsupported,
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::DiskFsInfo;
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    const GET_FILE_FLAGS: u32 = 0x8008_6601;
    const NO_COPY_ON_WRITE: libc::c_int = 0x0080_0000;
    const IO_URING_PARAMETER_WORDS: usize = 32;

    pub fn disk_fs(path: &Path) -> io::Result<DiskFsInfo> {
        let fs_type = fs_type(path)?;
        let nocow = if fs_type == "btrfs" {
            Some(has_no_copy_on_write(path)?)
        } else {
            None
        };
        let o_direct_supported = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
            .is_ok();
        Ok(DiskFsInfo {
            fs_type,
            nocow,
            o_direct_supported,
        })
    }

    fn fs_type(path: &Path) -> io::Result<String> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        let mut facts = MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::statfs(path.as_ptr(), facts.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let facts = unsafe { facts.assume_init() };
        Ok(match format!("{:x}", facts.f_type).as_str() {
            "ef53" => "ext4".to_owned(),
            "58465342" => "xfs".to_owned(),
            "9123683e" => "btrfs".to_owned(),
            "1021994" => "tmpfs".to_owned(),
            "2fc12fc1" => "zfs".to_owned(),
            "794c7630" => "overlay".to_owned(),
            magic => format!("filesystem {magic}"),
        })
    }

    fn has_no_copy_on_write(path: &Path) -> io::Result<bool> {
        let file = File::open(path)?;
        let mut flags: libc::c_int = 0;
        let status = unsafe { libc::ioctl(file.as_raw_fd(), GET_FILE_FLAGS as _, &raw mut flags) };
        if status == 0 {
            Ok(flags & NO_COPY_ON_WRITE != 0)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn io_uring_works() -> bool {
        let mut parameters = [0_u32; IO_URING_PARAMETER_WORDS];
        let descriptor =
            unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, parameters.as_mut_ptr()) };
        match libc::c_int::try_from(descriptor) {
            Ok(descriptor) if descriptor >= 0 => {
                drop(unsafe { OwnedFd::from_raw_fd(descriptor) });
                true
            }
            _ => false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::DiskFsInfo;
    use std::io;
    use std::path::Path;

    pub fn disk_fs(_path: &Path) -> io::Result<DiskFsInfo> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn io_uring_works() -> bool {
        false
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::{DiskFsInfo, IoUringStatus, LinuxHostProbe};
    use std::path::Path;

    #[derive(Debug, Clone)]
    pub struct FakeLinuxHostProbe {
        pub kernel_release: Result<String, String>,
        pub kvm: Result<(), String>,
        pub page_size: Result<u64, String>,
        pub disk_fs: Result<DiskFsInfo, String>,
        pub io_uring: IoUringStatus,
        pub version: Result<String, String>,
    }

    impl FakeLinuxHostProbe {
        pub fn healthy() -> Self {
            Self {
                kernel_release: Ok("7.0.0-1019-nvidia".to_owned()),
                kvm: Ok(()),
                page_size: Ok(4096),
                disk_fs: Self::disk_fs("ext4", None, true),
                io_uring: IoUringStatus::Available,
                version: Ok("cloud-hypervisor v55.0.0".to_owned()),
            }
        }

        pub fn disk_fs(
            fs_type: &str,
            nocow: Option<bool>,
            o_direct_supported: bool,
        ) -> Result<DiskFsInfo, String> {
            Ok(DiskFsInfo {
                fs_type: fs_type.to_owned(),
                nocow,
                o_direct_supported,
            })
        }
    }

    impl LinuxHostProbe for FakeLinuxHostProbe {
        fn kernel_release(&self) -> Result<String, String> {
            self.kernel_release.clone()
        }

        fn kvm_accessible(&self) -> Result<(), String> {
            self.kvm.clone()
        }

        fn page_size(&self) -> Result<u64, String> {
            self.page_size.clone()
        }

        fn probe_disk_fs(&self, _path: &Path) -> Result<DiskFsInfo, String> {
            self.disk_fs.clone()
        }

        fn probe_io_uring(&self) -> IoUringStatus {
            self.io_uring
        }

        fn cloud_hypervisor_version(&self, _binary: &str) -> Result<String, String> {
            self.version.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HostKernelVersion, IoUringStatus, io_uring_policy};

    fn passes(release: &str) -> bool {
        HostKernelVersion::parse(release).expect(release) >= HostKernelVersion::MINIMUM
    }

    #[test]
    fn host_kernels_from_6_8_pass_in_every_vendor_spelling() {
        for release in [
            "7.0.0-1019-nvidia",
            "7.3.0",
            "6.8.0-45-generic",
            "6.8",
            "6.10-rc1",
            "6.12.8+deb13-amd64",
            "10.0.1",
        ] {
            assert!(passes(release), "{release}");
        }
        for release in ["6.7.12", "6.6.0-99-generic", "5.15.0-1080-raspi", "6.7-rc8"] {
            assert!(!passes(release), "{release}");
        }
        for release in ["", "7", "abc", "7.x", "7a.1", "7.1x", ".8.0", "v6.8.0"] {
            assert!(HostKernelVersion::parse(release).is_err(), "{release:?}");
        }
    }

    #[test]
    fn io_uring_needs_a_recent_kernel_and_an_open_sysctl() {
        for (release, sysctl, expected) in [
            ("7.3.0", Some("0\n"), IoUringStatus::Available),
            ("7.3.0", Some("1\n"), IoUringStatus::DisabledBySysctl),
            ("7.3.0", Some("2\n"), IoUringStatus::DisabledBySysctl),
            ("7.3.0", None, IoUringStatus::Unsupported),
            ("6.7.0", Some("0"), IoUringStatus::Unsupported),
            ("unknown", Some("0"), IoUringStatus::Unsupported),
        ] {
            assert_eq!(io_uring_policy(release, sysctl), expected, "{release}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_system_probe_reads_this_host() {
        use super::{LinuxHostProbe, SystemLinuxHostProbe};
        let probe = SystemLinuxHostProbe;
        let release = probe.kernel_release().expect("release");
        assert!(HostKernelVersion::parse(&release).is_ok(), "{release}");
        assert!(probe.page_size().expect("page size").is_power_of_two());
        let file = tempfile::NamedTempFile::new().expect("temporary file");
        let facts = probe.probe_disk_fs(file.path()).expect("filesystem");
        assert_eq!(facts.nocow.is_some(), facts.fs_type == "btrfs");
        assert!(
            probe
                .probe_disk_fs(std::path::Path::new("/absent/disk"))
                .is_err()
        );
        probe.probe_io_uring();
        let version = probe
            .cloud_hypervisor_version("/absent/cloud-hypervisor")
            .expect_err("absent");
        assert!(version.contains("did not start"), "{version}");
    }
}
