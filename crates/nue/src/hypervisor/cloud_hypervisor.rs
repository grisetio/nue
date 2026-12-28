use super::ch_api::CloudHypervisorApi;
use super::disk::inspect_raw_disk;
use super::image_verify::verify_image;
use super::linux_host::{DiskFsInfo, HostKernelVersion, IoUringStatus, LinuxHostProbe};
use super::supervisor::Machine;
use super::{Preflight, VmState};
use crate::host::config::{
    DiskIo, HostConfig, Hypervisor, HypervisorVersion, NetworkConfig, NetworkMode,
};
use crate::host::values::{HostPath, InterfaceName};
use crate::image::manifest::Architecture;
use serde::Serialize;
use std::path::PathBuf;

const REQUIRED_PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectIo {
    pub enabled: bool,
    pub direct_io_fallback_reason: Option<String>,
}

pub struct CloudHypervisor<P> {
    probe: P,
    architecture: Architecture,
    hypervisor: Hypervisor,
    network: NetworkConfig,
    vm_interface: InterfaceName,
    api: CloudHypervisorApi,
}

impl<P: LinuxHostProbe> CloudHypervisor<P> {
    pub fn new(config: &HostConfig, probe: P) -> Self {
        Self {
            probe,
            architecture: config.host.arch,
            hypervisor: config.hypervisor.clone(),
            network: config.network.clone(),
            vm_interface: config.firewall.vm_interface.clone(),
            api: CloudHypervisorApi::new(&config.hypervisor.api_socket, config.timeouts.health()),
        }
    }

    fn check_kernel(&self) -> Result<String, String> {
        let release = self.probe.kernel_release()?;
        if HostKernelVersion::parse(&release)? >= HostKernelVersion::MINIMUM {
            Ok(format!("host kernel {release}"))
        } else {
            Err(format!("host kernel {release} is older than 6.8"))
        }
    }

    fn check_page_size(&self) -> Result<String, String> {
        match self.probe.page_size()? {
            REQUIRED_PAGE_SIZE => Ok("4 KiB pages".to_owned()),
            size => Err(format!("the host uses {size} byte pages, not 4096")),
        }
    }

    fn check_version(&self) -> Result<String, String> {
        let minimum = self
            .hypervisor
            .min_ch_version
            .unwrap_or(HypervisorVersion::CLOUD_HYPERVISOR_FLOOR);
        let banner = self
            .probe
            .cloud_hypervisor_version(self.hypervisor.binary.as_str())?;
        let version = version_in_banner(&banner)
            .ok_or_else(|| format!("cannot read a version from {banner:?}"))?;
        if version >= minimum {
            Ok(format!("cloud-hypervisor {version}"))
        } else {
            Err(format!(
                "cloud-hypervisor {version} is older than {minimum}"
            ))
        }
    }
}

impl<P: LinuxHostProbe> Machine for CloudHypervisor<P> {
    fn examine(&self) -> Preflight {
        let mut preflight = Preflight::default();
        preflight.record("host.kernel", self.check_kernel());
        preflight.record(
            "host.kvm",
            self.probe
                .kvm_accessible()
                .map(|()| "/dev/kvm is accessible".to_owned()),
        );
        preflight.record("host.page_size", self.check_page_size());
        preflight.record("hypervisor.version", self.check_version());

        let disk = self.hypervisor.disk_path.as_path();
        let inspected = inspect_raw_disk(disk);
        preflight.disk = inspected.as_ref().ok().copied();
        preflight.record(
            "disk.format",
            inspected.map(|identity| format!("raw disk of {} bytes", identity.len)),
        );
        let direct_io = self
            .probe
            .probe_disk_fs(disk)
            .and_then(|facts| decide_direct_io(self.hypervisor.disk_io, &facts));
        preflight.record(
            "disk.io",
            direct_io.clone().map(|decision| match decision {
                DirectIo {
                    direct_io_fallback_reason: Some(reason),
                    ..
                } => format!("buffered: {reason}"),
                DirectIo { enabled: true, .. } => "direct".to_owned(),
                DirectIo { .. } => "buffered".to_owned(),
            }),
        );
        let io_uring = self.probe.probe_io_uring();
        if io_uring != IoUringStatus::Available {
            preflight.warnings.push(
                "io_uring is not available, so cloud-hypervisor uses slower disk I/O".to_owned(),
            );
        }
        preflight.io_uring = Some(io_uring);

        match verify_image(self.architecture, &self.hypervisor) {
            Ok(report) => {
                preflight.warnings.extend(report.warning);
                preflight.record("guest.image", Ok(report.detail));
            }
            Err(problem) => preflight.record("guest.image", Err(problem)),
        }

        let direct = direct_io.as_ref().is_ok_and(|decision| decision.enabled);
        preflight.direct_io = direct_io.ok();
        match command(&self.hypervisor, &self.network, &self.vm_interface, direct) {
            Ok(command) => preflight.command = Some(command),
            Err(problem) => preflight.record("hypervisor.command", Err(problem)),
        }
        preflight
    }

    fn sockets(&self) -> Vec<PathBuf> {
        [
            Some(&self.hypervisor.api_socket),
            self.hypervisor.vsock_socket.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|path| path.as_path().to_owned())
        .collect()
    }

    fn observe(&self, pid: u32) -> Result<VmState, String> {
        self.api.state(pid)
    }

    fn pause(&self) -> Result<(), String> {
        self.api.pause()
    }

    fn resume(&self) -> Result<(), String> {
        self.api.resume()
    }

    fn press_power_button(&self) -> Result<(), String> {
        self.api.press_power_button()
    }

    fn power_off(&self) -> Result<(), String> {
        self.api.power_off()
    }
}

fn version_in_banner(banner: &str) -> Option<HypervisorVersion> {
    let version = banner
        .lines()
        .next()?
        .strip_prefix("cloud-hypervisor v")?
        .split(['-', '+', ' '])
        .next()?;
    HypervisorVersion::parse(version)
}

fn decide_direct_io(requested: DiskIo, facts: &DiskFsInfo) -> Result<DirectIo, String> {
    let obstacle = if !facts.o_direct_supported {
        Some(format!("{} refuses O_DIRECT for this disk", facts.fs_type))
    } else if facts.fs_type == "btrfs" && facts.nocow != Some(true) {
        Some("btrfs copies this disk on write; set NOCOW with chattr +C".to_owned())
    } else {
        None
    };
    let is_known = matches!(facts.fs_type.as_str(), "ext4" | "xfs" | "btrfs");
    match (requested, obstacle) {
        (DiskIo::Direct, Some(reason)) => {
            Err(format!("hypervisor.disk_io is \"direct\", but {reason}"))
        }
        (DiskIo::Buffered, _) => Ok(DirectIo {
            enabled: false,
            direct_io_fallback_reason: None,
        }),
        (DiskIo::Auto, Some(reason)) => Ok(DirectIo {
            enabled: false,
            direct_io_fallback_reason: Some(reason),
        }),
        (DiskIo::Auto, None) if !is_known => Ok(DirectIo {
            enabled: false,
            direct_io_fallback_reason: Some(format!(
                "direct I/O on {} is untested; set disk_io = \"direct\" to force it",
                facts.fs_type
            )),
        }),
        (DiskIo::Auto | DiskIo::Direct, None) => Ok(DirectIo {
            enabled: true,
            direct_io_fallback_reason: None,
        }),
    }
}

fn command(
    hypervisor: &Hypervisor,
    network: &NetworkConfig,
    vm_interface: &InterfaceName,
    direct: bool,
) -> Result<Vec<String>, String> {
    let missing = |field: &str| format!("hypervisor.{field} is not set");
    let kernel = hypervisor
        .kernel_path
        .as_ref()
        .ok_or_else(|| missing("kernel_path"))?;
    let command_line = hypervisor
        .cmdline
        .as_ref()
        .ok_or_else(|| missing("cmdline"))?;
    let direct = if direct { "on" } else { "off" };
    let mut words = vec![hypervisor.binary.to_string()];
    let mut option = |name: &str, value: String| {
        words.push(format!("--{name}"));
        words.push(value);
    };
    option("api-socket", format!("path={}", hypervisor.api_socket));
    option("cpus", format!("boot={}", hypervisor.vcpus));
    option("memory", format!("size={}M", hypervisor.memory_mib));
    option("kernel", kernel.to_string());
    if let Some(initrd) = &hypervisor.initrd_path {
        option("initramfs", initrd.to_string());
    }
    option("cmdline", command_line.to_string());
    option(
        "disk",
        format!(
            "path={},image_type=raw,direct={direct},backing_files=off,sparse=on",
            hypervisor.disk_path
        ),
    );
    if network.mode == NetworkMode::Tap {
        let mac = network
            .mac_address
            .map(|address| format!(",mac={address}"))
            .unwrap_or_default();
        option("net", format!("tap={vm_interface}{mac}"));
    }
    if let (Some(cid), Some(socket)) = (hypervisor.vsock_cid, &hypervisor.vsock_socket) {
        option("vsock", format!("cid={cid},socket={socket}"));
    }
    option("serial", format!("file={}", hypervisor.serial_log));
    option("console", "off".to_owned());
    option("rng", "src=/dev/urandom".to_owned());
    option("seccomp", "true".to_owned());
    option("guest-shutdown-action", "exit-vmm".to_owned());
    require_plain_options(hypervisor)?;
    Ok(words)
}

fn require_plain_options(hypervisor: &Hypervisor) -> Result<(), String> {
    let paths = [
        Some(&hypervisor.api_socket),
        Some(&hypervisor.disk_path),
        Some(&hypervisor.serial_log),
        hypervisor.vsock_socket.as_ref(),
        hypervisor.kernel_path.as_ref(),
        hypervisor.initrd_path.as_ref(),
    ];
    let is_unsafe = |path: &&HostPath| {
        path.as_str()
            .contains(|character: char| ",\"[]".contains(character) || character.is_control())
    };
    match paths.into_iter().flatten().find(is_unsafe) {
        Some(path) => Err(format!(
            "path {path:?} would change the option it is part of"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::linux_host::IoUringStatus;
    use super::super::linux_host::fixtures::FakeLinuxHostProbe;
    use super::super::supervisor::Machine;
    use super::super::testing::Sandbox;
    use super::{CloudHypervisor, DirectIo};
    use crate::host::config::{DiskIo, NetworkMode};
    use std::fs;

    fn fallback(reason: &str) -> Result<DirectIo, String> {
        Ok(DirectIo {
            enabled: false,
            direct_io_fallback_reason: Some(reason.to_owned()),
        })
    }

    #[track_caller]
    fn assert_only_problem(sandbox: &Sandbox, probe: FakeLinuxHostProbe, id: &str, reason: &str) {
        let problems = CloudHypervisor::new(&sandbox.config, probe)
            .examine()
            .problems();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with(id), "{problems:?}");
        assert!(problems[0].contains(reason), "{problems:?}");
    }

    #[test]
    fn the_command_is_the_exact_v55_argument_list() {
        let sandbox = Sandbox::linux();
        let machine = CloudHypervisor::new(&sandbox.config, FakeLinuxHostProbe::healthy());
        let preflight = machine.examine();
        assert_eq!(preflight.problems(), Vec::<String>::new());
        assert_eq!(preflight.warnings, Vec::<String>::new());
        let root = sandbox.path("");
        let root = root.to_str().expect("UTF-8").trim_end_matches('/');
        let expected = format!(
            "{root}/vmm
--api-socket
path={root}/state/cloud-hypervisor.sock
--cpus
boot=16
--memory
size=98304M
--kernel
{root}/images/nue-wild-arm64.Image
--initramfs
{root}/images/nue-wild-arm64.initrd.img
--cmdline
root=LABEL=nue-root rw console=ttyAMA0 systemd.firstboot=no
--disk
path={root}/wild.raw,image_type=raw,direct=on,backing_files=off,sparse=on
--net
tap=nue-tap0,mac=52:54:00:00:00:01
--vsock
cid=3,socket={root}/state/vsock.sock
--serial
file={root}/state/serial.log
--console
off
--rng
src=/dev/urandom
--seccomp
true
--guest-shutdown-action
exit-vmm"
        );
        let command = preflight.command.expect("command");
        assert_eq!(command, expected.lines().collect::<Vec<_>>());
    }

    #[test]
    fn optional_devices_leave_no_arguments_behind() {
        let mut sandbox = Sandbox::linux();
        sandbox.config.network.mode = NetworkMode::None;
        sandbox.config.hypervisor.initrd_path = None;
        sandbox.config.hypervisor.vsock_cid = None;
        sandbox.config.hypervisor.vsock_socket = None;
        sandbox.config.hypervisor.disk_io = DiskIo::Buffered;
        let command = CloudHypervisor::new(&sandbox.config, FakeLinuxHostProbe::healthy())
            .examine()
            .command
            .expect("command");
        for absent in ["--net", "--initramfs", "--vsock"] {
            assert!(!command.iter().any(|word| word == absent), "{absent}");
        }
        assert!(command.iter().any(|word| word.contains(",direct=off,")));

        sandbox.config.network.mode = NetworkMode::Tap;
        sandbox.config.network.mac_address = None;
        let command = CloudHypervisor::new(&sandbox.config, FakeLinuxHostProbe::healthy())
            .examine()
            .command
            .expect("command");
        assert!(command.iter().any(|word| word == "tap=nue-tap0"));
    }

    #[test]
    fn an_unready_host_is_refused_with_the_reason() {
        let sandbox = Sandbox::linux();
        let healthy = FakeLinuxHostProbe::healthy;
        for (release, reason) in [
            ("6.7.12-generic", "older than 6.8"),
            ("5.15.0-1080-nvidia", "older than 6.8"),
            ("custom", "cannot read a kernel version"),
        ] {
            let mut probe = healthy();
            probe.kernel_release = Ok(release.to_owned());
            assert_only_problem(&sandbox, probe, "host.kernel", reason);
        }
        let mut probe = healthy();
        probe.kvm = Err("cannot open /dev/kvm: No such file".to_owned());
        assert_only_problem(&sandbox, probe, "host.kvm", "No such file");
        for size in [16_384, 65_536] {
            let mut probe = healthy();
            probe.page_size = Ok(size);
            assert_only_problem(&sandbox, probe, "host.page_size", "not 4096");
        }
        for (banner, reason) in [
            ("cloud-hypervisor v54.9.9", "older than 55.0"),
            ("cloud-hypervisor", "cannot read a version"),
            ("other v99.0", "cannot read a version"),
        ] {
            let mut probe = healthy();
            probe.version = Ok(banner.to_owned());
            assert_only_problem(&sandbox, probe, "hypervisor.version", reason);
        }
        let mut probe = healthy();
        probe.version = Err("it did not start".to_owned());
        assert_only_problem(&sandbox, probe, "hypervisor.version", "did not start");
    }

    #[test]
    fn newer_and_patched_hypervisors_pass_and_a_higher_minimum_binds() {
        let mut sandbox = Sandbox::linux();
        for banner in [
            "cloud-hypervisor v55.0.0",
            "cloud-hypervisor v55.1",
            "cloud-hypervisor v56.0-12-gabcdef",
        ] {
            let mut probe = FakeLinuxHostProbe::healthy();
            probe.version = Ok(banner.to_owned());
            let preflight = CloudHypervisor::new(&sandbox.config, probe).examine();
            assert_eq!(preflight.problems(), Vec::<String>::new(), "{banner}");
        }
        sandbox.config.hypervisor.min_ch_version =
            Some("55.1".to_owned().try_into().expect("version"));
        let probe = FakeLinuxHostProbe::healthy();
        assert_only_problem(&sandbox, probe, "hypervisor.version", "older than 55.1");
    }

    #[test]
    fn direct_io_follows_the_filesystem_and_says_why_it_falls_back() {
        let direct = Ok(DirectIo {
            enabled: true,
            direct_io_fallback_reason: None,
        });
        let buffered = Ok(DirectIo {
            enabled: false,
            direct_io_fallback_reason: None,
        });
        let copies = "btrfs copies this disk on write; set NOCOW with chattr +C";
        for (requested, fs_type, nocow, supported, expected) in [
            (DiskIo::Auto, "ext4", None, true, direct.clone()),
            (DiskIo::Auto, "xfs", None, true, direct.clone()),
            (DiskIo::Auto, "btrfs", Some(true), true, direct.clone()),
            (DiskIo::Auto, "btrfs", Some(false), true, fallback(copies)),
            (DiskIo::Auto, "btrfs", None, true, fallback(copies)),
            (
                DiskIo::Auto,
                "tmpfs",
                None,
                false,
                fallback("tmpfs refuses O_DIRECT for this disk"),
            ),
            (
                DiskIo::Auto,
                "zfs",
                None,
                true,
                fallback("direct I/O on zfs is untested; set disk_io = \"direct\" to force it"),
            ),
            (DiskIo::Direct, "zfs", None, true, direct.clone()),
            (DiskIo::Direct, "btrfs", Some(true), true, direct),
            (
                DiskIo::Direct,
                "btrfs",
                Some(false),
                true,
                Err(format!("hypervisor.disk_io is \"direct\", but {copies}")),
            ),
            (
                DiskIo::Direct,
                "ext4",
                None,
                false,
                Err(
                    "hypervisor.disk_io is \"direct\", but ext4 refuses O_DIRECT for this disk"
                        .to_owned(),
                ),
            ),
            (DiskIo::Buffered, "ext4", None, true, buffered.clone()),
            (DiskIo::Buffered, "tmpfs", None, false, buffered),
        ] {
            let facts = FakeLinuxHostProbe::disk_fs(fs_type, nocow, supported).expect("facts");
            assert_eq!(
                super::decide_direct_io(requested, &facts),
                expected,
                "{requested:?} on {fs_type}"
            );
        }
    }

    #[test]
    fn forced_direct_io_fails_closed_and_the_fallback_reaches_the_command() {
        let mut sandbox = Sandbox::linux();
        let mut probe = FakeLinuxHostProbe::healthy();
        probe.disk_fs = FakeLinuxHostProbe::disk_fs("btrfs", Some(false), true);
        let preflight = CloudHypervisor::new(&sandbox.config, probe.clone()).examine();
        assert_eq!(preflight.problems(), Vec::<String>::new());
        let decision = preflight.direct_io.expect("decision");
        assert!(!decision.enabled);
        assert!(decision.direct_io_fallback_reason.is_some());
        let command = preflight.command.expect("command");
        assert!(command.iter().any(|word| word.contains(",direct=off,")));

        sandbox.config.hypervisor.disk_io = DiskIo::Direct;
        assert_only_problem(&sandbox, probe, "disk.io", "chattr +C");
    }

    #[test]
    fn missing_io_uring_is_a_warning_with_its_status() {
        let sandbox = Sandbox::linux();
        for status in [IoUringStatus::DisabledBySysctl, IoUringStatus::Unsupported] {
            let mut probe = FakeLinuxHostProbe::healthy();
            probe.io_uring = status;
            let preflight = CloudHypervisor::new(&sandbox.config, probe).examine();
            assert_eq!(preflight.problems(), Vec::<String>::new());
            assert_eq!(preflight.io_uring, Some(status));
            assert!(preflight.warnings[0].contains("io_uring"));
        }
    }

    #[test]
    fn container_disks_and_unsafe_paths_never_reach_a_command() {
        let mut sandbox = Sandbox::linux();
        fs::write(sandbox.path("wild.raw"), b"QFI\xfb").expect("container");
        let probe = FakeLinuxHostProbe::healthy();
        assert_only_problem(&sandbox, probe, "disk.format", "QCOW2");

        for name in ["a,direct=on", "a\"b", "a[b", "a]b", "a\nb", "a\0b"] {
            let path = format!("/srv/{name}");
            assert!(
                crate::host::values::HostPath::try_from(path).is_err(),
                "{name:?}"
            );
        }
        sandbox.config.hypervisor.kernel_path = None;
        let preflight =
            CloudHypervisor::new(&sandbox.config, FakeLinuxHostProbe::healthy()).examine();
        assert_eq!(preflight.command, None);
        assert!(
            preflight
                .problems()
                .iter()
                .any(|problem| problem.starts_with("hypervisor.command"))
        );
    }
}
