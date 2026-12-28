use super::disk::inspect_raw_disk;
use super::image_verify::verify_image;
use super::supervisor::Machine;
use super::{Preflight, VmState};
use crate::files::write_atomically;
use crate::host::command::find_program;
use crate::host::config::{
    GuestKind, HostConfig, Hypervisor, MacosGuest, NetworkConfig, NetworkMode,
};
use crate::host::http::{Connection, Endpoint};
use crate::host::state::StateDirectory;
use crate::host::values::HostPath;
use crate::image::manifest::Architecture;
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const CONFIG_SCHEMA_VERSION: u64 = 1;

pub struct VirtualizationFramework {
    architecture: Architecture,
    hypervisor: Hypervisor,
    network: NetworkConfig,
    config_path: PathBuf,
    control: Endpoint,
    timeout: Duration,
    last_request: AtomicU64,
}

#[derive(Debug, Deserialize)]
struct Reply {
    id: u64,
    ok: bool,
    state: MachineState,
    pid: u32,
    error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum MachineState {
    Starting,
    Running,
    Paused,
    Stopping,
    Stopped,
    Error,
}

impl Reply {
    fn problem(self) -> String {
        self.error
            .unwrap_or_else(|| "nue-vz gave no reason".to_owned())
    }

    fn vm_state(self) -> Result<VmState, String> {
        match self.state {
            MachineState::Starting => Ok(VmState::Starting),
            MachineState::Running => Ok(VmState::Running),
            MachineState::Paused => Ok(VmState::Paused),
            MachineState::Stopping | MachineState::Stopped => Ok(VmState::Stopping),
            MachineState::Error => Err(self.problem()),
        }
    }
}

impl VirtualizationFramework {
    pub fn new(config: &HostConfig) -> Self {
        Self {
            architecture: config.host.arch,
            hypervisor: config.hypervisor.clone(),
            network: config.network.clone(),
            config_path: StateDirectory::new(&config.host.state_dir).vz_config(),
            control: Endpoint::Unix(config.hypervisor.api_socket.as_path().to_owned()),
            timeout: config.timeouts.health(),
            last_request: AtomicU64::new(0),
        }
    }

    fn document(&self) -> Json {
        let hypervisor = &self.hypervisor;
        let mut document = json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "guest_kind": hypervisor.guest_kind,
            "vcpus": hypervisor.vcpus,
            "memory_mib": hypervisor.memory_mib,
            "disk_path": hypervisor.disk_path,
            "disk_read_only": false,
            "serial_log_path": hypervisor.serial_log,
            "vsock_enabled": hypervisor.vsock_cid.is_some(),
            "network": {
                "mode": self.network.mode,
                "mac_address": self.network.mac_address,
                "socket_path": self.network.socket_path,
            },
        });
        let (section, guest) = match hypervisor.guest_kind {
            GuestKind::Linux => (
                "linux",
                json!({
                    "kernel_path": hypervisor.kernel_path,
                    "initrd_path": hypervisor.initrd_path,
                    "cmdline": hypervisor.cmdline,
                }),
            ),
            GuestKind::Macos => ("macos", json!(hypervisor.macos)),
        };
        document[section] = guest;
        document
    }

    fn command(&self) -> Vec<String> {
        [
            self.hypervisor.binary.as_str(),
            "run",
            "--config",
            &self.config_path.display().to_string(),
            "--control-socket",
            self.hypervisor.api_socket.as_str(),
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn request(&self, command: &str) -> Result<Reply, String> {
        let id = self.last_request.fetch_add(1, Ordering::Relaxed) + 1;
        let mut line = json!({"id": id, "command": command}).to_string();
        line.push('\n');
        let mut connection = Connection::open(&self.control, self.timeout)?;
        let answer = connection
            .send(line.as_bytes())
            .and_then(|()| connection.receive_line())
            .map_err(|error| format!("{command} at {}: {error}", self.control))?;
        let reply: Reply = serde_json::from_slice(&answer)
            .map_err(|error| format!("{} sent an invalid reply: {error}", self.control))?;
        if reply.id != id {
            return Err(format!(
                "{} answered request {}, not {id}",
                self.control, reply.id
            ));
        }
        Ok(reply)
    }

    fn accepted(&self, command: &str) -> Result<Reply, String> {
        let reply = self.request(command)?;
        if reply.ok {
            Ok(reply)
        } else {
            Err(format!("{command}: {}", reply.problem()))
        }
    }

    fn state_of(&self, command: &str, pid: u32) -> Result<VmState, String> {
        let reply = self.accepted(command)?;
        if reply.pid != pid {
            return Err(format!(
                "{} is served by process {}, not the recorded process {pid}",
                self.control, reply.pid
            ));
        }
        reply.vm_state()
    }
}

impl Machine for VirtualizationFramework {
    fn examine(&self) -> Preflight {
        let mut preflight = Preflight::default();
        preflight.record(
            "hypervisor.binary",
            find_program(self.hypervisor.binary.as_str()).map(|path| path.display().to_string()),
        );
        let inspected = inspect_raw_disk(self.hypervisor.disk_path.as_path());
        preflight.disk = inspected.as_ref().ok().copied();
        preflight.record(
            "disk.format",
            inspected.map(|identity| format!("raw disk of {} bytes", identity.len)),
        );
        let image = match self.hypervisor.guest_kind {
            GuestKind::Linux => verify_image(self.architecture, &self.hypervisor).map(|report| {
                preflight.warnings.extend(report.warning);
                report.detail
            }),
            GuestKind::Macos => verify_macos(self.hypervisor.macos.as_ref()),
        };
        preflight.record("guest.image", image);
        preflight.command = Some(self.command());
        preflight
    }

    fn prepare(&self) -> Result<(), String> {
        let document = format!("{:#}\n", self.document());
        write_atomically(&self.config_path, document.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", self.config_path.display()))
    }

    fn sockets(&self) -> Vec<PathBuf> {
        let mut sockets = vec![self.hypervisor.api_socket.as_path().to_owned()];
        if self.network.mode == NetworkMode::VzFileHandle {
            sockets.push(PathBuf::from(format!("{}.net", self.hypervisor.api_socket)));
        }
        sockets
    }

    fn observe(&self, pid: u32) -> Result<VmState, String> {
        self.state_of("status", pid)
    }

    fn check_health(&self, pid: u32) -> Result<VmState, String> {
        self.state_of("health", pid)
    }

    fn pause(&self) -> Result<(), String> {
        self.accepted("pause").map(drop)
    }

    fn resume(&self) -> Result<(), String> {
        self.accepted("resume").map(drop)
    }

    fn press_power_button(&self) -> Result<(), String> {
        self.accepted("power-button").map(drop)
    }

    fn power_off(&self) -> Result<(), String> {
        self.accepted("stop").map(drop)
    }
}

fn verify_macos(guest: Option<&MacosGuest>) -> Result<String, String> {
    let guest = guest.ok_or("hypervisor.macos is not set")?;
    if !guest.on_demand {
        return Err("hypervisor.macos.on_demand must be true".to_owned());
    }
    require_file("hardware model", &guest.hardware_model_path, false)?;
    require_file("machine identifier", &guest.machine_identifier_path, false)?;
    require_file("auxiliary storage", &guest.auxiliary_storage_path, true)?;
    Ok("the macOS boot files are present".to_owned())
}

fn require_file(label: &str, path: &HostPath, writable: bool) -> Result<(), String> {
    let facts = OpenOptions::new()
        .read(true)
        .write(writable)
        .open(path.as_path())
        .and_then(|file| file.metadata())
        .map_err(|error| format!("cannot open the {label} {path}: {error}"))?;
    if facts.is_file() && facts.len() > 0 {
        Ok(())
    } else {
        Err(format!(
            "the {label} {path} is not a regular file with data"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::supervisor::Machine;
    use super::super::testing::Sandbox;
    use super::VirtualizationFramework;
    use crate::host::fixtures::{DARWIN, parsed};
    use serde_json::{Value as Json, json};
    use std::fs;

    const MACOS_SECTION: &str = "[hypervisor.macos]
hardware_model_path = \"/Users/Shared/nue/hw.bin\"
machine_identifier_path = \"/Users/Shared/nue/id.bin\"
auxiliary_storage_path = \"/Users/Shared/nue/aux.bin\"
on_demand = true

[network]
";

    fn macos_config() -> String {
        let without_linux: String = DARWIN
            .lines()
            .filter(|line| {
                ![
                    "kernel_path",
                    "initrd_path",
                    "cmdline",
                    "image_metadata_path",
                ]
                .iter()
                .any(|field| line.starts_with(field))
            })
            .map(|line| format!("{line}\n"))
            .collect();
        without_linux
            .replace("guest_kind = \"linux\"", "guest_kind = \"macos\"")
            .replace("vsock_cid = 3\n", "")
            .replace("[network]\n", MACOS_SECTION)
    }

    #[test]
    fn linux_guests_get_the_locked_document() {
        let machine = VirtualizationFramework::new(&parsed(DARWIN));
        assert_eq!(
            machine.document(),
            json!({
                "schema_version": 1,
                "guest_kind": "linux",
                "vcpus": 24,
                "memory_mib": 196_608,
                "disk_path": "/Users/Shared/nue/wild.raw",
                "disk_read_only": false,
                "serial_log_path": "/Users/Shared/nue/state/serial.log",
                "vsock_enabled": true,
                "network": {
                    "mode": "vz-nat",
                    "mac_address": "52:54:00:00:00:02",
                    "socket_path": null,
                },
                "linux": {
                    "kernel_path": "/Users/Shared/nue/images/nue-wild-arm64.Image",
                    "initrd_path": "/Users/Shared/nue/images/nue-wild-arm64.initrd.img",
                    "cmdline": "root=LABEL=nue-root rw console=hvc0 systemd.firstboot=no",
                },
            })
        );
    }

    #[test]
    fn macos_guests_get_their_boot_files_and_no_linux_section() {
        let machine = VirtualizationFramework::new(&parsed(&macos_config()));
        let document = machine.document();
        assert_eq!(document["guest_kind"], "macos");
        assert_eq!(document["vsock_enabled"], false);
        assert_eq!(document.get("linux"), None);
        assert_eq!(
            document["macos"],
            json!({
                "hardware_model_path": "/Users/Shared/nue/hw.bin",
                "machine_identifier_path": "/Users/Shared/nue/id.bin",
                "auxiliary_storage_path": "/Users/Shared/nue/aux.bin",
                "on_demand": true,
            })
        );
    }

    #[test]
    fn macos_guests_need_every_boot_file() {
        let sandbox = Sandbox::from_text(&macos_config());
        let machine = VirtualizationFramework::new(&sandbox.config);
        let names = ["hw.bin", "id.bin", "aux.bin"];
        for name in names {
            let problems = machine.examine().problems();
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains(name), "{problems:?}");
            fs::write(sandbox.path(name), b"").expect("empty file");
            let problems = machine.examine().problems();
            assert!(problems[0].contains("with data"), "{problems:?}");
            fs::write(sandbox.path(name), b"data").expect("boot file");
        }
        assert_eq!(machine.examine().problems(), Vec::<String>::new());
    }

    #[test]
    fn on_demand_is_required_for_macos_guests() {
        let mut sandbox = Sandbox::from_text(&macos_config());
        let guest = sandbox.config.hypervisor.macos.as_mut().expect("macOS");
        guest.on_demand = false;
        let problems = VirtualizationFramework::new(&sandbox.config)
            .examine()
            .problems();
        assert!(problems[0].contains("on_demand"), "{problems:?}");
    }

    #[test]
    fn preflight_reports_every_problem_at_once() {
        let mut sandbox = Sandbox::darwin();
        fs::write(sandbox.path("wild.raw"), b"QFI\xfb").expect("container");
        fs::remove_file(sandbox.path("images/nue-wild-arm64.Image")).expect("kernel");
        sandbox.config.hypervisor.binary =
            "nue-vz-absent".to_owned().try_into().expect("program name");
        let machine = VirtualizationFramework::new(&sandbox.config);
        let preflight = machine.examine();
        let failed: Vec<&str> = preflight
            .checks
            .iter()
            .filter(|check| !check.ok)
            .map(|check| check.id)
            .collect();
        assert_eq!(failed, ["hypervisor.binary", "disk.format", "guest.image"]);
        assert_eq!(preflight.disk, None);
    }

    #[test]
    fn the_command_points_at_the_document_it_writes() {
        let sandbox = Sandbox::darwin();
        let machine = VirtualizationFramework::new(&sandbox.config);
        let config = sandbox.path("state/nue-vz.json");
        let socket = sandbox.path("state/nue-vz.sock");
        assert_eq!(
            machine.examine().command.expect("command")[1..],
            [
                "run",
                "--config",
                &config.display().to_string(),
                "--control-socket",
                &socket.display().to_string(),
            ]
        );
        sandbox.create_state();
        machine.prepare().expect("prepared");
        let written: Json =
            serde_json::from_slice(&fs::read(config).expect("document")).expect("JSON");
        assert_eq!(written, machine.document());
    }
}
