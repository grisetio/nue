use crate::files::write_atomically;
use crate::host::config::{FirewallBackend, FirewallConfig, NetworkConfig, NetworkMode};
use crate::host::http::{Connection, Endpoint};
use crate::host::values::InterfaceName;
use crate::network::cidr::Cidr;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MILLISECONDS_PER_SECOND: u64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRecord {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
    pub binary: String,
    pub socket_path: String,
    pub started_at_unix_ms: u64,
    pub network_mode: NetworkMode,
    pub launch_boundary: Option<LaunchBoundary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchBoundary {
    pub backend: FirewallBackend,
    pub table_or_anchor: String,
    pub vm_interface: InterfaceName,
    pub vm_subnet: Cidr,
    pub vm_gateway_ip: Ipv4Addr,
}

impl LaunchBoundary {
    fn of(firewall: &FirewallConfig, network: &NetworkConfig) -> Option<Self> {
        (network.mode != NetworkMode::None).then(|| Self {
            backend: firewall.backend,
            table_or_anchor: firewall.boundary_name().to_owned(),
            vm_interface: firewall.vm_interface.clone(),
            vm_subnet: firewall.vm_subnet,
            vm_gateway_ip: firewall.vm_gateway_ip,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLiveness {
    Alive,
    Dead,
    PidReused,
}

impl ProcessRecord {
    pub fn of_running(
        pid: u32,
        binary: &str,
        socket: &Path,
        started_at_unix_ms: u64,
        firewall: &FirewallConfig,
        network: &NetworkConfig,
    ) -> Self {
        Self {
            pid,
            start_time_ticks: ProcessStat::read(pid).and_then(|stat| stat.start_time_ticks),
            binary: binary.to_owned(),
            socket_path: socket.display().to_string(),
            started_at_unix_ms,
            network_mode: network.mode,
            launch_boundary: LaunchBoundary::of(firewall, network),
        }
    }

    pub fn has_network(&self, firewall: &FirewallConfig, network: &NetworkConfig) -> bool {
        self.network_mode == network.mode
            && self.launch_boundary == LaunchBoundary::of(firewall, network)
    }

    fn of_a_stranger(&self, boot_unix_ms: Option<u64>) -> ProcessLiveness {
        if boot_unix_ms.is_some_and(|boot| self.started_at_unix_ms < boot) {
            ProcessLiveness::Dead
        } else {
            ProcessLiveness::PidReused
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| format!("{} is invalid: {error}", path.display()))
    }

    pub fn store(&self, path: &Path) -> Result<(), String> {
        serde_json::to_vec_pretty(self)
            .map_err(io::Error::other)
            .and_then(|bytes| write_atomically(path, &bytes))
            .map_err(|error| format!("cannot write {}: {error}", path.display()))
    }

    pub fn signal(&self, signal: libc::c_int) -> Result<(), String> {
        match is_recorded_process_alive(self) {
            ProcessLiveness::Dead => Ok(()),
            ProcessLiveness::PidReused => Err(format!(
                "process {} is no longer {}, so it gets no signal",
                self.pid, self.binary
            )),
            ProcessLiveness::Alive => {
                let pid = libc::pid_t::try_from(self.pid)
                    .map_err(|_| format!("{} is not a process ID", self.pid))?;
                if unsafe { libc::kill(pid, signal) } == 0 {
                    return Ok(());
                }
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ESRCH) => Ok(()),
                    _ => Err(format!("cannot signal process {}: {error}", self.pid)),
                }
            }
        }
    }
}

pub fn is_recorded_process_alive(record: &ProcessRecord) -> ProcessLiveness {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        identify(record, ProcessStat::read(record.pid), boot_unix_ms())
    } else {
        probe_without_start_time(record, boot_unix_ms())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessStat {
    has_exited: bool,
    start_time_ticks: Option<u64>,
}

impl ProcessStat {
    const UNREADABLE: Self = Self {
        has_exited: false,
        start_time_ticks: None,
    };

    fn unless_gone(error: &io::Error) -> Option<Self> {
        let is_gone =
            error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH);
        (!is_gone).then_some(Self::UNREADABLE)
    }

    #[cfg(target_os = "macos")]
    fn read(pid: u32) -> Option<Self> {
        const MICROSECONDS_PER_SECOND: u64 = 1_000_000;
        let pid = libc::pid_t::try_from(pid).ok()?;
        let mut facts = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = libc::c_int::try_from(std::mem::size_of_val(&facts)).ok()?;
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                facts.as_mut_ptr().cast(),
                size,
            )
        };
        if read != size {
            return Self::unless_gone(&io::Error::last_os_error());
        }
        let facts = unsafe { facts.assume_init() };
        Some(Self {
            has_exited: facts.pbi_status == libc::SZOMB,
            start_time_ticks: facts
                .pbi_start_tvsec
                .checked_mul(MICROSECONDS_PER_SECOND)
                .and_then(|start| start.checked_add(facts.pbi_start_tvusec)),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn read(pid: u32) -> Option<Self> {
        match fs::read(format!("/proc/{pid}/stat")) {
            Ok(stat) => Self::parse(&String::from_utf8_lossy(&stat)).or(Some(Self::UNREADABLE)),
            Err(error) => Self::unless_gone(&error),
        }
    }

    #[cfg(any(test, not(target_os = "macos")))]
    fn parse(stat: &str) -> Option<Self> {
        const START_TIME_AFTER_STATE: usize = 18;
        let (_, after_name) = stat.rsplit_once(')')?;
        let mut fields = after_name.split_whitespace();
        let has_exited = matches!(fields.next()?, "Z" | "X" | "x");
        Some(Self {
            has_exited,
            start_time_ticks: Some(fields.nth(START_TIME_AFTER_STATE)?.parse().ok()?),
        })
    }
}

fn identify(
    record: &ProcessRecord,
    found: Option<ProcessStat>,
    boot_unix_ms: Option<u64>,
) -> ProcessLiveness {
    match found {
        None => ProcessLiveness::Dead,
        Some(stat)
            if stat.start_time_ticks.is_some()
                && record.start_time_ticks == stat.start_time_ticks =>
        {
            if stat.has_exited {
                ProcessLiveness::Dead
            } else {
                ProcessLiveness::Alive
            }
        }
        Some(_) => record.of_a_stranger(boot_unix_ms),
    }
}

#[cfg(target_os = "macos")]
fn boot_unix_ms() -> Option<u64> {
    let mut boot = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut size = std::mem::size_of_val(&boot);
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&raw mut boot).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    let seconds = u64::try_from(boot.tv_sec).ok()?;
    (status == 0).then(|| seconds.checked_mul(MILLISECONDS_PER_SECOND))?
}

#[cfg(not(target_os = "macos"))]
fn boot_unix_ms() -> Option<u64> {
    fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(MILLISECONDS_PER_SECOND)
}

fn probe_without_start_time(record: &ProcessRecord, boot_unix_ms: Option<u64>) -> ProcessLiveness {
    let Ok(pid) = libc::pid_t::try_from(record.pid) else {
        return ProcessLiveness::Dead;
    };
    if unsafe { libc::kill(pid, 0) } != 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        return ProcessLiveness::Dead;
    }
    let socket = Endpoint::Unix(PathBuf::from(&record.socket_path));
    match Connection::open(&socket, PROBE_TIMEOUT) {
        Ok(_) => ProcessLiveness::Alive,
        Err(_) => record.of_a_stranger(boot_unix_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::fixtures::{darwin, linux};
    use std::os::unix::net::UnixListener;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    const STAT: &str =
        "812 (cloud (vmm) x) S 1 812 812 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 9 0 98765 1048576 100";

    fn record(ticks: Option<u64>, started_at_unix_ms: u64) -> ProcessRecord {
        ProcessRecord {
            pid: 812,
            start_time_ticks: ticks,
            binary: "vmm".to_owned(),
            socket_path: "/absent.sock".to_owned(),
            started_at_unix_ms,
            network_mode: NetworkMode::None,
            launch_boundary: None,
        }
    }

    fn running(child: &Child, socket: &Path, started_at_unix_ms: u64) -> ProcessRecord {
        let config = linux();
        ProcessRecord::of_running(
            child.id(),
            "sleep",
            socket,
            started_at_unix_ms,
            &config.firewall,
            &config.network,
        )
    }

    fn sleeper() -> Child {
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .expect("sleep starts")
    }

    #[test]
    fn stat_fields_survive_a_hostile_process_name() {
        let stat = ProcessStat::parse(STAT).expect("stat");
        assert_eq!(stat.start_time_ticks, Some(98765));
        assert!(!stat.has_exited);
        let zombie = ProcessStat::parse(&STAT.replace(") S ", ") Z ")).expect("stat");
        assert!(zombie.has_exited);
        for broken in ["", "812 (x", "812 (x) S 1 2", "812 (x) S"] {
            assert_eq!(ProcessStat::parse(broken), None);
        }
    }

    #[test]
    fn identity_is_the_start_time_not_the_number() {
        let found = ProcessStat::parse(STAT);
        let boot = Some(1_000);
        for (record, found, expected) in [
            (record(Some(98765), 5_000), found, ProcessLiveness::Alive),
            (
                record(Some(98764), 5_000),
                found,
                ProcessLiveness::PidReused,
            ),
            (record(None, 5_000), found, ProcessLiveness::PidReused),
            (record(Some(98765), 5_000), None, ProcessLiveness::Dead),
            (record(Some(98764), 999), found, ProcessLiveness::Dead),
        ] {
            assert_eq!(identify(&record, found, boot), expected, "{record:?}");
        }
        let zombie = ProcessStat::parse(&STAT.replace(") S ", ") Z "));
        assert_eq!(
            identify(&record(Some(98765), 5_000), zombie, boot),
            ProcessLiveness::Dead
        );
        assert_eq!(
            identify(&record(Some(1), 0), found, None),
            ProcessLiveness::PidReused
        );
    }

    #[test]
    fn an_unreadable_process_is_never_taken_for_the_recorded_one() {
        let unreadable = |code| ProcessStat::unless_gone(&io::Error::from_raw_os_error(code));
        for code in [libc::EPERM, libc::EMFILE, libc::EIO] {
            assert_eq!(unreadable(code), Some(ProcessStat::UNREADABLE));
        }
        for code in [libc::ENOENT, libc::ESRCH] {
            assert_eq!(unreadable(code), None);
        }
        for ticks in [None, Some(0), Some(98765)] {
            assert_eq!(
                identify(&record(ticks, 5_000), unreadable(libc::EPERM), Some(1_000)),
                ProcessLiveness::PidReused
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn signals_reach_only_the_recorded_process() {
        let now = crate::host::clock::SystemClock::new();
        let now = crate::host::clock::Clock::unix_ms(&now);
        let mut child = sleeper();
        let recorded = running(&child, Path::new("/x"), now);
        assert_eq!(is_recorded_process_alive(&recorded), ProcessLiveness::Alive);

        let mut stranger = recorded.clone();
        stranger.start_time_ticks = recorded.start_time_ticks.map(|ticks| ticks + 1);
        assert_eq!(
            is_recorded_process_alive(&stranger),
            ProcessLiveness::PidReused
        );
        let refusal = stranger.signal(libc::SIGKILL).expect_err("a stranger");
        assert!(refusal.contains("gets no signal"), "{refusal}");
        assert_eq!(child.try_wait().expect("child"), None);

        recorded.signal(libc::SIGKILL).expect("signal");
        let deadline = Instant::now() + Duration::from_secs(20);
        while is_recorded_process_alive(&recorded) != ProcessLiveness::Dead {
            assert!(Instant::now() < deadline, "the zombie counts as dead");
        }
        child.wait().expect("reaped");
        assert_eq!(is_recorded_process_alive(&recorded), ProcessLiveness::Dead);
        recorded.signal(libc::SIGKILL).expect("already gone");
    }

    #[test]
    fn hosts_without_start_times_need_a_live_socket_too() {
        let root = tempfile::tempdir().expect("temporary directory");
        let socket = root.path().join("vz.sock");
        let mut child = sleeper();
        let recorded = running(&child, &socket, 1);
        let probe = |boot| probe_without_start_time(&recorded, boot);
        assert_eq!(probe(None), ProcessLiveness::PidReused);
        assert_eq!(probe(Some(1)), ProcessLiveness::PidReused);
        assert_eq!(probe(Some(2)), ProcessLiveness::Dead);
        let listener = UnixListener::bind(&socket).expect("bind");
        assert_eq!(probe(None), ProcessLiveness::Alive);
        child.kill().expect("kill");
        child.wait().expect("reaped");
        assert_eq!(probe(None), ProcessLiveness::Dead);
        drop(listener);
    }

    #[test]
    fn records_persist_and_reject_damage() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("vm.pid.json");
        assert_eq!(ProcessRecord::load(&path), Ok(None));
        let stored = record(Some(7), 9);
        stored.store(&path).expect("store");
        assert_eq!(ProcessRecord::load(&path), Ok(Some(stored)));
        fs::write(&path, b"{\"pid\": 1}").expect("damage");
        assert!(ProcessRecord::load(&path).is_err());
    }

    #[test]
    fn records_remember_the_network_of_the_launch() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("vm.pid.json");
        for config in [linux(), darwin()] {
            let (firewall, network) = (&config.firewall, &config.network);
            let started = ProcessRecord::of_running(812, "vmm", &path, 1, firewall, network);
            started.store(&path).expect("store");
            let loaded = ProcessRecord::load(&path).expect("readable");
            let loaded = loaded.expect("recorded");
            assert_eq!(loaded, started);
            assert!(loaded.has_network(firewall, network));

            let mut offline = network.clone();
            offline.mode = NetworkMode::None;
            assert!(!loaded.has_network(firewall, &offline));
            let unplugged = ProcessRecord::of_running(812, "vmm", &path, 1, firewall, &offline);
            assert_eq!(unplugged.launch_boundary, None);
            assert!(unplugged.has_network(firewall, &offline));
            assert!(!unplugged.has_network(firewall, network));
        }
    }
}
