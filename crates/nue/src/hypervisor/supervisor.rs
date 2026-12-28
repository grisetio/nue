use super::disk::{DiskIdentity, identify};
use super::process_id::{ProcessLiveness, ProcessRecord, is_recorded_process_alive};
use super::{HypervisorDriver, Preflight, StopMethod, VmHealth, VmState, VmStatus};
use crate::host::clock::{Clock, SystemClock, wait_for};
use crate::host::command::OutputLog;
use crate::host::config::{FirewallConfig, HostConfig, NetworkConfig};
use crate::host::state::{FileLock, StateDirectory, ensure_private_parent, remove_dead_socket};
use crate::network::verify::BoundaryVerifier;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

pub trait Machine: Send + Sync {
    fn examine(&self) -> Preflight;
    fn prepare(&self) -> Result<(), String> {
        Ok(())
    }
    fn sockets(&self) -> Vec<PathBuf>;
    fn observe(&self, pid: u32) -> Result<VmState, String>;
    fn check_health(&self, pid: u32) -> Result<VmState, String> {
        self.observe(pid)
    }
    fn pause(&self) -> Result<(), String>;
    fn resume(&self) -> Result<(), String>;
    fn press_power_button(&self) -> Result<(), String>;
    fn power_off(&self) -> Result<(), String>;
}

struct Patience {
    poll: Duration,
    power_off: Duration,
    terminate: Duration,
    kill: Duration,
}

impl Patience {
    const SYSTEM: Self = Self {
        poll: Duration::from_millis(50),
        power_off: Duration::from_secs(10),
        terminate: Duration::from_secs(20),
        kill: Duration::from_secs(10),
    };
}

pub struct Supervisor<M, V> {
    state: StateDirectory,
    binary: String,
    control_socket: PathBuf,
    disk: PathBuf,
    firewall: FirewallConfig,
    network: NetworkConfig,
    start_timeout: Duration,
    patience: Patience,
    machine: M,
    verifier: V,
    clock: SystemClock,
}

enum Process {
    Absent,
    Live(ProcessRecord),
    Unrecorded(String),
    Reused(String),
}

struct Running {
    child: Child,
    log: OutputLog,
}

impl<M: Machine, V: BoundaryVerifier> Supervisor<M, V> {
    pub fn new(config: &HostConfig, machine: M, verifier: V) -> Self {
        Self {
            state: StateDirectory::new(&config.host.state_dir),
            binary: config.hypervisor.binary.to_string(),
            control_socket: config.hypervisor.api_socket.as_path().to_owned(),
            disk: config.hypervisor.disk_path.as_path().to_owned(),
            firewall: config.firewall.clone(),
            network: config.network.clone(),
            start_timeout: Duration::from_secs(config.timeouts.vm_start_timeout_secs),
            patience: Patience::SYSTEM,
            machine,
            verifier,
            clock: SystemClock::new(),
        }
    }

    fn process(&self) -> Result<Process, String> {
        let path = self.state.process_record();
        if let Some(record) = ProcessRecord::load(&path)? {
            match is_recorded_process_alive(&record) {
                ProcessLiveness::Alive => return Ok(Process::Live(record)),
                ProcessLiveness::PidReused => {
                    return Ok(Process::Reused(format!(
                        "process {} is not the recorded {}; remove {} once no {} runs",
                        record.pid,
                        record.binary,
                        path.display(),
                        record.binary
                    )));
                }
                ProcessLiveness::Dead => {}
            }
        }
        let lock = self.state.disk_lock();
        if FileLock::is_held(&lock)? {
            Ok(Process::Unrecorded(format!(
                "an unrecorded process holds {}",
                lock.display()
            )))
        } else {
            Ok(Process::Absent)
        }
    }

    fn live(&self) -> Result<ProcessRecord, String> {
        match self.process()? {
            Process::Live(record) => Ok(record),
            Process::Absent => Err("the VM is stopped".to_owned()),
            Process::Unrecorded(reason) | Process::Reused(reason) => Err(reason),
        }
    }

    fn state_of(
        &self,
        record: &ProcessRecord,
        observe: impl Fn(&M, u32) -> Result<VmState, String>,
    ) -> Result<VmStatus, String> {
        let pid = Some(record.pid);
        match observe(&self.machine, record.pid) {
            Ok(state) => Ok(VmStatus {
                state,
                pid,
                detail: format!("{} runs as process {}", record.binary, record.pid),
            }),
            Err(problem) => match self.process()? {
                Process::Absent => Ok(VmStatus::stopped()),
                _ => Ok(VmStatus {
                    state: VmState::Unknown,
                    pid,
                    detail: problem,
                }),
            },
        }
    }

    fn status_by(
        &self,
        observe: impl Fn(&M, u32) -> Result<VmState, String>,
    ) -> Result<VmStatus, String> {
        match self.process()? {
            Process::Absent => Ok(VmStatus::stopped()),
            Process::Live(record) => self.state_of(&record, observe),
            Process::Unrecorded(detail) | Process::Reused(detail) => Ok(VmStatus {
                state: VmState::Unknown,
                pid: None,
                detail,
            }),
        }
    }

    fn require_state(&self, expected: VmState) -> Result<VmStatus, String> {
        let status = self.status()?;
        if status.state == expected {
            Ok(status)
        } else {
            Err(format!(
                "the VM is {}, not {expected}: {}",
                status.state, status.detail
            ))
        }
    }

    fn boundary(&self) -> Result<String, String> {
        self.verifier
            .verify(&self.firewall, &self.network)
            .map_err(|problem| format!("the network boundary is not verified: {problem}"))
    }

    fn resume_behind_boundary(&self, record: &ProcessRecord) -> Result<(), String> {
        if !record.has_network(&self.firewall, &self.network) {
            return Err(
                "the network settings changed since the VM started, so it stays paused; stop it and start it again"
                    .to_owned(),
            );
        }
        self.boundary()?;
        self.machine.resume()
    }

    fn clean_up(&self) -> Result<(), String> {
        for socket in self.machine.sockets() {
            remove_dead_socket(&socket)?;
        }
        let record = self.state.process_record();
        match fs::remove_file(&record) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(format!("cannot remove {}: {error}", record.display()))
            }
            _ => Ok(()),
        }
    }

    fn spawn(&self, command: &[String], disk: &DiskIdentity) -> Result<Running, String> {
        let (program, arguments) = command
            .split_first()
            .ok_or("the hypervisor command is empty")?;
        self.state.ensure()?;
        for socket in self.machine.sockets() {
            ensure_private_parent(&socket)?;
        }
        let path = self.state.disk_lock();
        let lock = FileLock::acquire(&path)?
            .ok_or_else(|| format!("another hypervisor holds {}", path.display()))?;
        self.clean_up()?;
        self.machine.prepare()?;
        let log = OutputLog::open(&self.state.hypervisor_log())?;
        let (stdout, stderr) = log.streams()?;
        if !identify(&self.disk)?.is_same_file(disk) {
            return Err(format!(
                "disk {} was replaced after it was inspected",
                self.disk.display()
            ));
        }

        let inherited = lock.as_raw_fd();
        let mut process = Command::new(program);
        process
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        unsafe {
            process.pre_exec(move || {
                if libc::setsid() < 0 || libc::fcntl(inherited, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = process
            .spawn()
            .map_err(|error| format!("cannot run {program}: {error}"))?;
        Ok(Running { child, log })
    }

    fn supervise(&self, running: &mut Running) -> Result<(), String> {
        let pid = running.child.id();
        ProcessRecord::of_running(
            pid,
            &self.binary,
            &self.control_socket,
            self.clock.unix_ms(),
            &self.firewall,
            &self.network,
        )
        .store(&self.state.process_record())?;

        let mut last = "it never answered".to_owned();
        let ready = wait_for(
            &self.clock,
            self.start_timeout,
            self.patience.poll,
            || match running.child.try_wait() {
                Ok(None) => match self.machine.observe(pid) {
                    Ok(VmState::Running) => Some(Ok(())),
                    Ok(state) => {
                        last = format!("the VM is {state}");
                        None
                    }
                    Err(problem) => {
                        last = problem;
                        None
                    }
                },
                Ok(Some(status)) => Some(Err(running
                    .log
                    .explain(&format!("{} ended with {status}", self.binary)))),
                Err(error) => Some(Err(format!("cannot watch {}: {error}", self.binary))),
            },
        );
        ready.unwrap_or_else(|| {
            let limit = self.start_timeout.as_secs();
            Err(running
                .log
                .explain(&format!("the VM did not run within {limit}s ({last})")))
        })
    }

    fn has_ended(&self, patience: Duration) -> Result<bool, String> {
        wait_for(&self.clock, patience, self.patience.poll, || {
            match self.process() {
                Ok(Process::Absent) => Some(Ok(())),
                Ok(Process::Live(_) | Process::Unrecorded(_)) => None,
                Ok(Process::Reused(reason)) | Err(reason) => Some(Err(reason)),
            }
        })
        .transpose()
        .map(|ended| ended.is_some())
    }

    fn press_power_button(&self, record: &ProcessRecord) -> Result<(), String> {
        if self.machine.observe(record.pid)? == VmState::Paused {
            return Err("cannot press power button while the VM is paused".to_owned());
        }
        self.machine.press_power_button()
    }

    fn end(
        &self,
        record: &ProcessRecord,
        timeout: Duration,
        force: bool,
    ) -> Result<StopMethod, String> {
        let mut problems = vec![format!("process {} survived every stop", record.pid)];
        let mut ends = |attempt: Result<(), String>, patience: Duration| {
            problems.extend(attempt.err());
            self.has_ended(patience)
        };
        if !force {
            let pressed = self.press_power_button(record);
            let patience = if pressed.is_ok() {
                timeout
            } else {
                Duration::ZERO
            };
            if ends(pressed, patience)? {
                return Ok(StopMethod::PowerButton);
            }
        }
        let powered_off = match self.machine.observe(record.pid) {
            Ok(_) => ends(self.machine.power_off(), self.patience.power_off)?,
            Err(problem) => ends(Err(problem), Duration::ZERO)?,
        };
        if powered_off {
            return Ok(StopMethod::ApiShutdown);
        }
        if ends(record.signal(libc::SIGTERM), self.patience.terminate)? {
            return Ok(StopMethod::Terminated);
        }
        if ends(record.signal(libc::SIGKILL), self.patience.kill)? {
            return Ok(StopMethod::Killed);
        }
        Err(problems.join("; "))
    }
}

impl<M: Machine, V: BoundaryVerifier> HypervisorDriver for Supervisor<M, V> {
    fn plan(&self) -> Preflight {
        self.machine.examine()
    }

    fn preflight(&self) -> Preflight {
        let mut preflight = self.machine.examine();
        preflight.record(
            "vm.process",
            self.process().and_then(|process| match process {
                Process::Absent => Ok("no VM runs".to_owned()),
                Process::Live(record) => Ok(format!("the VM runs as process {}", record.pid)),
                Process::Unrecorded(reason) | Process::Reused(reason) => Err(reason),
            }),
        );
        preflight.record("network.boundary", self.boundary());
        preflight
    }

    fn start(&self) -> Result<VmStatus, String> {
        match self.process()? {
            Process::Absent => {}
            Process::Live(_) => return self.require_state(VmState::Running),
            Process::Unrecorded(reason) | Process::Reused(reason) => return Err(reason),
        }
        let preflight = self.machine.examine();
        preflight.require()?;
        let (Some(command), Some(disk)) = (preflight.command, preflight.disk) else {
            return Err("the preflight gave no hypervisor command".to_owned());
        };
        self.boundary()?;

        let mut running = self.spawn(&command, &disk)?;
        if let Err(problem) = self.supervise(&mut running) {
            let ended = running.child.kill().and_then(|()| running.child.wait());
            let cleaned = ended
                .map_err(|error| format!("cannot end {}: {error}", self.binary))
                .and_then(|_| self.clean_up());
            return Err(match cleaned {
                Ok(()) => problem,
                Err(leftover) => format!("{problem}; {leftover}"),
            });
        }
        let mut child = running.child;
        thread::spawn(move || child.wait());
        self.require_state(VmState::Running)
    }

    fn stop(&self, timeout: Duration, force: bool) -> Result<StopMethod, String> {
        let record = match self.process()? {
            Process::Live(record) => record,
            Process::Absent => {
                self.clean_up()?;
                return Ok(StopMethod::AlreadyStopped);
            }
            Process::Unrecorded(reason) | Process::Reused(reason) => return Err(reason),
        };
        let method = self.end(&record, timeout, force)?;
        self.clean_up()?;
        Ok(method)
    }

    fn pause(&self) -> Result<VmStatus, String> {
        let record = self.live()?;
        match self.machine.observe(record.pid)? {
            VmState::Paused => {}
            VmState::Running => self.machine.pause()?,
            state => return Err(format!("cannot pause a VM that is {state}")),
        }
        self.require_state(VmState::Paused)
    }

    fn resume(&self) -> Result<VmStatus, String> {
        let record = self.live()?;
        match self.machine.observe(record.pid)? {
            VmState::Running => {}
            VmState::Paused => self.resume_behind_boundary(&record)?,
            state => return Err(format!("cannot resume a VM that is {state}")),
        }
        self.require_state(VmState::Running)
    }

    fn status(&self) -> Result<VmStatus, String> {
        self.status_by(M::observe)
    }

    fn health(&self) -> Result<VmHealth, String> {
        let status = self.status_by(M::check_health)?;
        Ok(VmHealth {
            healthy: matches!(status.state, VmState::Running | VmState::Paused),
            state: status.state,
            detail: status.detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::cloud_hypervisor::CloudHypervisor;
    use super::super::linux_host::fixtures::FakeLinuxHostProbe;
    use super::super::process_id::ProcessRecord;
    use super::super::testing::Sandbox;
    use super::super::vz::VirtualizationFramework;
    use super::super::{HypervisorDriver, StopMethod, VmState};
    use super::{Patience, Supervisor};
    use crate::host::config::{FirewallBackend, HostConfig, HypervisorKind, NetworkMode};
    use crate::host::state::FileLock;
    use crate::network::cidr::PRIVATE_NETWORKS;
    use crate::network::verify::fixtures::FakeBoundaryVerifier;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    const PROMPT: Duration = Duration::from_secs(20);
    const BRIEF: Duration = Duration::from_millis(200);
    const BRIEF_PATIENCE: Patience = Patience {
        poll: Duration::from_millis(5),
        power_off: BRIEF,
        terminate: BRIEF,
        kill: PROMPT,
    };

    struct Subject {
        driver: Box<dyn HypervisorDriver>,
        sandbox: Sandbox,
    }

    impl Drop for Subject {
        fn drop(&mut self) {
            let record = ProcessRecord::load(&self.sandbox.path("state/vm.pid.json"));
            if let Ok(Some(record)) = record {
                let _ = record.signal(libc::SIGKILL);
            }
        }
    }

    fn driver(config: &HostConfig, verifier: FakeBoundaryVerifier) -> Box<dyn HypervisorDriver> {
        match config.hypervisor.kind {
            HypervisorKind::CloudHypervisor => {
                let machine = CloudHypervisor::new(config, FakeLinuxHostProbe::healthy());
                let mut supervisor = Supervisor::new(config, machine, verifier);
                supervisor.patience = BRIEF_PATIENCE;
                Box::new(supervisor)
            }
            HypervisorKind::VirtualizationFramework => {
                let machine = VirtualizationFramework::new(config);
                let mut supervisor = Supervisor::new(config, machine, verifier);
                supervisor.patience = BRIEF_PATIENCE;
                Box::new(supervisor)
            }
        }
    }

    fn subject(sandbox: Sandbox, verifier: FakeBoundaryVerifier) -> Subject {
        Subject {
            driver: driver(&sandbox.config, verifier),
            sandbox,
        }
    }

    fn both(behaviors: &str) -> [Subject; 2] {
        let subjects = [
            subject(Sandbox::linux(), FakeBoundaryVerifier::verified()),
            subject(Sandbox::darwin(), FakeBoundaryVerifier::verified()),
        ];
        for subject in &subjects {
            subject.sandbox.behave(behaviors);
        }
        subjects
    }

    impl Subject {
        #[track_caller]
        fn assert_state(&self, expected: VmState) {
            let status = self.driver.status().expect("status");
            assert_eq!(status.state, expected, "{}", status.detail);
        }

        #[track_caller]
        fn assert_no_leftovers(&self) {
            self.assert_state(VmState::Stopped);
            for leftover in ["vm.pid.json", "cloud-hypervisor.sock", "nue-vz.sock"] {
                let path = self.sandbox.path("state").join(leftover);
                assert!(!path.exists(), "{leftover}");
            }
        }

        #[track_caller]
        fn assert_start_refused(&self, reason: &str) {
            let problem = self.driver.start().expect_err(reason);
            assert!(problem.contains(reason), "{problem}");
        }

        fn spawned(&self) -> bool {
            self.sandbox.path("arguments").exists()
        }
    }

    #[test]
    fn a_vm_runs_pauses_resumes_and_powers_off() {
        for subject in both("") {
            let driver = &subject.driver;
            subject.assert_state(VmState::Stopped);
            assert!(!driver.health().expect("health").healthy);
            let started = driver.start().expect("started");
            assert_eq!(started.state, VmState::Running);
            assert_eq!(driver.start().expect("idempotent").pid, started.pid);
            assert!(driver.health().expect("health").healthy);

            assert_eq!(driver.pause().expect("paused").state, VmState::Paused);
            assert_eq!(driver.pause().expect("idempotent").state, VmState::Paused);
            subject.assert_start_refused("the VM is paused, not running");
            assert_eq!(driver.resume().expect("resumed").state, VmState::Running);
            assert_eq!(driver.resume().expect("idempotent").pid, started.pid);

            let method = driver.stop(PROMPT, false).expect("stopped");
            assert_eq!(method, StopMethod::PowerButton);
            subject.assert_no_leftovers();
            assert_eq!(
                driver.stop(PROMPT, false),
                Ok(StopMethod::AlreadyStopped),
                "stopping twice"
            );
            assert!(driver.pause().expect_err("stopped").contains("is stopped"));
            assert!(driver.resume().expect_err("stopped").contains("is stopped"));

            driver.start().expect("started again");
            driver.stop(PROMPT, true).expect("stopped again");
            subject.assert_no_leftovers();
        }
    }

    #[test]
    fn each_backend_speaks_its_own_protocol_in_order() {
        let [cloud, vz] = both("ignores-power-button");
        for subject in [&cloud, &vz] {
            subject.driver.start().expect("started");
            subject.driver.pause().expect("paused");
            subject.driver.resume().expect("resumed");
            assert_eq!(
                subject.driver.stop(BRIEF, false),
                Ok(StopMethod::ApiShutdown)
            );
            subject.assert_no_leftovers();
        }
        assert_eq!(
            cloud.sandbox.commands(),
            [
                "PUT /api/v1/vm.pause",
                "PUT /api/v1/vm.resume",
                "PUT /api/v1/vm.power-button",
                "PUT /api/v1/vm.shutdown",
                "PUT /api/v1/vmm.shutdown",
            ]
        );
        assert_eq!(
            vz.sandbox.commands(),
            ["pause", "resume", "power-button", "stop"]
        );
        let planned = cloud.driver.plan().command.expect("command");
        assert_eq!(cloud.sandbox.arguments(), planned[1..]);
        assert!(vz.sandbox.requests().contains(&"status".to_owned()));
        assert!(vz.sandbox.path("state/nue-vz.json").exists());
    }

    #[test]
    fn stopping_escalates_only_as_far_as_needed_within_its_bounds() {
        for (behaviors, force, expected) in [
            ("", true, StopMethod::ApiShutdown),
            (
                "ignores-power-button ignores-power-off",
                false,
                StopMethod::Terminated,
            ),
            (
                "ignores-power-button ignores-power-off ignores-sigterm",
                false,
                StopMethod::Killed,
            ),
            (
                "ignores-power-off ignores-sigterm",
                true,
                StopMethod::Killed,
            ),
        ] {
            for subject in both(behaviors) {
                subject.driver.start().expect("started");
                let begun = Instant::now();
                assert_eq!(subject.driver.stop(BRIEF, force), Ok(expected));
                assert!(begun.elapsed() < PROMPT / 2);
                let commands = subject.sandbox.commands().join(" ");
                assert_eq!(!force, commands.contains("power-button"), "{commands}");
                subject.assert_no_leftovers();
            }
        }
    }

    #[test]
    fn a_paused_vm_is_powered_off_without_running_again() {
        let subjects = both("");
        for subject in &subjects {
            subject.driver.start().expect("started");
            subject.driver.pause().expect("paused");
            assert_eq!(
                subject.driver.stop(PROMPT, false),
                Ok(StopMethod::ApiShutdown)
            );
            subject.assert_no_leftovers();
        }
        let [cloud, vz] = &subjects;
        assert_eq!(
            cloud.sandbox.commands(),
            [
                "PUT /api/v1/vm.pause",
                "PUT /api/v1/vm.shutdown",
                "PUT /api/v1/vmm.shutdown",
            ]
        );
        assert_eq!(vz.sandbox.commands(), ["pause", "stop"]);
    }

    #[test]
    fn a_paused_vm_stays_paused_without_a_verified_boundary() {
        let subject = subject(
            Sandbox::darwin(),
            FakeBoundaryVerifier::sequence([Ok("loaded"), Err("the table is gone")]),
        );
        subject.driver.start().expect("started");
        subject.driver.pause().expect("paused");
        let refusal = subject.driver.resume().expect_err("no boundary");
        assert!(refusal.contains("the table is gone"), "{refusal}");
        subject.assert_state(VmState::Paused);
        assert_eq!(
            subject.driver.stop(PROMPT, false),
            Ok(StopMethod::ApiShutdown)
        );
        assert_eq!(subject.sandbox.commands(), ["pause", "stop"]);
    }

    #[test]
    fn no_vm_starts_without_a_verified_boundary() {
        for (subject, reason) in [
            (
                subject(
                    Sandbox::linux(),
                    FakeBoundaryVerifier::refusing("table is missing"),
                ),
                "table is missing",
            ),
            (
                subject(
                    Sandbox::darwin(),
                    FakeBoundaryVerifier::refusing("pf is not enabled"),
                ),
                "pf is not enabled",
            ),
        ] {
            subject.assert_start_refused(reason);
            assert!(!subject.spawned());
            let problems = subject.driver.preflight().problems();
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].starts_with("network.boundary"), "{problems:?}");
            assert_eq!(subject.driver.plan().problems(), Vec::<String>::new());
            subject.assert_no_leftovers();
        }
    }

    #[test]
    fn an_apple_nat_vm_is_not_spawned_until_its_bridge_exists() {
        let subject = subject(
            Sandbox::darwin(),
            FakeBoundaryVerifier::sequence([
                Err("ifconfig bridge100 failed"),
                Ok("bridge100 is covered"),
            ]),
        );
        assert_eq!(subject.sandbox.config.network.mode, NetworkMode::VzNat);
        subject.assert_start_refused("ifconfig bridge100 failed");
        assert!(!subject.spawned());
        assert_eq!(subject.sandbox.requests(), Vec::<String>::new());
        subject.assert_no_leftovers();

        subject.driver.start().expect("the bridge exists now");
        subject.driver.stop(PROMPT, false).expect("stopped");
    }

    #[test]
    fn a_paused_vm_never_runs_again_after_its_network_changed() {
        let drifts: [fn(&mut HostConfig); 6] = [
            |config| config.network.mode = NetworkMode::None,
            |config| config.firewall.vm_interface = config.firewall.uplink_interface.clone(),
            |config| config.firewall.vm_subnet = PRIVATE_NETWORKS[2],
            |config| config.firewall.vm_gateway_ip = Ipv4Addr::LOCALHOST,
            |config| {
                let name = "nue_other".to_owned().try_into().expect("name");
                config.firewall.table_or_anchor = Some(name);
            },
            |config| {
                config.firewall.backend = match config.firewall.backend {
                    FirewallBackend::Nftables => FirewallBackend::Pf,
                    FirewallBackend::Pf => FirewallBackend::Nftables,
                };
            },
        ];
        for drift in drifts {
            for mut subject in both("") {
                subject.driver.start().expect("started");
                subject.driver.pause().expect("paused");
                drift(&mut subject.sandbox.config);
                subject.driver = driver(&subject.sandbox.config, FakeBoundaryVerifier::verified());

                let refusal = subject.driver.resume().expect_err("another network");
                assert!(refusal.contains("network settings changed"), "{refusal}");
                subject.assert_state(VmState::Paused);
                assert_eq!(
                    subject.driver.stop(PROMPT, false),
                    Ok(StopMethod::ApiShutdown)
                );
                let commands = subject.sandbox.commands().join(" ");
                assert!(!commands.contains("resume"), "{commands}");
                assert!(!commands.contains("power-button"), "{commands}");
                subject.assert_no_leftovers();
            }
        }
    }

    #[test]
    fn a_vm_without_a_network_stays_paused_when_the_config_adds_one() {
        for mut sandbox in [Sandbox::linux(), Sandbox::darwin()] {
            let networked = sandbox.config.clone();
            sandbox.config.network.mode = NetworkMode::None;
            let mut subject = subject(sandbox, FakeBoundaryVerifier::verified());
            subject.driver.start().expect("started");
            subject.driver.pause().expect("paused");
            subject.driver.resume().expect("the same network");
            subject.driver.pause().expect("paused again");
            subject.driver = driver(&networked, FakeBoundaryVerifier::verified());
            let refusal = subject.driver.resume().expect_err("another network");
            assert!(refusal.contains("network settings changed"), "{refusal}");
            subject.assert_state(VmState::Paused);
        }
    }

    #[test]
    fn a_failed_start_ends_the_process_and_quotes_its_log() {
        for (behaviors, reason) in [
            ("fails-to-start", "cannot open the disk: Resource busy"),
            ("never-runs", "did not run within 1s (the VM is starting)"),
            (
                "claims-another-pid",
                "served by process 1, not the recorded",
            ),
        ] {
            for mut sandbox in [Sandbox::linux(), Sandbox::darwin()] {
                sandbox.behave(behaviors);
                sandbox.config.timeouts.vm_start_timeout_secs = 1;
                let subject = subject(sandbox, FakeBoundaryVerifier::verified());
                subject.assert_start_refused(reason);
                subject.assert_no_leftovers();
            }
        }
    }

    #[test]
    fn mismatched_reply_ids_are_never_trusted() {
        let mut sandbox = Sandbox::darwin();
        sandbox.behave("confuses-ids");
        sandbox.config.timeouts.vm_start_timeout_secs = 1;
        let subject = subject(sandbox, FakeBoundaryVerifier::verified());
        subject.assert_start_refused("answered request");
        subject.assert_no_leftovers();
    }

    #[test]
    fn a_failed_preflight_stops_before_any_process() {
        for subject in both("") {
            fs::write(subject.sandbox.path("wild.raw"), b"QFI\xfb").expect("container");
            subject.assert_start_refused("QCOW2");
            assert!(!subject.spawned());
            assert!(!subject.sandbox.path("state").exists());
        }
    }

    #[test]
    fn the_disk_lock_lives_exactly_as_long_as_the_hypervisor() {
        for subject in both("") {
            let lock = subject.sandbox.path("state/disk.lock");
            subject.driver.start().expect("started");
            assert_eq!(FileLock::is_held(&lock), Ok(true));
            let record = subject.sandbox.path("state/vm.pid.json");
            let saved = fs::read(&record).expect("record");
            fs::remove_file(&record).expect("lost record");
            subject.assert_state(VmState::Unknown);
            subject.assert_start_refused("an unrecorded process holds");
            let refusal = subject.driver.stop(BRIEF, true).expect_err("unrecorded");
            assert!(refusal.contains("an unrecorded process"), "{refusal}");

            fs::write(&record, saved).expect("restored record");
            subject.driver.stop(PROMPT, false).expect("stopped");
            assert_eq!(FileLock::is_held(&lock), Ok(false));
            subject.assert_no_leftovers();
        }
    }

    #[test]
    fn a_locked_disk_stops_a_second_hypervisor() {
        let subject = subject(Sandbox::linux(), FakeBoundaryVerifier::verified());
        subject.sandbox.create_state();
        let path = subject.sandbox.path("state/disk.lock");
        let lock = FileLock::acquire(&path).expect("lockable").expect("free");
        subject.assert_start_refused("an unrecorded process holds");
        assert!(!subject.spawned());
        drop(lock);
        let released = super::wait_for(
            &super::SystemClock::new(),
            PROMPT,
            Duration::from_millis(20),
            || (FileLock::is_held(&path) == Ok(false)).then_some(()),
        );
        assert!(released.is_some());
        subject.driver.start().expect("started");
        subject.driver.stop(PROMPT, false).expect("stopped");
    }

    #[test]
    fn a_reused_pid_is_never_signalled_and_its_socket_stays() {
        for subject in both("") {
            subject.driver.start().expect("started");
            let path = subject.sandbox.path("state/vm.pid.json");
            let genuine = ProcessRecord::load(&path)
                .expect("readable")
                .expect("recorded");
            let mut stranger = genuine.clone();
            stranger.start_time_ticks = genuine.start_time_ticks.map(|ticks| ticks + 1);
            stranger.store(&path).expect("stored");

            subject.assert_state(VmState::Unknown);
            subject.assert_start_refused("is not the recorded");
            for force in [false, true] {
                let refusal = subject.driver.stop(BRIEF, force).expect_err("a stranger");
                assert!(refusal.contains("is not the recorded"), "{refusal}");
            }
            assert!(std::path::Path::new(&genuine.socket_path).exists());
            assert_eq!(subject.sandbox.commands(), Vec::<String>::new());

            genuine.store(&path).expect("restored");
            subject.assert_state(VmState::Running);
            subject.driver.stop(PROMPT, false).expect("stopped");
        }
    }

    #[test]
    fn a_crashed_hypervisor_is_stopped_and_its_files_are_cleared_on_restart() {
        for subject in both("") {
            subject.driver.start().expect("started");
            let path = subject.sandbox.path("state/vm.pid.json");
            let record = ProcessRecord::load(&path)
                .expect("readable")
                .expect("recorded");
            record.signal(libc::SIGKILL).expect("crash");
            let begun = Instant::now();
            while subject.driver.status().expect("status").state != VmState::Stopped {
                assert!(begun.elapsed() < PROMPT);
            }
            assert!(std::path::Path::new(&record.socket_path).exists());
            subject.driver.start().expect("restarted");
            subject.driver.stop(PROMPT, false).expect("stopped");
            subject.assert_no_leftovers();
        }
    }

    #[test]
    fn a_socket_with_a_foreign_server_is_left_alone() {
        let subject = subject(Sandbox::darwin(), FakeBoundaryVerifier::verified());
        subject.sandbox.create_state();
        let socket = subject.sandbox.path("state/nue-vz.sock");
        let foreign = UnixListener::bind(&socket).expect("bind");
        subject.assert_start_refused("is served by an unrecorded process");
        assert!(socket.exists());
        assert!(!subject.spawned());
        drop(foreign);
        subject.driver.start().expect("a dead socket is replaced");
        subject.driver.stop(PROMPT, false).expect("stopped");
    }

    #[test]
    fn a_disk_swapped_after_its_inspection_is_not_booted() {
        struct Swapping(FakeBoundaryVerifier, std::path::PathBuf);
        impl crate::network::verify::BoundaryVerifier for Swapping {
            fn verify(
                &self,
                firewall: &crate::host::config::FirewallConfig,
                network: &crate::host::config::NetworkConfig,
            ) -> Result<String, String> {
                let other = self.1.with_extension("other");
                fs::write(&other, [0; 4096]).expect("other disk");
                fs::rename(&other, &self.1).expect("swap");
                self.0.verify(firewall, network)
            }
        }
        let sandbox = Sandbox::linux();
        let machine = CloudHypervisor::new(&sandbox.config, FakeLinuxHostProbe::healthy());
        let verifier = Swapping(FakeBoundaryVerifier::verified(), sandbox.path("wild.raw"));
        let subject = Subject {
            driver: Box::new(Supervisor::new(&sandbox.config, machine, verifier)),
            sandbox,
        };
        subject.assert_start_refused("was replaced after it was inspected");
        assert!(!subject.spawned());
        subject.assert_no_leftovers();
    }

    #[test]
    fn a_shared_or_linked_state_directory_is_refused() {
        let subject = subject(Sandbox::linux(), FakeBoundaryVerifier::verified());
        let state = subject.sandbox.path("state");
        fs::create_dir(&state).expect("state");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).expect("shared");
        subject.assert_start_refused("mode 0700");
        fs::remove_dir(&state).expect("remove");
        symlink(subject.sandbox.path("images"), &state).expect("symlink");
        subject.assert_start_refused("is not a directory");
        assert!(!subject.spawned());
    }
}
