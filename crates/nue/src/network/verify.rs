use super::{nftables, pf};
use crate::doctor::backend::{DoctorBackend, Execution, Invocation};
use crate::doctor::system::SystemBackend;
use crate::host::config::{
    Enforcement, FirewallBackend, FirewallConfig, NetworkConfig, NetworkMode,
};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

const INTERFACES: &str = "/sys/class/net";
const IPV4_FORWARDING: &str = "/proc/sys/net/ipv4/ip_forward";
const SERVICES: &str = "/etc/services";

pub trait BoundaryVerifier: Send + Sync {
    fn verify(&self, firewall: &FirewallConfig, network: &NetworkConfig) -> Result<String, String>;
}

pub trait HostInspector: Send + Sync {
    fn read(&self, path: &Path) -> io::Result<String>;
    fn exists(&self, path: &Path) -> io::Result<bool>;
    fn run(&self, invocation: &Invocation) -> Execution;
}

pub struct SystemInspector;

impl HostInspector for SystemInspector {
    fn read(&self, path: &Path) -> io::Result<String> {
        SystemBackend.read(path)
    }

    fn exists(&self, path: &Path) -> io::Result<bool> {
        path.try_exists()
    }

    fn run(&self, invocation: &Invocation) -> Execution {
        SystemBackend.run(invocation)
    }
}

pub struct SystemBoundaryVerifier<I = SystemInspector> {
    inspector: I,
}

impl SystemBoundaryVerifier {
    pub fn new() -> Self {
        Self {
            inspector: SystemInspector,
        }
    }
}

impl<I: HostInspector> BoundaryVerifier for SystemBoundaryVerifier<I> {
    fn verify(&self, firewall: &FirewallConfig, network: &NetworkConfig) -> Result<String, String> {
        if network.mode == NetworkMode::None {
            return Ok("network disabled".to_owned());
        }
        if firewall.enforcement == Enforcement::OfflineOnly {
            return Err(
                "firewall.enforcement is \"offline-only\", so a networked VM must not run"
                    .to_owned(),
            );
        }
        match firewall.backend {
            FirewallBackend::Nftables => self.verify_nftables(firewall, network),
            FirewallBackend::Pf => self.verify_pf(firewall),
        }
    }
}

impl<I: HostInspector> SystemBoundaryVerifier<I> {
    fn output(&self, program: &str, arguments: &[&str]) -> Result<String, String> {
        let invocation = Invocation::new(program, arguments.iter().copied());
        let action = invocation.command_line();
        self.inspector
            .run(&invocation)
            .required(&action)
            .map(|execution| String::from_utf8_lossy(&execution.stdout).into_owned())
    }

    fn read(&self, path: &str) -> Result<String, String> {
        self.inspector
            .read(Path::new(path))
            .map_err(|error| format!("cannot read {path}: {error}"))
    }

    fn verify_nftables(
        &self,
        firewall: &FirewallConfig,
        network: &NetworkConfig,
    ) -> Result<String, String> {
        let interface = &firewall.vm_interface;
        let entry = PathBuf::from(INTERFACES).join(interface.as_str());
        let exists = self
            .inspector
            .exists(&entry)
            .map_err(|error| format!("cannot inspect {}: {error}", entry.display()))?;
        if !exists {
            return Err(format!("network interface {interface} does not exist"));
        }
        if self.read(IPV4_FORWARDING)?.trim() != "1" {
            return Err(format!("{IPV4_FORWARDING} must be 1 to route the VM"));
        }
        let table = firewall.boundary_name();
        let listing = self.output("nft", &["list", "table", "inet", table])?;
        nftables::compare_loaded(firewall, network, &listing)?;
        Ok(format!(
            "table inet {table} matches the config and covers {interface}"
        ))
    }

    fn verify_pf(&self, firewall: &FirewallConfig) -> Result<String, String> {
        if !pf::is_enabled(&self.output("pfctl", &["-si"])?) {
            return Err("pf is not enabled".to_owned());
        }
        pf::check_attachment(firewall, &self.output("pfctl", &["-sr"])?)?;
        let anchor = firewall.boundary_name();
        let listing = self.output("pfctl", &["-a", anchor, "-sr"])?;
        pf::compare_loaded(firewall, &listing, &self.read(SERVICES)?)?;
        let interface = firewall.vm_interface.as_str();
        let gateway = firewall.vm_gateway_ip;
        if !has_address(&self.output("ifconfig", &[interface])?, gateway) {
            return Err(format!("{interface} does not have the gateway {gateway}"));
        }
        Ok(format!(
            "anchor {anchor} matches the config and covers {interface}"
        ))
    }
}

fn has_address(interface_facts: &str, address: Ipv4Addr) -> bool {
    interface_facts.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("inet") && words.next() == Some(address.to_string().as_str())
    })
}

pub fn check_syntax(
    inspector: &impl HostInspector,
    backend: FirewallBackend,
    rules: &str,
) -> Result<String, String> {
    let (program, arguments) = match backend {
        FirewallBackend::Nftables => ("nft", ["-c", "-f", "-"]),
        FirewallBackend::Pf => ("pfctl", ["-n", "-f", "-"]),
    };
    let invocation = Invocation::new(program, arguments).with_input(rules.as_bytes().to_vec());
    let command = invocation.command_line();
    inspector.run(&invocation).required(&command)?;
    Ok(format!("{command} accepts the rules"))
}

#[cfg(test)]
pub mod fixtures {
    use super::BoundaryVerifier;
    use crate::host::config::{FirewallConfig, NetworkConfig};
    use std::sync::Mutex;

    pub struct FakeBoundaryVerifier {
        replies: Mutex<Vec<Result<String, String>>>,
    }

    impl FakeBoundaryVerifier {
        pub fn verified() -> Self {
            Self::sequence([Ok("fake boundary")])
        }

        pub fn refusing(problem: &str) -> Self {
            Self::sequence([Err(problem)])
        }

        pub fn sequence<const N: usize>(replies: [Result<&str, &str>; N]) -> Self {
            let replies = replies.into_iter().rev();
            let replies = replies.map(|reply| reply.map(str::to_owned).map_err(str::to_owned));
            Self {
                replies: Mutex::new(replies.collect()),
            }
        }
    }

    impl BoundaryVerifier for FakeBoundaryVerifier {
        fn verify(
            &self,
            _firewall: &FirewallConfig,
            _network: &NetworkConfig,
        ) -> Result<String, String> {
            let mut replies = self.replies.lock().expect("replies");
            if replies.len() > 1 {
                replies.pop().expect("a reply")
            } else {
                replies[0].clone()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::nftables::fixtures::kernel_listing;
    use super::super::pf::fixtures::{
        MAIN_RULESET, SERVICES as SERVICE_NAMES, STATUS, anchor_listing,
    };
    use super::{BoundaryVerifier, HostInspector, SystemBoundaryVerifier, check_syntax};
    use crate::doctor::backend::{Ending, Execution, Invocation};
    use crate::host::config::{Enforcement, FirewallBackend, HostConfig, NetworkMode};
    use crate::host::fixtures::{darwin, linux};
    use std::collections::BTreeMap;
    use std::io;
    use std::path::Path;
    use std::sync::Mutex;

    const BRIDGE: &str = "\
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
	inet 10.201.0.1 netmask 0xffffff00 broadcast 10.201.0.255
";

    #[derive(Default)]
    struct FakeInspector {
        files: BTreeMap<String, String>,
        outputs: BTreeMap<String, String>,
        inputs: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeInspector {
        fn file(mut self, path: &str, contents: &str) -> Self {
            self.files.insert(path.to_owned(), contents.to_owned());
            self
        }

        fn output(mut self, command: &str, output: &str) -> Self {
            self.outputs.insert(command.to_owned(), output.to_owned());
            self
        }

        fn without(mut self, name: &str) -> Self {
            assert!(self.files.remove(name).is_some() || self.outputs.remove(name).is_some());
            self
        }
    }

    impl HostInspector for FakeInspector {
        fn read(&self, path: &Path) -> io::Result<String> {
            self.files
                .get(path.to_str().expect("text"))
                .cloned()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        fn exists(&self, path: &Path) -> io::Result<bool> {
            Ok(self.files.contains_key(path.to_str().expect("text")))
        }

        fn run(&self, invocation: &Invocation) -> Execution {
            self.inputs
                .lock()
                .expect("inputs")
                .push(invocation.input.clone());
            match self.outputs.get(&invocation.command_line()) {
                Some(output) => Execution {
                    ending: Ending::Exited(0),
                    stdout: output.clone().into_bytes(),
                    stderr: Vec::new(),
                },
                None => Execution {
                    ending: Ending::Exited(1),
                    stdout: Vec::new(),
                    stderr: b"Operation not permitted\n".to_vec(),
                },
            }
        }
    }

    fn verify(inspector: FakeInspector, config: &HostConfig) -> Result<String, String> {
        SystemBoundaryVerifier { inspector }.verify(&config.firewall, &config.network)
    }

    #[track_caller]
    fn assert_refused(inspector: FakeInspector, config: &HostConfig, reason: &str) {
        let problem = verify(inspector, config).expect_err(reason);
        assert!(problem.contains(reason), "{problem}");
    }

    fn linux_host() -> FakeInspector {
        let config = linux();
        FakeInspector::default()
            .file("/sys/class/net/nue-tap0", "")
            .file("/proc/sys/net/ipv4/ip_forward", "1\n")
            .output(
                "nft list table inet nue_wild_boundary",
                &kernel_listing(&config.firewall, &config.network),
            )
    }

    fn mac_host() -> FakeInspector {
        FakeInspector::default()
            .file("/etc/services", SERVICE_NAMES)
            .output("pfctl -si", STATUS)
            .output("pfctl -sr", MAIN_RULESET)
            .output("pfctl -a com.nue.wild-boundary -sr", &anchor_listing())
            .output("ifconfig bridge100", BRIDGE)
    }

    #[test]
    fn linux_needs_the_interface_forwarding_and_the_exact_table() {
        let config = linux();
        verify(linux_host(), &config).expect("boundary");
        assert_refused(
            linux_host().without("/sys/class/net/nue-tap0"),
            &config,
            "nue-tap0 does not exist",
        );
        assert_refused(
            linux_host().file("/proc/sys/net/ipv4/ip_forward", "0\n"),
            &config,
            "ip_forward must be 1",
        );
        assert_refused(
            linux_host().without("nft list table inet nue_wild_boundary"),
            &config,
            "Operation not permitted",
        );
        let mut changed = linux();
        changed.firewall.allowlist.clear();
        assert_refused(linux_host(), &changed, "differs");
    }

    #[test]
    fn macos_needs_pf_the_attachment_the_exact_anchor_and_the_gateway() {
        let config = darwin();
        verify(mac_host(), &config).expect("boundary");
        assert_refused(
            mac_host().output("pfctl -si", "Status: Disabled\n"),
            &config,
            "not enabled",
        );
        assert_refused(
            mac_host().output("pfctl -sr", "pass all\n"),
            &config,
            "before anchor",
        );
        assert_refused(
            mac_host().output("pfctl -a com.nue.wild-boundary -sr", ""),
            &config,
            "differs at rule 1",
        );
        assert_refused(
            mac_host().output(
                "ifconfig bridge100",
                "bridge100: flags=8a63<UP>\n\tinet 10.201.0.10\n",
            ),
            &config,
            "does not have the gateway",
        );
    }

    #[test]
    fn a_missing_macos_interface_is_never_verified() {
        let mut config = darwin();
        for mode in [NetworkMode::VzNat, NetworkMode::VzFileHandle] {
            config.network.mode = mode;
            assert_refused(
                mac_host().without("ifconfig bridge100"),
                &config,
                "ifconfig bridge100 failed",
            );
        }
    }

    #[test]
    fn a_disabled_network_needs_no_firewall_and_offline_rules_run_no_network() {
        let mut config = linux();
        config.firewall.enforcement = Enforcement::OfflineOnly;
        assert_refused(linux_host(), &config, "offline-only");
        config.network.mode = NetworkMode::None;
        let disabled = verify(FakeInspector::default(), &config).expect("no network");
        assert_eq!(disabled, "network disabled");
    }

    #[test]
    fn syntax_checks_only_ever_parse() {
        let inspector = FakeInspector::default()
            .output("nft -c -f -", "")
            .output("pfctl -n -f -", "");
        for backend in [FirewallBackend::Nftables, FirewallBackend::Pf] {
            check_syntax(&inspector, backend, "rules").expect("accepted");
        }
        assert_eq!(
            *inspector.inputs.lock().expect("inputs"),
            [b"rules".to_vec(), b"rules".to_vec()]
        );
        let problem = check_syntax(
            &FakeInspector::default(),
            FirewallBackend::Nftables,
            "rules",
        )
        .expect_err("refused");
        assert!(problem.contains("nft -c -f - failed"), "{problem}");
    }
}
