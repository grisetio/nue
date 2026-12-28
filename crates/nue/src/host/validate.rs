use super::config::{
    Admission, AdmissionMode, AllowedEndpoint, Arbiter, FirewallBackend, FirewallConfig, GuestKind,
    HostConfig, Hypervisor, HypervisorKind, HypervisorVersion, Ipv6Mode, NetworkConfig,
    NetworkMode, SCHEMA_VERSION, Timeouts, Turns, TurnsMode,
};
use super::state::RESERVED_NAMES;
use super::values::{HostPath, InterfaceName};
use crate::image::manifest::Architecture;
use crate::network::cidr::{PRIVATE_NETWORKS, never_allowed_class};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

const MIN_MEMORY_MIB: u64 = 512;
const MAX_MEMORY_MIB: u64 = 64 * 1024 * 1024;
const MAX_VCPUS: u32 = 1024;
const MIN_VSOCK_CID: u32 = 3;
const MAX_SOCKET_PATH_BYTES: usize = 103;
const MAX_SECONDS: u64 = 86_400;
const MAX_POLL_INTERVAL_MS: u64 = 60_000;
const MIN_SUBNET_PREFIX: u8 = 8;
const MAX_SUBNET_PREFIX: u8 = 30;
const GOLDEN_SIBLING_SUFFIXES: [&str; 4] = [".meta.json", ".Image", ".vmlinuz", ".initrd.img"];

pub const CONTAINER_EXTENSIONS: [&str; 9] = [
    "qcow2", "qcow", "vmdk", "vhdx", "vhd", "vdi", "qed", "asif", "dmg",
];

#[derive(Default)]
struct Rules {
    problems: Vec<String>,
}

impl Rules {
    fn require(&mut self, field: &str, holds: bool, requirement: impl fmt::Display) {
        if !holds {
            self.problems.push(format!("{field} {requirement}"));
        }
    }

    fn present<T>(&mut self, field: &str, value: Option<&T>, needed: bool, reason: &str) {
        match (value.is_some(), needed) {
            (false, true) => self.problems.push(format!("{field} is required {reason}")),
            (true, false) => self
                .problems
                .push(format!("{field} is only allowed {reason}")),
            _ => {}
        }
    }

    fn within(&mut self, field: &str, value: u64, minimum: u64, maximum: u64) {
        self.require(
            field,
            (minimum..=maximum).contains(&value),
            format_args!("must be from {minimum} to {maximum}, not {value}"),
        );
    }

    fn socket(&mut self, field: &str, path: Option<&HostPath>) {
        if let Some(path) = path {
            self.require(
                field,
                path.as_str().len() <= MAX_SOCKET_PATH_BYTES,
                format_args!("must be at most {MAX_SOCKET_PATH_BYTES} bytes for a Unix socket"),
            );
        }
    }
}

pub fn problems(config: &HostConfig) -> Vec<String> {
    let mut rules = Rules::default();
    rules.require(
        "schema_version",
        config.schema_version == SCHEMA_VERSION,
        format_args!("must be {SCHEMA_VERSION}, not {}", config.schema_version),
    );
    check_hypervisor(
        &mut rules,
        config.host.arch,
        &config.hypervisor,
        &config.network,
    );
    check_network(&mut rules, config.hypervisor.kind, &config.network);
    let expected = match config.hypervisor.kind {
        HypervisorKind::CloudHypervisor => FirewallBackend::Nftables,
        HypervisorKind::VirtualizationFramework => FirewallBackend::Pf,
    };
    rules.require(
        "firewall.backend",
        config.firewall.backend == expected,
        format_args!("must be {:?} for this hypervisor", expected.as_str()),
    );
    check_firewall(&mut rules, &config.firewall);
    check_turns(&mut rules, &config.turns);
    check_admission(&mut rules, &config.admission);
    check_arbiter(&mut rules, &config.arbiter);
    check_timeouts(&mut rules, &config.timeouts);
    check_distinct_paths(&mut rules, config);
    rules.problems
}

pub fn firewall_problems(firewall: &FirewallConfig) -> Vec<String> {
    let mut rules = Rules::default();
    check_firewall(&mut rules, firewall);
    rules.problems
}

fn check_hypervisor(
    rules: &mut Rules,
    architecture: Architecture,
    hypervisor: &Hypervisor,
    network: &NetworkConfig,
) {
    let is_cloud = hypervisor.kind == HypervisorKind::CloudHypervisor;
    let is_linux = hypervisor.guest_kind == GuestKind::Linux;
    rules.require(
        "hypervisor.guest_kind",
        !is_cloud || is_linux,
        "must be \"linux\" for cloud-hypervisor",
    );
    rules.require(
        "host.arch",
        is_cloud || architecture == Architecture::Arm64,
        "must be \"arm64\" for virtualization-framework",
    );
    rules.within(
        "hypervisor.vcpus",
        hypervisor.vcpus.into(),
        1,
        MAX_VCPUS.into(),
    );
    rules.within(
        "hypervisor.memory_mib",
        hypervisor.memory_mib,
        MIN_MEMORY_MIB,
        MAX_MEMORY_MIB,
    );
    check_disk_path(rules, hypervisor);

    let for_linux = "when guest_kind is \"linux\"";
    rules.present(
        "hypervisor.kernel_path",
        hypervisor.kernel_path.as_ref(),
        is_linux,
        for_linux,
    );
    rules.present(
        "hypervisor.cmdline",
        hypervisor.cmdline.as_ref(),
        is_linux,
        for_linux,
    );
    for (field, path) in [
        ("hypervisor.initrd_path", &hypervisor.initrd_path),
        (
            "hypervisor.image_metadata_path",
            &hypervisor.image_metadata_path,
        ),
    ] {
        rules.present(
            field,
            path.as_ref(),
            is_linux && path.is_some(),
            "when guest_kind is \"linux\"",
        );
    }
    rules.present(
        "hypervisor.macos",
        hypervisor.macos.as_ref(),
        !is_linux,
        "when guest_kind is \"macos\"",
    );
    if let Some(macos) = &hypervisor.macos {
        rules.require(
            "hypervisor.macos.on_demand",
            macos.on_demand,
            "must be true; a macOS guest never runs permanently",
        );
    }

    if let Some(cid) = hypervisor.vsock_cid {
        rules.require(
            "hypervisor.vsock_cid",
            (MIN_VSOCK_CID..u32::MAX).contains(&cid),
            format_args!("must be at least {MIN_VSOCK_CID} and below {}", u32::MAX),
        );
    }
    rules.present(
        "hypervisor.vsock_socket",
        hypervisor.vsock_socket.as_ref(),
        is_cloud && hypervisor.vsock_cid.is_some(),
        "when cloud-hypervisor has a vsock_cid",
    );
    if let Some(version) = hypervisor.min_ch_version {
        rules.require(
            "hypervisor.min_ch_version",
            is_cloud,
            "is only allowed for cloud-hypervisor",
        );
        rules.require(
            "hypervisor.min_ch_version",
            version >= HypervisorVersion::CLOUD_HYPERVISOR_FLOOR,
            format_args!(
                "must be at least {}, not {version}",
                HypervisorVersion::CLOUD_HYPERVISOR_FLOOR
            ),
        );
    }
    if network.mode == NetworkMode::VzFileHandle {
        let limit = MAX_SOCKET_PATH_BYTES - 4;
        rules.require(
            "hypervisor.api_socket",
            hypervisor.api_socket.as_str().len() <= limit,
            format_args!(
                "must be at most {limit} bytes for a Unix socket in \"vz-file-handle\" mode"
            ),
        );
    } else {
        rules.socket("hypervisor.api_socket", Some(&hypervisor.api_socket));
    }
    rules.socket("hypervisor.vsock_socket", hypervisor.vsock_socket.as_ref());
}

fn check_disk_path(rules: &mut Rules, hypervisor: &Hypervisor) {
    let disk = hypervisor.disk_path.as_path();
    let extension = disk
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    rules.require(
        "hypervisor.disk_path",
        !extension.is_some_and(|extension| CONTAINER_EXTENSIONS.contains(&extension.as_str())),
        format_args!("must be a raw disk, not {disk:?}"),
    );
    let golden = [
        &hypervisor.image_metadata_path,
        &hypervisor.kernel_path,
        &hypervisor.initrd_path,
    ]
    .into_iter()
    .flatten()
    .filter_map(golden_disk_beside);
    for golden in golden.collect::<BTreeSet<_>>() {
        rules.require(
            "hypervisor.disk_path",
            disk != golden,
            format_args!(
                "is the golden image {}; clone it and use the clone",
                golden.display()
            ),
        );
    }
}

fn golden_disk_beside(artifact: &HostPath) -> Option<PathBuf> {
    GOLDEN_SIBLING_SUFFIXES
        .iter()
        .find_map(|suffix| artifact.as_str().strip_suffix(suffix))
        .map(|stem| PathBuf::from(format!("{stem}.raw")))
}

fn check_network(rules: &mut Rules, hypervisor: HypervisorKind, network: &NetworkConfig) {
    let supported = match network.mode {
        NetworkMode::None => true,
        NetworkMode::Tap => hypervisor == HypervisorKind::CloudHypervisor,
        NetworkMode::VzNat | NetworkMode::VzFileHandle => {
            hypervisor == HypervisorKind::VirtualizationFramework
        }
    };
    rules.require(
        "network.mode",
        supported,
        "is \"tap\" only for cloud-hypervisor and \"vz-nat\" or \"vz-file-handle\" only for virtualization-framework",
    );
    rules.present(
        "network.socket_path",
        network.socket_path.as_ref(),
        network.mode == NetworkMode::VzFileHandle,
        "when mode is \"vz-file-handle\"",
    );
    rules.socket("network.socket_path", network.socket_path.as_ref());
    rules.require(
        "network.dhcp_provider",
        network.mode != NetworkMode::Tap || network.dhcp_provider.is_some(),
        "is required when mode is \"tap\", to name the service that owns DHCP on this host",
    );
}

fn check_firewall(rules: &mut Rules, firewall: &FirewallConfig) {
    let name = firewall.boundary_name();
    match firewall.backend {
        FirewallBackend::Nftables => rules.require(
            "firewall.table_or_anchor",
            name.starts_with("nue_") && !name.contains(['.', '-']),
            format_args!(
                "must start with \"nue_\" and use letters, digits and underscores, not {name:?}"
            ),
        ),
        FirewallBackend::Pf => {
            rules.require(
                "firewall.table_or_anchor",
                name.starts_with("com.nue."),
                format_args!("must start with \"com.nue.\", not {name:?}"),
            );
            for (field, interface) in interfaces(firewall) {
                rules.require(
                    &field,
                    is_pf_interface(interface),
                    format_args!("must be a macOS interface such as \"en0\", not \"{interface}\""),
                );
            }
        }
    }
    for (field, interface) in interfaces(firewall) {
        rules.require(
            &field,
            !matches!(interface.as_str(), "lo" | "lo0"),
            "must not be the loopback interface",
        );
    }
    rules.require(
        "firewall.uplink_interface",
        firewall.uplink_interface != firewall.vm_interface,
        "must differ from firewall.vm_interface",
    );
    check_subnet(rules, firewall);

    let mut labels = BTreeSet::new();
    for endpoint in &firewall.allowlist {
        let field = format!("firewall.allowlist {:?}", endpoint.label.as_str());
        rules.require(
            &field,
            labels.insert(endpoint.label.as_str()),
            "is listed more than once",
        );
        check_allowed_endpoint(rules, firewall, endpoint, &field);
    }
}

fn interfaces(firewall: &FirewallConfig) -> impl Iterator<Item = (String, &InterfaceName)> {
    let egress = firewall.allowlist.iter().filter_map(|endpoint| {
        let field = format!(
            "firewall.allowlist {:?} egress_interface",
            endpoint.label.as_str()
        );
        Some((field, endpoint.egress_interface.as_ref()?))
    });
    [
        ("firewall.vm_interface".to_owned(), &firewall.vm_interface),
        (
            "firewall.uplink_interface".to_owned(),
            &firewall.uplink_interface,
        ),
    ]
    .into_iter()
    .chain(egress)
}

fn is_pf_interface(interface: &InterfaceName) -> bool {
    let name = interface.as_str();
    let driver = name.trim_end_matches(|character: char| character.is_ascii_digit());
    name != "inet6"
        && driver.len() < name.len()
        && !driver.is_empty()
        && driver
            .chars()
            .all(|character| character.is_ascii_lowercase())
}

fn check_subnet(rules: &mut Rules, firewall: &FirewallConfig) {
    let subnet = &firewall.vm_subnet;
    let is_private = PRIVATE_NETWORKS
        .iter()
        .any(|network| network.covers(subnet));
    rules.require(
        "firewall.vm_subnet",
        is_private && (MIN_SUBNET_PREFIX..=MAX_SUBNET_PREFIX).contains(&subnet.prefix()),
        format_args!(
            "must be a private IPv4 network from /{MIN_SUBNET_PREFIX} to /{MAX_SUBNET_PREFIX}, not {subnet}"
        ),
    );
    let gateway = firewall.vm_gateway_ip.to_bits();
    let is_host = subnet
        .ipv4_range()
        .is_some_and(|(first, last)| first < gateway && gateway < last);
    rules.require(
        "firewall.vm_gateway_ip",
        is_host,
        format_args!("must be a host address inside {subnet}"),
    );
}

fn check_allowed_endpoint(
    rules: &mut Rules,
    firewall: &FirewallConfig,
    endpoint: &AllowedEndpoint,
    field: &str,
) {
    let cidr = &endpoint.cidr;
    let address = cidr.address();
    rules.require(
        field,
        cidr.is_single_host(),
        format_args!("must name one host as /32 or /128, not {cidr}"),
    );
    if let Some(class) = never_allowed_class(address) {
        rules.require(
            field,
            false,
            format_args!("must not allow the {class} address {address}"),
        );
    }
    rules.require(
        field,
        !firewall.vm_subnet.contains(address) && address != IpAddr::V4(firewall.vm_gateway_ip),
        format_args!("must not allow {address} inside firewall.vm_subnet"),
    );
    for denied in &firewall.extra_deny_cidrs {
        rules.require(
            field,
            !denied.contains(address) && !cidr.covers(denied),
            format_args!("allows {cidr}, which firewall.extra_deny_cidrs denies as {denied}"),
        );
    }
    match firewall.ipv6_mode {
        Ipv6Mode::Drop => rules.require(
            field,
            cidr.is_ipv4(),
            "must be IPv4 while firewall.ipv6_mode is \"drop\"",
        ),
    }
    let distinct: BTreeSet<_> = endpoint.ports.iter().collect();
    rules.require(
        field,
        !endpoint.ports.is_empty()
            && !endpoint.ports.contains(&0)
            && distinct.len() == endpoint.ports.len(),
        "needs one or more distinct ports from 1 to 65535",
    );
    rules.require(
        field,
        endpoint.egress_interface.as_ref() != Some(&firewall.vm_interface),
        "must not leave through firewall.vm_interface",
    );
    rules.require(
        field,
        firewall.backend == FirewallBackend::Nftables || endpoint.egress_interface.is_none(),
        "egress_interface is only supported with nftables",
    );
}

fn check_turns(rules: &mut Rules, turns: &Turns) {
    rules.present(
        "turns.url",
        turns.url.as_ref(),
        turns.mode == TurnsMode::Http,
        "when mode is \"http\"",
    );
    rules.present(
        "turns.auth_token_file",
        turns.auth_token_file.as_ref(),
        turns.mode == TurnsMode::Http && turns.auth_token_file.is_some(),
        "when mode is \"http\"",
    );
    rules.present(
        "turns.command",
        turns.command.as_ref(),
        turns.mode == TurnsMode::Command,
        "when mode is \"command\"",
    );
    rules.within("turns.max_stale_secs", turns.max_stale_secs, 1, MAX_SECONDS);
}

fn check_admission(rules: &mut Rules, admission: &Admission) {
    for (field, url) in [
        ("admission.close_url", &admission.close_url),
        ("admission.open_url", &admission.open_url),
    ] {
        let needed = admission.mode == AdmissionMode::Http;
        rules.present(field, url.as_ref(), needed, "when mode is \"http\"");
    }
    rules.present(
        "admission.auth_token_file",
        admission.auth_token_file.as_ref(),
        admission.mode == AdmissionMode::Http && admission.auth_token_file.is_some(),
        "when mode is \"http\"",
    );
    for (field, command) in [
        ("admission.close_cmd", &admission.close_cmd),
        ("admission.open_cmd", &admission.open_cmd),
    ] {
        let needed = admission.mode == AdmissionMode::Command;
        rules.present(field, command.as_ref(), needed, "when mode is \"command\"");
    }
}

fn check_arbiter(rules: &mut Rules, arbiter: &Arbiter) {
    rules.socket("arbiter.socket_path", Some(&arbiter.socket_path));
    rules.require(
        "arbiter.auth_token_file",
        arbiter.http_bind.is_none() || arbiter.auth_token_file.is_some(),
        "is required when http_bind is set",
    );
}

fn check_timeouts(rules: &mut Rules, timeouts: &Timeouts) {
    for (field, seconds) in [
        ("drain_timeout_secs", timeouts.drain_timeout_secs),
        ("vm_start_timeout_secs", timeouts.vm_start_timeout_secs),
        (
            "vm_shutdown_timeout_secs",
            timeouts.vm_shutdown_timeout_secs,
        ),
        (
            "inference_stop_timeout_secs",
            timeouts.inference_stop_timeout_secs,
        ),
        (
            "inference_start_timeout_secs",
            timeouts.inference_start_timeout_secs,
        ),
        ("health_timeout_secs", timeouts.health_timeout_secs),
        (
            "guest_ready_timeout_secs",
            timeouts.guest_ready_timeout_secs,
        ),
    ] {
        rules.within(&format!("timeouts.{field}"), seconds, 1, MAX_SECONDS);
    }
    for (field, millis) in [
        ("drain_poll_interval_ms", timeouts.drain_poll_interval_ms),
        (
            "guest_ready_poll_interval_ms",
            timeouts.guest_ready_poll_interval_ms,
        ),
    ] {
        rules.within(
            &format!("timeouts.{field}"),
            millis,
            1,
            MAX_POLL_INTERVAL_MS,
        );
    }
}

fn check_distinct_paths(rules: &mut Rules, config: &HostConfig) {
    let hypervisor = &config.hypervisor;
    let macos = hypervisor.macos.as_ref();
    let admission_token = config.admission.auth_token_file.as_ref();
    let turns_token = config.turns.auth_token_file.as_ref();
    let mut owners: Vec<(&str, PathBuf)> = RESERVED_NAMES
        .iter()
        .map(|name| ("a nue state file", config.host.state_dir.join(name)))
        .collect();
    if config.network.mode == NetworkMode::VzFileHandle {
        owners.push((
            "the vz-file-handle local socket",
            PathBuf::from(format!("{}.net", config.hypervisor.api_socket)),
        ));
    }
    for (field, path) in [
        ("hypervisor.disk_path", Some(&hypervisor.disk_path)),
        ("hypervisor.kernel_path", hypervisor.kernel_path.as_ref()),
        ("hypervisor.initrd_path", hypervisor.initrd_path.as_ref()),
        (
            "hypervisor.image_metadata_path",
            hypervisor.image_metadata_path.as_ref(),
        ),
        ("hypervisor.api_socket", Some(&hypervisor.api_socket)),
        ("hypervisor.serial_log", Some(&hypervisor.serial_log)),
        ("hypervisor.vsock_socket", hypervisor.vsock_socket.as_ref()),
        (
            "hypervisor.macos.hardware_model_path",
            macos.map(|macos| &macos.hardware_model_path),
        ),
        (
            "hypervisor.macos.machine_identifier_path",
            macos.map(|macos| &macos.machine_identifier_path),
        ),
        (
            "hypervisor.macos.auxiliary_storage_path",
            macos.map(|macos| &macos.auxiliary_storage_path),
        ),
        ("network.socket_path", config.network.socket_path.as_ref()),
        ("arbiter.socket_path", Some(&config.arbiter.socket_path)),
        (
            "arbiter.auth_token_file",
            config.arbiter.auth_token_file.as_ref(),
        ),
        ("admission.auth_token_file", admission_token),
        (
            "turns.auth_token_file",
            turns_token.filter(|token| admission_token != Some(token)),
        ),
    ] {
        let Some(path) = path else { continue };
        if let Some((owner, _)) = owners.iter().find(|(_, taken)| taken == path.as_path()) {
            rules
                .problems
                .push(format!("{field} and {owner} are the same path {path}"));
        }
        owners.push((field, path.as_path().to_owned()));
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::super::config::HostConfig;

    pub const LINUX: &str = include_str!("../../../../config/host-linux.toml");
    pub const DARWIN: &str = include_str!("../../../../config/host-darwin.toml");

    pub fn replaced(text: &str, from: &str, to: &str) -> String {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        text.replace(from, to)
    }

    pub fn parsed(text: &str) -> HostConfig {
        HostConfig::parse(text).unwrap_or_else(|problems| panic!("{problems:?}"))
    }

    pub fn linux() -> HostConfig {
        parsed(LINUX)
    }

    pub fn darwin() -> HostConfig {
        parsed(DARWIN)
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::{HostConfig, HypervisorKind, NetworkMode};
    use super::fixtures::{DARWIN, LINUX, darwin, linux, replaced};
    use crate::network::cidr::Cidr;
    use std::time::Duration;

    #[track_caller]
    fn assert_rejected(valid: &str, from: &str, to: &str, field: &str) {
        let problems = HostConfig::parse(&replaced(valid, from, to)).expect_err(field);
        assert!(
            problems.iter().any(|problem| problem.contains(field)),
            "{from:?} -> {to:?} gave {problems:?}"
        );
    }

    #[test]
    fn the_shipped_configs_are_valid_and_survive_a_round_trip() {
        for text in [LINUX, DARWIN] {
            let config = HostConfig::parse(text).expect("valid config");
            let rendered = config.to_toml_string().expect("rendered");
            assert_eq!(HostConfig::parse(&rendered), Ok(config));
            assert!(rendered.contains("[hypervisor]\n"), "{rendered}");
            assert!(rendered.contains("[[firewall.allowlist]]\n"), "{rendered}");
            assert!(!rendered.contains('{'), "{rendered}");
        }
    }

    #[test]
    fn omitted_defaults_are_the_strict_ones() {
        let minimal = LINUX
            .replace("disk_io = \"auto\"\n", "")
            .replace("min_ch_version = \"55.0\"\n", "")
            .replace("enforcement = \"required\"\n", "")
            .replace("table_or_anchor = \"nue_wild_boundary\"\n", "")
            .replace("ipv6_mode = \"drop\"\n", "")
            .replace("max_stale_secs = 10\n", "")
            .replace("guest_ready_timeout_secs = 120\n", "")
            .replace("guest_ready_poll_interval_ms = 500\n", "")
            .replace("require_admission_fence = true\n", "");
        let mut config = HostConfig::parse(&minimal).expect("defaults");
        assert_eq!(config.firewall.boundary_name(), "nue_wild_boundary");
        assert!(config.arbiter.require_admission_fence);
        config.firewall.table_or_anchor = linux().firewall.table_or_anchor;
        config.hypervisor.min_ch_version = linux().hypervisor.min_ch_version;
        assert_eq!(config, linux());
    }

    #[test]
    fn unknown_fields_and_versions_are_rejected() {
        assert_rejected(
            LINUX,
            "schema_version = 1",
            "schema_version = 2",
            "schema_version",
        );
        assert_rejected(LINUX, "vcpus = 16", "vcpus = 16\nturbo = true", "turbo");
        assert_rejected(
            LINUX,
            "enforcement = \"required\"",
            "enforcement = \"disabled\"",
            "disabled",
        );
        assert_rejected(
            LINUX,
            "ipv6_mode = \"drop\"",
            "ipv6_mode = \"allow\"",
            "allow",
        );
        assert_rejected(LINUX, "arch = \"arm64\"", "arch = \"riscv64\"", "riscv64");
    }

    #[test]
    fn hypervisor_rules_reject_each_violation() {
        for (from, to, field) in [
            ("vcpus = 16", "vcpus = 0", "hypervisor.vcpus"),
            (
                "memory_mib = 98304",
                "memory_mib = 511",
                "hypervisor.memory_mib",
            ),
            (
                "guest_kind = \"linux\"",
                "guest_kind = \"macos\"",
                "hypervisor.guest_kind",
            ),
            (
                "/srv/nue/wild.raw",
                "/srv/nue/wild.qcow2",
                "must be a raw disk",
            ),
            (
                "/srv/nue/wild.raw",
                "/srv/nue/wild.VMDK",
                "must be a raw disk",
            ),
            (
                "/srv/nue/wild.raw",
                "/srv/nue/images/nue-wild-arm64.raw",
                "is the golden image",
            ),
            (
                "/srv/nue/wild.raw",
                "/srv/nue/wild.raw,readonly=on",
                "commas",
            ),
            ("/srv/nue/wild.raw", "srv/wild.raw", "absolute path"),
            ("vsock_cid = 3", "vsock_cid = 2", "hypervisor.vsock_cid"),
            (
                "vsock_cid = 3",
                "vsock_cid = 4294967295",
                "hypervisor.vsock_cid",
            ),
            ("vsock_cid = 3\n", "", "hypervisor.vsock_socket"),
            (
                "vsock_socket = \"/var/lib/nue/vsock.sock\"\n",
                "",
                "hypervisor.vsock_socket is required",
            ),
            (
                "min_ch_version = \"55.0\"",
                "min_ch_version = \"54.1\"",
                "hypervisor.min_ch_version",
            ),
            (
                "min_ch_version = \"55.0\"",
                "min_ch_version = \"new\"",
                "is not a version",
            ),
            (
                "kernel_path = \"/srv/nue/images/nue-wild-arm64.Image\"\n",
                "",
                "hypervisor.kernel_path is required",
            ),
            (
                "cmdline = \"root=LABEL=nue-root rw console=ttyAMA0 systemd.firstboot=no\"\n",
                "",
                "hypervisor.cmdline is required",
            ),
            (
                "/var/lib/nue/cloud-hypervisor.sock",
                "/var/lib/nue/serial.log",
                "same path",
            ),
            (
                "/var/lib/nue/cloud-hypervisor.sock",
                "/var/lib/nue/journal.json",
                "a nue state file",
            ),
        ] {
            assert_rejected(LINUX, from, to, field);
        }
        let long = format!("/var/lib/{}/api.sock", "x".repeat(100));
        assert_rejected(
            LINUX,
            "/var/lib/nue/cloud-hypervisor.sock",
            &long,
            "at most 103 bytes",
        );
    }

    #[test]
    fn network_modes_belong_to_their_hypervisor() {
        assert_rejected(LINUX, "mode = \"tap\"", "mode = \"vz-nat\"", "network.mode");
        assert_rejected(
            DARWIN,
            "mode = \"vz-nat\"",
            "mode = \"tap\"",
            "network.mode",
        );
        assert_rejected(
            DARWIN,
            "mode = \"vz-nat\"",
            "mode = \"vz-file-handle\"",
            "network.socket_path is required",
        );
        assert_rejected(
            LINUX,
            "dhcp_provider = \"systemd-networkd\"\n",
            "",
            "network.dhcp_provider",
        );
        assert_rejected(LINUX, "52:54:00:00:00:01", "01:54:00:00:00:01", "unicast");
        assert_rejected(
            LINUX,
            "backend = \"nftables\"",
            "backend = \"pf\"",
            "firewall.backend",
        );
        let mut offline = linux();
        offline.network.mode = NetworkMode::None;
        offline.network.dhcp_provider = None;
        assert_eq!(super::problems(&offline), Vec::<String>::new());
    }

    #[test]
    fn firewall_rules_reject_each_violation() {
        for (from, to, field) in [
            ("nue_wild_boundary", "filter", "must start with \"nue_\""),
            ("nue_wild_boundary", "nue_a-b", "must start with \"nue_\""),
            ("nue_wild_boundary", "nue_x { }", "not a firewall table"),
            (
                "\"nue-tap0\"",
                "\"nue-tap0\\\" accept\"",
                "network interface name",
            ),
            ("\"nue-tap0\"", "\"lo\"", "loopback"),
            ("\"nue-tap0\"", "\"eth0\"", "must differ"),
            ("\"10.200.0.0/24\"", "\"10.200.0.1/24\"", "not canonical"),
            ("\"10.200.0.0/24\"", "\"0.0.0.0/0\"", "firewall.vm_subnet"),
            (
                "\"10.200.0.0/24\"",
                "\"198.51.100.0/24\"",
                "firewall.vm_subnet",
            ),
            (
                "\"10.200.0.0/24\"",
                "\"10.200.0.0/31\"",
                "firewall.vm_subnet",
            ),
            ("\"10.200.0.1\"", "\"10.200.1.1\"", "firewall.vm_gateway_ip"),
            (
                "\"10.200.0.1\"",
                "\"10.200.0.255\"",
                "firewall.vm_gateway_ip",
            ),
            ("\"10.200.0.1\"", "\"10.200.0.0\"", "firewall.vm_gateway_ip"),
            ("label = \"cache\"", "label = \"broker\"", "more than once"),
            ("ports = [8443]", "ports = []", "distinct ports"),
            ("ports = [8443]", "ports = [0]", "distinct ports"),
            ("ports = [8443]", "ports = [8443, 8443]", "distinct ports"),
            ("ports = [8443]", "ports = [65536]", "65536"),
            ("\"tailscale0\"", "\"nue-tap0\"", "must not leave through"),
        ] {
            assert_rejected(LINUX, from, to, field);
        }
        assert_rejected(
            DARWIN,
            "ports = [8443]",
            "ports = [8443]\negress_interface = \"en1\"",
            "egress_interface is only supported with nftables",
        );
        assert_rejected(DARWIN, "\"en0\"", "\"egress\"", "macOS interface");
        assert_rejected(DARWIN, "\"bridge100\"", "\"inet6\"", "macOS interface");
        assert_rejected(
            DARWIN,
            "com.nue.wild-boundary",
            "com.apple",
            "must start with \"com.nue.\"",
        );
    }

    #[test]
    fn the_allowlist_names_single_reachable_hosts_only() {
        let allowed = "\"10.0.0.10/32\"";
        for (cidr, reason) in [
            ("10.0.0.0/31", "must name one host"),
            ("10.0.0.0/8", "must name one host"),
            ("0.0.0.0/0", "must name one host"),
            ("127.0.0.1/32", "loopback"),
            ("169.254.169.254/32", "link-local"),
            ("0.0.0.0/32", "unspecified"),
            ("224.0.0.1/32", "multicast"),
            ("255.255.255.255/32", "reserved"),
            ("10.200.0.1/32", "inside firewall.vm_subnet"),
            ("10.200.0.7/32", "inside firewall.vm_subnet"),
            ("203.0.113.7/32", "firewall.extra_deny_cidrs denies"),
            ("fd00::10/128", "must be IPv4"),
            ("::1/128", "loopback"),
            ("fe80::1/128", "link-local"),
            ("ff02::1/128", "multicast"),
            ("fd00::/64", "must name one host"),
        ] {
            assert_rejected(LINUX, allowed, &format!("\"{cidr}\""), reason);
        }
    }

    #[test]
    fn a_denied_network_inside_an_allowed_host_is_a_conflict() {
        let mut config = linux();
        config.firewall.extra_deny_cidrs = vec![Cidr::parse("10.0.0.10/32").expect("host")];
        let problems = super::problems(&config);
        assert!(
            problems[0].contains("extra_deny_cidrs denies as 10.0.0.10/32"),
            "{problems:?}"
        );
    }

    #[test]
    fn commands_are_argument_vectors() {
        let start = "start_cmd = [\"/usr/local/libexec/nue-inference\", \"start\"]";
        for invalid in [
            "start_cmd = \"/usr/local/libexec/nue-inference start\"",
            "start_cmd = []",
            "start_cmd = [\"\"]",
            "start_cmd = [\"sh -c start\"]",
        ] {
            assert_rejected(LINUX, start, invalid, "start_cmd");
        }
    }

    #[test]
    fn probes_and_fences_need_exactly_their_own_settings() {
        for (from, to, field) in [
            (
                "url = \"http://127.0.0.1:7979/v1/turns\"\n",
                "",
                "turns.url is required",
            ),
            (
                "url = \"http://127.0.0.1:7979/v1/turns\"",
                "url = \"http://10.0.0.1:7979/v1/turns\"",
                "loopback URL",
            ),
            (
                "url = \"http://127.0.0.1:7979/v1/turns\"",
                "url = \"http://127.0.0.1:7979/v1/turns\"\ncommand = [\"true\"]",
                "turns.command is only allowed",
            ),
            (
                "max_stale_secs = 10",
                "max_stale_secs = 0",
                "turns.max_stale_secs",
            ),
            (
                "open_url = \"http://127.0.0.1:7979/v1/admission/open\"\n",
                "",
                "admission.open_url is required",
            ),
            (
                "auth_token_file = \"/var/lib/nue/arbiter.token\"\n",
                "",
                "arbiter.auth_token_file",
            ),
            ("\"127.0.0.1:7878\"", "\"0.0.0.0:7878\"", "loopback address"),
            (
                "drain_timeout_secs = 1800",
                "drain_timeout_secs = 0",
                "timeouts.drain_timeout_secs",
            ),
            (
                "drain_poll_interval_ms = 500",
                "drain_poll_interval_ms = 0",
                "timeouts.drain_poll_interval_ms",
            ),
            (
                "health_timeout_secs = 5",
                "health_timeout_secs = 99999999999",
                "timeouts.health_timeout_secs",
            ),
            (
                "guest_ready_timeout_secs = 120",
                "guest_ready_timeout_secs = 0",
                "timeouts.guest_ready_timeout_secs",
            ),
            (
                "guest_ready_poll_interval_ms = 500",
                "guest_ready_poll_interval_ms = 60001",
                "timeouts.guest_ready_poll_interval_ms",
            ),
        ] {
            assert_rejected(LINUX, from, to, field);
        }
    }

    #[test]
    fn a_client_outlasts_a_guest_that_boots_slowly() {
        let mut timeouts = linux().timeouts;
        let before = timeouts.longest_transition();
        timeouts.guest_ready_timeout_secs += 900;
        let extended = timeouts.longest_transition();
        assert_eq!(extended - before, Duration::from_secs(900));
    }

    #[test]
    fn guest_tokens_belong_to_http_and_never_control_the_arbiter() {
        let turns = "url = \"http://127.0.0.1:7979/v1/turns\"";
        let admission = "open_url = \"http://127.0.0.1:7979/v1/admission/open\"";
        let with_token = |line: &str, path: &str| format!("{line}\nauth_token_file = \"{path}\"");
        let guest = "/run/nue/guest.token";
        let shared = replaced(
            &replaced(LINUX, turns, &with_token(turns, guest)),
            admission,
            &with_token(admission, guest),
        );
        let config = HostConfig::parse(&shared).expect("one token for both");
        assert_eq!(
            config.turns.auth_token_file,
            config.admission.auth_token_file
        );
        let rendered = config.to_toml_string().expect("rendered");
        assert_eq!(rendered.matches(guest).count(), 2, "{rendered}");
        assert_eq!(HostConfig::parse(&rendered), Ok(config));
        for line in [turns, admission] {
            for (path, reason) in [
                ("run/guest.token", "absolute path"),
                ("/run/../guest.token", "absolute path"),
                ("/var/lib/nue/arbiter.token", "same path"),
                ("/var/lib/nue/journal.json", "a nue state file"),
            ] {
                assert_rejected(LINUX, line, &with_token(line, path), reason);
            }
        }
        for (line, field) in [
            (
                "command = [\"/usr/local/libexec/nue-turns\"]",
                "turns.auth_token_file is only allowed",
            ),
            (
                "open_cmd = [\"/usr/local/libexec/nue-admission\", \"open\"]",
                "admission.auth_token_file is only allowed",
            ),
        ] {
            assert_rejected(DARWIN, line, &with_token(line, guest), field);
        }
    }

    #[test]
    fn macos_guests_are_on_demand_and_complete() {
        let linux_guest = "kernel_path = \"/Users/Shared/nue/images/nue-wild-arm64.Image\"
initrd_path = \"/Users/Shared/nue/images/nue-wild-arm64.initrd.img\"
cmdline = \"root=LABEL=nue-root rw console=hvc0 systemd.firstboot=no\"
image_metadata_path = \"/Users/Shared/nue/images/nue-wild-arm64.meta.json\"
";
        let assets = "[hypervisor.macos]
hardware_model_path = \"/Users/Shared/nue/mac/hardware-model.bin\"
machine_identifier_path = \"/Users/Shared/nue/mac/machine-identifier.bin\"
auxiliary_storage_path = \"/Users/Shared/nue/mac/auxiliary-storage.bin\"
on_demand = true

[network]
";
        let macos = replaced(
            &replaced(
                &replaced(DARWIN, linux_guest, ""),
                "guest_kind = \"linux\"",
                "guest_kind = \"macos\"",
            ),
            "[network]\n",
            assets,
        );
        let config = HostConfig::parse(&macos).expect("a macOS guest");
        let rendered = config.to_toml_string().expect("rendered");
        assert!(rendered.contains("[hypervisor.macos]\n"), "{rendered}");
        assert_eq!(HostConfig::parse(&rendered), Ok(config));

        assert_rejected(
            &macos,
            "on_demand = true",
            "on_demand = false",
            "on_demand must be true",
        );
        assert_rejected(
            &macos,
            "guest_kind = \"macos\"",
            "guest_kind = \"linux\"",
            "hypervisor.macos is only allowed",
        );
        assert_rejected(
            &macos,
            "guest_kind = \"macos\"",
            "guest_kind = \"macos\"\nkernel_path = \"/k\"",
            "hypervisor.kernel_path is only allowed",
        );
        assert_rejected(
            DARWIN,
            "guest_kind = \"linux\"",
            "guest_kind = \"macos\"",
            "hypervisor.macos is required",
        );
        assert_rejected(DARWIN, "arch = \"arm64\"", "arch = \"amd64\"", "host.arch");
        assert_rejected(
            DARWIN,
            "vsock_cid = 3",
            "vsock_cid = 3\nmin_ch_version = \"55.0\"",
            "only allowed for cloud-hypervisor",
        );
        assert_eq!(
            darwin().hypervisor.kind,
            HypervisorKind::VirtualizationFramework
        );
    }

    #[test]
    fn vz_file_handle_reserves_the_net_socket_suffix() {
        let file_handle = replaced(
            DARWIN,
            "mode = \"vz-nat\"",
            "mode = \"vz-file-handle\"\nsocket_path = \"/Users/Shared/nue/state/peer.sock\"",
        );
        HostConfig::parse(&file_handle).expect("valid file-handle config");

        let too_long = format!("/Users/Shared/nue/{}/a.sock", "x".repeat(75));
        assert!(too_long.len() > 99 && too_long.len() <= 103);
        assert_rejected(
            &file_handle,
            "/Users/Shared/nue/state/nue-vz.sock",
            &too_long,
            "at most 99 bytes",
        );

        assert_rejected(
            &file_handle,
            "/Users/Shared/nue/state/peer.sock",
            "/Users/Shared/nue/state/nue-vz.sock.net",
            "vz-file-handle local socket",
        );
    }
}
