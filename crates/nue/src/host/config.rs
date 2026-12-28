use super::validate::problems;
use super::values::{
    Argv, BoundaryName, HostPath, InterfaceName, KernelCommandLine, LoopbackBind, LoopbackUrl,
    MacAddress, Program, Slug,
};
use crate::image::manifest::Architecture;
use crate::network::cidr::Cidr;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

pub const SCHEMA_VERSION: u64 = 1;

const DEFAULT_MAX_STALE_SECS: u64 = 10;
const DEFAULT_GUEST_READY_TIMEOUT_SECS: u64 = 120;
const DEFAULT_GUEST_READY_POLL_INTERVAL_MS: u64 = 500;
const FORCED_STOP_ALLOWANCE_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub schema_version: u64,
    pub host: Host,
    pub hypervisor: Hypervisor,
    pub network: NetworkConfig,
    pub firewall: FirewallConfig,
    pub inference: Inference,
    pub turns: Turns,
    pub admission: Admission,
    pub arbiter: Arbiter,
    pub timeouts: Timeouts,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub name: Slug,
    pub arch: Architecture,
    pub state_dir: HostPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HypervisorKind {
    CloudHypervisor,
    VirtualizationFramework,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestKind {
    Linux,
    Macos,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskIo {
    #[default]
    Auto,
    Direct,
    Buffered,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hypervisor {
    pub kind: HypervisorKind,
    pub binary: Program,
    pub guest_kind: GuestKind,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub disk_path: HostPath,
    #[serde(default)]
    pub disk_io: DiskIo,
    pub kernel_path: Option<HostPath>,
    pub initrd_path: Option<HostPath>,
    pub cmdline: Option<KernelCommandLine>,
    pub image_metadata_path: Option<HostPath>,
    pub api_socket: HostPath,
    pub serial_log: HostPath,
    pub vsock_cid: Option<u32>,
    pub vsock_socket: Option<HostPath>,
    pub min_ch_version: Option<HypervisorVersion>,
    pub macos: Option<MacosGuest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MacosGuest {
    pub hardware_model_path: HostPath,
    pub machine_identifier_path: HostPath,
    pub auxiliary_storage_path: HostPath,
    pub on_demand: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct HypervisorVersion {
    major: u64,
    minor: u64,
    patch: u64,
}

impl HypervisorVersion {
    pub const CLOUD_HYPERVISOR_FLOOR: Self = Self {
        major: 55,
        minor: 0,
        patch: 0,
    };

    pub fn parse(text: &str) -> Option<Self> {
        let numbers: Vec<u64> = text
            .split('.')
            .map(|part| {
                let digits = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
                digits.then(|| part.parse().ok()).flatten()
            })
            .collect::<Option<_>>()?;
        let (major, minor, patch) = match numbers.as_slice() {
            [major, minor] => (*major, *minor, 0),
            [major, minor, patch] => (*major, *minor, *patch),
            _ => return None,
        };
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl TryFrom<String> for HypervisorVersion {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        Self::parse(&text).ok_or_else(|| format!("{text:?} is not a version such as 55.0"))
    }
}

impl From<HypervisorVersion> for String {
    fn from(version: HypervisorVersion) -> Self {
        version.to_string()
    }
}

impl fmt::Display for HypervisorVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)?;
        if self.patch > 0 {
            write!(formatter, ".{}", self.patch)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    None,
    Tap,
    VzNat,
    VzFileHandle,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    pub mac_address: Option<MacAddress>,
    pub socket_path: Option<HostPath>,
    pub dhcp_provider: Option<Slug>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallBackend {
    Nftables,
    Pf,
}

impl FirewallBackend {
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Nftables, Self::Pf]
            .into_iter()
            .find(|backend| backend.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Pf => "pf",
        }
    }

    pub fn default_boundary(self) -> &'static str {
        match self {
            Self::Nftables => "nue_wild_boundary",
            Self::Pf => "com.nue.wild-boundary",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Enforcement {
    #[default]
    Required,
    OfflineOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Mode {
    #[default]
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    pub backend: FirewallBackend,
    #[serde(default)]
    pub enforcement: Enforcement,
    pub table_or_anchor: Option<BoundaryName>,
    pub vm_subnet: Cidr,
    pub vm_gateway_ip: Ipv4Addr,
    pub vm_interface: InterfaceName,
    pub uplink_interface: InterfaceName,
    #[serde(default)]
    pub ipv6_mode: Ipv6Mode,
    pub allow_dhcp: bool,
    pub allow_dns: bool,
    #[serde(default)]
    pub extra_deny_cidrs: Vec<Cidr>,
    #[serde(default)]
    pub allowlist: Vec<AllowedEndpoint>,
}

impl FirewallConfig {
    pub fn boundary_name(&self) -> &str {
        self.table_or_anchor
            .as_ref()
            .map_or(self.backend.default_boundary(), BoundaryName::as_str)
    }

    pub fn for_backend(&self, backend: FirewallBackend) -> Self {
        let mut firewall = self.clone();
        if backend != firewall.backend {
            firewall.backend = backend;
            firewall.table_or_anchor = None;
        }
        firewall
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedEndpoint {
    pub label: Slug,
    pub cidr: Cidr,
    pub protocol: Protocol,
    pub ports: Vec<u16>,
    pub egress_interface: Option<InterfaceName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inference {
    pub default_profile: Slug,
    pub start_cmd: Argv,
    pub park_cmd: Argv,
    pub resume_cmd: Argv,
    pub stop_cmd: Argv,
    pub health_cmd: Argv,
    pub memory_cmd: Argv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnsMode {
    Http,
    Command,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Turns {
    pub mode: TurnsMode,
    pub url: Option<LoopbackUrl>,
    pub auth_token_file: Option<HostPath>,
    pub command: Option<Argv>,
    #[serde(default = "default_max_stale_secs")]
    pub max_stale_secs: u64,
}

fn default_max_stale_secs() -> u64 {
    DEFAULT_MAX_STALE_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdmissionMode {
    Http,
    Command,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub mode: AdmissionMode,
    pub close_url: Option<LoopbackUrl>,
    pub open_url: Option<LoopbackUrl>,
    pub auth_token_file: Option<HostPath>,
    pub close_cmd: Option<Argv>,
    pub open_cmd: Option<Argv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Arbiter {
    pub socket_path: HostPath,
    pub http_bind: Option<LoopbackBind>,
    pub auth_token_file: Option<HostPath>,
    #[serde(default = "fence_is_required")]
    pub require_admission_fence: bool,
}

fn fence_is_required() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    pub drain_timeout_secs: u64,
    pub drain_poll_interval_ms: u64,
    pub vm_start_timeout_secs: u64,
    pub vm_shutdown_timeout_secs: u64,
    pub inference_stop_timeout_secs: u64,
    pub inference_start_timeout_secs: u64,
    pub health_timeout_secs: u64,
    #[serde(default = "default_guest_ready_timeout_secs")]
    pub guest_ready_timeout_secs: u64,
    #[serde(default = "default_guest_ready_poll_interval_ms")]
    pub guest_ready_poll_interval_ms: u64,
}

fn default_guest_ready_timeout_secs() -> u64 {
    DEFAULT_GUEST_READY_TIMEOUT_SECS
}

fn default_guest_ready_poll_interval_ms() -> u64 {
    DEFAULT_GUEST_READY_POLL_INTERVAL_MS
}

impl Timeouts {
    pub fn poll_interval(&self) -> Duration {
        Duration::from_millis(self.drain_poll_interval_ms)
    }

    pub fn health(&self) -> Duration {
        Duration::from_secs(self.health_timeout_secs)
    }

    pub fn longest_transition(&self) -> Duration {
        Duration::from_secs(
            FORCED_STOP_ALLOWANCE_SECS
                + self.drain_timeout_secs
                + 2 * self.vm_shutdown_timeout_secs
                + self.vm_start_timeout_secs
                + self.guest_ready_timeout_secs
                + 3 * self.inference_stop_timeout_secs
                + 3 * self.inference_start_timeout_secs
                + 30 * self.health_timeout_secs,
        )
    }
}

impl HostConfig {
    pub fn load(path: &Path) -> Result<Self, Vec<String>> {
        let text = fs::read_to_string(path)
            .map_err(|error| vec![format!("cannot read {}: {error}", path.display())])?;
        Self::parse(&text).map_err(|found| {
            found
                .into_iter()
                .map(|problem| format!("{}: {problem}", path.display()))
                .collect()
        })
    }

    pub fn parse(text: &str) -> Result<Self, Vec<String>> {
        let config: Self = toml::from_str(text)
            .map_err(|error| vec![format!("invalid TOML: {}", error.to_string().trim_end())])?;
        let found = problems(&config);
        if found.is_empty() {
            Ok(config)
        } else {
            Err(found)
        }
    }

    pub fn to_toml_string(&self) -> Result<String, String> {
        toml::to_string(self).map_err(|error| format!("cannot render the host config: {error}"))
    }
}
