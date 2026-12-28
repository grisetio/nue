use super::swap::SwapRule;
use super::version::MinimumKernel;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

pub const SCHEMA_VERSION: u64 = 1;
pub const WORKSPACE_ROOT: &str = "/work";
pub const DIRENV_CONFIG_DIR: &str = "/etc/direnv";
pub const DESKTOP_MCP_PYTHON: &str = "/usr/bin/python3";
pub const DESKTOP_MCP_SCRIPT: &str = "/usr/local/lib/nue/desktop_mcp.py";
pub const SPACES_DIR: &str = "/tmp/nue-spaces";
pub const SPACES_SOCKET: &str = "/tmp/nue-spaces/ctl.sock";
pub const NOFILE_SOFT_MIN: u64 = 65_536;
pub const NOFILE_HARD_MIN: u64 = 1_048_576;
pub const INOTIFY_WATCHES_MIN: u64 = 524_288;
pub const MAP_COUNT_MIN: u64 = 1_048_576;

const MKOSI_VERSION_MIN: u64 = 27;
const FIRST_UNPRIVILEGED_PORT: u64 = 1024;
const LAST_PORT: u64 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    Arm64,
    Amd64,
}

impl Architecture {
    pub const ALL: [Self; 2] = [Self::Arm64, Self::Amd64];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|architecture| architecture.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Amd64 => "amd64",
        }
    }

    pub fn mkosi_name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Amd64 => "x86-64",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u64,
    pub image: Image,
    pub storage: Storage,
    pub workspace: Workspace,
    pub limits: Limits,
    pub sysctls: Sysctls,
    pub desktop: Desktop,
    pub privileges: Privileges,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub name: String,
    pub distribution: String,
    pub release: String,
    pub architectures: Vec<Architecture>,
    pub min_kernel_version: String,
    pub default_user: String,
    pub mkosi_min_version: u64,
    pub output_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub filesystem: String,
    pub reflink: bool,
    pub single_volume: bool,
    pub swap_min_gib: u64,
    pub swap_max_disk_divisor: u64,
    pub swapfile_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub root: String,
    pub slice_prefix: String,
    pub port_range_start: u64,
    pub port_range_size: u64,
    pub direnv_config_dir: String,
    pub direnv_preapproved: bool,
    pub direnv_flake_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub nofile_soft: u64,
    pub nofile_hard: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sysctls {
    #[serde(rename = "kernel.panic")]
    pub panic: u64,
    #[serde(rename = "kernel.panic_on_oops")]
    pub panic_on_oops: u64,
    #[serde(rename = "kernel.apparmor_restrict_unprivileged_userns")]
    pub restrict_unprivileged_userns: u64,
    #[serde(rename = "kernel.apparmor_restrict_unprivileged_unconfined")]
    pub restrict_unprivileged_unconfined: u64,
    #[serde(rename = "fs.inotify.max_user_watches")]
    pub inotify_max_user_watches: u64,
    #[serde(rename = "fs.inotify.max_user_instances")]
    pub inotify_max_user_instances: u64,
    #[serde(rename = "vm.max_map_count")]
    pub max_map_count: u64,
}

impl Sysctls {
    pub fn entries(&self) -> [(&'static str, u64); 7] {
        [
            ("kernel.panic", self.panic),
            ("kernel.panic_on_oops", self.panic_on_oops),
            (
                "kernel.apparmor_restrict_unprivileged_userns",
                self.restrict_unprivileged_userns,
            ),
            (
                "kernel.apparmor_restrict_unprivileged_unconfined",
                self.restrict_unprivileged_unconfined,
            ),
            ("fs.inotify.max_user_watches", self.inotify_max_user_watches),
            (
                "fs.inotify.max_user_instances",
                self.inotify_max_user_instances,
            ),
            ("vm.max_map_count", self.max_map_count),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    pub browser: String,
    pub spaces_dir: String,
    pub spaces_socket: String,
    pub space_slice_prefix: String,
    pub desktop_mcp_python: String,
    pub desktop_mcp_script: String,
    pub agent_shell_hook: String,
    pub manifest_path: String,
    pub screenshot_compression_level: u64,
    pub space_keep_seconds: u64,
    pub space_keep_max: u64,
    pub space_memory_max: String,
    pub space_memory_swap_max: String,
    pub viewer_resize_lock: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Privileges {
    pub passwordless_sudo: bool,
    pub docker: bool,
    pub apt: bool,
    pub internal_sandboxing: bool,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, Vec<String>> {
        let text = fs::read_to_string(path)
            .map_err(|error| vec![format!("cannot read {}: {error}", path.display())])?;
        let manifest = Self::parse(&text)
            .map_err(|error| vec![format!("{} is invalid: {error}", path.display())])?;
        let problems = manifest.problems();
        if problems.is_empty() {
            Ok(manifest)
        } else {
            Err(problems)
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.to_string().trim_end().to_owned())
    }

    pub fn swap_rule(&self) -> SwapRule {
        SwapRule {
            min_gib: self.storage.swap_min_gib,
            max_disk_divisor: self.storage.swap_max_disk_divisor,
        }
    }

    pub fn output_name(&self, architecture: Architecture) -> String {
        format!("{}-{architecture}", self.image.name)
    }

    pub fn problems(&self) -> Vec<String> {
        let mut rules = Rules::default();
        rules.equals("schema_version", &self.schema_version, &SCHEMA_VERSION);
        self.image.check(&mut rules);
        self.storage.check(&mut rules);
        self.workspace.check(&mut rules);
        self.limits.check(&mut rules);
        self.sysctls.check(&mut rules);
        self.desktop.check(&mut rules);
        self.privileges.check(&mut rules);
        rules.problems
    }
}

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

    fn equals<T: PartialEq + fmt::Debug>(&mut self, field: &str, actual: &T, expected: &T) {
        self.require(
            field,
            actual == expected,
            format_args!("must be {expected:?}, not {actual:?}"),
        );
    }

    fn text(&mut self, field: &str, actual: &str, expected: &str) {
        self.equals(field, &actual, &expected);
    }

    fn at_least(&mut self, field: &str, actual: u64, minimum: u64) {
        self.require(
            field,
            actual >= minimum,
            format_args!("must be at least {minimum}, not {actual}"),
        );
    }

    fn absolute_path(&mut self, field: &str, path: &str) {
        let normal = path.starts_with('/')
            && !path.ends_with('/')
            && path
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
            && !path.contains(char::is_whitespace);
        self.require(
            field,
            normal,
            format_args!("must be a normalized absolute path, not {path:?}"),
        );
    }

    fn slug(&mut self, field: &str, text: &str) {
        let valid = text
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        self.require(
            field,
            valid,
            format_args!("must be a lowercase name, not {text:?}"),
        );
    }

    fn slice_prefix(&mut self, field: &str, text: &str) {
        self.slug(field, text);
        self.require(
            field,
            text.ends_with('-'),
            format_args!("must end with \"-\", not {text:?}"),
        );
    }

    fn memory_size(&mut self, field: &str, text: &str) {
        let valid = text
            .strip_suffix(['K', 'M', 'G', 'T'])
            .and_then(|digits| digits.parse::<u64>().ok())
            .is_some_and(|size| size > 0);
        self.require(
            field,
            valid,
            format_args!("must be a systemd memory size such as \"6G\", not {text:?}"),
        );
    }
}

impl Image {
    fn check(&self, rules: &mut Rules) {
        rules.slug("image.name", &self.name);
        rules.text("image.distribution", &self.distribution, "ubuntu");
        rules.text("image.release", &self.release, "resolute");
        rules.slug("image.default_user", &self.default_user);
        rules.at_least(
            "image.mkosi_min_version",
            self.mkosi_min_version,
            MKOSI_VERSION_MIN,
        );
        rules.text("image.output_format", &self.output_format, "disk");
        let distinct: BTreeSet<_> = self.architectures.iter().copied().collect();
        rules.require(
            "image.architectures",
            distinct.len() == self.architectures.len(),
            "must not repeat an architecture",
        );
        for architecture in Architecture::ALL {
            rules.require(
                "image.architectures",
                distinct.contains(&architecture),
                format_args!("must include \"{architecture}\""),
            );
        }
        if let Err(reason) = MinimumKernel::parse(&self.min_kernel_version) {
            rules
                .problems
                .push(format!("image.min_kernel_version is invalid: {reason}"));
        }
    }
}

impl Storage {
    fn check(&self, rules: &mut Rules) {
        rules.text("storage.filesystem", &self.filesystem, "xfs");
        rules.equals("storage.reflink", &self.reflink, &true);
        rules.equals("storage.single_volume", &self.single_volume, &true);
        rules.at_least(
            "storage.swap_min_gib",
            self.swap_min_gib,
            SwapRule::WILD_VM.min_gib,
        );
        rules.equals(
            "storage.swap_max_disk_divisor",
            &self.swap_max_disk_divisor,
            &SwapRule::WILD_VM.max_disk_divisor,
        );
        rules.absolute_path("storage.swapfile_path", &self.swapfile_path);
    }
}

impl Workspace {
    fn check(&self, rules: &mut Rules) {
        rules.text("workspace.root", &self.root, WORKSPACE_ROOT);
        rules.slice_prefix("workspace.slice_prefix", &self.slice_prefix);
        rules.at_least(
            "workspace.port_range_start",
            self.port_range_start,
            FIRST_UNPRIVILEGED_PORT,
        );
        rules.at_least("workspace.port_range_size", self.port_range_size, 1);
        rules.require(
            "workspace.port_range_start + workspace.port_range_size",
            self.port_range_start
                .checked_add(self.port_range_size)
                .is_some_and(|end| end <= LAST_PORT),
            format_args!("must be at most {LAST_PORT}"),
        );
        rules.text(
            "workspace.direnv_config_dir",
            &self.direnv_config_dir,
            DIRENV_CONFIG_DIR,
        );
        rules.equals(
            "workspace.direnv_preapproved",
            &self.direnv_preapproved,
            &true,
        );
        rules.equals(
            "workspace.direnv_flake_fallback",
            &self.direnv_flake_fallback,
            &true,
        );
    }
}

impl Limits {
    fn check(&self, rules: &mut Rules) {
        rules.at_least("limits.nofile_soft", self.nofile_soft, NOFILE_SOFT_MIN);
        rules.at_least("limits.nofile_hard", self.nofile_hard, NOFILE_HARD_MIN);
        rules.require(
            "limits.nofile_soft",
            self.nofile_soft <= self.nofile_hard,
            "must not exceed limits.nofile_hard",
        );
    }
}

impl Sysctls {
    fn check(&self, rules: &mut Rules) {
        rules.at_least("sysctls.\"kernel.panic\"", self.panic, 1);
        rules.equals("sysctls.\"kernel.panic_on_oops\"", &self.panic_on_oops, &1);
        rules.equals(
            "sysctls.\"kernel.apparmor_restrict_unprivileged_userns\"",
            &self.restrict_unprivileged_userns,
            &0,
        );
        rules.equals(
            "sysctls.\"kernel.apparmor_restrict_unprivileged_unconfined\"",
            &self.restrict_unprivileged_unconfined,
            &0,
        );
        rules.at_least(
            "sysctls.\"fs.inotify.max_user_watches\"",
            self.inotify_max_user_watches,
            INOTIFY_WATCHES_MIN,
        );
        rules.at_least(
            "sysctls.\"fs.inotify.max_user_instances\"",
            self.inotify_max_user_instances,
            1,
        );
        rules.at_least(
            "sysctls.\"vm.max_map_count\"",
            self.max_map_count,
            MAP_COUNT_MIN,
        );
    }
}

impl Desktop {
    fn check(&self, rules: &mut Rules) {
        rules.text("desktop.browser", &self.browser, "google-chrome-stable");
        rules.text("desktop.spaces_dir", &self.spaces_dir, SPACES_DIR);
        rules.text("desktop.spaces_socket", &self.spaces_socket, SPACES_SOCKET);
        rules.slice_prefix("desktop.space_slice_prefix", &self.space_slice_prefix);
        rules.text(
            "desktop.desktop_mcp_python",
            &self.desktop_mcp_python,
            DESKTOP_MCP_PYTHON,
        );
        rules.text(
            "desktop.desktop_mcp_script",
            &self.desktop_mcp_script,
            DESKTOP_MCP_SCRIPT,
        );
        rules.absolute_path("desktop.agent_shell_hook", &self.agent_shell_hook);
        rules.absolute_path("desktop.manifest_path", &self.manifest_path);
        rules.equals(
            "desktop.screenshot_compression_level",
            &self.screenshot_compression_level,
            &1,
        );
        rules.at_least("desktop.space_keep_seconds", self.space_keep_seconds, 1);
        rules.at_least("desktop.space_keep_max", self.space_keep_max, 1);
        rules.memory_size("desktop.space_memory_max", &self.space_memory_max);
        rules.memory_size("desktop.space_memory_swap_max", &self.space_memory_swap_max);
        rules.equals(
            "desktop.viewer_resize_lock",
            &self.viewer_resize_lock,
            &true,
        );
    }
}

impl Privileges {
    fn check(&self, rules: &mut Rules) {
        rules.equals(
            "privileges.passwordless_sudo",
            &self.passwordless_sudo,
            &true,
        );
        rules.equals("privileges.docker", &self.docker, &true);
        rules.equals("privileges.apt", &self.apt, &true);
        rules.equals(
            "privileges.internal_sandboxing",
            &self.internal_sandboxing,
            &false,
        );
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::Manifest;

    pub const CANONICAL: &str = r#"schema_version = 1

[image]
name = "nue-wild"
distribution = "ubuntu"
release = "resolute"
architectures = ["arm64", "amd64"]
min_kernel_version = "7.0.0-31.31"
default_user = "agent"
mkosi_min_version = 27
output_format = "disk"

[storage]
filesystem = "xfs"
reflink = true
single_volume = true
swap_min_gib = 32
swap_max_disk_divisor = 8
swapfile_path = "/var/swap/nue.swap"

[workspace]
root = "/work"
slice_prefix = "nue-work-"
port_range_start = 20000
port_range_size = 100
direnv_config_dir = "/etc/direnv"
direnv_preapproved = true
direnv_flake_fallback = true

[limits]
nofile_soft = 65536
nofile_hard = 1048576

[sysctls]
"kernel.panic" = 10
"kernel.panic_on_oops" = 1
"kernel.apparmor_restrict_unprivileged_userns" = 0
"kernel.apparmor_restrict_unprivileged_unconfined" = 0
"fs.inotify.max_user_watches" = 524288
"fs.inotify.max_user_instances" = 1024
"vm.max_map_count" = 1048576

[desktop]
browser = "google-chrome-stable"
spaces_dir = "/tmp/nue-spaces"
spaces_socket = "/tmp/nue-spaces/ctl.sock"
space_slice_prefix = "nue-space-"
desktop_mcp_python = "/usr/bin/python3"
desktop_mcp_script = "/usr/local/lib/nue/desktop_mcp.py"
agent_shell_hook = "/usr/local/lib/nue/agent-shell.sh"
manifest_path = "/etc/nue/AGENTS.md"
screenshot_compression_level = 1
space_keep_seconds = 1800
space_keep_max = 3
space_memory_max = "6G"
space_memory_swap_max = "1G"
viewer_resize_lock = true

[privileges]
passwordless_sudo = true
docker = true
apt = true
internal_sandboxing = false
"#;

    pub fn canonical() -> Manifest {
        Manifest::parse(CANONICAL).expect("the canonical manifest parses")
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{CANONICAL, canonical};
    use super::{Architecture, Manifest};

    fn replaced(from: &str, to: &str) -> String {
        assert_eq!(CANONICAL.matches(from).count(), 1, "{from}");
        CANONICAL.replace(from, to)
    }

    #[test]
    fn the_canonical_manifest_is_valid() {
        let manifest = canonical();
        assert_eq!(manifest.problems(), Vec::<String>::new());
        assert_eq!(manifest.output_name(Architecture::Arm64), "nue-wild-arm64");
        assert_eq!(manifest.swap_rule().size_gib(64, 1000), 64);
    }

    #[test]
    fn each_invariant_rejects_a_violation() {
        for (from, to, field) in [
            ("schema_version = 1", "schema_version = 2", "schema_version"),
            ("\"nue-wild\"", "\"Nue Wild\"", "image.name"),
            ("\"nue-wild\"", "\"\"", "image.name"),
            ("\"ubuntu\"", "\"debian\"", "image.distribution"),
            ("\"resolute\"", "\"noble\"", "image.release"),
            ("\"agent\"", "\"../root\"", "image.default_user"),
            (
                "mkosi_min_version = 27",
                "mkosi_min_version = 26",
                "image.mkosi_min_version",
            ),
            ("\"disk\"", "\"tar\"", "image.output_format"),
            ("[\"arm64\", \"amd64\"]", "[]", "image.architectures"),
            (
                "[\"arm64\", \"amd64\"]",
                "[\"arm64\"]",
                "image.architectures",
            ),
            (
                "[\"arm64\", \"amd64\"]",
                "[\"amd64\"]",
                "image.architectures",
            ),
            ("7.0.0-31.31", "7.0.0-31.30", "image.min_kernel_version"),
            ("7.0.0-31.31", "7.0.0-31", "image.min_kernel_version"),
            ("7.0.0-31.31", "latest", "image.min_kernel_version"),
            ("\"xfs\"", "\"ext4\"", "storage.filesystem"),
            ("reflink = true", "reflink = false", "storage.reflink"),
            (
                "single_volume = true",
                "single_volume = false",
                "storage.single_volume",
            ),
            (
                "swap_min_gib = 32",
                "swap_min_gib = 31",
                "storage.swap_min_gib",
            ),
            (
                "disk_divisor = 8",
                "disk_divisor = 4",
                "storage.swap_max_disk_divisor",
            ),
            (
                "disk_divisor = 8",
                "disk_divisor = 0",
                "storage.swap_max_disk_divisor",
            ),
            (
                "\"/var/swap/nue.swap\"",
                "\"var/swap\"",
                "storage.swapfile_path",
            ),
            (
                "\"/var/swap/nue.swap\"",
                "\"/var/../nue\"",
                "storage.swapfile_path",
            ),
            ("root = \"/work\"", "root = \"/home\"", "workspace.root"),
            ("\"nue-work-\"", "\"nue-work\"", "workspace.slice_prefix"),
            (
                "start = 20000",
                "start = 1023",
                "workspace.port_range_start",
            ),
            ("size = 100", "size = 0", "workspace.port_range_size"),
            (
                "start = 20000",
                "start = 65500",
                "workspace.port_range_start +",
            ),
            (
                "size = 100",
                "size = 9223372036854775807",
                "workspace.port_range_start +",
            ),
            (
                "\"/etc/direnv\"",
                "\"/etc/other\"",
                "workspace.direnv_config_dir",
            ),
            (
                "preapproved = true",
                "preapproved = false",
                "workspace.direnv_preapproved",
            ),
            (
                "fallback = true",
                "fallback = false",
                "workspace.direnv_flake_fallback",
            ),
            ("soft = 65536", "soft = 65535", "limits.nofile_soft"),
            ("soft = 65536", "soft = 1048577", "limits.nofile_soft"),
            ("hard = 1048576", "hard = 1048575", "limits.nofile_hard"),
            (
                "\"kernel.panic\" = 10",
                "\"kernel.panic\" = 0",
                "kernel.panic",
            ),
            ("_oops\" = 1", "_oops\" = 0", "kernel.panic_on_oops"),
            ("_userns\" = 0", "_userns\" = 1", "unprivileged_userns"),
            (
                "_unconfined\" = 0",
                "_unconfined\" = 1",
                "unprivileged_unconfined",
            ),
            (
                "watches\" = 524288",
                "watches\" = 524287",
                "max_user_watches",
            ),
            (
                "instances\" = 1024",
                "instances\" = 0",
                "max_user_instances",
            ),
            ("count\" = 1048576", "count\" = 1048575", "max_map_count"),
            (
                "\"google-chrome-stable\"",
                "\"chromium\"",
                "desktop.browser",
            ),
            (
                "\"/tmp/nue-spaces\"",
                "\"/tmp/other\"",
                "desktop.spaces_dir",
            ),
            (
                "\"/tmp/nue-spaces/ctl.sock\"",
                "\"/tmp/ctl\"",
                "desktop.spaces_socket",
            ),
            ("\"nue-space-\"", "\"-\"", "desktop.space_slice_prefix"),
            (
                "\"/usr/bin/python3\"",
                "\"python3\"",
                "desktop.desktop_mcp_python",
            ),
            (
                "nue/desktop_mcp.py",
                "nue/other.py",
                "desktop.desktop_mcp_script",
            ),
            (
                "\"/usr/local/lib/nue/agent-shell.sh\"",
                "\"agent-shell.sh\"",
                "desktop.agent_shell_hook",
            ),
            (
                "\"/etc/nue/AGENTS.md\"",
                "\"/etc/nue/\"",
                "desktop.manifest_path",
            ),
            (
                "level = 1",
                "level = 7",
                "desktop.screenshot_compression_level",
            ),
            (
                "seconds = 1800",
                "seconds = 0",
                "desktop.space_keep_seconds",
            ),
            ("keep_max = 3", "keep_max = 0", "desktop.space_keep_max"),
            ("\"6G\"", "\"lots\"", "desktop.space_memory_max"),
            ("\"1G\"", "\"0G\"", "desktop.space_memory_swap_max"),
            ("lock = true", "lock = false", "desktop.viewer_resize_lock"),
            (
                "sudo = true",
                "sudo = false",
                "privileges.passwordless_sudo",
            ),
            ("docker = true", "docker = false", "privileges.docker"),
            ("apt = true", "apt = false", "privileges.apt"),
            (
                "sandboxing = false",
                "sandboxing = true",
                "privileges.internal_sandboxing",
            ),
        ] {
            let manifest = Manifest::parse(&replaced(from, to)).expect(to);
            let problems = manifest.problems();
            assert!(
                problems.iter().any(|problem| problem.contains(field)),
                "{to}: {problems:?}"
            );
        }
    }

    #[test]
    fn duplicate_architectures_are_rejected() {
        let text = replaced(
            "[\"arm64\", \"amd64\"]",
            "[\"arm64\", \"amd64\", \"arm64\"]",
        );
        let problems = Manifest::parse(&text).expect("parses").problems();
        assert_eq!(
            problems,
            ["image.architectures must not repeat an architecture"]
        );
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let text = CANONICAL
            .replace("reflink = true", "reflink = false")
            .replace("docker = true", "docker = false");
        let problems = Manifest::parse(&text).expect("parses").problems();
        assert_eq!(problems.len(), 2, "{problems:?}");
    }

    #[test]
    fn unknown_fields_are_rejected_in_every_table() {
        for table in [
            "image",
            "storage",
            "workspace",
            "limits",
            "sysctls",
            "desktop",
            "privileges",
        ] {
            let header = format!("[{table}]\n");
            let text = replaced(&header, &format!("{header}surprise = 1\n"));
            let error = Manifest::parse(&text).expect_err(table);
            assert!(error.contains("surprise"), "{error}");
        }
        assert!(Manifest::parse(&format!("surprise = 1\n{CANONICAL}")).is_err());
        assert!(Manifest::parse(&format!("{CANONICAL}\n[surprise]\n")).is_err());
    }

    #[test]
    fn missing_mistyped_and_repeated_fields_are_rejected() {
        for (from, to) in [
            ("reflink = true\n", ""),
            ("reflink = true", "reflink = \"true\""),
            ("reflink = true", "reflink = true\nreflink = true"),
            ("swap_min_gib = 32", "swap_min_gib = -1"),
            ("swap_min_gib = 32", "swap_min_gib = 32.5"),
            ("[\"arm64\", \"amd64\"]", "[\"arm64\", \"riscv64\"]"),
            ("[\"arm64\", \"amd64\"]", "[\"arm64\", \"x86_64\"]"),
        ] {
            assert!(Manifest::parse(&replaced(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn toml_1_1_syntax_is_rejected() {
        let inline_table = "a = {\n  b = 1,\n}\n";
        assert!(toml::from_str::<toml::Table>(inline_table).is_err());
        let escape = "a = \"\\e[0m\"\n";
        assert!(toml::from_str::<toml::Table>(escape).is_err());
        assert!(toml::from_str::<toml::Table>("a = { b = 1 }\n").is_ok());
    }

    #[test]
    fn load_reports_a_missing_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let errors = Manifest::load(&directory.path().join("absent.toml")).expect_err("absent");
        assert!(errors[0].contains("cannot read"), "{errors:?}");
    }
}
