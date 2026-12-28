use super::manifest::{Architecture, Manifest};
use serde_json::Value as Json;
use std::fs;
use std::path::{Path, PathBuf};

const EXTRA_TREE: &str = "mkosi.extra";
const REPART_DIRECTORY: &str = "mkosi.repart";
const ROOT_PARTITION: &str = "10-root.conf";
const KERNEL_PACKAGE: &str = "linux-image-generic";
const REPART_MKFS_VARIABLE: &str = "SYSTEMD_REPART_MKFS_OPTIONS_XFS";
const IGNORED_REPART_MKFS_KEY: &str = "MakeFilesystemOptions";

const EXECUTABLES: [&str; 6] = [
    "usr/local/bin/google-chrome",
    "usr/local/bin/nue-env-load",
    "usr/local/bin/nue-firstboot",
    "usr/local/bin/nue-space",
    "usr/local/bin/nue-swap-setup",
    "usr/local/bin/nue-workspace",
];
const DATA_FILES: [&str; 2] = [
    "usr/local/lib/nue/wait_button.py",
    "usr/share/nue/agent-instructions.tmpl",
];
const SYSTEM_SERVICES: [&str; 2] = ["nue-firstboot.service", "nue-swap.service"];
const SPACE_SERVICE: &str = "etc/systemd/user/nue-spaced.service";
const CLAUDE_MANAGED_SETTINGS: &str = "etc/claude-code/managed-settings.json";
const CODEX_MANAGED_SETTINGS: &str = "etc/codex/managed_config.toml";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn cross_validate(directory: &Path, manifest: &Manifest) -> Findings {
    let mut review = Review {
        directory,
        manifest,
        findings: Findings::default(),
    };
    if !directory.is_dir() {
        review.problem(format!("{} is not a directory", directory.display()));
        return review.findings;
    }
    let root_label = review.check_root_partition();
    review.check_main_config();
    for architecture in Architecture::ALL {
        review.check_profile(architecture, root_label.as_deref());
    }
    review.check_scripts();
    review.check_workspace_directory();
    review.check_sysctls();
    review.check_open_file_limits();
    review.check_direnv();
    review.check_units();
    review.check_guest_files();
    review.check_agent_settings();
    review.findings
}

struct Review<'a> {
    directory: &'a Path,
    manifest: &'a Manifest,
    findings: Findings,
}

impl Review<'_> {
    fn problem(&mut self, problem: String) {
        self.findings.problems.push(problem);
    }

    fn require(&mut self, holds: bool, problem: impl FnOnce() -> String) {
        if !holds {
            self.problem(problem());
        }
    }

    fn read(&mut self, relative: &str) -> Option<String> {
        match fs::read_to_string(self.directory.join(relative)) {
            Ok(text) => Some(text),
            Err(error) => {
                self.problem(format!("cannot read {relative}: {error}"));
                None
            }
        }
    }

    fn read_extra(&mut self, relative: &str) -> Option<String> {
        self.read(&format!("{EXTRA_TREE}/{relative}"))
    }

    fn settings(&mut self, relative: &str) -> Option<Settings> {
        self.read(relative).map(|text| Settings::parse(&text))
    }

    fn drop_ins(&mut self, relative: &str, extension: &str) -> Vec<(String, String)> {
        let directory = format!("{EXTRA_TREE}/{relative}");
        let names = files_with_extension(&self.directory.join(&directory), extension);
        if names.is_empty() {
            self.problem(format!("{directory} has no .{extension} file"));
        }
        names
            .into_iter()
            .filter_map(|name| {
                let path = format!("{directory}/{name}");
                self.read(&path).map(|text| (path, text))
            })
            .collect()
    }

    fn expect(&mut self, file: &str, settings: &Settings, key: &Key, expected: &str) {
        let actual = settings.scalar(key);
        self.require(actual == Some(expected), || {
            format!(
                "{file}: [{}] {} must be {expected:?}, not {}",
                key.section,
                key.name,
                actual.map_or("unset".to_owned(), |actual| format!("{actual:?}"))
            )
        });
    }

    fn expect_enabled(&mut self, file: &str, settings: &Settings, key: &Key) {
        self.require(settings.scalar(key).is_some_and(is_true), || {
            format!("{file}: [{}] {} must be enabled", key.section, key.name)
        });
    }

    fn expect_item(&mut self, file: &str, settings: &Settings, key: &Key, item: &str) {
        self.require(settings.items(key).contains(&item), || {
            format!(
                "{file}: [{}] {} must include {item:?}",
                key.section, key.name
            )
        });
    }

    fn check_main_config(&mut self) {
        const FILE: &str = "mkosi.conf";
        let Some(settings) = self.settings(FILE) else {
            return;
        };
        let image = &self.manifest.image;
        let minimum = image.mkosi_min_version.to_string();
        for (section, name, expected) in [
            ("Config", "MinimumVersion", minimum.as_str()),
            ("Distribution", "Distribution", &image.distribution),
            ("Distribution", "Release", &image.release),
            ("Output", "Format", &image.output_format),
            ("Output", "CompressOutput", "none"),
        ] {
            self.expect(FILE, &settings, &Key { section, name }, expected);
        }
        for (section, name, item) in [
            ("Distribution", "Repositories", "universe"),
            ("Output", "ManifestFormat", "json"),
            ("Content", "PostInstallationScripts", "scripts/postinst.sh"),
            ("Content", "FinalizeScripts", "scripts/finalize.sh"),
        ] {
            self.expect_item(FILE, &settings, &Key { section, name }, item);
        }

        let bootable = Key {
            section: "Content",
            name: "Bootable",
        };
        self.expect_enabled(FILE, &settings, &bootable);
        let split = Key {
            section: "Output",
            name: "SplitArtifacts",
        };
        let split_items = settings.items(&split);
        let splits_all = settings.scalar(&split).is_some_and(is_true);
        for artifact in ["kernel", "initrd"] {
            self.require(splits_all || split_items.contains(&artifact), || {
                format!("{FILE}: [Output] SplitArtifacts must export the {artifact}")
            });
        }
        self.check_reflink_formatting(&settings);
    }

    fn check_reflink_formatting(&mut self, main: &Settings) {
        let environment = main.joined(&Key {
            section: "Build",
            name: "Environment",
        });
        let mkfs_environment = environment
            .contains(REPART_MKFS_VARIABLE)
            .then_some(environment);
        let partition_file = format!("{REPART_DIRECTORY}/{ROOT_PARTITION}");
        let partition_option = fs::read_to_string(self.directory.join(&partition_file))
            .map(|text| {
                Settings::parse(&text).joined(&Key {
                    section: "Partition",
                    name: IGNORED_REPART_MKFS_KEY,
                })
            })
            .ok()
            .filter(|options| !options.is_empty());

        self.require(partition_option.is_none(), || {
            format!("{partition_file}: systemd-repart ignores {IGNORED_REPART_MKFS_KEY}; remove it")
        });
        if let Some(options) = mkfs_environment.as_deref() {
            self.require(!mentions_option(options, "reflink=0"), || {
                "the root file system must not be formatted with reflink=0".to_owned()
            });
            self.require(!mentions_option(options, "reflink=1"), || {
                format!(
                    "{REPART_MKFS_VARIABLE} must not repeat reflink=1; systemd-repart already passes it and mkfs.xfs rejects duplicates"
                )
            });
        }
    }

    fn check_root_partition(&mut self) -> Option<String> {
        let definitions = files_with_extension(&self.directory.join(REPART_DIRECTORY), "conf");
        self.require(definitions == [ROOT_PARTITION], || {
            format!(
                "{REPART_DIRECTORY} must define only {ROOT_PARTITION} for one volume, not {definitions:?}"
            )
        });
        let file = format!("{REPART_DIRECTORY}/{ROOT_PARTITION}");
        let settings = self.settings(&file)?;
        let key = |name| Key {
            section: "Partition",
            name,
        };
        self.expect(&file, &settings, &key("Type"), "root");
        let filesystem = self.manifest.storage.filesystem.as_str();
        self.expect(&file, &settings, &key("Format"), filesystem);
        self.expect_item(&file, &settings, &key("CopyFiles"), "/");
        self.expect_enabled(&file, &settings, &key("GrowFileSystem"));
        let label = settings.scalar(&key("Label")).map(str::to_owned);
        self.require(label.is_some(), || {
            format!("{file}: [Partition] Label must name the root file system")
        });
        label
    }

    fn check_profile(&mut self, architecture: Architecture, root_label: Option<&str>) {
        let file = format!("mkosi.profiles/{architecture}/mkosi.conf");
        let Some(settings) = self.settings(&file) else {
            return;
        };
        let architecture_key = Key {
            section: "Distribution",
            name: "Architecture",
        };
        self.expect(
            &file,
            &settings,
            &architecture_key,
            architecture.mkosi_name(),
        );
        let output_key = Key {
            section: "Output",
            name: "Output",
        };
        let output = self.manifest.output_name(architecture);
        self.expect(&file, &settings, &output_key, &output);
        let packages_key = Key {
            section: "Content",
            name: "Packages",
        };
        self.expect_item(&file, &settings, &packages_key, KERNEL_PACKAGE);
        if let Some(label) = root_label {
            let command_line_key = Key {
                section: "Content",
                name: "KernelCommandLine",
            };
            let root = format!("root=LABEL={label}");
            self.expect_item(&file, &settings, &command_line_key, &root);
        }
    }

    fn check_scripts(&mut self) {
        for script in ["scripts/postinst.sh", "scripts/finalize.sh"] {
            self.check_executable(script);
        }
    }

    fn check_executable(&mut self, relative: &str) {
        let path = self.directory.join(relative);
        self.require(is_nonempty_file(&path), || {
            format!("{relative} is missing or empty")
        });
        self.require(!path.is_file() || is_executable(&path), || {
            format!("{relative} is not executable")
        });
    }

    fn check_workspace_directory(&mut self) {
        let root = self.manifest.workspace.root.clone();
        let user = self.manifest.image.default_user.clone();
        let created = self
            .drop_ins("etc/tmpfiles.d", "conf")
            .iter()
            .flat_map(|(_, text)| text.lines())
            .any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                matches!(
                    fields.as_slice(),
                    ["d", path, _mode, owner, group, ..]
                        if *path == root && *owner == user && *group == user
                )
            });
        self.require(created, || {
            format!("tmpfiles.d must create {root} for {user} at boot, because mkosi removes it")
        });
    }

    fn check_sysctls(&mut self) {
        let files = self.drop_ins("etc/sysctl.d", "conf");
        for (name, expected) in self.manifest.sysctls.entries() {
            let actual = files
                .iter()
                .flat_map(|(_, text)| text.lines())
                .filter_map(|line| line.split_once('='))
                .filter(|(key, _)| key.trim() == name)
                .map(|(_, value)| value.trim())
                .next_back();
            self.require(actual == Some(expected.to_string().as_str()), || {
                format!(
                    "sysctl.d: {name} must be {expected}, not {}",
                    actual.unwrap_or("unset")
                )
            });
        }
    }

    fn check_open_file_limits(&mut self) {
        let soft = self.manifest.limits.nofile_soft.to_string();
        let hard = self.manifest.limits.nofile_hard.to_string();
        let logins = self.drop_ins("etc/security/limits.d", "conf");
        for (kind, expected) in [("soft", &soft), ("hard", &hard)] {
            let actual = logins
                .iter()
                .flat_map(|(_, text)| text.lines())
                .map(|line| line.split_whitespace().collect::<Vec<_>>())
                .filter_map(|fields| match fields.as_slice() {
                    ["*", field, "nofile", limit] if *field == kind => Some((*limit).to_owned()),
                    _ => None,
                })
                .next_back();
            self.require(actual.as_ref() == Some(expected), || {
                format!("limits.d: the {kind} nofile limit for every user must be {expected}")
            });
        }
        let expected = format!("{soft}:{hard}");
        for directory in ["etc/systemd/system.conf.d", "etc/systemd/user.conf.d"] {
            let key = Key {
                section: "Manager",
                name: "DefaultLimitNOFILE",
            };
            let actual = self
                .drop_ins(directory, "conf")
                .iter()
                .filter_map(|(_, text)| Settings::parse(text).scalar(&key).map(str::to_owned))
                .next_back();
            self.require(actual.as_deref() == Some(expected.as_str()), || {
                format!("{directory}: DefaultLimitNOFILE must be {expected}")
            });
        }
    }

    fn check_direnv(&mut self) {
        let workspace = self.manifest.workspace.clone();
        let relative = format!(
            "{}/direnv.toml",
            workspace.direnv_config_dir.trim_start_matches('/')
        );
        if let Some(text) = self.read_extra(&relative) {
            let approved = text
                .parse::<toml::Table>()
                .map(|config| direnv_prefixes(&config).contains(&workspace.root));
            match approved {
                Ok(approved) => self.require(approved, || {
                    format!(
                        "{relative}: whitelist.prefix must include {}",
                        workspace.root
                    )
                }),
                Err(error) => self.problem(format!("{relative} is not valid TOML: {error}")),
            }
        }
        let assignment = format!("DIRENV_CONFIG={}", workspace.direnv_config_dir);
        for (directory, extension) in [("etc/environment.d", "conf"), ("etc/profile.d", "sh")] {
            let exported = self
                .drop_ins(directory, extension)
                .iter()
                .flat_map(|(_, text)| text.lines())
                .any(|line| line.trim().trim_start_matches("export ") == assignment);
            self.require(exported, || format!("{directory} must set {assignment}"));
        }
    }

    fn check_units(&mut self) {
        for service in SYSTEM_SERVICES {
            self.check_service(&format!("etc/systemd/system/{service}"));
        }
        self.check_service(SPACE_SERVICE);
        let firstboot = format!("{EXTRA_TREE}/etc/systemd/system/nue-firstboot.service");
        if let Ok(text) = fs::read_to_string(self.directory.join(&firstboot)) {
            let before = Key {
                section: "Unit",
                name: "Before",
            };
            self.expect_item(
                &firstboot,
                &Settings::parse(&text),
                &before,
                "nue-swap.service",
            );
        }

        let workspace_prefix = &self.manifest.workspace.slice_prefix;
        let workspace_slice = format!("etc/systemd/user/{workspace_prefix}.slice.d");
        self.drop_ins(&workspace_slice, "conf");

        let desktop = self.manifest.desktop.clone();
        let space_slice = format!("etc/systemd/user/{}.slice.d", desktop.space_slice_prefix);
        let limits = self.drop_ins(&space_slice, "conf");
        for (name, expected) in [
            ("MemoryMax", &desktop.space_memory_max),
            ("MemorySwapMax", &desktop.space_memory_swap_max),
        ] {
            let key = Key {
                section: "Slice",
                name,
            };
            let actual = limits
                .iter()
                .filter_map(|(_, text)| Settings::parse(text).scalar(&key).map(str::to_owned))
                .next_back();
            self.require(actual.as_ref() == Some(expected), || {
                format!("{space_slice}: {name} must be {expected}")
            });
        }
    }

    fn check_service(&mut self, relative: &str) {
        let file = format!("{EXTRA_TREE}/{relative}");
        let Some(settings) = self.settings(&file) else {
            return;
        };
        let start = Key {
            section: "Service",
            name: "ExecStart",
        };
        self.require(settings.scalar(&start).is_some(), || {
            format!("{file}: [Service] ExecStart is missing")
        });
    }

    fn check_guest_files(&mut self) {
        for relative in EXECUTABLES {
            self.check_executable(&format!("{EXTRA_TREE}/{relative}"));
        }
        let desktop = self.manifest.desktop.clone();
        for relative in DATA_FILES
            .into_iter()
            .chain([&desktop.agent_shell_hook, &desktop.desktop_mcp_script].map(String::as_str))
        {
            let file = format!("{EXTRA_TREE}/{}", relative.trim_start_matches('/'));
            let path = self.directory.join(&file);
            self.require(is_nonempty_file(&path), || {
                format!("{file} is missing or empty")
            });
        }

        let compression = format!(
            "png:compression-level={}",
            desktop.screenshot_compression_level
        );
        self.expect_text("usr/local/lib/nue/desktop_mcp.py", &compression);
        if desktop.viewer_resize_lock {
            self.expect_text("usr/local/bin/nue-space", "-AcceptSetDesktopSize=0");
        }
        self.check_guest_constants();
    }

    fn expect_text(&mut self, relative: &str, needle: &str) {
        let file = format!("{EXTRA_TREE}/{relative}");
        if let Ok(text) = fs::read_to_string(self.directory.join(&file)) {
            self.require(text.contains(needle), || {
                format!("{file} must use {needle:?} from the manifest")
            });
        }
    }

    fn check_guest_constants(&mut self) {
        let storage = &self.manifest.storage;
        let workspace = &self.manifest.workspace;
        let desktop = &self.manifest.desktop;
        let constants = [
            (
                "usr/local/bin/nue-swap-setup",
                vec![
                    ("SWAPFILE", storage.swapfile_path.clone()),
                    ("MIN_GIB", storage.swap_min_gib.to_string()),
                    ("DISK_DIVISOR", storage.swap_max_disk_divisor.to_string()),
                ],
            ),
            (
                "usr/local/bin/nue-workspace",
                vec![
                    ("WORK_ROOT", workspace.root.clone()),
                    ("SLICE_PREFIX", workspace.slice_prefix.clone()),
                    ("PORT_RANGE_START", workspace.port_range_start.to_string()),
                    ("PORT_RANGE_SIZE", workspace.port_range_size.to_string()),
                ],
            ),
            (
                "usr/local/bin/nue-space",
                vec![
                    ("SPACES_DIR", desktop.spaces_dir.clone()),
                    ("SLICE_PREFIX", desktop.space_slice_prefix.clone()),
                    ("KEEP_SECONDS", desktop.space_keep_seconds.to_string()),
                    ("KEEP_MAX", desktop.space_keep_max.to_string()),
                ],
            ),
        ];
        for (relative, expected_values) in constants {
            let file = format!("{EXTRA_TREE}/{relative}");
            let Ok(text) = fs::read_to_string(self.directory.join(&file)) else {
                continue;
            };
            for (name, expected) in expected_values {
                let actual = constant(&text, name);
                self.require(actual == Some(expected.as_str()), || {
                    format!(
                        "{file}: {name} must be {expected:?} from the manifest, not {}",
                        actual.unwrap_or("unset")
                    )
                });
            }
        }
    }

    fn check_agent_settings(&mut self) {
        let hook = self.manifest.desktop.agent_shell_hook.clone();
        if let Some(text) = self.read_extra(CLAUDE_MANAGED_SETTINGS) {
            match serde_json::from_str::<Json>(&text) {
                Ok(settings) => self.require(text.contains(&hook) && settings.is_object(), || {
                    format!("{CLAUDE_MANAGED_SETTINGS} must run {hook}")
                }),
                Err(error) => self.problem(format!(
                    "{CLAUDE_MANAGED_SETTINGS} is not valid JSON: {error}"
                )),
            }
        }
        if let Some(text) = self.read_extra(CODEX_MANAGED_SETTINGS) {
            match text.parse::<toml::Table>() {
                Ok(_) => self.require(text.contains(&hook), || {
                    format!("{CODEX_MANAGED_SETTINGS} must run {hook}")
                }),
                Err(error) => self.problem(format!(
                    "{CODEX_MANAGED_SETTINGS} is not valid TOML: {error}"
                )),
            }
        }
    }
}

pub fn direnv_prefixes(config: &toml::Table) -> Vec<String> {
    config
        .get("whitelist")
        .and_then(|whitelist| whitelist.get("prefix"))
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn constant<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    text.lines()
        .filter_map(|line| line.trim_start_matches("readonly ").split_once('='))
        .find(|(found, _)| found.trim_end() == name)
        .map(|(_, value)| value.trim().trim_matches(['"', '\'']))
}

fn is_true(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on" | "enabled"
    )
}

fn mentions_option(options: &str, wanted: &str) -> bool {
    options
        .split(|separator: char| separator.is_whitespace() || matches!(separator, ',' | '"' | '\''))
        .any(|option| option == wanted)
}

fn files_with_extension(directory: &Path, extension: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && has_extension(path, extension))
        .filter_map(|path| Some(path.file_name()?.to_str()?.to_owned()))
        .collect();
    names.sort();
    names
}

fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension().is_some_and(|found| found == extension)
}

fn is_nonempty_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
}

#[cfg(unix)]
fn is_executable(path: &PathBuf) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &PathBuf) -> bool {
    path.is_file()
}

struct Key<'a> {
    section: &'a str,
    name: &'a str,
}

struct Assignment {
    section: String,
    name: String,
    value: String,
}

struct Settings {
    assignments: Vec<Assignment>,
}

impl Settings {
    fn parse(text: &str) -> Self {
        let mut section = String::new();
        let mut assignments: Vec<Assignment> = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
                continue;
            }
            let continues = line.starts_with(char::is_whitespace);
            if continues && let Some(last) = assignments.last_mut() {
                last.value.push('\n');
                last.value.push_str(trimmed);
            } else if let Some(name) = trimmed
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                section = name.to_owned();
            } else if let Some((name, value)) = trimmed.split_once('=') {
                assignments.push(Assignment {
                    section: section.clone(),
                    name: name.trim_end().to_owned(),
                    value: value.trim_start().to_owned(),
                });
            }
        }
        Self { assignments }
    }

    fn values<'s>(&'s self, key: &Key) -> impl DoubleEndedIterator<Item = &'s str> {
        self.assignments
            .iter()
            .filter(move |entry| entry.section == key.section && entry.name == key.name)
            .map(|entry| entry.value.trim())
    }

    fn scalar(&self, key: &Key) -> Option<&str> {
        self.values(key)
            .next_back()
            .filter(|value| !value.is_empty())
    }

    fn items(&self, key: &Key) -> Vec<&str> {
        self.effective(key)
            .into_iter()
            .flat_map(|value| {
                value.split(|separator: char| separator.is_whitespace() || separator == ',')
            })
            .filter(|item| !item.is_empty())
            .collect()
    }

    fn joined(&self, key: &Key) -> String {
        self.effective(key).join("\n")
    }

    fn effective(&self, key: &Key) -> Vec<&str> {
        let mut values = Vec::new();
        for value in self.values(key) {
            if value.is_empty() {
                values.clear();
            } else {
                values.push(value);
            }
        }
        values
    }
}

#[cfg(test)]
mod fixtures {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    const MAIN: &str = "\
[Config]
MinimumVersion=27
[Distribution]
Distribution=ubuntu
Release=resolute
Repositories=universe
[Output]
Format=disk
CompressOutput=none
SplitArtifacts=yes
ManifestFormat=json
[Content]
Bootable=yes
PostInstallationScripts=scripts/postinst.sh
FinalizeScripts=scripts/finalize.sh
[Build]
Environment=
        NUE_GUEST_BIN
";
    const ARM64: &str = "\
[Distribution]
Architecture=arm64
[Output]
Output=nue-wild-arm64
[Content]
KernelCommandLine=root=LABEL=nue-root rw console=ttyAMA0
Packages=linux-image-generic
";
    const AMD64: &str = "\
[Distribution]
Architecture=x86-64
[Output]
Output=nue-wild-amd64
[Content]
KernelCommandLine=root=LABEL=nue-root rw console=ttyS0
Packages=linux-image-generic
";
    const ROOT: &str = "\
[Partition]
Type=root
Label=nue-root
Format=xfs
CopyFiles=/
GrowFileSystem=yes
";
    const SYSCTLS: &str = "\
kernel.panic = 10
kernel.panic_on_oops = 1
kernel.apparmor_restrict_unprivileged_userns = 0
kernel.apparmor_restrict_unprivileged_unconfined = 0
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 1024
vm.max_map_count = 1048576
";
    const LIMITS: &str = "* soft nofile 65536\n* hard nofile 1048576\n";
    const MANAGER: &str = "[Manager]\nDefaultLimitNOFILE=65536:1048576\n";
    const SERVICE: &str = "[Unit]\nBefore=nue-swap.service\n[Service]\nExecStart=/bin/true\n";
    const SWAP_SETUP: &str = "\
readonly SWAPFILE=/var/swap/nue.swap
readonly MIN_GIB=32
readonly DISK_DIVISOR=8
";
    const WORKSPACE: &str = "\
WORK_ROOT = \"/work\"
SLICE_PREFIX = \"nue-work-\"
PORT_RANGE_START = 20000
PORT_RANGE_SIZE = 100
";
    const SPACE: &str = "\
SPACES_DIR = \"/tmp/nue-spaces\"
SLICE_PREFIX = \"nue-space-\"
KEEP_SECONDS = 1800
KEEP_MAX = 3
SERVER = [\"-AcceptSetDesktopSize=0\"]
";

    pub struct Tree {
        files: BTreeMap<&'static str, String>,
    }

    impl Tree {
        pub fn valid() -> Self {
            let files = [
                ("mkosi.conf", MAIN),
                ("mkosi.profiles/arm64/mkosi.conf", ARM64),
                ("mkosi.profiles/amd64/mkosi.conf", AMD64),
                ("mkosi.repart/10-root.conf", ROOT),
                ("scripts/postinst.sh", "true\n"),
                ("scripts/finalize.sh", "true\n"),
                (
                    "mkosi.extra/etc/tmpfiles.d/90-nue-work.conf",
                    "d /work 0755 agent agent -\n",
                ),
                ("mkosi.extra/etc/sysctl.d/90-nue.conf", SYSCTLS),
                ("mkosi.extra/etc/security/limits.d/90-nue.conf", LIMITS),
                ("mkosi.extra/etc/systemd/system.conf.d/90-nue.conf", MANAGER),
                ("mkosi.extra/etc/systemd/user.conf.d/90-nue.conf", MANAGER),
                (
                    "mkosi.extra/etc/direnv/direnv.toml",
                    "[whitelist]\nprefix = [\"/work\"]\n",
                ),
                (
                    "mkosi.extra/etc/environment.d/90-nue.conf",
                    "DIRENV_CONFIG=/etc/direnv\n",
                ),
                (
                    "mkosi.extra/etc/profile.d/90-nue-env.sh",
                    "export DIRENV_CONFIG=/etc/direnv\n",
                ),
                (
                    "mkosi.extra/etc/systemd/system/nue-firstboot.service",
                    SERVICE,
                ),
                ("mkosi.extra/etc/systemd/system/nue-swap.service", SERVICE),
                ("mkosi.extra/etc/systemd/user/nue-spaced.service", SERVICE),
                (
                    "mkosi.extra/etc/systemd/user/nue-work-.slice.d/90.conf",
                    "[Slice]\nMemoryAccounting=yes\n",
                ),
                (
                    "mkosi.extra/etc/systemd/user/nue-space-.slice.d/90.conf",
                    "[Slice]\nMemoryMax=6G\nMemorySwapMax=1G\n",
                ),
                (
                    "mkosi.extra/etc/claude-code/managed-settings.json",
                    "{\"hook\": \"/usr/local/lib/nue/agent-shell.sh\"}\n",
                ),
                (
                    "mkosi.extra/etc/codex/managed_config.toml",
                    "BASH_ENV = \"/usr/local/lib/nue/agent-shell.sh\"\n",
                ),
                ("mkosi.extra/usr/local/bin/google-chrome", "true\n"),
                ("mkosi.extra/usr/local/bin/nue-env-load", "true\n"),
                ("mkosi.extra/usr/local/bin/nue-firstboot", "true\n"),
                ("mkosi.extra/usr/local/bin/nue-space", SPACE),
                ("mkosi.extra/usr/local/bin/nue-swap-setup", SWAP_SETUP),
                ("mkosi.extra/usr/local/bin/nue-workspace", WORKSPACE),
                ("mkosi.extra/usr/local/lib/nue/agent-shell.sh", "true\n"),
                ("mkosi.extra/usr/local/lib/nue/wait_button.py", "pass\n"),
                (
                    "mkosi.extra/usr/local/lib/nue/desktop_mcp.py",
                    "PNG = \"png:compression-level=1\"\n",
                ),
                (
                    "mkosi.extra/usr/share/nue/agent-instructions.tmpl",
                    "# Machine\n",
                ),
            ];
            Self {
                files: files
                    .into_iter()
                    .map(|(path, contents)| (path, contents.to_owned()))
                    .collect(),
            }
        }

        pub fn paths(&self) -> Vec<&'static str> {
            self.files.keys().copied().collect()
        }

        pub fn remove(&mut self, path: &str) {
            self.files.remove(path).expect("the fixture has the file");
        }

        pub fn add(&mut self, path: &'static str, contents: &str) {
            self.files.insert(path, contents.to_owned());
        }

        #[track_caller]
        pub fn replace(&mut self, path: &str, from: &str, to: &str) {
            let contents = self.files.get_mut(path).expect("the fixture has the file");
            assert!(contents.contains(from), "{path} has no {from:?}");
            *contents = contents.replace(from, to);
        }

        pub fn write(&self) -> TempDir {
            let directory = tempfile::tempdir().expect("temporary directory");
            for (path, contents) in &self.files {
                let path = directory.path().join(path);
                fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
                fs::write(&path, contents).expect("write file");
                make_executable(&path);
            }
            directory
        }
    }

    fn make_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("set mode");
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::Tree;
    use super::{Findings, Key, Settings, cross_validate};
    use crate::image::manifest::Manifest;
    use crate::image::manifest::fixtures::canonical;
    use crate::image::plan::Source;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const MAIN: &str = "mkosi.conf";
    const ROOT: &str = "mkosi.repart/10-root.conf";

    fn review(adjust: impl FnOnce(&mut Tree)) -> Findings {
        let mut tree = Tree::valid();
        adjust(&mut tree);
        cross_validate(tree.write().path(), &canonical())
    }

    #[track_caller]
    fn assert_problem(expected: &str, adjust: impl FnOnce(&mut Tree)) {
        let findings = review(adjust);
        assert!(
            findings
                .problems
                .iter()
                .any(|problem| problem.contains(expected)),
            "expected {expected:?} in {:?}",
            findings.problems
        );
    }

    #[test]
    fn a_valid_tree_has_no_findings() {
        assert_eq!(review(|_| {}), Findings::default());
    }

    #[test]
    fn the_repository_image_definition_is_valid() {
        let image = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../image");
        let source = Source::new(Some(image.join("wild-vm.toml")), Some(image.join("mkosi")));
        source.validate().expect("the image definition is valid");
    }

    #[test]
    fn every_file_is_required() {
        for path in Tree::valid().paths() {
            let findings = review(|tree| tree.remove(path));
            assert!(!findings.problems.is_empty(), "{path}");
        }
    }

    #[test]
    fn a_missing_directory_is_one_problem() {
        let findings = cross_validate(Path::new("/absent/mkosi"), &canonical());
        assert_eq!(findings.problems, ["/absent/mkosi is not a directory"]);
    }

    #[test]
    fn main_settings_must_match_the_manifest() {
        for (from, to, expected) in [
            (
                "MinimumVersion=27",
                "MinimumVersion=26",
                "MinimumVersion must be \"27\"",
            ),
            (
                "Distribution=ubuntu",
                "Distribution=debian",
                "Distribution must be",
            ),
            ("Release=resolute", "Release=noble", "Release must be"),
            (
                "Repositories=universe",
                "Repositories=main",
                "Repositories must include",
            ),
            ("Format=disk", "Format=tar", "Format must be"),
            (
                "CompressOutput=none",
                "CompressOutput=zstd",
                "CompressOutput must be",
            ),
            (
                "ManifestFormat=json",
                "ManifestFormat=changelog",
                "ManifestFormat must include",
            ),
            (
                "SplitArtifacts=yes",
                "SplitArtifacts=uki,kernel",
                "must export the initrd",
            ),
            (
                "SplitArtifacts=yes",
                "SplitArtifacts=",
                "must export the kernel",
            ),
            ("Bootable=yes", "Bootable=no", "Bootable must be enabled"),
            (
                "scripts/postinst.sh",
                "scripts/other.sh",
                "PostInstallationScripts must include",
            ),
            (
                "scripts/finalize.sh",
                "scripts/other.sh",
                "FinalizeScripts must include",
            ),
        ] {
            assert_problem(expected, |tree| tree.replace(MAIN, from, to));
        }
        let split = review(|tree| {
            tree.replace(MAIN, "SplitArtifacts=yes", "SplitArtifacts=kernel,initrd");
        });
        assert_eq!(split, Findings::default());
    }

    #[test]
    fn settings_count_only_in_their_own_section() {
        assert_problem("[Output] Format must be", |tree| {
            tree.replace(MAIN, "Format=disk\n", "");
            tree.replace(MAIN, "[Content]\n", "[Content]\nFormat=disk\n");
        });
    }

    #[test]
    fn profiles_must_match_their_architecture() {
        for (path, from, to, expected) in [
            (
                "arm64",
                "=arm64",
                "=x86-64",
                "Architecture must be \"arm64\"",
            ),
            (
                "amd64",
                "=x86-64",
                "=arm64",
                "Architecture must be \"x86-64\"",
            ),
            ("arm64", "nue-wild-arm64", "nue-wild", "Output must be"),
            (
                "amd64",
                "linux-image-generic",
                "linux-image-virtual",
                "Packages must include",
            ),
            (
                "arm64",
                "LABEL=nue-root",
                "LABEL=other",
                "KernelCommandLine must include",
            ),
        ] {
            let path = format!("mkosi.profiles/{path}/mkosi.conf");
            assert_problem(expected, |tree| tree.replace(&path, from, to));
        }
    }

    #[test]
    fn the_root_must_be_one_growable_xfs_volume() {
        for (from, to, expected) in [
            ("Type=root", "Type=home", "Type must be"),
            ("Format=xfs", "Format=ext4", "Format must be"),
            ("CopyFiles=/", "CopyFiles=/usr", "CopyFiles must include"),
            (
                "GrowFileSystem=yes",
                "GrowFileSystem=no",
                "GrowFileSystem must be enabled",
            ),
            ("Label=nue-root\n", "", "Label must name"),
        ] {
            assert_problem(expected, |tree| tree.replace(ROOT, from, to));
        }
        assert_problem("for one volume", |tree| {
            tree.add("mkosi.repart/20-home.conf", "[Partition]\nType=home\n");
        });
    }

    #[test]
    fn reflink_formatting_rejects_disabled_duplicate_and_ignored_options() {
        assert_problem("must not be formatted with reflink=0", |tree| {
            tree.replace(
                MAIN,
                "NUE_GUEST_BIN",
                "NUE_GUEST_BIN\n        \"SYSTEMD_REPART_MKFS_OPTIONS_XFS=-m reflink=0\"",
            );
        });
        assert_problem("must not repeat reflink=1", |tree| {
            tree.replace(
                MAIN,
                "NUE_GUEST_BIN",
                "NUE_GUEST_BIN\n        \"SYSTEMD_REPART_MKFS_OPTIONS_XFS=-m reflink=1\"",
            );
        });
        assert_problem("ignores MakeFilesystemOptions", |tree| {
            tree.replace(
                ROOT,
                "Format=xfs",
                "Format=xfs\nMakeFilesystemOptions=-m reflink=1",
            );
        });
    }

    #[test]
    fn guest_settings_must_match_the_manifest() {
        for (path, from, to, expected) in [
            (
                "etc/tmpfiles.d/90-nue-work.conf",
                "/work",
                "/srv",
                "must create /work",
            ),
            (
                "etc/tmpfiles.d/90-nue-work.conf",
                "agent agent",
                "root root",
                "must create /work",
            ),
            (
                "etc/sysctl.d/90-nue.conf",
                "= 524288",
                "= 8192",
                "max_user_watches must be",
            ),
            (
                "etc/sysctl.d/90-nue.conf",
                "vm.max_map_count",
                "vm.other",
                "max_map_count must be",
            ),
            (
                "etc/security/limits.d/90-nue.conf",
                "65536",
                "1024",
                "the soft nofile",
            ),
            (
                "etc/security/limits.d/90-nue.conf",
                "1048576",
                "65536",
                "the hard nofile",
            ),
            (
                "etc/systemd/system.conf.d/90-nue.conf",
                "65536:",
                "1024:",
                "system.conf.d",
            ),
            (
                "etc/systemd/user.conf.d/90-nue.conf",
                "65536:",
                "1024:",
                "user.conf.d",
            ),
            (
                "etc/direnv/direnv.toml",
                "/work",
                "/srv",
                "must include /work",
            ),
            (
                "etc/direnv/direnv.toml",
                "[whitelist]",
                "[whitelist",
                "not valid TOML",
            ),
            (
                "etc/environment.d/90-nue.conf",
                "/etc/direnv",
                "/etc",
                "environment.d must set",
            ),
            (
                "etc/profile.d/90-nue-env.sh",
                "/etc/direnv",
                "/etc",
                "profile.d must set",
            ),
            (
                "etc/systemd/system/nue-firstboot.service",
                "Before=nue-swap.service",
                "",
                "Before must include",
            ),
            (
                "etc/systemd/system/nue-swap.service",
                "ExecStart=/bin/true",
                "",
                "ExecStart is missing",
            ),
            (
                "etc/systemd/user/nue-space-.slice.d/90.conf",
                "MemoryMax=6G",
                "MemoryMax=8G",
                "MemoryMax must be 6G",
            ),
            (
                "etc/systemd/user/nue-space-.slice.d/90.conf",
                "MemorySwapMax=1G",
                "",
                "MemorySwapMax must be 1G",
            ),
            (
                "etc/claude-code/managed-settings.json",
                "{",
                "",
                "not valid JSON",
            ),
            (
                "etc/claude-code/managed-settings.json",
                "agent-shell.sh",
                "x.sh",
                "must run",
            ),
            (
                "etc/codex/managed_config.toml",
                " = ",
                " ",
                "not valid TOML",
            ),
            (
                "etc/codex/managed_config.toml",
                "agent-shell.sh",
                "x.sh",
                "must run",
            ),
            (
                "usr/local/bin/nue-swap-setup",
                "nue.swap",
                "x.swap",
                "SWAPFILE must be",
            ),
            (
                "usr/local/bin/nue-swap-setup",
                "MIN_GIB=32",
                "MIN_GIB=16",
                "MIN_GIB must be",
            ),
            (
                "usr/local/bin/nue-swap-setup",
                "DIVISOR=8",
                "DIVISOR=4",
                "DISK_DIVISOR must be",
            ),
            (
                "usr/local/bin/nue-workspace",
                "\"/work\"",
                "\"/srv\"",
                "WORK_ROOT must be",
            ),
            (
                "usr/local/bin/nue-workspace",
                "20000",
                "30000",
                "PORT_RANGE_START must be",
            ),
            (
                "usr/local/bin/nue-workspace",
                "SIZE = 100",
                "SIZE = 10",
                "PORT_RANGE_SIZE must be",
            ),
            (
                "usr/local/bin/nue-space",
                "= 1800",
                "= 60",
                "KEEP_SECONDS must be",
            ),
            (
                "usr/local/bin/nue-space",
                "KEEP_MAX = 3",
                "",
                "KEEP_MAX must be",
            ),
            (
                "usr/local/bin/nue-space",
                "Size=0",
                "Size=1",
                "-AcceptSetDesktopSize=0",
            ),
            (
                "usr/local/lib/nue/desktop_mcp.py",
                "level=1",
                "level=7",
                "png:compression-level=1",
            ),
        ] {
            let path = format!("mkosi.extra/{path}");
            assert_problem(expected, |tree| tree.replace(&path, from, to));
        }
    }

    #[test]
    fn a_changed_manifest_no_longer_matches_the_tree() {
        let directory = Tree::valid().write();
        let mut manifest: Manifest = canonical();
        manifest.image.name = "other".to_owned();
        manifest.sysctls.panic = 30;
        manifest.limits.nofile_soft = 131_072;
        manifest.workspace.port_range_start = 21_000;
        let problems = cross_validate(directory.path(), &manifest).problems;
        assert_eq!(problems.len(), 7, "{problems:?}");
    }

    #[test]
    fn scripts_must_be_executable_and_not_empty() {
        for relative in ["scripts/postinst.sh", "mkosi.extra/usr/local/bin/nue-space"] {
            let directory = Tree::valid().write();
            let path = directory.path().join(relative);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set mode");
            let problems = cross_validate(directory.path(), &canonical()).problems;
            assert_eq!(problems, [format!("{relative} is not executable")]);
        }
        assert_problem("scripts/finalize.sh is missing or empty", |tree| {
            tree.add("scripts/finalize.sh", "");
        });
    }

    #[test]
    fn settings_follow_mkosi_list_and_continuation_rules() {
        let settings = Settings::parse(
            "# note\n[A]\nList=one,two\nList=\nList=\n  three four\n  five\n; note\nOne=1\nOne=2\n[B]\nOne=3\n",
        );
        let key = |section, name| Key { section, name };
        assert_eq!(settings.items(&key("A", "List")), ["three", "four", "five"]);
        assert_eq!(settings.scalar(&key("A", "One")), Some("2"));
        assert_eq!(settings.scalar(&key("B", "One")), Some("3"));
        assert_eq!(settings.scalar(&key("B", "List")), None);
    }
}
