use super::backend::{
    Account, CloneEvidence, DoctorBackend, Ending, Endpoint, Entry, EntryKind, Execution,
    FileLimit, Invocation, Scratch, Session,
};
use super::{Options, Status, checks::CHECKS, evaluate};
use crate::image::version::MinimumKernel;
use serde_json::{Value as Json, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

pub const MOCK_TIME: i64 = 1_798_426_800;
pub const CLAUDE_SETTINGS: &str = r#"{"mcpServers": {"desktop": {"type": "stdio", "command": "/usr/bin/python3", "args": ["/usr/local/lib/nue/desktop_mcp.py"]}}}"#;
pub const CODEX_SETTINGS: &str = r#"[mcp_servers.desktop]
command = "/usr/bin/python3"
args = ["/usr/local/lib/nue/desktop_mcp.py"]
default_tools_approval_mode = "approve"
"#;

const TOKEN: &str = "token";
const AGENT_UID: u32 = 1000;
const ROOT_MOUNT: u64 = 29;
const LIVE_SPACE: u64 = 1;
const PRIVATE_SPACE: u64 = 7;
const DEVTOOLS_SESSION: &str = "page-1";
const XEV_OUTPUT: &str = "\
ButtonPress event, serial 33, synthetic NO, window 0x200001,
KeyPress event, serial 33, synthetic NO, window 0x200001,
    state 0x0, keycode 57 (keysym 0x6e, n), same_screen YES,
    state 0x0, keycode 30 (keysym 0x75, u), same_screen YES,
    state 0x0, keycode 26 (keysym 0x65, e), same_screen YES,
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFault {
    DoesNotStart,
    Crashes,
    RejectsCalls,
    NoAnimationFrames,
    NoTrustedClick,
    DoesNotExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpFault {
    DoesNotStart,
    RejectsInitialize,
    NoToolCapability,
    RejectsToolList,
    LacksScreenshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpacesFault {
    Unreachable,
    MalformedList,
    CannotCreate,
    NeverReleases,
}

pub struct MockBackend {
    pub linux: bool,
    pub page_size: u64,
    pub volume_bytes: u64,
    pub open_files: FileLimit,
    pub variables: BTreeMap<&'static str, String>,
    pub clone_evidence: Option<CloneEvidence>,
    pub mcp_fault: Option<McpFault>,
    pub spaces_fault: Option<SpacesFault>,
    rejected_clone_root: Option<PathBuf>,
    browser_faults: BTreeMap<PathBuf, BrowserFault>,
    entries: BTreeMap<PathBuf, Entry>,
    contents: BTreeMap<PathBuf, String>,
    mounts: BTreeMap<PathBuf, u64>,
    commands: BTreeMap<String, Execution>,
    spaces: Rc<RefCell<BTreeSet<u64>>>,
}

pub fn exited(code: i32, stdout: &str) -> Execution {
    Execution {
        ending: Ending::Exited(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

pub fn options() -> Options {
    Options {
        promote: false,
        skip_network: false,
        minimum_kernel: MinimumKernel::floor(),
        work_dir: "/work".into(),
    }
}

#[track_caller]
pub fn assert_check(id: &str, status: Status, detail: &str, adjust: impl FnOnce(&mut MockBackend)) {
    assert_check_with(id, status, detail, adjust, |_| {});
}

#[track_caller]
pub fn assert_check_with(
    id: &str,
    status: Status,
    detail: &str,
    adjust: impl FnOnce(&mut MockBackend),
    adjust_options: impl FnOnce(&mut Options),
) {
    let mut backend = MockBackend::healthy();
    adjust(&mut backend);
    let mut options = options();
    adjust_options(&mut options);
    let check = CHECKS
        .iter()
        .find(|check| check.id == id)
        .expect("the check exists");
    let probe = super::Probe {
        backend: &backend,
        options: &options,
    };
    let finding = evaluate(&probe, check);
    assert_eq!(finding.status, status, "{}", finding.detail);
    assert!(finding.detail.contains(detail), "{}", finding.detail);
}

fn png() -> Vec<u8> {
    let mut image = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    image.extend_from_slice(&1440_u32.to_be_bytes());
    image.extend_from_slice(&900_u32.to_be_bytes());
    image
}

impl MockBackend {
    pub fn healthy() -> Self {
        let mut backend = Self {
            linux: true,
            page_size: 4096,
            volume_bytes: 1000 << 30,
            open_files: FileLimit {
                soft: 65_536,
                hard: 1_048_576,
            },
            variables: BTreeMap::from([("DIRENV_CONFIG", "/etc/direnv".to_owned())]),
            clone_evidence: Some(CloneEvidence {
                clone_matches_source: true,
                clone_accepts_writes: true,
                source_survives_writes: true,
            }),
            mcp_fault: None,
            spaces_fault: None,
            rejected_clone_root: None,
            browser_faults: BTreeMap::new(),
            entries: BTreeMap::new(),
            contents: BTreeMap::new(),
            mounts: BTreeMap::new(),
            commands: BTreeMap::new(),
            spaces: Rc::new(RefCell::new(BTreeSet::from([LIVE_SPACE]))),
        };
        backend.add_healthy_files();
        backend.add_healthy_programs();
        backend.add_healthy_commands();
        backend
    }

    fn add_healthy_files(&mut self) {
        for (path, contents) in [
            (
                "/proc/version_signature",
                "Ubuntu 7.0.0-56.56-generic 7.0.0\n",
            ),
            ("/proc/sys/kernel/osrelease", "7.0.0-56-generic\n"),
            (
                "/proc/self/mountinfo",
                "29 1 259:2 / / rw,noatime shared:1 - xfs /dev/vda1 rw\n30 29 0:5 / /proc rw - proc proc rw\n",
            ),
            (
                "/proc/swaps",
                "Filename Type Size Used Priority\n/var/swap/nue.swap file 33554428 0 -2\n",
            ),
            ("/proc/meminfo", "MemTotal:       16384000 kB\n"),
            (
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                "0\n",
            ),
            (
                "/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined",
                "0\n",
            ),
            ("/proc/sys/fs/inotify/max_user_watches", "524288\n"),
            ("/proc/sys/vm/max_map_count", "1048576\n"),
            ("/nix/store/probe", "token\n"),
            (
                "/etc/direnv/direnv.toml",
                "[whitelist]\nprefix = [\"/work\"]\n",
            ),
            ("/home/agent/.claude.json", CLAUDE_SETTINGS),
            ("/home/agent/.codex/config.toml", CODEX_SETTINGS),
            ("/var/lib/systemd/linger/agent", ""),
        ] {
            self.file(path, contents);
        }
        for path in [
            "/work",
            "/bin",
            "/usr",
            "/nix/store",
            "/var/lib/docker",
            "/home/agent/.cache",
            "/tmp/nue-spaces",
        ] {
            self.directory(path);
        }
        self.entry_at(
            "/tmp/nue-spaces/ctl.sock",
            Entry {
                kind: EntryKind::Socket,
                owner: AGENT_UID,
                executable: false,
            },
        );
    }

    fn add_healthy_programs(&mut self) {
        for name in [
            "google-chrome-stable",
            "xdotool",
            "import",
            "xwininfo",
            "xmodmap",
            "Xvnc",
            "openbox",
        ] {
            self.program(name);
        }
        for path in [
            "/home/agent/.cache/ms-playwright/chromium-1200/chrome-linux64/chrome",
            "/home/agent/.cache/ms-playwright/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell",
        ] {
            self.executable(path);
        }
    }

    fn add_healthy_commands(&mut self) {
        for (command, stdout) in [
            (
                "curl",
                "HTTP/2 200\r\ndate: Mon, 28 Dec 2026 03:00:00 GMT\r\n\r\n\nNUE_TIMING 0.1 0.3\n",
            ),
            ("timedatectl", "yes\n"),
            ("git", ""),
            ("sudo -n true", ""),
            ("unshare -Ur true", ""),
            ("docker info", "28.1.0\n"),
            (
                "docker info --format {{.DockerRootDir}}",
                "/var/lib/docker\n",
            ),
            ("docker import", "sha256:0\n"),
            ("docker run", "token\n"),
            ("docker rm", ""),
            ("docker image rm", "Untagged\n"),
            ("nix --version", "nix (Nix) 2.32.0\n"),
            (
                "nix --extra-experimental-features nix-command flakes build",
                "/nix/store/probe\n",
            ),
            (
                "nix --extra-experimental-features nix-command store delete",
                "",
            ),
            ("xdpyinfo", "name of display\n"),
            ("/bin/sh", XEV_OUTPUT),
            ("direnv version", "2.36.0\n"),
            ("direnv export json", "{\"NUE_DOCTOR_PROBE\":\"token\"}\n"),
            ("systemctl --user is-system-running", "running\n"),
            (
                "ps",
                "  1 0 9-00:00:00 systemd         /sbin/init\n700 1 9-00:00:00 bash            bash\n",
            ),
            ("claude --version", "2.1.0 (Claude Code)\n"),
            ("codex --version", "codex-cli 0.90.0\n"),
            ("agy --version", "1.4.0\n"),
            ("agy acp --help", "Usage: agy acp\n"),
        ] {
            self.command(command, exited(0, stdout));
        }
        self.command(
            "import",
            Execution {
                stdout: png(),
                ..exited(0, "")
            },
        );
    }

    pub fn file(&mut self, path: &str, contents: &str) {
        self.contents.insert(path.into(), contents.to_owned());
        self.add_entry(path, EntryKind::File, false);
    }

    pub fn directory(&mut self, path: &str) {
        self.add_entry(path, EntryKind::Directory, false);
    }

    pub fn executable(&mut self, path: &str) {
        self.add_entry(path, EntryKind::File, true);
    }

    pub fn program(&mut self, name: &str) {
        self.executable(&format!("/usr/bin/{name}"));
    }

    pub fn entry_at(&mut self, path: &str, entry: Entry) {
        self.entries.insert(path.into(), entry);
    }

    fn add_entry(&mut self, path: &str, kind: EntryKind, executable: bool) {
        self.entry_at(
            path,
            Entry {
                kind,
                owner: AGENT_UID,
                executable,
            },
        );
    }

    pub fn remove(&mut self, path: &str) {
        self.entries.remove(Path::new(path));
        self.contents.remove(Path::new(path));
    }

    pub fn mount(&mut self, path: &str, id: u64) {
        self.mounts.insert(path.into(), id);
    }

    pub fn command(&mut self, prefix: &str, execution: Execution) {
        self.commands.insert(prefix.to_owned(), execution);
    }

    pub fn fail_command(&mut self, prefix: &str) {
        self.command(prefix, exited(1, ""));
    }

    pub fn missing_command(&mut self, prefix: &str) {
        self.commands
            .retain(|command, _| !command.starts_with(prefix));
    }

    pub fn break_browser(&mut self, program: &str, fault: BrowserFault) {
        self.browser_faults.insert(program.into(), fault);
    }

    pub fn reject_clones_into(&mut self, root: &str) {
        self.rejected_clone_root = Some(root.into());
    }

    pub fn add_orphan(&mut self, name: &str, arguments: &str) {
        let listing = format!(
            "  1 0 9-00:00:00 systemd         /sbin/init\n900 1 2-00:00:01 {name:<15} {arguments}\n"
        );
        self.command("ps", exited(0, &listing));
    }
}

impl DoctorBackend for MockBackend {
    fn is_linux(&self) -> bool {
        self.linux
    }

    fn platform(&self) -> String {
        "mock-arm64".to_owned()
    }

    fn nix_system(&self) -> String {
        "aarch64-linux".to_owned()
    }

    fn account(&self) -> Result<Account, String> {
        Ok(Account {
            uid: AGENT_UID,
            name: "agent".to_owned(),
            home: "/home/agent".into(),
        })
    }

    fn variable(&self, name: &str) -> Option<String> {
        self.variables.get(name).cloned()
    }

    fn read(&self, path: &Path) -> io::Result<String> {
        self.contents
            .get(path)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn write(&self, _path: &Path, _contents: &[u8]) -> io::Result<()> {
        Ok(())
    }

    fn create_directories(&self, _path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn entry(&self, path: &Path) -> io::Result<Option<Entry>> {
        Ok(self.entries.get(path).copied())
    }

    fn list(&self, path: &Path) -> io::Result<Vec<String>> {
        let names: BTreeSet<String> = self
            .entries
            .keys()
            .filter_map(|entry| entry.strip_prefix(path).ok()?.iter().next())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        if names.is_empty() {
            Err(io::ErrorKind::NotFound.into())
        } else {
            Ok(names.into_iter().collect())
        }
    }

    fn resolve(&self, path: &Path) -> io::Result<PathBuf> {
        Ok(path.to_owned())
    }

    fn find_program(&self, name: &str) -> Option<PathBuf> {
        let path = Path::new("/usr/bin").join(name);
        self.entries.contains_key(&path).then_some(path)
    }

    fn mount_id(&self, path: &Path) -> io::Result<u64> {
        Ok(self.mounts.get(path).copied().unwrap_or(ROOT_MOUNT))
    }

    fn volume_bytes(&self, _path: &Path) -> io::Result<u64> {
        Ok(self.volume_bytes)
    }

    fn page_size(&self) -> io::Result<u64> {
        Ok(self.page_size)
    }

    fn open_file_limit(&self) -> io::Result<FileLimit> {
        Ok(self.open_files)
    }

    fn unix_seconds(&self) -> f64 {
        MOCK_TIME as f64
    }

    fn pause(&self, _duration: Duration) {}

    fn token(&self) -> String {
        TOKEN.to_owned()
    }

    fn scratch(&self, parent: Option<&Path>) -> io::Result<Scratch> {
        let parent = parent.unwrap_or(Path::new("/tmp"));
        Ok(Scratch::unowned(parent.join("scratch")))
    }

    fn clone_and_mutate(&self, _source: &Path, clone: &Path) -> io::Result<CloneEvidence> {
        let rejected = self
            .rejected_clone_root
            .as_ref()
            .is_some_and(|root| clone.starts_with(root));
        self.clone_evidence
            .filter(|_| !rejected)
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    fn run(&self, invocation: &Invocation) -> Execution {
        let command_line = invocation.command_line();
        self.commands
            .iter()
            .filter(|(prefix, _)| command_line.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map_or_else(
                || Execution {
                    ending: Ending::NotStarted("No such file or directory".to_owned()),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                },
                |(_, execution)| execution.clone(),
            )
    }

    fn connect(&self, endpoint: &Endpoint) -> Result<Box<dyn Session>, String> {
        let refused = || "cannot start the process: No such file".to_owned();
        match endpoint {
            Endpoint::DevToolsPipe(invocation) => {
                let fault = self
                    .browser_faults
                    .get(Path::new(&invocation.program))
                    .copied();
                if fault == Some(BrowserFault::DoesNotStart) {
                    return Err(refused());
                }
                Ok(Box::new(MockBrowser {
                    fault,
                    replies: VecDeque::new(),
                }))
            }
            Endpoint::StandardStreams(_) => {
                if self.mcp_fault == Some(McpFault::DoesNotStart) {
                    return Err(refused());
                }
                Ok(Box::new(MockMcpServer {
                    fault: self.mcp_fault,
                    initialized: false,
                    replies: VecDeque::new(),
                }))
            }
            Endpoint::Socket(path) => {
                if self.spaces_fault == Some(SpacesFault::Unreachable) {
                    return Err(format!("no answer at {}", path.display()));
                }
                Ok(Box::new(MockSpaces {
                    fault: self.spaces_fault,
                    live: Rc::clone(&self.spaces),
                    own: None,
                    replies: VecDeque::new(),
                }))
            }
        }
    }
}

fn next_reply(replies: &mut VecDeque<Json>) -> Result<Json, String> {
    replies
        .pop_front()
        .ok_or_else(|| "the connection closed".to_owned())
}

struct MockBrowser {
    fault: Option<BrowserFault>,
    replies: VecDeque<Json>,
}

impl Session for MockBrowser {
    fn send(&mut self, message: &Json) -> Result<(), String> {
        let method = message["method"].as_str().expect("method");
        let on_page = method.starts_with("Runtime.") || method.starts_with("Input.");
        assert_eq!(message["sessionId"] == json!(DEVTOOLS_SESSION), on_page);
        let result = match method {
            _ if self.fault == Some(BrowserFault::Crashes) => return Ok(()),
            _ if self.fault == Some(BrowserFault::RejectsCalls) => {
                let error = json!({"code": -32000, "message": "not allowed"});
                self.replies
                    .push_back(json!({"id": message["id"], "error": error}));
                return Ok(());
            }
            "Target.createTarget" => json!({"targetId": "target-1"}),
            "Target.attachToTarget" => json!({"sessionId": DEVTOOLS_SESSION}),
            "Runtime.evaluate" if message["params"]["expression"] == json!("document.title") => {
                let clicked = self.fault != Some(BrowserFault::NoTrustedClick);
                let title = if clicked { "clicked" } else { "" };
                json!({"result": {"value": title}})
            }
            "Runtime.evaluate" => {
                let drawn = self.fault != Some(BrowserFault::NoAnimationFrames);
                json!({"result": {"value": drawn}})
            }
            "Input.dispatchMouseEvent" | "Browser.close" => json!({}),
            other => panic!("unexpected DevTools method {other}"),
        };
        self.replies
            .push_back(json!({"method": "Target.targetCreated", "params": {}}));
        self.replies
            .push_back(json!({"id": message["id"], "result": result}));
        Ok(())
    }

    fn receive(&mut self, _timeout: Duration) -> Result<Json, String> {
        next_reply(&mut self.replies)
    }

    fn finish(self: Box<Self>, _patience: Duration) -> Result<(), String> {
        if self.fault == Some(BrowserFault::DoesNotExit) {
            Err("still running after 5s".to_owned())
        } else {
            Ok(())
        }
    }
}

struct MockMcpServer {
    fault: Option<McpFault>,
    initialized: bool,
    replies: VecDeque<Json>,
}

impl Session for MockMcpServer {
    fn send(&mut self, message: &Json) -> Result<(), String> {
        let id = &message["id"];
        let refusal = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601}});
        let reply = match message["method"].as_str().expect("method") {
            "notifications/initialized" => {
                assert!(id.is_null(), "a notification has no ID");
                self.initialized = true;
                return Ok(());
            }
            "initialize" if self.fault == Some(McpFault::RejectsInitialize) => refusal,
            "initialize" => {
                let capabilities = if self.fault == Some(McpFault::NoToolCapability) {
                    json!({})
                } else {
                    json!({"tools": {}})
                };
                json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": message["params"]["protocolVersion"],
                    "capabilities": capabilities,
                }})
            }
            "tools/list" if self.fault == Some(McpFault::RejectsToolList) => refusal,
            "tools/list" => {
                assert!(self.initialized, "tools/list must follow the handshake");
                let tools: Vec<Json> = [
                    "screenshot",
                    "click",
                    "drag",
                    "type_text",
                    "key",
                    "windows",
                    "screen_info",
                ]
                .into_iter()
                .filter(|name| {
                    *name != "screenshot" || self.fault != Some(McpFault::LacksScreenshot)
                })
                .map(|name| json!({"name": name}))
                .collect();
                json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}})
            }
            other => panic!("unexpected MCP method {other}"),
        };
        self.replies.push_back(reply);
        Ok(())
    }

    fn receive(&mut self, _timeout: Duration) -> Result<Json, String> {
        next_reply(&mut self.replies)
    }

    fn finish(self: Box<Self>, _patience: Duration) -> Result<(), String> {
        Ok(())
    }
}

struct MockSpaces {
    fault: Option<SpacesFault>,
    live: Rc<RefCell<BTreeSet<u64>>>,
    own: Option<u64>,
    replies: VecDeque<Json>,
}

impl Session for MockSpaces {
    fn send(&mut self, message: &Json) -> Result<(), String> {
        let reply = match message["op"].as_str().expect("operation") {
            "list" if self.fault == Some(SpacesFault::MalformedList) => json!({"spaces": [1]}),
            "list" => {
                let labels: serde_json::Map<String, Json> = self
                    .live
                    .borrow()
                    .iter()
                    .map(|number| (number.to_string(), json!("agent")))
                    .collect();
                json!({"spaces": labels})
            }
            "create" if self.fault == Some(SpacesFault::CannotCreate) => {
                json!({"error": "all screens are in use"})
            }
            "create" => {
                self.live.borrow_mut().insert(PRIVATE_SPACE);
                self.own = Some(PRIVATE_SPACE);
                json!({"n": PRIVATE_SPACE, "display": format!(":{}", 100 + PRIVATE_SPACE), "port": 5917})
            }
            other => panic!("unexpected operation {other}"),
        };
        self.replies.push_back(reply);
        Ok(())
    }

    fn receive(&mut self, _timeout: Duration) -> Result<Json, String> {
        next_reply(&mut self.replies)
    }

    fn finish(self: Box<Self>, _patience: Duration) -> Result<(), String> {
        Ok(())
    }
}

impl Drop for MockSpaces {
    fn drop(&mut self) {
        if let Some(number) = self.own
            && self.fault != Some(SpacesFault::NeverReleases)
        {
            self.live.borrow_mut().remove(&number);
        }
    }
}
