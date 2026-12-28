use crate::files::sha256_hex;
use crate::host::config::HostConfig;
use crate::host::fixtures::{DARWIN, LINUX, parsed};
use crate::host::http::{Connection, Stream};
use crate::host::state::ensure_private_directory;
use crate::image::kernel::fixtures::{FLAGS_4K, raw_image};
use serde_json::{Value as Json, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const FAKE_VMM: &str = "NUE_FAKE_VMM";
const FAKE_VMM_TEST: &str = "hypervisor::testing::fake_vmm";
const DISK_BYTES: usize = 1 << 20;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Sandbox {
    root: TempDir,
    pub config: HostConfig,
}

impl Sandbox {
    pub fn linux() -> Self {
        Self::from_text(LINUX)
    }

    pub fn darwin() -> Self {
        Self::from_text(DARWIN)
    }

    pub fn from_text(text: &str) -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let base = root.path().to_str().expect("UTF-8 path");
        let text = text
            .replace("/var/lib/nue", &format!("{base}/state"))
            .replace("/srv/nue", base)
            .replace("/Users/Shared/nue", base)
            .replace("binary = \"cloud-hypervisor\"", &binary(base))
            .replace("binary = \"nue-vz\"", &binary(base));
        let sandbox = Self {
            config: parsed(&text),
            root,
        };
        let kernel = raw_image(FLAGS_4K, 4096);
        let initrd = b"initrd";
        let metadata = json!({
            "schema_version": 1,
            "architecture": "arm64",
            "kernel": {"version": "7.0.0-56.56"},
            "artifacts": {
                "disk": {"file": "nue-wild-arm64.raw"},
                "boot_kernel": {"sha256": sha256_hex(&kernel)},
                "initrd": {"sha256": sha256_hex(initrd)},
            },
        });
        fs::create_dir(sandbox.path("images")).expect("image directory");
        for (name, contents) in [
            ("wild.raw", vec![0; DISK_BYTES]),
            ("images/nue-wild-arm64.Image", kernel),
            ("images/nue-wild-arm64.initrd.img", initrd.to_vec()),
            (
                "images/nue-wild-arm64.meta.json",
                metadata.to_string().into_bytes(),
            ),
        ] {
            fs::write(sandbox.path(name), contents).expect("image file");
        }
        sandbox.install_fake_vmm();
        sandbox
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    pub fn create_state(&self) {
        ensure_private_directory(&self.path("state")).expect("state directory");
    }

    pub fn metadata(&self) -> Json {
        let bytes = fs::read(self.path("images/nue-wild-arm64.meta.json")).expect("metadata");
        serde_json::from_slice(&bytes).expect("JSON metadata")
    }

    pub fn behave(&self, behaviors: &str) {
        fs::write(self.path("behaviors"), behaviors).expect("behaviors");
    }

    pub fn requests(&self) -> Vec<String> {
        fs::read_to_string(self.path("requests"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn commands(&self) -> Vec<String> {
        const OBSERVATIONS: [&str; 4] = [
            "GET /api/v1/vmm.ping",
            "GET /api/v1/vm.info",
            "status",
            "health",
        ];
        self.requests()
            .into_iter()
            .filter(|request| !OBSERVATIONS.contains(&request.as_str()))
            .collect()
    }

    pub fn arguments(&self) -> Vec<String> {
        fs::read_to_string(self.path("arguments"))
            .expect("arguments")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn install_fake_vmm(&self) {
        let root = self.root.path().display();
        let tests = env::current_exe().expect("test binary");
        write_program(
            &self.path("vmm"),
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$@\" >'{root}/arguments'\n\
                 {FAKE_VMM}='{root}' exec '{}' --exact {FAKE_VMM_TEST} --nocapture\n",
                tests.display()
            ),
        );
    }
}

fn binary(base: &str) -> String {
    format!("binary = \"{base}/vmm\"")
}

pub fn write_program(path: &Path, contents: &str) {
    let mut shell = Command::new("/bin/sh")
        .args(["-c", r#"cat >"$1" && chmod +x "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("shell starts");
    let mut input = shell.stdin.take().expect("piped input");
    input.write_all(contents.as_bytes()).expect("write program");
    drop(input);
    assert!(shell.wait().expect("shell ends").success());
}

struct FakeVmm {
    root: PathBuf,
    behaviors: Vec<String>,
    state: &'static str,
    pid: u32,
}

#[test]
fn fake_vmm() {
    let Some(root) = env::var_os(FAKE_VMM).map(PathBuf::from) else {
        return;
    };
    let read = |name: &str| fs::read_to_string(root.join(name)).unwrap_or_default();
    let behaviors: Vec<String> = read("behaviors")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let has = |behavior: &str| behaviors.iter().any(|known| known == behavior);
    if has("fails-to-start") {
        eprintln!("cannot open the disk: Resource busy");
        process::exit(3);
    }
    if has("ignores-sigterm") {
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }
    let arguments = read("arguments");
    let words: Vec<&str> = arguments.lines().collect();
    let speaks_json_lines = words.contains(&"--control-socket");
    let after = |option: &str| {
        let position = words.iter().position(|word| *word == option);
        words[position.expect(option) + 1]
    };
    let socket = if speaks_json_lines {
        after("--control-socket")
    } else {
        after("--api-socket").strip_prefix("path=").expect("path=")
    };
    let pid = if has("claims-another-pid") {
        1
    } else {
        process::id()
    };
    let state = if has("never-runs") {
        "starting"
    } else {
        "running"
    };
    let listener = UnixListener::bind(socket).expect("fake VMM binds");
    let mut vmm = FakeVmm {
        behaviors: behaviors.clone(),
        root,
        state,
        pid,
    };
    for stream in listener.incoming() {
        let stream = Stream::Unix(stream.expect("accepted"));
        let mut connection =
            Connection::accepted(stream, CONNECTION_TIMEOUT).expect("blocking stream");
        if speaks_json_lines {
            vmm.serve_line(&mut connection);
        } else {
            vmm.serve_http(&mut connection);
        }
    }
}

impl FakeVmm {
    fn has(&self, behavior: &str) -> bool {
        self.behaviors.iter().any(|known| known == behavior)
    }

    fn log(&self, request: &str) {
        let mut log = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.root.join("requests"))
            .expect("request log");
        writeln!(log, "{request}").expect("logged request");
    }

    fn act(&mut self, command: &str) -> bool {
        match (command, self.state) {
            ("pause", "running") => self.state = "paused",
            ("resume", "paused") => self.state = "running",
            ("power-button", "running") => return !self.has("ignores-power-button"),
            ("power-off", _) => return !self.has("ignores-power-off"),
            _ => {}
        }
        false
    }

    fn serve_line(&mut self, connection: &mut Connection) {
        let Ok(line) = connection.receive_line() else {
            return;
        };
        let request: Json = serde_json::from_slice(&line).expect("JSON request");
        let command = request["command"].as_str().expect("command");
        self.log(command);
        let ends = self.act(match command {
            "stop" => "power-off",
            command => command,
        });
        let ok = command != "health" || matches!(self.state, "running" | "paused");
        let id = request["id"].as_u64().expect("id");
        let reply = json!({
            "id": if self.has("confuses-ids") { id + 1 } else { id },
            "ok": ok,
            "state": self.state,
            "pid": self.pid,
            "guest_kind": "linux",
            "memory_mib": 1024,
            "vcpus": 2,
            "error": if ok { Json::Null } else { json!("virtual machine is starting") },
        });
        connection
            .send(format!("{reply}\n").as_bytes())
            .expect("reply");
        if ends {
            process::exit(0);
        }
    }

    fn serve_http(&mut self, connection: &mut Connection) {
        let Ok(request) = connection.receive_request() else {
            return;
        };
        self.log(&format!("{} {}", request.method, request.target));
        let body = match (request.method.as_str(), request.target.as_str()) {
            ("GET", "/api/v1/vmm.ping") => Some(json!({
                "build_version": "v55.0.0",
                "version": "55.0.0",
                "pid": self.pid,
                "features": ["kvm"],
            })),
            ("GET", "/api/v1/vm.info") => Some(json!({
                "config": {"cpus": {"boot_vcpus": 2}},
                "state": match self.state {
                    "starting" => "Created",
                    "running" => "Running",
                    "paused" => "Paused",
                    _ => "Shutdown",
                },
                "memory_actual_size": 1_073_741_824_u64,
            })),
            ("PUT", _) => None,
            unexpected => panic!("unexpected request {unexpected:?}"),
        };
        let ends = match request.target.as_str() {
            "/api/v1/vm.pause" => self.act("pause"),
            "/api/v1/vm.resume" => self.act("resume"),
            "/api/v1/vm.power-button" => self.act("power-button"),
            "/api/v1/vm.shutdown" => {
                if !self.has("ignores-power-off") {
                    self.state = "stopping";
                }
                false
            }
            "/api/v1/vmm.shutdown" => self.act("power-off"),
            _ => false,
        };
        let head = "Server: Cloud Hypervisor API\r\nConnection: keep-alive\r\n";
        let reply = match body {
            None => format!("HTTP/1.1 204 \r\n{head}\r\n"),
            Some(body) => {
                let body = body.to_string();
                format!(
                    "HTTP/1.1 200 \r\n{head}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            }
        };
        connection.send(reply.as_bytes()).expect("reply");
        if ends {
            process::exit(0);
        }
    }
}
