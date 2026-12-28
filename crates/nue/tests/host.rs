mod support;

use serde_json::{Value as Json, json};
use std::env;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::{
    PATIENCE, assert_exit, command, document, finish, repository_file, run, text, write_program,
};
use tempfile::TempDir;

const FAKE_VZ: &str = "NUE_TEST_FAKE_VZ";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

const ENGINE: &str = r#"#!/bin/sh
echo "engine $1 $NUE_INFERENCE_PROFILE" >>"$ROOT/calls"
case "$1" in
  start | resume) echo "$NUE_INFERENCE_PROFILE" >"$ROOT/engine-profile" ;;
  stop) grep -qsx "$NUE_INFERENCE_PROFILE" "$ROOT/engine-profile" && rm "$ROOT/engine-profile" ;;
esac
status=$?
[ -f "$ROOT/crash" ] && rm "$ROOT/crash" && kill -KILL "$PPID"
exit "$status"
"#;
const ENGINE_PROBE: &str = r#"#!/bin/sh
echo "$1 ${NUE_INFERENCE_PROFILE-unset}" >>"$ROOT/probes"
if ! grep -qs "^${NUE_INFERENCE_PROFILE-.*}$" "$ROOT/engine-profile"; then
  [ "$1" = memory ] && echo '{"resident_bytes": 0}' || echo '{"state": "stopped"}'
elif [ "$1" = memory ]; then
  echo '{"resident_bytes": 4096}'
elif [ -f "$ROOT/nameless" ]; then
  echo '{"state": "running"}'
else
  printf '{"state": "running", "profile": "%s"}' "$(cat "$ROOT/engine-profile")"
fi
"#;
const TURNS: &str = r#"#!/bin/sh
turns=0
[ -f "$ROOT/turns" ] && turns="$(cat "$ROOT/turns")"
printf '{"active_turns": %s, "observed_at_unix_ms": %s999}' "$turns" "$(date +%s)"
"#;
const FENCE: &str = r#"#!/bin/sh
echo "fence $1" >>"$ROOT/calls"
printf '{"generation": %s}' "$NUE_ADMISSION_GENERATION"
"#;

struct Host {
    root: TempDir,
}

struct Daemon {
    child: Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.nue(&["vm", "stop"], &["--force"]);
    }
}

impl Host {
    fn new() -> Self {
        let host = Self {
            root: tempfile::tempdir().expect("temporary directory"),
        };
        fs::create_dir(host.path("images")).expect("image directory");
        fs::write(host.path("wild.raw"), vec![0; 1 << 20]).expect("disk");
        fs::write(host.path("images/nue-wild-arm64.Image"), kernel()).expect("kernel");
        fs::write(host.path("images/nue-wild-arm64.initrd.img"), b"initrd").expect("initrd");
        for (name, script) in [
            ("engine", ENGINE),
            ("engine-probe", ENGINE_PROBE),
            ("turns-probe", TURNS),
            ("fence", FENCE),
        ] {
            write_program(&host.path(name), script);
        }
        let tests = env::current_exe().expect("test binary");
        let root = host.root.path().display();
        write_program(
            &host.path("nue-vz"),
            &format!(
                "#!/bin/sh\n{FAKE_VZ}=\"$5\" exec '{}' --exact fake_nue_vz --nocapture\n",
                tests.display()
            ),
        );

        let verbs = ["start", "park", "resume", "stop"].map(|verb| {
            (
                format!("\"/usr/local/libexec/nue-inference\", \"{verb}\""),
                format!("\"{root}/engine\", \"{verb}\""),
            )
        });
        let probes = ["health", "memory"].map(|verb| {
            (
                format!("\"/usr/local/libexec/nue-inference\", \"{verb}\""),
                format!("\"{root}/engine-probe\", \"{verb}\""),
            )
        });
        let edits = [
            ("binary = \"nue-vz\"", format!("binary = \"{root}/nue-vz\"")),
            (
                "mode = \"vz-nat\"\nmac_address = \"52:54:00:00:00:02\"\ndhcp_provider = \"vmnet\"\n",
                "mode = \"none\"\n".to_owned(),
            ),
            (
                "image_metadata_path = \"/Users/Shared/nue/images/nue-wild-arm64.meta.json\"\n",
                String::new(),
            ),
            (
                "/usr/local/libexec/nue-turns",
                format!("{root}/turns-probe"),
            ),
            ("/usr/local/libexec/nue-admission", format!("{root}/fence")),
            (
                "drain_poll_interval_ms = 500",
                "drain_poll_interval_ms = 20".to_owned(),
            ),
            (
                "drain_timeout_secs = 1800",
                "drain_timeout_secs = 20".to_owned(),
            ),
            ("/Users/Shared/nue", root.to_string()),
        ];
        let mut config = shipped("host-darwin.toml");
        for (from, to) in edits
            .map(|(from, to)| (from.to_owned(), to))
            .into_iter()
            .chain(verbs)
            .chain(probes)
        {
            assert!(config.contains(&from), "{from}");
            config = config.replace(&from, &to);
        }
        host.configure(&config);
        host
    }

    fn serve_guest(&self) -> (PathBuf, Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let token = self.path("guest.token");
        let root = self.root.path().display();
        let secured = |lines: &str| format!("{lines}\nauth_token_file = \"{}\"", token.display());
        let mut config = self.config();
        for (from, to) in [
            (
                format!("mode = \"command\"\ncommand = [\"{root}/turns-probe\"]"),
                secured(&format!(
                    "mode = \"http\"\nurl = \"http://{address}/turns\""
                )),
            ),
            (
                format!(
                    "mode = \"command\"\nclose_cmd = [\"{root}/fence\", \"close\"]\nopen_cmd = [\"{root}/fence\", \"open\"]"
                ),
                secured(&format!(
                    "mode = \"http\"\nclose_url = \"http://{address}/close\"\nopen_url = \"http://{address}/open\""
                )),
            ),
            (
                "guest_ready_poll_interval_ms = 500".to_owned(),
                "guest_ready_poll_interval_ms = 10".to_owned(),
            ),
        ] {
            assert!(config.contains(&from), "{from}");
            config = config.replace(&from, &to);
        }
        self.configure(&config);
        (token, booting_guest(listener, TOKEN))
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn configure(&self, config: &str) {
        fs::write(self.path("host.toml"), config).expect("config");
    }

    fn config(&self) -> String {
        fs::read_to_string(self.path("host.toml")).expect("config")
    }

    fn nue_command(&self, verbs: &[&str], more: &[&str]) -> Command {
        let mut command = command(verbs);
        command
            .arg("--config")
            .arg(self.path("host.toml"))
            .args(more)
            .env("ROOT", self.root.path())
            .env("NUE_INFERENCE_PROFILE", "default");
        command
    }

    fn nue(&self, verbs: &[&str], more: &[&str]) -> Output {
        finish(&mut self.nue_command(verbs, more))
    }

    #[track_caller]
    fn json(&self, verbs: &[&str], more: &[&str]) -> Json {
        let output = self.nue(verbs, &[more, &["--json"]].concat());
        assert_exit(&output, 0);
        assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
        let document = document(&output);
        assert_eq!(document["ok"], true, "{document}");
        document
    }

    #[track_caller]
    fn assert_refused(&self, verbs: &[&str], more: &[&str], reason: &str) {
        let output = self.nue(verbs, more);
        assert_exit(&output, 1);
        let stderr = text(&output.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(output.stdout.is_empty());
    }

    fn serve(&self, more: &[&str]) -> Daemon {
        let log = fs::File::create(self.path("daemon.log")).expect("daemon log");
        let child = self
            .nue_command(&["arbiter", "serve"], more)
            .stderr(Stdio::from(log))
            .spawn()
            .expect("the daemon starts");
        let daemon = Daemon { child };
        self.await_log("listening on");
        daemon
    }

    #[track_caller]
    fn await_log(&self, message: &str) {
        let begun = Instant::now();
        loop {
            let log = fs::read_to_string(self.path("daemon.log")).expect("daemon log");
            if log.contains(message) {
                return;
            }
            assert!(begun.elapsed() < PATIENCE, "no {message:?} in {log}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.path("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn calls_to(&self, subject: &str) -> Vec<String> {
        let mut calls = self.calls();
        calls.retain(|call| call.starts_with(subject));
        calls
    }
}

impl Daemon {
    #[track_caller]
    fn assert_ends(&mut self) {
        let begun = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("daemon") {
                assert!(status.success(), "{status}");
                return;
            }
            assert!(begun.elapsed() < PATIENCE, "the daemon still runs");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate(&mut self) {
        let status = Command::new("/bin/sh")
            .args(["-c", "kill -TERM \"$1\"", "sh"])
            .arg(self.child.id().to_string())
            .status()
            .expect("kill runs");
        assert!(status.success());
        self.assert_ends();
    }
}

fn shipped(name: &str) -> String {
    fs::read_to_string(repository_file(&format!("config/{name}"))).expect("shipped config")
}

fn kernel() -> Vec<u8> {
    let mut image = vec![0; 4096];
    image[..2].copy_from_slice(b"MZ");
    image[0x18..0x20].copy_from_slice(&0b1010_u64.to_le_bytes());
    image[0x38..0x3c].copy_from_slice(b"ARMd");
    image[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    image
}

#[test]
fn fake_nue_vz() {
    let Some(socket) = env::var_os(FAKE_VZ) else {
        return;
    };
    let listener = UnixListener::bind(&socket).expect("fake nue-vz binds");
    let mut state = "running";
    for stream in listener.incoming() {
        let mut stream = stream.expect("connection");
        let mut line = String::new();
        BufReader::new(&stream)
            .read_line(&mut line)
            .expect("request");
        let request: Json = serde_json::from_str(&line).expect("JSON request");
        let command = request["command"].as_str().expect("command");
        if !matches!(command, "status" | "health") {
            let root = PathBuf::from(env::var_os("ROOT").expect("a host root"));
            let mut calls = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(root.join("calls"))
                .expect("call log");
            writeln!(calls, "vm {command}").expect("logged command");
        }
        match command {
            "pause" => state = "paused",
            "resume" => state = "running",
            _ => {}
        }
        let reply = json!({
            "id": request["id"],
            "ok": true,
            "state": state,
            "pid": process::id(),
            "guest_kind": "linux",
            "memory_mib": 196_608,
            "vcpus": 24,
            "error": null,
        });
        stream
            .write_all(format!("{reply}\n").as_bytes())
            .expect("reply");
        if matches!(command, "power-button" | "stop") {
            process::exit(0);
        }
    }
}

#[test]
fn the_shipped_host_configs_validate() {
    for name in ["host-linux.toml", "host-darwin.toml"] {
        let path = repository_file(&format!("config/{name}"));
        let path = path.to_str().expect("UTF-8 path");
        let plain = run(&["host", "validate", "--config", path]);
        assert_exit(&plain, 0);
        assert_eq!(text(&plain.stdout), format!("{path} is valid\n"));

        let output = run(&["host", "validate", "--config", path, "--json"]);
        assert_exit(&output, 0);
        let document = document(&output);
        assert_eq!(document["problems"], json!([]));
        let normalized: toml::Table = document["toml"]
            .as_str()
            .expect("TOML")
            .parse()
            .expect("normalized TOML");
        let shipped: toml::Table = shipped(name).parse().expect("shipped TOML");
        for (section, value) in &shipped {
            let normalized = &normalized[section];
            if let (Some(shipped), Some(normalized)) = (value.as_table(), normalized.as_table()) {
                for (key, value) in shipped {
                    assert_eq!(&normalized[key], value, "{section}.{key}");
                }
            }
        }
    }
}

#[test]
fn validation_reports_every_host_problem() {
    let host = Host::new();
    host.configure(
        &shipped("host-linux.toml")
            .replace("cidr = \"10.0.0.10/32\"", "cidr = \"169.254.169.254/32\"")
            .replace("vcpus = 16", "vcpus = 0"),
    );
    let output = host.nue(&["host", "validate"], &["--json"]);
    assert_exit(&output, 1);
    let problems = document(&output)["problems"].clone();
    let problems = problems.as_array().expect("problems");
    assert_eq!(problems.len(), 2, "{problems:?}");
    host.configure("schema_version = 1\nsurprise = true\n");
    host.assert_refused(&["host", "validate"], &[], "invalid TOML");
    fs::remove_file(host.path("host.toml")).expect("remove");
    host.assert_refused(&["host", "validate"], &[], "cannot read");
}

#[test]
fn firewall_rules_render_for_both_backends() {
    for (name, backend, is_default) in [
        ("host-linux.toml", "nftables", true),
        ("host-darwin.toml", "pf", true),
        ("host-darwin.toml", "nftables", false),
    ] {
        let path = repository_file(&format!("config/{name}"));
        let path = path.to_str().expect("UTF-8 path");
        let arguments = ["firewall", "render", "--config", path];
        let output = run(&[&arguments[..], &["--backend", backend, "--json"]].concat());
        assert_exit(&output, 0);
        let document = document(&output);
        assert_eq!(document["backend"], backend);
        assert_eq!(document["check"], Json::Null);
        let rules = document["rules"].as_str().expect("rules");
        assert!(rules.contains("8443"), "{rules}");
        assert_eq!(rules.contains("table inet nue_"), backend == "nftables");
        let parents = document["parent_rules"].as_array().expect("rules");
        assert_eq!(parents.is_empty(), backend == "nftables");

        let plain = run(&arguments);
        assert_exit(&plain, 0);
        assert_eq!(text(&plain.stdout) == rules, is_default);
        assert_eq!(plain.stderr.is_empty(), name == "host-linux.toml");
    }
}

#[test]
fn rules_for_interfaces_a_backend_cannot_have_are_refused() {
    let host = Host::new();
    host.configure(&shipped("host-linux.toml"));
    host.assert_refused(
        &["firewall", "render"],
        &["--backend", "pf"],
        "must be a macOS interface",
    );
}

#[test]
fn a_syntax_check_needs_a_checker_that_accepts_the_rules() {
    let host = Host::new();
    host.configure(&shipped("host-linux.toml"));
    let check = |path: &Path| {
        finish(
            host.nue_command(&["firewall", "render"], &["--check"])
                .env("PATH", path),
        )
    };
    let missing = check(&host.path("images"));
    assert_exit(&missing, 1);
    assert!(text(&missing.stderr).contains("nft -c -f -"));

    let tools = host.path("tools");
    fs::create_dir(&tools).expect("tools");
    let received = host.path("received");
    let record = format!(
        "#!/bin/sh\n[ \"$*\" = '-c -f -' ] || exit 9\nwhile IFS= read -r line; do echo \"$line\"; done >'{}'\n",
        received.display()
    );
    write_program(&tools.join("nft"), &record);
    let accepted = check(&tools);
    assert_exit(&accepted, 0);
    let rules = fs::read_to_string(&received).expect("rules");
    assert_eq!(text(&accepted.stdout), rules);
    assert!(text(&accepted.stderr).contains("accepts the rules"));

    write_program(
        &tools.join("nft"),
        "#!/bin/sh\necho 'syntax error' >&2\nexit 1\n",
    );
    let refused = check(&tools);
    assert_exit(&refused, 1);
    assert!(text(&refused.stderr).contains("syntax error"));
    assert!(refused.stdout.is_empty());
}

#[test]
fn a_vm_lives_through_separate_commands() {
    let host = Host::new();
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");
    assert_exit(&host.nue(&["vm", "health"], &[]), 1);
    let preflight = host.json(&["vm", "preflight"], &[]);
    assert!(preflight["checks"].as_array().expect("checks").len() >= 5);
    let plan = host.nue(&["vm", "plan"], &[]);
    assert_exit(&plan, 0);
    assert!(text(&plan.stdout).contains("nue-vz run --config"));

    let started = host.json(&["vm", "start"], &[]);
    assert_eq!(started["state"], "running");
    assert_eq!(host.json(&["vm", "status"], &[])["pid"], started["pid"]);
    assert_eq!(host.json(&["vm", "health"], &[])["healthy"], true);
    assert_eq!(host.json(&["vm", "pause"], &[])["state"], "paused");
    assert_eq!(host.json(&["vm", "resume"], &[])["state"], "running");
    let stopped = host.json(&["vm", "stop"], &[]);
    assert_eq!(stopped["method"], "power_button");
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");

    host.json(&["vm", "start"], &[]);
    let stopped = host.json(&["vm", "stop"], &["--force"]);
    assert_eq!(stopped["method"], "api_shutdown");
    let again = host.nue(&["vm", "stop"], &[]);
    assert_exit(&again, 0);
    assert!(text(&again.stdout).contains("it did not run"));
}

#[test]
fn a_networked_vm_never_starts_without_its_boundary() {
    let host = Host::new();
    host.configure(&host.config().replace(
        "mode = \"none\"",
        "mode = \"vz-nat\"\ndhcp_provider = \"vmnet\"",
    ));
    let output = finish(
        host.nue_command(&["vm", "start"], &[])
            .env("PATH", host.path("images")),
    );
    assert_exit(&output, 1);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("the network boundary is not verified"),
        "{stderr}"
    );
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");

    let offline = host.config().replace("\"required\"", "\"offline-only\"");
    host.configure(&offline);
    host.assert_refused(&["vm", "start"], &[], "offline-only");
}

#[test]
fn a_vm_started_by_hand_yields_to_a_live_engine() {
    let host = Host::new();
    let journal = host.path("state/journal.json");
    let load = || fs::write(host.path("engine-profile"), "large\n").expect("a loaded engine");
    let unload = || fs::remove_file(host.path("engine-profile")).expect("a stopped engine");
    let live = "the inference engine is running for large";

    load();
    host.assert_refused(&["vm", "start"], &[], live);
    assert!(!journal.exists());
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");
    unload();
    host.json(&["vm", "start"], &[]);
    host.json(&["vm", "pause"], &[]);
    load();
    host.assert_refused(&["vm", "resume"], &[], live);
    assert!(!journal.exists());
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "paused");
    unload();
    host.json(&["vm", "resume"], &[]);

    let parked = ["--mode", "parked", "--hard-stop"];
    host.json(&["arbiter", "switch"], &parked);
    let parked: Json = serde_json::from_slice(&fs::read(&journal).expect("journal")).expect("JSON");
    assert_eq!(parked["state"], "parked");
    load();
    host.assert_refused(&["vm", "start"], &[], live);
    unload();
    host.json(&["vm", "start"], &[]);
    host.json(&["vm", "pause"], &[]);
    load();
    host.assert_refused(&["vm", "resume"], &[], live);
    unload();

    for (probe, reason) in [
        (
            "[ $1 = health ] && echo '{\"state\": \"parked_resident\"}'",
            "parked but resident",
        ),
        (
            "[ $1 = health ] && echo '{\"state\": \"unknown\"}'",
            "is unknown",
        ),
        (
            "[ $1 = memory ] && echo '{\"resident_bytes\": 1}'",
            "holds 1 bytes",
        ),
        ("[ $1 = memory ] && exit 3", "is unknown"),
        ("[ $1 = health ] && exit 3", "is unknown"),
    ] {
        let probe = format!("#!/bin/sh\n{{ {probe}; }} && exit\n");
        let script = ENGINE_PROBE.replace("#!/bin/sh\n", &probe);
        write_program(&host.path("engine-probe"), &script);
        host.assert_refused(&["vm", "resume"], &[], reason);
    }
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "paused");
}

#[test]
fn engine_probes_cover_the_whole_host_whatever_profile_is_inherited() {
    let host = Host::new();
    fs::write(host.path("engine-profile"), "large\n").expect("a loaded engine");
    for inherited in ["default", "large", ""] {
        let output = finish(
            host.nue_command(&["vm", "start"], &[])
                .env("NUE_INFERENCE_PROFILE", inherited),
        );
        assert_exit(&output, 1);
        let stderr = text(&output.stderr);
        assert!(stderr.contains("is running for large"), "{stderr}");
    }
    let probes = fs::read_to_string(host.path("probes")).expect("probes");
    assert_eq!(probes, "health unset\nmemory unset\n".repeat(3));

    fs::remove_file(host.path("engine-profile")).expect("a stopped engine");
    host.json(
        &["arbiter", "switch"],
        &["--mode", "inference", "--profile", "large"],
    );
    assert_eq!(host.calls(), ["fence close", "engine start large"]);
    let probes = fs::read_to_string(host.path("probes")).expect("probes");
    assert!(probes.lines().all(|probe| probe.ends_with(" unset")));
}

#[test]
fn a_paused_vm_beside_a_live_engine_stops_without_running_again() {
    let host = Host::new();
    host.json(&["vm", "start"], &[]);
    host.json(&["vm", "pause"], &[]);
    fs::write(host.path("engine-profile"), "large\n").expect("a loaded engine");
    host.assert_refused(&["vm", "resume"], &[], "is running for large");
    let stopped = host.json(&["vm", "stop"], &[]);
    assert_eq!(stopped["method"], "api_shutdown");
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");
    assert_eq!(host.calls(), ["vm pause", "vm stop"]);
    let adopted = host.json(&["arbiter", "recover"], &[]);
    assert_eq!(adopted["state"], "inference_active");
    assert_eq!(adopted["profile"], "large");
}

#[test]
fn a_profile_that_was_loading_during_a_crash_is_stopped_by_name() {
    let host = Host::new();
    fs::write(host.path("nameless"), "").expect("a nameless engine");
    fs::write(host.path("crash"), "").expect("a crash");
    let large = ["--mode", "inference", "--profile", "large"];
    let crashed = host.nue(&["arbiter", "switch"], &large);
    assert_eq!(crashed.status.code(), None, "{}", crashed.status);
    assert!(host.path("engine-profile").exists());

    host.assert_refused(&["vm", "start"], &[], "interrupted in phase");
    let recovered = host.json(&["arbiter", "recover"], &[]);
    assert_eq!(recovered["state"], "inference_active");
    assert_eq!(recovered["profile"], Json::Null);
    let wild = host.json(&["arbiter", "switch"], &["--mode", "wild"]);
    assert_eq!(wild["state"], "wild_active");
    assert_eq!(
        host.calls_to("engine"),
        [
            "engine start large",
            "engine park default",
            "engine park large",
            "engine stop default",
            "engine stop large"
        ]
    );
}

#[test]
fn a_container_disk_is_refused_by_name_and_by_content() {
    let host = Host::new();
    fs::write(host.path("wild.raw"), b"QFI\xfb\0\0\0\x03").expect("container");
    host.assert_refused(&["vm", "start"], &[], "QCOW2");
    let output = host.nue(&["vm", "preflight"], &["--json"]);
    assert_exit(&output, 1);
    assert_eq!(document(&output)["ok"], false);
    host.configure(&host.config().replace("wild.raw", "wild.qcow2"));
    host.assert_refused(&["vm", "start"], &[], "qcow2");
}

#[test]
fn the_daemon_owns_every_change_until_it_ends() {
    let host = Host::new();
    let mut daemon = host.serve(&[]);
    let refusal = "host arbiter daemon is active; use `nue arbiter switch`";
    for verb in ["start", "stop", "pause", "resume"] {
        host.assert_refused(&["vm", verb], &[], refusal);
    }
    host.assert_refused(&["arbiter", "serve"], &[], "another arbiter is active");
    assert_eq!(
        host.json(&["arbiter", "status"], &[])["state"],
        "parked",
        "a fresh host"
    );

    let wild = host.json(&["arbiter", "switch"], &["--mode", "wild"]);
    assert_eq!(wild["state"], "wild_active");
    assert_eq!(wild["accepting_turns"], true);
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "running");
    assert_eq!(host.json(&["arbiter", "health"], &[])["healthy"], true);

    fs::write(host.path("turns"), "1").expect("turns");
    let mut drain = host
        .nue_command(&["arbiter", "switch"], &["--mode", "inference"])
        .stdout(Stdio::null())
        .spawn()
        .expect("nue starts");
    let begun = Instant::now();
    while host.json(&["arbiter", "status"], &[])["draining"] != true {
        assert!(begun.elapsed() < PATIENCE, "the drain never began");
    }
    fs::write(host.path("turns"), "0").expect("turns");
    assert!(drain.wait().expect("drained").success());
    let status = host.json(&["arbiter", "status"], &[]);
    assert_eq!(status["state"], "inference_active");
    assert_eq!(status["vm"]["state"], "stopped");
    let started = "engine start default".to_owned();
    assert!(host.calls().contains(&started), "{:?}", host.calls());

    daemon.terminate();
    assert!(!host.path("state/arbiter.sock").exists());
    let status = host.json(&["arbiter", "status"], &[]);
    assert_eq!(status["state"], "inference_active");
    host.assert_refused(&["vm", "start"], &[], "inference owns this host");
}

#[test]
fn switches_work_without_a_daemon_and_refuse_an_interrupted_journal() {
    let host = Host::new();
    let large = ["--mode", "inference", "--profile", "large"];
    let status = host.json(&["arbiter", "switch"], &large);
    assert_eq!(status["profile"], "large");
    host.json(&["arbiter", "switch"], &["--mode", "wild"]);
    assert_eq!(
        host.calls_to("engine"),
        [
            "engine start large",
            "engine park default",
            "engine park large",
            "engine stop default",
            "engine stop large"
        ]
    );
    let parked = host.json(&["arbiter", "switch"], &["--mode", "parked", "--hard-stop"]);
    assert_eq!(parked["state"], "parked");

    let path = host.path("state/journal.json");
    let mut journal: Json =
        serde_json::from_slice(&fs::read(&path).expect("journal")).expect("JSON");
    journal["active_operation"] = json!({
        "generation": journal["generation"],
        "source": "wild_active",
        "target": "inference_active",
        "profile": "default",
        "phase": "stopping_source",
        "hard_stop": false,
        "started_at_unix_ms": 1,
    });
    fs::write(&path, journal.to_string()).expect("interrupt");
    let interrupted = "interrupted in phase stopping_source";
    host.assert_refused(&["vm", "start"], &[], interrupted);
    host.assert_refused(&["arbiter", "switch"], &["--mode", "wild"], interrupted);
    let status = host.nue(&["arbiter", "status"], &[]);
    assert_exit(&status, 0);
    assert!(text(&status.stdout).contains("faulted"));
    let health = host.nue(&["arbiter", "health"], &[]);
    assert_exit(&health, 1);
    assert!(text(&health.stdout).contains("unhealthy: "));

    assert_eq!(host.json(&["arbiter", "recover"], &[])["state"], "parked");
    host.json(&["arbiter", "switch"], &["--mode", "wild"]);
}

#[test]
fn a_daemon_adopts_a_vm_that_was_started_by_hand() {
    let host = Host::new();
    host.json(&["vm", "start"], &[]);
    let mut daemon = host.serve(&["--once"]);
    let status = host.json(&["arbiter", "status"], &[]);
    assert_eq!(status["state"], "wild_active");
    assert_eq!(status["accepting_turns"], true);
    daemon.assert_ends();
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "running");
    host.json(&["vm", "stop"], &[]);
}

#[test]
fn a_loopback_port_needs_a_private_token_file() {
    let host = Host::new();
    let token = host.path("token");
    host.configure(&host.config().replace(
        "require_admission_fence = true",
        &format!(
            "require_admission_fence = true\nhttp_bind = \"127.0.0.1:0\"\nauth_token_file = \"{}\"",
            token.display()
        ),
    ));
    host.assert_refused(&["arbiter", "serve"], &[], "cannot read the token");
    fs::write(&token, format!("{TOKEN}\n")).expect("token");
    fs::set_permissions(&token, Permissions::from_mode(0o644)).expect("shared token");
    host.assert_refused(&["arbiter", "serve"], &[], "mode 0600");
    fs::set_permissions(&token, Permissions::from_mode(0o600)).expect("private token");
    let mut daemon = host.serve(&["--once"]);
    host.await_log("http://127.0.0.1:");
    host.json(&["arbiter", "status"], &[]);
    daemon.assert_ends();
    let log = fs::read_to_string(host.path("daemon.log")).expect("log");
    assert!(!log.contains(TOKEN));
}

fn booting_guest(listener: TcpListener, token: &'static str) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut openings = 0;
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.expect("connection"));
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).expect("header");
                match line.trim_end() {
                    "" => break,
                    line => lines.push(line.to_owned()),
                }
            }
            let header = |name: &str| lines.iter().find_map(|line| line.strip_prefix(name));
            let length = header("Content-Length: ").map_or(0, |text| text.parse().expect("length"));
            let mut body = vec![0; length];
            stream.read_exact(&mut body).expect("body");
            let is_known = header("Authorization: Bearer ") == Some(token);
            openings += usize::from(is_known && lines[0].contains("/open "));
            let (status, reply) = match (is_known, openings) {
                (false, _) => (401, json!({"error": lines}).to_string()),
                (true, 1) => continue,
                (true, 2) => (503, json!({"error": "starting"}).to_string()),
                (true, _) if length > 0 => (200, text(&body)),
                _ => {
                    let now = SystemTime::now().duration_since(UNIX_EPOCH);
                    let now = now.expect("a clock after 1970").as_millis();
                    let turns = format!("{{\"active_turns\": 0, \"observed_at_unix_ms\": {now}}}");
                    (200, turns)
                }
            };
            let head = format!("HTTP/1.1 {status} \r\nContent-Length: {}", reply.len());
            let answered = write!(stream.get_mut(), "{head}\r\n\r\n{reply}");
            answered.expect("answer");
            if sender.send(format!("{} {status}", lines[0])).is_err() {
                return;
            }
        }
    });
    receiver
}

#[test]
fn a_guest_with_a_token_is_awaited_and_drained_over_http() {
    let host = Host::new();
    let (token, guest) = host.serve_guest();
    let wild = ["--mode", "wild"];
    host.assert_refused(&["arbiter", "switch"], &wild, "cannot read the token");
    assert_eq!(host.json(&["vm", "status"], &[])["state"], "stopped");

    let wrong = TOKEN.to_uppercase();
    fs::write(&token, &wrong).expect("token");
    fs::set_permissions(&token, Permissions::from_mode(0o600)).expect("private token");
    let begun = Instant::now();
    let refused = host.nue(&["arbiter", "switch"], &[&wild[..], &["--json"]].concat());
    assert_exit(&refused, 1);
    assert!(begun.elapsed() < PATIENCE, "a refusal was retried");
    let journal = fs::read(host.path("state/journal.json")).expect("journal");
    for output in [[refused.stdout, refused.stderr].concat(), journal] {
        let output = text(&output);
        assert!(output.contains("/open at 127.0.0.1:"), "{output}");
        assert!(output.contains("answered 401"), "{output}");
        assert!(!output.contains(&wrong), "{output}");
    }
    host.json(&["vm", "stop"], &["--force"]);

    fs::write(&token, format!("{TOKEN}\n")).expect("token");
    assert_eq!(host.json(&["arbiter", "recover"], &[])["state"], "parked");
    guest.try_iter().for_each(drop);
    let status = host.json(&["arbiter", "switch"], &wild);
    assert_eq!(status["accepting_turns"], true);
    host.json(&["arbiter", "switch"], &["--mode", "inference"]);
    let answers: Vec<String> = guest.try_iter().collect();
    assert_eq!(
        answers,
        [
            "POST /close HTTP/1.1 200",
            "POST /open HTTP/1.1 503",
            "POST /open HTTP/1.1 200",
            "POST /close HTTP/1.1 200",
            "GET /turns HTTP/1.1 200",
        ]
    );
}

#[test]
fn without_a_daemon_a_lost_guest_token_refuses_a_drain_but_not_a_hard_stop() {
    let host = Host::new();
    let (token, guest) = host.serve_guest();
    let journal = || fs::read(host.path("state/journal.json")).ok();
    let switch = ["arbiter", "switch"];
    for is_started_by_hand in [true, false] {
        if is_started_by_hand {
            host.json(&["vm", "start"], &[]);
        } else {
            fs::write(&token, TOKEN).expect("token");
            fs::set_permissions(&token, Permissions::from_mode(0o600)).expect("private token");
            let wild = host.json(&switch, &["--mode", "wild"]);
            assert_eq!(wild["accepting_turns"], true);
            fs::remove_file(&token).expect("a lost token");
        }
        let calls = host.calls();
        let before = journal();
        assert_eq!(before.is_none(), is_started_by_hand);
        guest.try_iter().for_each(drop);
        for mode in ["inference", "parked", "wild"] {
            host.assert_refused(&switch, &["--mode", mode], "cannot read the token");
            assert_eq!(journal(), before, "{mode}");
        }
        assert_eq!(host.json(&["vm", "status"], &[])["state"], "running");
        assert_eq!(host.calls(), calls);

        let forced = host.json(&switch, &["--mode", "inference", "--hard-stop"]);
        assert_eq!(forced["state"], "inference_active");
        assert_eq!(forced["vm"]["state"], "stopped");
        assert_eq!(forced["last_error"], Json::Null);
        if let Some(before) = before {
            let before: Json = serde_json::from_slice(&before).expect("JSON");
            let generation = before["generation"].as_u64().expect("generation");
            assert_eq!(forced["generation"], generation + 1);
        }
        assert_eq!(
            host.calls()[calls.len()..],
            ["vm stop", "engine start default"]
        );
        assert_eq!(guest.try_iter().count(), 0, "the guest was asked");
    }
}
