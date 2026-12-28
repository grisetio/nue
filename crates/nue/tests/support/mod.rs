use serde_json::Value as Json;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const PATIENCE: Duration = Duration::from_secs(30);

pub fn repository_file(relative: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::canonicalize(root.join(relative)).expect("the repository has the file")
}

pub fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nue"));
    command.args(arguments).stdin(Stdio::null());
    command
}

pub fn run(arguments: &[&str]) -> Output {
    finish(&mut command(arguments))
}

pub fn finish(command: &mut Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nue starts");
    let stdout = collect(child.stdout.take().expect("piped output"));
    let stderr = collect(child.stderr.take().expect("piped errors"));
    let begun = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("nue") {
            break status;
        }
        if begun.elapsed() > PATIENCE {
            child.kill().expect("nue is killed");
            break child.wait().expect("nue ends");
        }
        thread::sleep(Duration::from_millis(1));
    };
    Output {
        status,
        stdout: stdout.join().expect("collected output"),
        stderr: stderr.join().expect("collected errors"),
    }
}

fn collect(mut stream: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).expect("readable output");
        bytes
    })
}

#[track_caller]
pub fn assert_exit(output: &Output, status: i32) {
    assert_eq!(
        output.status.code(),
        Some(status),
        "stdout: {}\nstderr: {}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8 output")
}

pub fn document(output: &Output) -> Json {
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

pub fn write_program(path: &Path, contents: &str) {
    let mut shell = Command::new("/bin/sh")
        .args([
            OsStr::new("-c"),
            OsStr::new(r#"cat >"$1" && chmod +x "$1""#),
        ])
        .args([OsStr::new("sh"), path.as_os_str()])
        .stdin(Stdio::piped())
        .spawn()
        .expect("shell starts");
    let mut input = shell.stdin.take().expect("piped input");
    input.write_all(contents.as_bytes()).expect("write program");
    drop(input);
    assert!(shell.wait().expect("shell ends").success());
}
