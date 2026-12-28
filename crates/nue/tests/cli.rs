use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const FAKE_MKOSI: &str = r#"#!/bin/sh
if [ "$1" = --version ]; then
  echo "mkosi ${FAKE_MKOSI_VERSION}"
  exit 0
fi
printf '%s\n' "$@" >"${FAKE_MKOSI_LOG}"
echo "building"
[ "${FAKE_MKOSI_FAILS}" = 1 ] && exit 3
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output-directory ]; then
    cp "${FAKE_MKOSI_ARTIFACTS}"/* "$2"
  fi
  shift
done
"#;

fn repository_file(relative: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::canonicalize(root.join(relative)).expect("the repository has the file")
}

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nue"));
    command.args(arguments).stdin(Stdio::null());
    command
}

fn run(arguments: &[&str]) -> Output {
    command(arguments).output().expect("nue starts")
}

#[track_caller]
fn assert_exit(output: &Output, status: i32) {
    assert_eq!(
        output.status.code(),
        Some(status),
        "stdout: {}\nstderr: {}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8 output")
}

fn document(output: &Output) -> Json {
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn image_command<'a>(verb: &'a str, more: &[&'a str]) -> Vec<String> {
    let config = repository_file("image/wild-vm.toml");
    let directory = repository_file("image/mkosi");
    let source = [
        "image",
        verb,
        "--config",
        config.to_str().expect("UTF-8 path"),
        "--mkosi-dir",
        directory.to_str().expect("UTF-8 path"),
    ];
    source
        .iter()
        .chain(more)
        .map(|&word| word.to_owned())
        .collect()
}

fn run_image(verb: &str, more: &[&str]) -> Output {
    let arguments = image_command(verb, more);
    run(&arguments.iter().map(String::as_str).collect::<Vec<_>>())
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn arm64_image() -> Vec<u8> {
    let mut image = vec![0x5a; 8192];
    image[..2].copy_from_slice(b"MZ");
    image[0x18..0x20].copy_from_slice(&0b1010_u64.to_le_bytes());
    image[0x38..0x3c].copy_from_slice(b"ARMd");
    image[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    image
}

fn zboot(image: &[u8]) -> Vec<u8> {
    let payload = zstd::encode_all(image, 3).expect("zstd encodes");
    let mut kernel = vec![0; 0x80];
    kernel[..2].copy_from_slice(b"MZ");
    kernel[0x04..0x08].copy_from_slice(b"zimg");
    kernel[0x08..0x0c].copy_from_slice(&0x80_u32.to_le_bytes());
    kernel[0x0c..0x10].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    kernel[0x18..0x1c].copy_from_slice(b"zstd");
    kernel[0x38..0x3c].copy_from_slice(&0x8182_23cd_u32.to_le_bytes());
    kernel[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    kernel[0x40..0x44].copy_from_slice(b"PE\0\0");
    kernel[0x44..0x46].copy_from_slice(&0xaa64_u16.to_le_bytes());
    kernel.extend_from_slice(&payload);
    kernel.extend_from_slice(&(image.len() as u32).to_le_bytes());
    kernel
}

struct Builder {
    root: TempDir,
}

impl Builder {
    fn new(architecture: &str, kernel_version: &str) -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let builder = Self { root };
        for directory in ["bin", "artifacts"] {
            fs::create_dir(builder.path(directory)).expect("create directory");
        }
        write_program(&builder.path("bin/mkosi"), FAKE_MKOSI);

        let image = arm64_image();
        let vmlinuz = zboot(&image);
        let boot_kernel = if architecture == "arm64" {
            sha256(&image)
        } else {
            sha256(&vmlinuz)
        };
        let abi = kernel_version.split('.').take(3).collect::<Vec<_>>();
        let package = format!("linux-image-{}-generic", abi.join("."));
        let metadata = json!({
            "architecture": architecture,
            "kernel": {
                "package": package,
                "version": kernel_version,
                "release": format!("{}-generic", abi.join(".")),
            },
            "artifacts": {
                "vmlinuz": {"sha256": sha256(&vmlinuz)},
                "initrd": {"sha256": sha256(b"initrd")},
                "boot_kernel": {"sha256": boot_kernel},
            },
        });
        let packages = json!({"packages": [{"name": package, "version": kernel_version}]});
        for (extension, contents) in [
            ("raw", b"disk".to_vec()),
            ("vmlinuz", vmlinuz),
            ("initrd.img", b"initrd".to_vec()),
            ("meta.json", metadata.to_string().into_bytes()),
            ("manifest", packages.to_string().into_bytes()),
        ] {
            let name = format!("artifacts/nue-wild-{architecture}.{extension}");
            fs::write(builder.path(&name), contents).expect("write artifact");
        }
        builder
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn command(&self, architecture: &str, more: &[&str]) -> Command {
        let output = self.path("out");
        let mut options = vec![
            "--arch",
            architecture,
            "--output-dir",
            output.to_str().expect("UTF-8 path"),
        ];
        options.extend(more);
        let arguments = image_command("build", &options);
        let mut command = command(&arguments.iter().map(String::as_str).collect::<Vec<_>>());
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let path = std::iter::once(self.path("bin")).chain(std::env::split_paths(&inherited));
        command
            .env("PATH", std::env::join_paths(path).expect("PATH"))
            .env("FAKE_MKOSI_VERSION", "27.1")
            .env("FAKE_MKOSI_LOG", self.path("log"))
            .env("FAKE_MKOSI_ARTIFACTS", self.path("artifacts"))
            .env("NUE_GUEST_BIN", env!("CARGO_BIN_EXE_nue"))
            .env_remove("NUE_ALLOW_MISSING_GUEST_BIN");
        command
    }

    fn mkosi_arguments(&self) -> Option<Vec<String>> {
        let log = fs::read_to_string(self.path("log")).ok()?;
        Some(log.lines().map(str::to_owned).collect())
    }

    #[track_caller]
    fn assert_build_fails(&self, command: &mut Command, expected: &str) {
        let output = command.output().expect("nue starts");
        assert_exit(&output, 1);
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains(expected),
            "expected {expected:?} in {stderr}"
        );
        assert!(output.stdout.is_empty());
    }
}

fn write_program(path: &Path, contents: &str) {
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

#[test]
fn help_and_version_succeed_on_standard_output() {
    let version = run(&["--version"]);
    assert_exit(&version, 0);
    assert_eq!(
        text(&version.stdout),
        concat!("nue ", env!("CARGO_PKG_VERSION"), "\n")
    );
    for arguments in [
        &["--help"][..],
        &["image", "--help"],
        &["image", "validate", "--help"],
        &["image", "plan", "--help"],
        &["image", "build", "--help"],
        &["image", "unwrap-kernel", "--help"],
        &["doctor", "--help"],
    ] {
        let output = run(arguments);
        assert_exit(&output, 0);
        assert!(text(&output.stdout).starts_with("Usage: nue"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn usage_errors_exit_two_on_standard_error() {
    for arguments in [
        &["unknown"][..],
        &["image"],
        &["image", "plan"],
        &["image", "plan", "--arch", "riscv64"],
        &["image", "build", "--arch", "arm64", "--force"],
        &["image", "unwrap-kernel"],
        &["doctor", "--promote", "--skip-network"],
        &["doctor", "--min-kernel", "6.8"],
    ] {
        let output = run(arguments);
        assert_exit(&output, 2);
        assert!(output.stdout.is_empty(), "{arguments:?}");
        let stderr = text(&output.stderr);
        assert!(stderr.starts_with("error: "), "{stderr}");
        assert!(stderr.contains("Usage: nue"), "{stderr}");
    }
}

#[test]
fn the_repository_image_validates() {
    let output = run_image("validate", &["--json"]);
    assert_exit(&output, 0);
    let document = document(&output);
    assert_eq!(document["ok"], true);
    assert_eq!(document["problems"], json!([]));
}

#[test]
fn validation_reports_every_problem() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let config = directory.path().join("wild-vm.toml");
    let valid = fs::read_to_string(repository_file("image/wild-vm.toml")).expect("manifest");
    let invalid = valid
        .replace("filesystem = \"xfs\"", "filesystem = \"ext4\"")
        .replace("reflink = true", "reflink = false");
    assert_ne!(valid, invalid);
    fs::write(&config, invalid).expect("write manifest");
    let config = config.to_str().expect("UTF-8 path");
    let mkosi = repository_file("image/mkosi");
    let arguments = [
        "image",
        "validate",
        "--config",
        config,
        "--mkosi-dir",
        mkosi.to_str().expect("UTF-8 path"),
    ];

    let plain = run(&arguments);
    assert_exit(&plain, 1);
    assert!(plain.stdout.is_empty());
    let stderr = text(&plain.stderr);
    assert!(stderr.contains("filesystem"), "{stderr}");
    assert!(stderr.contains("reflink"), "{stderr}");

    let json = run(&[&arguments[..], &["--json"]].concat());
    assert_exit(&json, 1);
    assert!(json.stderr.is_empty());
    let document = document(&json);
    assert_eq!(document["ok"], false);
    assert!(document["problems"].as_array().expect("problems").len() >= 2);
}

#[test]
fn a_plan_names_the_command_and_artifacts() {
    let output = run_image(
        "plan",
        &[
            "--arch",
            "arm64",
            "--output-dir",
            "/srv/images",
            "--ram-gib",
            "128",
            "--disk-gib",
            "3700",
            "--json",
        ],
    );
    assert_exit(&output, 0);
    let plan = &document(&output)["plan"];
    let mkosi = repository_file("image/mkosi");
    assert_eq!(
        plan["command"],
        json!([
            "mkosi",
            "--directory",
            mkosi,
            "--profile",
            "arm64",
            "--output-directory",
            "/srv/images",
            "build"
        ])
    );
    assert_eq!(plan["swap"]["swap_gib"], 128);
    assert!(output.stderr.is_empty());
}

#[test]
fn a_dry_run_never_starts_mkosi() {
    let builder = Builder::new("arm64", "7.0.0-56.56");
    let output = builder
        .command("arm64", &["--dry-run", "--json"])
        .output()
        .expect("nue starts");
    assert_exit(&output, 0);
    assert_eq!(document(&output)["dry_run"], true);
    assert_eq!(builder.mkosi_arguments(), None);
    assert!(!builder.path("out").exists());
}

#[test]
fn an_arm64_build_publishes_the_raw_kernel() {
    let builder = Builder::new("arm64", "7.0.0-56.56");
    let output = builder
        .command("arm64", &["--json"])
        .output()
        .expect("nue starts");
    assert_exit(&output, 0);
    let document = document(&output);
    assert_eq!(document["ok"], true);
    assert_eq!(document["dry_run"], false);
    assert_eq!(document["kernel"]["version"], "7.0.0-56.56");
    assert_eq!(document["raw_kernel"]["source_kind"], "zboot");
    let raw_kernel = fs::read(builder.path("out/nue-wild-arm64.Image")).expect("raw kernel");
    assert_eq!(raw_kernel, arm64_image());
    assert_eq!(document["raw_kernel"]["sha256"], sha256(&raw_kernel));

    let arguments = builder.mkosi_arguments().expect("mkosi ran");
    assert_eq!(arguments[0], "--directory");
    assert_eq!(arguments[2], "--profile");
    assert_eq!(arguments[3], "arm64");
    assert_eq!(arguments[4], "--output-directory");
    assert!(
        Path::new(&arguments[5]).starts_with(builder.path("out")),
        "mkosi must stage inside out, got {}",
        arguments[5]
    );
    assert_ne!(Path::new(&arguments[5]), builder.path("out"));
    assert_eq!(arguments[6], "build");
    assert!(!arguments.iter().any(|arg| arg == "--force"));
    assert!(!Path::new(&arguments[5]).exists());
    assert!(text(&output.stderr).contains("building"));
}

#[test]
fn a_failed_rebuild_preserves_existing_artifacts() {
    let builder = Builder::new("arm64", "7.0.0-14.14");
    let out = builder.path("out");
    fs::create_dir_all(&out).expect("create out");
    let existing = out.join("nue-wild-arm64.raw");
    fs::write(&existing, b"previous-good-image").expect("write existing");

    builder.assert_build_fails(&mut builder.command("arm64", &[]), "7.0.0-31.31");
    assert_eq!(
        fs::read(&existing).expect("still intact"),
        b"previous-good-image"
    );
    let entries: Vec<_> = fs::read_dir(&out)
        .expect("read out")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, ["nue-wild-arm64.raw"]);
}

#[test]
fn an_amd64_build_keeps_the_packaged_kernel() {
    let builder = Builder::new("amd64", "7.0.0-56.56");
    let output = builder
        .command("amd64", &["--json"])
        .output()
        .expect("nue starts");
    assert_exit(&output, 0);
    assert_eq!(document(&output)["raw_kernel"], Json::Null);
    assert!(!builder.path("out/nue-wild-amd64.Image").exists());
}

#[test]
fn a_build_stops_before_mkosi_when_the_host_is_not_ready() {
    let builder = Builder::new("arm64", "7.0.0-56.56");
    builder.assert_build_fails(
        builder.command("arm64", &[]).env_remove("NUE_GUEST_BIN"),
        "NUE_GUEST_BIN must name",
    );
    builder.assert_build_fails(
        builder
            .command("arm64", &[])
            .env_remove("NUE_GUEST_BIN")
            .env("NUE_ALLOW_MISSING_GUEST_BIN", "1"),
        "supported on amd64 only",
    );
    builder.assert_build_fails(
        builder
            .command("arm64", &[])
            .env("FAKE_MKOSI_VERSION", "26.0"),
        "mkosi 26.0 is older than mkosi 27",
    );
    builder.assert_build_fails(
        builder
            .command("arm64", &[])
            .env("PATH", builder.path("artifacts")),
        "cannot run mkosi",
    );
    assert_eq!(builder.mkosi_arguments(), None);
}

#[test]
fn a_build_fails_when_mkosi_fails_or_ships_an_old_kernel() {
    let failing = Builder::new("arm64", "7.0.0-56.56");
    failing.assert_build_fails(
        failing.command("arm64", &[]).env("FAKE_MKOSI_FAILS", "1"),
        "mkosi build failed",
    );
    assert!(!failing.path("out/nue-wild-arm64.Image").exists());

    let outdated = Builder::new("arm64", "7.0.0-14.14");
    outdated.assert_build_fails(&mut outdated.command("arm64", &[]), "7.0.0-31.31");
    assert!(!outdated.path("out/nue-wild-arm64.Image").exists());
}

#[test]
fn a_kernel_unwraps_next_to_its_input() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let input = directory.path().join("vmlinuz");
    fs::write(&input, zboot(&arm64_image())).expect("write kernel");
    let input = input.to_str().expect("UTF-8 path");
    let output_path = directory.path().join("vmlinuz.Image");

    let checked = run(&[
        "image",
        "unwrap-kernel",
        "--input",
        input,
        "--check-only",
        "--json",
    ]);
    assert_exit(&checked, 0);
    assert_eq!(document(&checked)["output"], Json::Null);
    assert!(!output_path.exists());

    let written = run(&["image", "unwrap-kernel", "--input", input, "--json"]);
    assert_exit(&written, 0);
    let document = document(&written);
    let image = fs::read(&output_path).expect("raw kernel");
    assert_eq!(image, arm64_image());
    assert_eq!(document["sha256"], sha256(&image));
    assert_eq!(document["page_size"], "4k");
}

#[test]
fn a_damaged_kernel_leaves_the_previous_output_alone() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let input = directory.path().join("vmlinuz");
    let output = directory.path().join("Image");
    let kernel = zboot(&arm64_image());
    fs::write(&input, &kernel[..kernel.len() - 8]).expect("write kernel");
    fs::write(&output, b"previous").expect("write previous");
    let result = run(&[
        "image",
        "unwrap-kernel",
        "--input",
        input.to_str().expect("UTF-8 path"),
        "--output",
        output.to_str().expect("UTF-8 path"),
    ]);
    assert_exit(&result, 1);
    assert_eq!(fs::read(&output).expect("previous output"), b"previous");
    assert_eq!(
        fs::read_dir(directory.path()).expect("directory").count(),
        2
    );
}

#[test]
fn the_doctor_fails_on_a_machine_without_agent_tools() {
    let home = tempfile::tempdir().expect("temporary directory");
    let output = command(&["doctor", "--json", "--skip-network", "--work-dir"])
        .arg(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", home.path())
        .output()
        .expect("nue starts");
    assert_exit(&output, 1);
    let report = document(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["diagnostic_only"], true);
    assert_eq!(report["promotion_eligible"], false);
    let checks = report["checks"].as_array().expect("checks");
    assert_eq!(checks.len(), 21);
    let status = |id: &str| {
        checks
            .iter()
            .find(|check| check["id"] == id)
            .map(|check| check["status"].clone())
    };
    assert_eq!(status("providers.clis"), Some(json!("fail")));
    assert_eq!(status("boot.clock"), Some(json!("skip")));
    if !cfg!(target_os = "linux") {
        assert_eq!(status("boot.kernel"), Some(json!("skip")));
    }
    assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
}
