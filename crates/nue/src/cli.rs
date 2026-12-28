use crate::arbiter::{self, Target};
use crate::args::{Flag, Flags, Parsed, parse, switch, value};
use crate::doctor::{self, Options};
use crate::host::config::{FirewallBackend, HostConfig};
use crate::host::state::{FileLock, StateDirectory};
use crate::host::values::Slug;
use crate::hypervisor::{HypervisorDriver, Preflight, VmState, VmStatus, system_driver};
use crate::image::build::{self, read_kernel_file, write_image};
use crate::image::kernel::unwrap_kernel;
use crate::image::manifest::{Architecture, WORKSPACE_ROOT};
use crate::image::plan::{BuildPlan, Definition, HostSize, Source};
use crate::image::version::MinimumKernel;
use crate::network::nftables::render_nftables;
use crate::network::pf;
use crate::network::verify::{SystemInspector, check_syntax};
use serde_json::{Value as Json, json};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf, absolute};
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const ROOT_HELP: &str = "\
Usage: nue [OPTIONS] [COMMAND]

Elastic personal compute pool for coding agents and local inference.

Commands:
  image     Validate, plan and build the Wild VM image
  host      Check the configuration of a dual-use host
  firewall  Render the network boundary around the Wild VM
  vm        Run the Wild VM on this host
  arbiter   Give this host to the Wild VM or to local inference
  doctor    Check that this machine is ready for unattended agents

Options:
  -h, --help     Show this help message
  -V, --version  Show the version

Run 'nue <command> --help' for the options of a command.
";

const IMAGE_HELP: &str = "\
Usage: nue image <COMMAND> [OPTIONS]

Commands:
  validate       Check the image manifest against the mkosi definition
  plan           Print the build plan for one architecture
  build          Build and verify the image for one architecture
  unwrap-kernel  Extract the raw ARM64 Image from a packaged kernel

Options:
  -h, --help  Show this help message
";

const VALIDATE_HELP: &str = "\
Usage: nue image validate [OPTIONS]

Check the image manifest against the mkosi definition.

Options:
      --config <path>     Image manifest [default: image/wild-vm.toml]
      --mkosi-dir <path>  mkosi definition [default: image/mkosi]
      --json              Print the result as JSON
  -h, --help              Show this help message
";

const PLAN_HELP: &str = "\
Usage: nue image plan --arch <arm64|amd64> [OPTIONS]

Validate the definition and print the build plan without building.

Options:
      --arch <arch>        arm64 or amd64
      --config <path>      Image manifest [default: image/wild-vm.toml]
      --mkosi-dir <path>   mkosi definition [default: image/mkosi]
      --output-dir <path>  Artifact directory [default: <mkosi-dir>/out]
      --ram-gib <n>        VM memory, to size swap (needs --disk-gib)
      --disk-gib <n>       VM disk, to size swap (needs --ram-gib)
      --json               Print the plan as JSON
  -h, --help               Show this help message
";

const BUILD_HELP: &str = "\
Usage: nue image build --arch <arm64|amd64> [OPTIONS]

Validate the definition, run mkosi, then verify the kernel and artifacts.
An arm64 build also writes the raw kernel Image.

Options:
      --arch <arch>        arm64 or amd64
      --config <path>      Image manifest [default: image/wild-vm.toml]
      --mkosi-dir <path>   mkosi definition [default: image/mkosi]
      --output-dir <path>  Artifact directory [default: <mkosi-dir>/out]
      --dry-run            Print the plan and stop before mkosi
      --json               Print the result as JSON
  -h, --help               Show this help message

Environment:
  NUE_GUEST_BIN                   Absolute path of the nue binary for the guest
  NUE_ALLOW_MISSING_GUEST_BIN=1   amd64-only: build without nue (cannot promote)
  NUE_PROVIDERS_DIR               Directory with claude, codex and agy binaries
  NUE_ALLOW_MISSING_PROVIDERS=1   Build without provider CLIs (cannot promote)
";

const UNWRAP_HELP: &str = "\
Usage: nue image unwrap-kernel --input <path> [OPTIONS]

Extract the raw ARM64 Image from a PE, EFI zboot or raw kernel file.

Options:
      --input <path>   Packaged kernel, such as /boot/vmlinuz
      --output <path>  Raw kernel [default: <input>.Image]
      --check-only     Validate without writing a file
      --json           Print the result as JSON
  -h, --help           Show this help message
";

const HOST_HELP: &str = "\
Usage: nue host <COMMAND> [OPTIONS]

Commands:
  validate  Check a host configuration

Options:
  -h, --help  Show this help message
";

const HOST_VALIDATE_HELP: &str = "\
Usage: nue host validate --config <path> [OPTIONS]

Check a host configuration and report every problem at once.

Options:
      --config <path>  Host configuration, such as config/host-linux.toml
      --json           Print the result and the normalized TOML as JSON
  -h, --help           Show this help message
";

const FIREWALL_HELP: &str = "\
Usage: nue firewall <COMMAND> [OPTIONS]

Commands:
  render  Print the firewall rules for a host configuration

Options:
  -h, --help  Show this help message
";

const FIREWALL_RENDER_HELP: &str = "\
Usage: nue firewall render --config <path> [OPTIONS]

Print the firewall rules for a host configuration. This never loads them.

Options:
      --config <path>      Host configuration, such as config/host-linux.toml
      --backend <backend>  nftables or pf [default: the configured backend]
      --check              Also let nft or pfctl check the syntax offline
      --json               Print the result as JSON
  -h, --help               Show this help message
";

const VM_HELP: &str = "\
Usage: nue vm <COMMAND> [OPTIONS]

Commands:
  preflight  Check the host, the image and the network boundary
  plan       Print the hypervisor command without running it
  start      Start the VM behind its verified network boundary
  stop       Shut the VM down, by force once the timeout passes
  pause      Pause the running VM
  resume     Resume the paused VM behind its verified network boundary
  status     Show the state of the VM
  health     Fail unless the VM answers and runs

Options:
  -h, --help  Show this help message
";

macro_rules! vm_help {
    ($verb:literal, $summary:literal, $more:literal) => {
        concat!(
            "Usage: nue vm ",
            $verb,
            " --config <path> [OPTIONS]\n\n",
            $summary,
            "\n\nOptions:\n",
            "      --config <path>  Host configuration, such as config/host-linux.toml\n",
            $more,
            "      --json           Print the result as JSON\n",
            "  -h, --help           Show this help message\n"
        )
    };
}

const VM_PREFLIGHT_HELP: &str = vm_help!(
    "preflight",
    "Check the host, the image and the loaded network boundary. This changes nothing.",
    ""
);
const VM_PLAN_HELP: &str = vm_help!(
    "plan",
    "Print the hypervisor command and what blocks it. This changes nothing.",
    ""
);
const VM_START_HELP: &str = vm_help!(
    "start",
    "Start the VM. A networked VM needs its verified network boundary first.",
    ""
);
const VM_STOP_HELP: &str = vm_help!(
    "stop",
    "Press the power button, wait for vm_shutdown_timeout_secs, then end the VM by force.",
    "      --force          Skip the power button\n"
);
const VM_PAUSE_HELP: &str = vm_help!("pause", "Pause the running VM.", "");
const VM_RESUME_HELP: &str = vm_help!(
    "resume",
    "Resume the paused VM. A networked VM needs its verified network boundary first.",
    ""
);
const VM_STATUS_HELP: &str = vm_help!("status", "Show the state of the VM.", "");
const VM_HEALTH_HELP: &str = vm_help!("health", "Fail unless the VM answers and runs.", "");

const ARBITER_HELP: &str = "\
Usage: nue arbiter <COMMAND> [OPTIONS]

Commands:
  status   Show who owns this host
  health   Fail unless the host matches the arbiter state
  switch   Give the host to the Wild VM, to inference or to nobody
  recover  Leave the faulted state once the host has one clear owner
  serve    Run the arbiter on its Unix socket and optional loopback port

Options:
  -h, --help  Show this help message
";

macro_rules! arbiter_help {
    ($verb:literal, $summary:literal) => {
        concat!(
            "Usage: nue arbiter ",
            $verb,
            " --config <path> [OPTIONS]\n\n",
            $summary,
            "\n\nOptions:\n",
            "      --config <path>  Host configuration, such as config/host-linux.toml\n",
            "      --json           Print the result as JSON\n",
            "  -h, --help           Show this help message\n"
        )
    };
}

const ARBITER_STATUS_HELP: &str = arbiter_help!(
    "status",
    "Show who owns this host and whether the VM accepts turns."
);
const ARBITER_HEALTH_HELP: &str = arbiter_help!(
    "health",
    "Probe the VM and the inference engine. Fail unless both match the arbiter state."
);
const ARBITER_RECOVER_HELP: &str = arbiter_help!(
    "recover",
    "Leave the faulted state. The VM and the engine must have one clear owner, or none."
);

const ARBITER_SWITCH_HELP: &str = "\
Usage: nue arbiter switch --config <path> --mode <mode> [OPTIONS]

Give the whole host to one side. The other side is stopped and verified first.
Asking for wild during a drain cancels the drain.

Options:
      --config <path>   Host configuration, such as config/host-linux.toml
      --mode <mode>     wild, inference or parked
      --profile <name>  Inference profile [default: inference.default_profile]
      --hard-stop       Stop at once instead of waiting for active turns
      --json            Print the result as JSON
  -h, --help            Show this help message
";

const ARBITER_SERVE_HELP: &str = "\
Usage: nue arbiter serve --config <path> [OPTIONS]

Reconcile the host, then serve the arbiter until SIGTERM or SIGINT.

Options:
      --config <path>  Host configuration, such as config/host-linux.toml
      --once           Answer one request, then exit
  -h, --help           Show this help message
";

const DOCTOR_HELP: &str = "\
Usage: nue doctor [OPTIONS]

Check that this machine is ready for unattended agents.

Options:
      --json              Print the report as JSON
      --promote           Fail unless every mandatory check is ok
      --work-dir <path>   Workspace volume [default: /work]
      --min-kernel <ver>  Raise the minimum kernel [default: 7.0.0-31.31]
      --skip-network      Skip network checks; the report cannot promote
  -h, --help              Show this help message

Exit status: 0 on success, 1 when a check fails, 2 on a usage error.
";

const JSON: &str = "--json";
const ARCH: &str = "--arch";
const CONFIG: &str = "--config";
const MKOSI_DIR: &str = "--mkosi-dir";
const OUTPUT_DIR: &str = "--output-dir";
const RAM_GIB: &str = "--ram-gib";
const DISK_GIB: &str = "--disk-gib";
const DRY_RUN: &str = "--dry-run";
const INPUT: &str = "--input";
const OUTPUT: &str = "--output";
const CHECK_ONLY: &str = "--check-only";
const PROMOTE: &str = "--promote";
const WORK_DIR: &str = "--work-dir";
const MIN_KERNEL: &str = "--min-kernel";
const SKIP_NETWORK: &str = "--skip-network";
const BACKEND: &str = "--backend";
const CHECK: &str = "--check";
const FORCE: &str = "--force";
const MODE: &str = "--mode";
const PROFILE: &str = "--profile";
const HARD_STOP: &str = "--hard-stop";
const ONCE: &str = "--once";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success = 0,
    Failure = 1,
    Usage = 2,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    fn printed(stdout: impl Into<String>) -> Self {
        Self {
            status: Status::Success,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn usage(message: &str, help: &str) -> Self {
        Self {
            status: Status::Usage,
            stdout: String::new(),
            stderr: format!("error: {message}\n\n{help}"),
        }
    }

    fn success(json: bool, text: String, document: &Json) -> Self {
        Self::printed(if json { render(document) } else { text })
    }

    fn report(json: bool, ok: bool, text: String, mut document: Json) -> Self {
        document["ok"] = Json::Bool(ok);
        Self {
            status: if ok { Status::Success } else { Status::Failure },
            stdout: if json { render(&document) } else { text },
            stderr: String::new(),
        }
    }

    fn failure(json: bool, problems: &[String]) -> Self {
        let (stdout, stderr) = if json {
            let document = json!({"ok": false, "problems": problems});
            (render(&document), String::new())
        } else {
            let lines = problems.iter().map(|problem| format!("error: {problem}\n"));
            (String::new(), lines.collect())
        };
        Self {
            status: Status::Failure,
            stdout,
            stderr,
        }
    }
}

fn render(document: &Json) -> String {
    format!("{document:#}\n")
}

pub fn run(arguments: impl IntoIterator<Item = OsString>) -> Outcome {
    let arguments: Result<Vec<String>, OsString> =
        arguments.into_iter().map(OsString::into_string).collect();
    match arguments {
        Ok(arguments) => dispatch(&arguments),
        Err(argument) => {
            let message = format!("argument {argument:?} is not valid UTF-8");
            Outcome::usage(&message, ROOT_HELP)
        }
    }
}

fn dispatch(arguments: &[String]) -> Outcome {
    let Some((first, rest)) = arguments.split_first() else {
        return Outcome::printed(ROOT_HELP);
    };
    match (first.as_str(), rest) {
        ("-h" | "--help", []) => Outcome::printed(ROOT_HELP),
        ("-V" | "--version", []) => Outcome::printed(format!("nue {VERSION}\n")),
        ("image", rest) => dispatch_image(rest),
        ("host", rest) => dispatch_host(rest),
        ("firewall", rest) => dispatch_firewall(rest),
        ("vm", rest) => dispatch_vm(rest),
        ("arbiter", rest) => dispatch_arbiter(rest),
        ("doctor", rest) => command(rest, &DOCTOR_FLAGS, DOCTOR_HELP, run_doctor),
        _ => {
            let message = format!("unknown arguments: {}", arguments.join(" "));
            Outcome::usage(&message, ROOT_HELP)
        }
    }
}

const VALIDATE_FLAGS: [Flag; 3] = [value(CONFIG), value(MKOSI_DIR), switch(JSON)];
const PLAN_FLAGS: [Flag; 7] = [
    value(ARCH),
    value(CONFIG),
    value(MKOSI_DIR),
    value(OUTPUT_DIR),
    value(RAM_GIB),
    value(DISK_GIB),
    switch(JSON),
];
const BUILD_FLAGS: [Flag; 6] = [
    value(ARCH),
    value(CONFIG),
    value(MKOSI_DIR),
    value(OUTPUT_DIR),
    switch(DRY_RUN),
    switch(JSON),
];
const UNWRAP_FLAGS: [Flag; 4] = [
    value(INPUT),
    value(OUTPUT),
    switch(CHECK_ONLY),
    switch(JSON),
];
const DOCTOR_FLAGS: [Flag; 5] = [
    switch(JSON),
    switch(PROMOTE),
    value(WORK_DIR),
    value(MIN_KERNEL),
    switch(SKIP_NETWORK),
];

const HOST_FLAGS: [Flag; 2] = [value(CONFIG), switch(JSON)];
const VM_STOP_FLAGS: [Flag; 3] = [value(CONFIG), switch(FORCE), switch(JSON)];
const RENDER_FLAGS: [Flag; 4] = [value(CONFIG), value(BACKEND), switch(CHECK), switch(JSON)];
const SWITCH_FLAGS: [Flag; 5] = [
    value(CONFIG),
    value(MODE),
    value(PROFILE),
    switch(HARD_STOP),
    switch(JSON),
];
const SERVE_FLAGS: [Flag; 2] = [value(CONFIG), switch(ONCE)];

fn dispatch_image(arguments: &[String]) -> Outcome {
    let Some((verb, rest)) = arguments.split_first() else {
        return Outcome::usage("an image command is required", IMAGE_HELP);
    };
    match verb.as_str() {
        "-h" | "--help" => Outcome::printed(IMAGE_HELP),
        "validate" => command(rest, &VALIDATE_FLAGS, VALIDATE_HELP, validate_image),
        "plan" => command(rest, &PLAN_FLAGS, PLAN_HELP, plan_image),
        "build" => command(rest, &BUILD_FLAGS, BUILD_HELP, build_image),
        "unwrap-kernel" => command(rest, &UNWRAP_FLAGS, UNWRAP_HELP, unwrap_kernel_file),
        _ => Outcome::usage(&format!("unknown image command: {verb}"), IMAGE_HELP),
    }
}

fn dispatch_host(arguments: &[String]) -> Outcome {
    let Some((verb, rest)) = arguments.split_first() else {
        return Outcome::usage("a host command is required", HOST_HELP);
    };
    match verb.as_str() {
        "-h" | "--help" => Outcome::printed(HOST_HELP),
        "validate" => command(rest, &HOST_FLAGS, HOST_VALIDATE_HELP, validate_host),
        _ => Outcome::usage(&format!("unknown host command: {verb}"), HOST_HELP),
    }
}

fn dispatch_firewall(arguments: &[String]) -> Outcome {
    let Some((verb, rest)) = arguments.split_first() else {
        return Outcome::usage("a firewall command is required", FIREWALL_HELP);
    };
    match verb.as_str() {
        "-h" | "--help" => Outcome::printed(FIREWALL_HELP),
        "render" => command(rest, &RENDER_FLAGS, FIREWALL_RENDER_HELP, render_firewall),
        _ => Outcome::usage(&format!("unknown firewall command: {verb}"), FIREWALL_HELP),
    }
}

fn dispatch_vm(arguments: &[String]) -> Outcome {
    let Some((verb, rest)) = arguments.split_first() else {
        return Outcome::usage("a vm command is required", VM_HELP);
    };
    match verb.as_str() {
        "-h" | "--help" => Outcome::printed(VM_HELP),
        "preflight" => command(rest, &HOST_FLAGS, VM_PREFLIGHT_HELP, preflight_vm),
        "plan" => command(rest, &HOST_FLAGS, VM_PLAN_HELP, plan_vm),
        "start" => command(rest, &HOST_FLAGS, VM_START_HELP, start_vm),
        "stop" => command(rest, &VM_STOP_FLAGS, VM_STOP_HELP, stop_vm),
        "pause" => command(rest, &HOST_FLAGS, VM_PAUSE_HELP, pause_vm),
        "resume" => command(rest, &HOST_FLAGS, VM_RESUME_HELP, resume_vm),
        "status" => command(rest, &HOST_FLAGS, VM_STATUS_HELP, show_vm_status),
        "health" => command(rest, &HOST_FLAGS, VM_HEALTH_HELP, show_vm_health),
        _ => Outcome::usage(&format!("unknown vm command: {verb}"), VM_HELP),
    }
}

fn dispatch_arbiter(arguments: &[String]) -> Outcome {
    let Some((verb, rest)) = arguments.split_first() else {
        return Outcome::usage("an arbiter command is required", ARBITER_HELP);
    };
    match verb.as_str() {
        "-h" | "--help" => Outcome::printed(ARBITER_HELP),
        "status" => command(rest, &HOST_FLAGS, ARBITER_STATUS_HELP, |flags| {
            ask_arbiter(flags, &arbiter::Command::Status)
        }),
        "health" => command(rest, &HOST_FLAGS, ARBITER_HEALTH_HELP, |flags| {
            ask_arbiter(flags, &arbiter::Command::Health)
        }),
        "switch" => command(rest, &SWITCH_FLAGS, ARBITER_SWITCH_HELP, switch_host),
        "recover" => command(rest, &HOST_FLAGS, ARBITER_RECOVER_HELP, |flags| {
            ask_arbiter(flags, &arbiter::Command::Recover)
        }),
        "serve" => command(rest, &SERVE_FLAGS, ARBITER_SERVE_HELP, serve_arbiter),
        _ => Outcome::usage(&format!("unknown arbiter command: {verb}"), ARBITER_HELP),
    }
}

type UsageError = String;

fn command(
    arguments: &[String],
    accepted: &[Flag],
    help: &str,
    execute: fn(&Flags) -> Result<Outcome, UsageError>,
) -> Outcome {
    let result = parse(arguments, accepted).and_then(|parsed| match parsed {
        Parsed::Help => Ok(Outcome::printed(help)),
        Parsed::Flags(flags) => execute(&flags),
    });
    result.unwrap_or_else(|message| Outcome::usage(&message, help))
}

fn validate_image(flags: &Flags) -> Result<Outcome, UsageError> {
    let json = flags.has(JSON);
    let source = Source::new(flags.path(CONFIG), flags.path(MKOSI_DIR));
    Ok(match source.validate() {
        Err(problems) => Outcome::failure(json, &problems),
        Ok(definition) => {
            let mut text = format!(
                "{} matches {}\n",
                source.config.display(),
                source.mkosi_directory.display()
            );
            for warning in &definition.warnings {
                text.push_str(&format!("warning: {warning}\n"));
            }
            let document = json!({
                "ok": true,
                "config": source.config,
                "mkosi_dir": source.mkosi_directory,
                "problems": [],
                "warnings": definition.warnings,
            });
            Outcome::success(json, text, &document)
        }
    })
}

fn architecture(flags: &Flags) -> Result<Architecture, UsageError> {
    let text = flags.required(ARCH)?;
    Architecture::parse(text).ok_or_else(|| format!("{ARCH} must be arm64 or amd64, not {text:?}"))
}

fn plan_image(flags: &Flags) -> Result<Outcome, UsageError> {
    let host = HostSize::from_flags(flags.number(RAM_GIB)?, flags.number(DISK_GIB)?)?;
    with_plan(flags, host, |json, plan| {
        Outcome::success(json, plan.describe(), &json!({"ok": true, "plan": plan}))
    })
}

fn build_image(flags: &Flags) -> Result<Outcome, UsageError> {
    let dry_run = flags.has(DRY_RUN);
    with_plan(flags, None, |json, plan| {
        if dry_run {
            let document = json!({"ok": true, "dry_run": true, "plan": plan});
            return Outcome::success(json, plan.describe(), &document);
        }
        match build::build(plan) {
            Err(problem) => Outcome::failure(json, &[problem]),
            Ok(report) => {
                let mut text = format!(
                    "built {} with {} {}\n",
                    plan.artifacts.disk.display(),
                    report.kernel_package,
                    report.kernel_version
                );
                if let Some(raw) = &report.raw_kernel {
                    text.push_str(&format!("raw kernel {}\n", raw.path.display()));
                }
                let raw_kernel = report.raw_kernel.map(|raw| {
                    json!({
                        "path": raw.path,
                        "source_kind": raw.source_kind.as_str(),
                        "sha256": raw.sha256,
                    })
                });
                let document = json!({
                    "ok": true,
                    "dry_run": false,
                    "plan": plan,
                    "kernel": {
                        "package": report.kernel_package,
                        "version": report.kernel_version,
                    },
                    "raw_kernel": raw_kernel,
                });
                Outcome::success(json, text, &document)
            }
        }
    })
}

fn with_plan(
    flags: &Flags,
    host: Option<HostSize>,
    execute: impl FnOnce(bool, &BuildPlan) -> Outcome,
) -> Result<Outcome, UsageError> {
    let architecture = architecture(flags)?;
    let json = flags.has(JSON);
    let source = Source::new(flags.path(CONFIG), flags.path(MKOSI_DIR));
    let plan = |definition: Definition| {
        let output_directory = flags.path(OUTPUT_DIR);
        BuildPlan::new(&source, &definition, architecture, output_directory, host)
            .map_err(|problem| vec![problem])
    };
    Ok(match source.validate().and_then(plan) {
        Ok(plan) => execute(json, &plan),
        Err(problems) => Outcome::failure(json, &problems),
    })
}

fn unwrap_kernel_file(flags: &Flags) -> Result<Outcome, UsageError> {
    let input = PathBuf::from(flags.required(INPUT)?);
    let output = match (flags.path(OUTPUT), flags.has(CHECK_ONLY)) {
        (Some(_), true) => return Err(format!("{OUTPUT} and {CHECK_ONLY} exclude each other")),
        (None, true) => None,
        (Some(output), false) => Some(output),
        (None, false) => {
            let mut output = input.clone().into_os_string();
            output.push(".Image");
            Some(output.into())
        }
    };
    if output
        .as_ref()
        .is_some_and(|output| is_same_file(&input, output))
    {
        return Err(format!("{OUTPUT} must not replace {INPUT}"));
    }

    let json = flags.has(JSON);
    let unwrapped = read_kernel_file(&input).and_then(|bytes| {
        let kernel =
            unwrap_kernel(&bytes).map_err(|error| format!("{}: {error}", input.display()))?;
        if let Some(output) = &output {
            write_image(output, &kernel)?;
        }
        Ok(kernel)
    });
    Ok(match unwrapped {
        Err(problem) => Outcome::failure(json, &[problem]),
        Ok(kernel) => {
            let destination = output.as_ref().map_or_else(
                || "not written".to_owned(),
                |output| output.display().to_string(),
            );
            let text = format!(
                "source     {}\nsize       {}\npage size  {}\nsha256     {}\noutput     {destination}\n",
                kernel.source_kind.as_str(),
                kernel.image.len(),
                kernel.page_size.as_str(),
                kernel.sha256,
            );
            let document = json!({
                "ok": true,
                "input": input,
                "output": output,
                "source_kind": kernel.source_kind.as_str(),
                "uncompressed_size": kernel.image.len(),
                "flags": kernel.flags,
                "page_size": kernel.page_size.as_str(),
                "sha256": kernel.sha256,
            });
            Outcome::success(json, text, &document)
        }
    })
}

fn is_same_file(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn run_doctor(flags: &Flags) -> Result<Outcome, UsageError> {
    let promote = flags.has(PROMOTE);
    let skip_network = flags.has(SKIP_NETWORK);
    if promote && skip_network {
        return Err(format!(
            "{PROMOTE} needs the checks that {SKIP_NETWORK} skips"
        ));
    }
    let minimum_kernel = flags
        .text(MIN_KERNEL)
        .map_or_else(|| Ok(MinimumKernel::floor()), MinimumKernel::parse)?;
    let work_dir = flags
        .path(WORK_DIR)
        .unwrap_or_else(|| WORKSPACE_ROOT.into());
    let work_dir = absolute(&work_dir)
        .map_err(|error| format!("cannot resolve {}: {error}", work_dir.display()))?;
    let options = Options {
        promote,
        skip_network,
        minimum_kernel,
        work_dir,
    };
    let report = doctor::examine(&doctor::system::SystemBackend, &options);
    let stdout = if flags.has(JSON) {
        render(&json!(report))
    } else {
        report.describe()
    };
    Ok(Outcome {
        status: if report.ok {
            Status::Success
        } else {
            Status::Failure
        },
        stdout,
        stderr: String::new(),
    })
}

fn with_host(
    flags: &Flags,
    execute: impl FnOnce(bool, &HostConfig) -> Result<Outcome, String>,
) -> Result<Outcome, UsageError> {
    let path = PathBuf::from(flags.required(CONFIG)?);
    let json = flags.has(JSON);
    let outcome = HostConfig::load(&path)
        .and_then(|config| execute(json, &config).map_err(|problem| vec![problem]));
    Ok(outcome.unwrap_or_else(|problems| Outcome::failure(json, &problems)))
}

fn validate_host(flags: &Flags) -> Result<Outcome, UsageError> {
    let path = flags.required(CONFIG)?.to_owned();
    with_host(flags, |json, config| {
        let document = json!({
            "ok": true,
            "config": path,
            "problems": [],
            "toml": config.to_toml_string()?,
        });
        Ok(Outcome::success(
            json,
            format!("{path} is valid\n"),
            &document,
        ))
    })
}

fn render_firewall(flags: &Flags) -> Result<Outcome, UsageError> {
    let backend = match flags.text(BACKEND) {
        None => None,
        Some(text) => Some(
            FirewallBackend::parse(text)
                .ok_or_else(|| format!("{BACKEND} must be nftables or pf, not {text:?}"))?,
        ),
    };
    let is_checked = flags.has(CHECK);
    with_host(flags, |json, config| {
        let backend = backend.unwrap_or(config.firewall.backend);
        let firewall = config.firewall.for_backend(backend);
        let network = &config.network;
        let (rules, nat_rule, parent_rules) = match backend {
            FirewallBackend::Nftables => (render_nftables(&firewall, network)?, None, Vec::new()),
            FirewallBackend::Pf => (
                pf::render_pf(&firewall, network)?,
                pf::nat_rule(&firewall, network),
                pf::parent_rules(&firewall, network),
            ),
        };
        let check = if is_checked {
            Some(check_syntax(&SystemInspector, backend, &rules)?)
        } else {
            None
        };
        if json {
            let document = json!({
                "ok": true,
                "backend": backend,
                "boundary": firewall.boundary_name(),
                "rules": rules,
                "nat_rule": nat_rule,
                "parent_rules": parent_rules,
                "check": check,
            });
            return Ok(Outcome::printed(render(&document)));
        }
        let mut notes = String::new();
        if !parent_rules.is_empty() {
            notes.push_str("the main pf ruleset needs these lines in its matching sections:\n");
            for rule in &parent_rules {
                notes.push_str(&format!("  {rule}\n"));
            }
        }
        if let Some(check) = check {
            notes.push_str(&format!("{check}\n"));
        }
        Ok(Outcome {
            status: Status::Success,
            stdout: rules,
            stderr: notes,
        })
    })
}

fn preflight_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let preflight = system_driver(config).preflight();
        let is_ready = preflight.require().is_ok();
        Ok(Outcome::report(
            json,
            is_ready,
            describe_preflight(&preflight),
            json!(preflight),
        ))
    })
}

fn describe_preflight(preflight: &Preflight) -> String {
    let mut text = String::new();
    for check in &preflight.checks {
        let verdict = if check.ok { "ok" } else { "fail" };
        text.push_str(&format!(
            "{verdict:<4}  {:<18}  {}\n",
            check.id, check.detail
        ));
    }
    for warning in &preflight.warnings {
        text.push_str(&format!("warning: {warning}\n"));
    }
    text
}

fn plan_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let plan = system_driver(config).plan();
        let blockers = plan.problems();
        let command = plan
            .command
            .as_ref()
            .ok_or_else(|| blockers.join("; "))?
            .iter()
            .map(|word| shell_word(word))
            .collect::<Vec<_>>()
            .join(" ");
        let mut text = format!("{command}\n");
        for blocker in &blockers {
            text.push_str(&format!("blocked by {blocker}\n"));
        }
        for warning in &plan.warnings {
            text.push_str(&format!("warning: {warning}\n"));
        }
        let document = json!({"ok": true, "plan": plan, "blockers": blockers});
        Ok(Outcome::success(json, text, &document))
    })
}

fn shell_word(word: &str) -> String {
    let is_plain =
        |character: char| character.is_ascii_alphanumeric() || "-_./:=,@%+".contains(character);
    if !word.is_empty() && word.chars().all(is_plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

fn start_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    change_vm(flags, |config, driver| {
        arbiter::require_vm_may_start(config)?;
        driver.start()
    })
}

fn pause_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    change_vm(flags, |_, driver| driver.pause())
}

fn resume_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    change_vm(flags, |config, driver| {
        arbiter::require_vm_may_start(config)?;
        driver.resume()
    })
}

fn stop_vm(flags: &Flags) -> Result<Outcome, UsageError> {
    let force = flags.has(FORCE);
    with_host(flags, |json, config| {
        let timeout = Duration::from_secs(config.timeouts.vm_shutdown_timeout_secs);
        let method = control_vm(config, |driver| driver.stop(timeout, force))?;
        let document = json!({"ok": true, "state": VmState::Stopped, "method": method});
        Ok(Outcome::success(
            json,
            format!("the VM is stopped ({method})\n"),
            &document,
        ))
    })
}

fn change_vm(
    flags: &Flags,
    change: fn(&HostConfig, &dyn HypervisorDriver) -> Result<VmStatus, String>,
) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let status = control_vm(config, |driver| change(config, driver))?;
        Ok(report_vm(
            json,
            true,
            status.state,
            &status.detail,
            &json!(status),
        ))
    })
}

fn control_vm<T>(
    config: &HostConfig,
    action: impl FnOnce(&dyn HypervisorDriver) -> Result<T, String>,
) -> Result<T, String> {
    let _arbiter =
        arbiter::claim(config)?.ok_or("host arbiter daemon is active; use `nue arbiter switch`")?;
    let state = StateDirectory::new(&config.host.state_dir);
    let _host = FileLock::acquire(&state.host_lock())?
        .ok_or("another nue process is changing this host")?;
    action(system_driver(config).as_ref())
}

fn report_vm(json: bool, ok: bool, state: VmState, detail: &str, document: &Json) -> Outcome {
    let text = format!("the VM is {state}: {detail}\n");
    Outcome::report(json, ok, text, document.clone())
}

fn show_vm_status(flags: &Flags) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let status = system_driver(config).status()?;
        let is_known = status.state != VmState::Unknown;
        Ok(report_vm(
            json,
            is_known,
            status.state,
            &status.detail,
            &json!(status),
        ))
    })
}

fn show_vm_health(flags: &Flags) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let health = system_driver(config).health()?;
        Ok(report_vm(
            json,
            health.healthy,
            health.state,
            &health.detail,
            &json!(health),
        ))
    })
}

fn switch_host(flags: &Flags) -> Result<Outcome, UsageError> {
    let profile = flags
        .text(PROFILE)
        .map(|name| Slug::try_from(name.to_owned()))
        .transpose()
        .map_err(|problem| format!("{PROFILE}: {problem}"))?;
    let mode = flags.required(MODE)?;
    if profile.is_some() && mode != "inference" {
        return Err(format!("{PROFILE} needs {MODE} inference"));
    }
    let target = match mode {
        "wild" => Target::Wild,
        "inference" => Target::Inference(profile),
        "parked" => Target::Parked,
        _ => {
            return Err(format!(
                "{MODE} must be wild, inference or parked, not {mode:?}"
            ));
        }
    };
    let hard_stop = flags.has(HARD_STOP);
    ask_arbiter(flags, &arbiter::Command::Switch { target, hard_stop })
}

fn ask_arbiter(flags: &Flags, command: &arbiter::Command) -> Result<Outcome, UsageError> {
    with_host(flags, |json, config| {
        let (status, document) = arbiter::ask(config, command)?;
        if let Some(message) = document["error"]["message"].as_str() {
            return Err(message.to_owned());
        }
        let text = match command {
            arbiter::Command::Health => describe_arbiter_health(&document),
            _ => describe_arbiter_status(&document),
        };
        Ok(Outcome::report(json, status == 200, text, document))
    })
}

fn describe_arbiter_status(status: &Json) -> String {
    let word = |value: &Json| match value {
        Json::Null => "none".to_owned(),
        Json::Bool(value) => (if *value { "yes" } else { "no" }).to_owned(),
        Json::String(text) => text.clone(),
        value => value.to_string(),
    };
    let operation = &status["active_operation"];
    let operation = if operation.is_null() {
        "none".to_owned()
    } else {
        format!(
            "{} to {}, phase {}",
            word(&operation["source"]),
            word(&operation["target"]),
            word(&operation["phase"])
        )
    };
    [
        ("state", word(&status["state"])),
        ("profile", word(&status["profile"])),
        ("generation", word(&status["generation"])),
        ("accepting turns", word(&status["accepting_turns"])),
        ("vm", word(&status["vm"]["state"])),
        ("operation", operation),
        ("last error", word(&status["last_error"])),
    ]
    .iter()
    .map(|(name, value)| format!("{name:<16} {value}\n"))
    .collect()
}

fn describe_arbiter_health(health: &Json) -> String {
    let problems = health["problems"].as_array().map_or(&[][..], Vec::as_slice);
    if problems.is_empty() {
        return format!(
            "healthy: the host matches the arbiter state {}\n",
            health["state"].as_str().unwrap_or("unknown")
        );
    }
    problems
        .iter()
        .filter_map(Json::as_str)
        .map(|problem| format!("unhealthy: {problem}\n"))
        .collect()
}

fn serve_arbiter(flags: &Flags) -> Result<Outcome, UsageError> {
    let limit = flags.has(ONCE).then_some(1);
    with_host(flags, |_, config| {
        arbiter::serve(config, limit)?;
        Ok(Outcome::printed(""))
    })
}

#[cfg(test)]
mod tests {
    use super::{Outcome, Status, run, shell_word};

    fn nue(arguments: &[&str]) -> Outcome {
        run(arguments.iter().map(Into::into))
    }

    #[test]
    fn every_command_prints_its_own_help() {
        for (arguments, usage) in [
            (&[][..], "Usage: nue [OPTIONS]"),
            (&["--help"], "Usage: nue [OPTIONS]"),
            (&["-h"], "Usage: nue [OPTIONS]"),
            (&["image", "--help"], "Usage: nue image <COMMAND>"),
            (&["image", "-h"], "Usage: nue image <COMMAND>"),
            (
                &["image", "validate", "--help"],
                "Usage: nue image validate",
            ),
            (&["image", "plan", "--help"], "Usage: nue image plan"),
            (&["image", "build", "--help"], "Usage: nue image build"),
            (
                &["image", "unwrap-kernel", "-h"],
                "Usage: nue image unwrap-kernel",
            ),
            (&["host", "--help"], "Usage: nue host <COMMAND>"),
            (&["host", "validate", "--help"], "Usage: nue host validate"),
            (&["firewall", "-h"], "Usage: nue firewall <COMMAND>"),
            (
                &["firewall", "render", "--help"],
                "Usage: nue firewall render",
            ),
            (&["vm", "--help"], "Usage: nue vm <COMMAND>"),
            (&["vm", "preflight", "-h"], "Usage: nue vm preflight"),
            (&["vm", "plan", "-h"], "Usage: nue vm plan"),
            (&["vm", "start", "-h"], "Usage: nue vm start"),
            (&["vm", "stop", "--help"], "Usage: nue vm stop"),
            (&["vm", "pause", "-h"], "Usage: nue vm pause"),
            (&["vm", "resume", "-h"], "Usage: nue vm resume"),
            (&["vm", "status", "-h"], "Usage: nue vm status"),
            (&["vm", "health", "-h"], "Usage: nue vm health"),
            (&["arbiter", "--help"], "Usage: nue arbiter <COMMAND>"),
            (&["arbiter", "status", "-h"], "Usage: nue arbiter status"),
            (&["arbiter", "health", "-h"], "Usage: nue arbiter health"),
            (&["arbiter", "switch", "-h"], "Usage: nue arbiter switch"),
            (&["arbiter", "recover", "-h"], "Usage: nue arbiter recover"),
            (&["arbiter", "serve", "-h"], "Usage: nue arbiter serve"),
            (&["doctor", "--json", "--help"], "Usage: nue doctor"),
        ] {
            let outcome = nue(arguments);
            assert_eq!(outcome.status, Status::Success, "{arguments:?}");
            assert!(outcome.stdout.starts_with(usage), "{arguments:?}");
            assert!(outcome.stderr.is_empty());
        }
    }

    #[test]
    fn planned_commands_can_be_pasted_into_a_shell() {
        for (word, quoted) in [
            ("--disk", "--disk"),
            ("path=/srv/a.raw,direct=on", "path=/srv/a.raw,direct=on"),
            ("root=LABEL=x rw", "'root=LABEL=x rw'"),
            ("it's", r"'it'\''s'"),
            ("$(id)", "'$(id)'"),
            ("", "''"),
        ] {
            assert_eq!(shell_word(word), quoted);
        }
    }

    #[test]
    fn version_prints_the_package_version() {
        for flag in ["-V", "--version"] {
            assert_eq!(
                nue(&[flag]).stdout,
                format!("nue {}\n", env!("CARGO_PKG_VERSION"))
            );
        }
    }

    #[test]
    fn usage_errors_name_the_mistake_and_exit_two() {
        for (arguments, message) in [
            (&["--nope"][..], "unknown arguments: --nope"),
            (&["--help", "extra"], "unknown arguments"),
            (&["image"], "an image command is required"),
            (&["image", "destroy"], "unknown image command: destroy"),
            (&["image", "validate", "--nope"], "unknown argument: --nope"),
            (&["image", "plan"], "--arch is required"),
            (&["image", "plan", "--arch", "riscv64"], "--arch must be"),
            (
                &["image", "plan", "--arch", "arm64", "--ram-gib", "x"],
                "--ram-gib needs",
            ),
            (
                &["image", "plan", "--arch", "arm64", "--ram-gib", "64"],
                "together",
            ),
            (&["image", "build", "--ram-gib", "64"], "unknown argument"),
            (&["image", "unwrap-kernel"], "--input is required"),
            (
                &[
                    "image",
                    "unwrap-kernel",
                    "--input",
                    "a",
                    "--output",
                    "b",
                    "--check-only",
                ],
                "exclude each other",
            ),
            (
                &["image", "unwrap-kernel", "--input", "a", "--output", "a"],
                "must not replace",
            ),
            (
                &["doctor", "--promote", "--skip-network"],
                "--promote needs",
            ),
            (
                &["doctor", "--min-kernel", "7.0.0-31.30"],
                "below the hard floor",
            ),
            (
                &["doctor", "--min-kernel", "latest"],
                "unsupported kernel version",
            ),
            (&["host"], "a host command is required"),
            (&["host", "apply"], "unknown host command: apply"),
            (&["host", "validate"], "--config is required"),
            (&["firewall"], "a firewall command is required"),
            (&["firewall", "load"], "unknown firewall command: load"),
            (&["firewall", "render"], "--config is required"),
            (
                &["firewall", "render", "--config", "a", "--backend", "ufw"],
                "--backend must be nftables or pf",
            ),
            (&["vm"], "a vm command is required"),
            (&["vm", "destroy"], "unknown vm command: destroy"),
            (&["vm", "start"], "--config is required"),
            (
                &["vm", "start", "--config", "a", "--force"],
                "unknown argument: --force",
            ),
            (&["arbiter"], "an arbiter command is required"),
            (&["arbiter", "steal"], "unknown arbiter command: steal"),
            (&["arbiter", "status"], "--config is required"),
            (&["arbiter", "serve"], "--config is required"),
            (
                &["arbiter", "switch", "--config", "a"],
                "--mode is required",
            ),
            (
                &["arbiter", "switch", "--config", "a", "--mode", "both"],
                "--mode must be wild, inference or parked",
            ),
            (
                &[
                    "arbiter",
                    "switch",
                    "--config",
                    "a",
                    "--mode",
                    "wild",
                    "--profile",
                    "large",
                ],
                "--profile needs --mode inference",
            ),
            (
                &[
                    "arbiter",
                    "switch",
                    "--config",
                    "a",
                    "--mode",
                    "inference",
                    "--profile",
                    "a b",
                ],
                "--profile: ",
            ),
        ] {
            let outcome = nue(arguments);
            assert_eq!(outcome.status, Status::Usage, "{arguments:?}");
            assert!(outcome.stderr.contains(message), "{}", outcome.stderr);
            assert!(outcome.stdout.is_empty());
        }
    }
}
