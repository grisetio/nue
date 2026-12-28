use crate::args::{Flag, Flags, Parsed, parse, switch, value};
use crate::doctor::{self, Options};
use crate::image::build::{self, read_kernel_file, write_image};
use crate::image::kernel::unwrap_kernel;
use crate::image::manifest::{Architecture, WORKSPACE_ROOT};
use crate::image::plan::{BuildPlan, Definition, HostSize, Source};
use crate::image::version::MinimumKernel;
use serde_json::{Value as Json, json};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf, absolute};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const ROOT_HELP: &str = "\
Usage: nue [OPTIONS] [COMMAND]

Elastic personal compute pool for coding agents and local inference.

Commands:
  image   Validate, plan and build the Wild VM image
  doctor  Check that this machine is ready for unattended agents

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

#[cfg(test)]
mod tests {
    use super::{Outcome, Status, run};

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
            (&["doctor", "--json", "--help"], "Usage: nue doctor"),
        ] {
            let outcome = nue(arguments);
            assert_eq!(outcome.status, Status::Success, "{arguments:?}");
            assert!(outcome.stdout.starts_with(usage), "{arguments:?}");
            assert!(outcome.stderr.is_empty());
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
        ] {
            let outcome = nue(arguments);
            assert_eq!(outcome.status, Status::Usage, "{arguments:?}");
            assert!(outcome.stderr.contains(message), "{}", outcome.stderr);
            assert!(outcome.stdout.is_empty());
        }
    }
}
