use std::env;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help_text() -> &'static str {
    "Usage: nue [OPTIONS]\n\nElastic personal compute pool for coding agents and local inference.\n\nOptions:\n  -h, --help     Show this help message\n  -V, --version  Show the version\n"
}

fn run<I>(args: I) -> Result<String, String>
where
    I: IntoIterator<Item = String>,
{
    let collected: Vec<String> = args.into_iter().collect();
    match collected.as_slice() {
        [] => Ok(help_text().to_owned()),
        [flag] if flag == "-h" || flag == "--help" => Ok(help_text().to_owned()),
        [flag] if flag == "-V" || flag == "--version" => Ok(format!("nue {VERSION}\n")),
        other => Err(format!(
            "unknown arguments: {}\n\n{}",
            other.join(" "),
            help_text()
        )),
    }
}

fn main() -> ExitCode {
    match run(env::args().skip(1)) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprint!("{message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{VERSION, run};

    #[test]
    fn help_renders_usage() {
        let out = run(["--help".to_owned()]).expect("help succeeds");
        assert!(out.contains("Usage: nue [OPTIONS]"));
        assert!(out.contains("--version"));
    }

    #[test]
    fn version_renders_package_version() {
        let out = run(["--version".to_owned()]).expect("version succeeds");
        assert_eq!(out, format!("nue {VERSION}\n"));
    }

    #[test]
    fn unknown_flag_returns_error() {
        let err = run(["--nope".to_owned()]).expect_err("unknown flag fails");
        assert!(err.contains("unknown arguments: --nope"));
    }
}
