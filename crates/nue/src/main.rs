mod arbiter;
mod args;
mod cli;
mod doctor;
mod files;
mod host;
mod hypervisor;
mod image;
mod network;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let outcome = cli::run(env::args_os().skip(1));
    let printed = io::stdout()
        .write_all(outcome.stdout.as_bytes())
        .and_then(|()| io::stdout().flush())
        .and_then(|()| io::stderr().write_all(outcome.stderr.as_bytes()));
    if printed.is_err() {
        return ExitCode::from(cli::Status::Failure as u8);
    }
    ExitCode::from(outcome.status as u8)
}
