use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};

const VERSION_COMMANDS: [&str; 3] = ["claude", "codex", "agy"];
const ACP_USAGE: &str = "agy acp";
const TIMEOUT_SECONDS: u64 = 30;

pub fn clis(probe: &Probe) -> CheckResult {
    let mut versions = Vec::new();
    let mut problems = Vec::new();
    for program in VERSION_COMMANDS {
        match answer(probe, program, &["--version"]) {
            Ok(output) => {
                let version = output.lines().next().unwrap_or_default();
                versions.push(if version.starts_with(program) {
                    version.to_owned()
                } else {
                    format!("{program} {version}")
                });
            }
            Err(problem) => problems.push(problem),
        }
    }
    match answer(probe, "agy", &["acp", "--help"]) {
        Ok(help) if help.contains(ACP_USAGE) => {}
        Ok(_) => problems.push(format!("agy acp --help does not describe {ACP_USAGE:?}")),
        Err(problem) => problems.push(problem),
    }
    if problems.is_empty() {
        Ok(Verdict::Healthy(versions.join(", ")))
    } else {
        Err(problems.join("; "))
    }
}

fn answer(probe: &Probe, program: &str, arguments: &[&str]) -> Result<String, String> {
    let invocation =
        Invocation::new(program, arguments.iter().copied()).within_seconds(TIMEOUT_SECONDS);
    let action = invocation.command_line();
    let execution = probe.backend.run(&invocation).required(&action)?;
    [execution.stdout, execution.stderr]
        .iter()
        .map(|output| String::from_utf8_lossy(output).trim().to_owned())
        .find(|output| !output.is_empty())
        .ok_or_else(|| format!("{action} printed nothing"))
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::backend::Execution;
    use crate::doctor::mock::{assert_check, exited};

    #[test]
    fn every_provider_cli_must_answer() {
        assert_check("providers.clis", Status::Ok, "claude 2.1.0", |_| {});
        for command in [
            "claude --version",
            "codex --version",
            "agy --version",
            "agy acp --help",
        ] {
            assert_check("providers.clis", Status::Fail, command, |backend| {
                backend.fail_command(command);
            });
            assert_check("providers.clis", Status::Fail, "did not start", |backend| {
                backend.missing_command(command);
            });
            assert_check(
                "providers.clis",
                Status::Fail,
                "printed nothing",
                |backend| {
                    backend.command(command, exited(0, "\n"));
                },
            );
        }
    }

    #[test]
    fn the_agent_protocol_must_be_described_on_either_stream() {
        assert_check("providers.clis", Status::Ok, "claude 2.1.0", |backend| {
            backend.command(
                "agy acp --help",
                Execution {
                    stderr: b"Usage: agy acp\n".to_vec(),
                    ..exited(0, "")
                },
            );
        });
        assert_check(
            "providers.clis",
            Status::Fail,
            "does not describe \"agy acp\"",
            |backend| {
                backend.command("agy acp --help", exited(0, "Usage: agy [command]\n"));
            },
        );
    }
}
