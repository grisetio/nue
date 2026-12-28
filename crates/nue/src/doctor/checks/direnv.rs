use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::mkosi::direnv_prefixes;
use serde_json::Value as Json;
use std::path::{Path, PathBuf};

const PROBE_VARIABLE: &str = "NUE_DOCTOR_PROBE";
const LOADED_STATE_VARIABLES: [&str; 4] =
    ["DIRENV_DIR", "DIRENV_FILE", "DIRENV_DIFF", "DIRENV_WATCHES"];
const EXPORT_TIMEOUT_SECONDS: u64 = 30;

pub fn direnv(probe: &Probe) -> CheckResult {
    let version = probe
        .backend
        .run(&Invocation::new("direnv", ["version"]))
        .required("direnv version")?
        .text();
    let work_dir = &probe.options.work_dir;
    let config = effective_config(probe)?;
    check_approval(probe, &config, work_dir)?;

    let scratch = probe
        .backend
        .scratch(Some(work_dir))
        .map_err(|error| format!("cannot write to {}: {error}", work_dir.display()))?;
    let token = probe.backend.token();
    probe
        .backend
        .write(
            &scratch.path().join(".envrc"),
            format!("export {PROBE_VARIABLE}={token}\n").as_bytes(),
        )
        .map_err(|error| format!("cannot write .envrc: {error}"))?;
    let export = LOADED_STATE_VARIABLES.into_iter().fold(
        Invocation::new("direnv", ["export", "json"])
            .in_directory(scratch.path())
            .within_seconds(EXPORT_TIMEOUT_SECONDS),
        Invocation::unset,
    );
    let output = probe
        .backend
        .run(&export)
        .required("direnv export json")?
        .text();
    let exported: Json = serde_json::from_str(&output)
        .map_err(|error| format!("direnv export json is not JSON: {error}"))?;
    if exported.get(PROBE_VARIABLE).and_then(Json::as_str) != Some(token.as_str()) {
        return Err(format!(
            "direnv did not load an .envrc in {}",
            work_dir.display()
        ));
    }
    Ok(Verdict::Healthy(format!(
        "direnv {version} loads {} through {}",
        work_dir.display(),
        config.display()
    )))
}

fn effective_config(probe: &Probe) -> Result<PathBuf, String> {
    let directory = match probe.backend.variable("DIRENV_CONFIG") {
        Some(directory) => PathBuf::from(directory),
        None => match probe.backend.variable("XDG_CONFIG_HOME") {
            Some(directory) => PathBuf::from(directory).join("direnv"),
            None => probe.backend.account()?.home.join(".config/direnv"),
        },
    };
    Ok(directory.join("direnv.toml"))
}

fn check_approval(probe: &Probe, config: &Path, work_dir: &Path) -> Result<(), String> {
    let text = probe
        .backend
        .read(config)
        .map_err(|error| format!("cannot read {}: {error}", config.display()))?;
    let parsed: toml::Table = text
        .parse()
        .map_err(|error| format!("{} is not valid TOML: {error}", config.display()))?;
    let approved = direnv_prefixes(&parsed)
        .iter()
        .any(|prefix| work_dir.starts_with(prefix));
    if approved {
        Ok(())
    } else {
        Err(format!(
            "{} does not approve {}",
            config.display(),
            work_dir.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::mock::{assert_check, exited};

    #[test]
    fn the_workspace_must_be_approved() {
        assert_check("env.direnv", Status::Ok, "/etc/direnv/direnv.toml", |_| {});
        for config in [
            "",
            "[whitelist]\n",
            "[whitelist]\nprefix = [\"/workspace\", \"/srv\"]\n",
        ] {
            assert_check("env.direnv", Status::Fail, "does not approve", |backend| {
                backend.file("/etc/direnv/direnv.toml", config);
            });
        }
        assert_check("env.direnv", Status::Fail, "not valid TOML", |backend| {
            backend.file("/etc/direnv/direnv.toml", "[whitelist");
        });
        assert_check("env.direnv", Status::Fail, "cannot read", |backend| {
            backend.remove("/etc/direnv/direnv.toml");
        });
    }

    #[test]
    fn the_effective_config_follows_the_environment() {
        const APPROVED: &str = "[whitelist]\nprefix = [\"/work\"]\n";
        assert_check(
            "env.direnv",
            Status::Ok,
            "/home/agent/.config/direnv/direnv.toml",
            |backend| {
                backend.variables.remove("DIRENV_CONFIG");
                backend.file("/home/agent/.config/direnv/direnv.toml", APPROVED);
            },
        );
        assert_check(
            "env.direnv",
            Status::Ok,
            "/xdg/direnv/direnv.toml",
            |backend| {
                backend.variables.remove("DIRENV_CONFIG");
                backend
                    .variables
                    .insert("XDG_CONFIG_HOME", "/xdg".to_owned());
                backend.file("/xdg/direnv/direnv.toml", APPROVED);
            },
        );
    }

    #[test]
    fn direnv_must_export_the_probe() {
        assert_check("env.direnv", Status::Fail, "direnv version", |backend| {
            backend.missing_command("direnv");
        });
        assert_check(
            "env.direnv",
            Status::Fail,
            "export json failed",
            |backend| {
                backend.fail_command("direnv export json");
            },
        );
        assert_check("env.direnv", Status::Fail, "not JSON", |backend| {
            backend.command("direnv export json", exited(0, ""));
        });
        assert_check("env.direnv", Status::Fail, "did not load", |backend| {
            backend.command("direnv export json", exited(0, "{\"OTHER\":\"1\"}"));
        });
    }
}
