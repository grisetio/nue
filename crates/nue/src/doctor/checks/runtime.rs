use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};
use std::path::Path;

const CONTAINER_TIMEOUT_SECONDS: u64 = 120;
const BUILD_TIMEOUT_SECONDS: u64 = 120;
const EMPTY_TAR_BYTES: usize = 10_240;
const HOST_RUNTIME_DIRECTORIES: [&str; 5] = ["/bin", "/lib", "/lib64", "/usr", "/nix/store"];
const CONTAINER_WORKLOAD: &str =
    r#"echo "$1" >/nue-probe && read -r seen </nue-probe && echo "$seen""#;

pub fn docker(probe: &Probe) -> CheckResult {
    let version = probe
        .backend
        .run(&Invocation::new(
            "docker",
            ["info", "--format", "{{.ServerVersion}}"],
        ))
        .required("docker info")?
        .text();
    if version.is_empty() {
        return Err("docker info reports no server".to_owned());
    }
    if probe.backend.is_linux() {
        run_offline_container(probe)?;
    } else if probe.options.skip_network {
        return Ok(Verdict::Skipped(
            "the container image needs the network".to_owned(),
        ));
    } else {
        let hello = Invocation::new("docker", ["run", "--rm", "hello-world"])
            .within_seconds(CONTAINER_TIMEOUT_SECONDS);
        probe.backend.run(&hello).required("docker run")?;
    }
    Ok(Verdict::Healthy(format!(
        "Docker {version} runs containers"
    )))
}

fn run_offline_container(probe: &Probe) -> Result<(), String> {
    let token = probe.backend.token();
    let image = format!("nue-doctor-probe:{token}");
    let import = Invocation::new("docker", ["import", "-", &image])
        .with_input(vec![0; EMPTY_TAR_BYTES])
        .within_seconds(CONTAINER_TIMEOUT_SECONDS);
    probe.backend.run(&import).required("docker import")?;

    let container = format!("nue-doctor-{token}");
    let workload = run_workload(probe, &image, &container, &token);
    if workload.is_err() {
        probe
            .backend
            .run(&Invocation::new("docker", ["rm", "--force", &container]));
    }
    let cleanup = probe
        .backend
        .run(
            &Invocation::new("docker", ["image", "rm", "--force", &image])
                .within_seconds(CONTAINER_TIMEOUT_SECONDS),
        )
        .required("docker image rm");
    workload?;
    cleanup.map(drop)
}

fn run_workload(probe: &Probe, image: &str, container: &str, token: &str) -> Result<(), String> {
    let mut arguments: Vec<String> = ["run", "--rm", "--network", "none", "--name", container]
        .map(str::to_owned)
        .into();
    for directory in HOST_RUNTIME_DIRECTORIES {
        let exists = probe
            .backend
            .entry(Path::new(directory))
            .is_ok_and(|entry| entry.is_some());
        if exists {
            arguments.push("--volume".to_owned());
            arguments.push(format!("{directory}:{directory}:ro"));
        }
    }
    arguments.extend([image, "/bin/sh", "-c", CONTAINER_WORKLOAD, "sh", token].map(str::to_owned));
    let output = probe
        .backend
        .run(&Invocation::new("docker", arguments).within_seconds(CONTAINER_TIMEOUT_SECONDS))
        .required("docker run")?
        .text();
    if output == token {
        Ok(())
    } else {
        Err(format!("the container printed {output:?}, not {token:?}"))
    }
}

pub fn nix(probe: &Probe) -> CheckResult {
    let version = probe
        .backend
        .run(&Invocation::new("nix", ["--version"]))
        .required("nix --version")?
        .text();
    let token = probe.backend.token();
    let system = probe.backend.nix_system();
    let expression = format!(
        r#"derivation {{ name = "nue-doctor-probe"; system = "{system}"; builder = "/bin/sh"; args = [ "-c" "echo {token} > $out" ]; }}"#
    );
    let build = Invocation::new(
        "nix",
        [
            "--extra-experimental-features",
            "nix-command flakes",
            "build",
            "--offline",
            "--no-link",
            "--print-out-paths",
            "--expr",
            &expression,
        ],
    )
    .within_seconds(BUILD_TIMEOUT_SECONDS);
    let output = probe.backend.run(&build).required("nix build")?.text();
    let built = probe
        .backend
        .read(Path::new(&output))
        .map_err(|error| format!("cannot read the build output {output:?}: {error}"))?;
    if built.trim() != token {
        return Err(format!(
            "{output} contains {:?}, not {token:?}",
            built.trim()
        ));
    }
    probe.backend.run(&Invocation::new(
        "nix",
        [
            "--extra-experimental-features",
            "nix-command",
            "store",
            "delete",
            &output,
        ],
    ));
    Ok(Verdict::Healthy(format!("{version} builds a derivation")))
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::mock::{assert_check, assert_check_with, exited};

    #[test]
    fn docker_must_run_a_container() {
        assert_check("runtime.docker", Status::Ok, "Docker 28.1.0", |_| {});
        for (command, detail) in [
            ("docker info", "docker info failed"),
            ("docker import", "docker import failed"),
            ("docker run", "docker run failed"),
            ("docker image rm", "docker image rm failed"),
        ] {
            assert_check("runtime.docker", Status::Fail, detail, |backend| {
                backend.fail_command(command);
            });
        }
        assert_check(
            "runtime.docker",
            Status::Fail,
            "printed \"other\"",
            |backend| {
                backend.command("docker run", exited(0, "other\n"));
            },
        );
        assert_check("runtime.docker", Status::Fail, "no server", |backend| {
            backend.command("docker info", exited(0, "\n"));
        });
    }

    #[test]
    fn other_systems_pull_a_container_image() {
        assert_check(
            "runtime.docker",
            Status::Fail,
            "docker run failed",
            |backend| {
                backend.linux = false;
                backend.fail_command("docker run --rm hello-world");
            },
        );
        assert_check_with(
            "runtime.docker",
            Status::Skip,
            "needs the network",
            |backend| backend.linux = false,
            |options| options.skip_network = true,
        );
    }

    #[test]
    fn nix_must_build_the_requested_output() {
        assert_check("runtime.nix", Status::Ok, "builds a derivation", |_| {});
        assert_check("runtime.nix", Status::Fail, "nix --version", |backend| {
            backend.missing_command("nix");
        });
        assert_check("runtime.nix", Status::Fail, "nix build failed", |backend| {
            backend.fail_command("nix --extra-experimental-features nix-command flakes build");
        });
        assert_check(
            "runtime.nix",
            Status::Fail,
            "contains \"stale\"",
            |backend| {
                backend.file("/nix/store/probe", "stale\n");
            },
        );
        assert_check("runtime.nix", Status::Fail, "cannot read", |backend| {
            backend.remove("/nix/store/probe");
        });
    }
}
