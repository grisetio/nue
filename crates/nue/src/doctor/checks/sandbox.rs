use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};

pub fn sudo(probe: &Probe) -> CheckResult {
    probe
        .backend
        .run(&Invocation::new("sudo", ["-n", "true"]))
        .required("passwordless sudo")?;
    Ok(Verdict::Healthy("passwordless sudo works".to_owned()))
}

pub fn user_namespaces(probe: &Probe) -> CheckResult {
    probe
        .backend
        .run(&Invocation::new("unshare", ["-Ur", "true"]))
        .required("an unprivileged user namespace")?;
    Ok(Verdict::Healthy(
        "unprivileged user namespaces work".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::mock::assert_check;

    #[test]
    fn sudo_must_not_ask_for_a_password() {
        assert_check("sandbox.sudo", Status::Ok, "passwordless", |_| {});
        assert_check("sandbox.sudo", Status::Fail, "failed", |backend| {
            backend.fail_command("sudo -n true");
        });
    }

    #[test]
    fn user_namespaces_must_work() {
        assert_check("sandbox.userns", Status::Ok, "work", |_| {});
        assert_check("sandbox.userns", Status::Fail, "failed", |backend| {
            backend.fail_command("unshare -Ur true");
        });
    }
}
