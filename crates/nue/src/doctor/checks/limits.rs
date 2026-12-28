use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::manifest::{
    INOTIFY_WATCHES_MIN, MAP_COUNT_MIN, NOFILE_HARD_MIN, NOFILE_SOFT_MIN,
};
use std::path::PathBuf;

enum Bound {
    Exactly(u64),
    AtLeast(u64),
}

const SYSCTLS: [(&str, Bound); 4] = [
    (
        "kernel.apparmor_restrict_unprivileged_userns",
        Bound::Exactly(0),
    ),
    (
        "kernel.apparmor_restrict_unprivileged_unconfined",
        Bound::Exactly(0),
    ),
    (
        "fs.inotify.max_user_watches",
        Bound::AtLeast(INOTIFY_WATCHES_MIN),
    ),
    ("vm.max_map_count", Bound::AtLeast(MAP_COUNT_MIN)),
];

pub fn sysctls(probe: &Probe) -> CheckResult {
    let problems: Vec<String> = SYSCTLS
        .iter()
        .filter_map(|(name, bound)| sysctl_problem(probe, name, bound))
        .collect();
    if problems.is_empty() {
        Ok(Verdict::Healthy(format!("{} sysctls match", SYSCTLS.len())))
    } else {
        Err(problems.join("; "))
    }
}

fn sysctl_problem(probe: &Probe, name: &str, bound: &Bound) -> Option<String> {
    let path = PathBuf::from("/proc/sys").join(name.replace('.', "/"));
    let text = match probe.backend.read(&path) {
        Ok(text) => text,
        Err(error) => return Some(format!("cannot read {name}: {error}")),
    };
    let Ok(actual) = text.trim().parse::<u64>() else {
        return Some(format!("{name} is not a number: {:?}", text.trim()));
    };
    match bound {
        Bound::Exactly(expected) if actual != *expected => {
            Some(format!("{name} is {actual}, not {expected}"))
        }
        Bound::AtLeast(minimum) if actual < *minimum => {
            Some(format!("{name} is {actual}, below {minimum}"))
        }
        _ => None,
    }
}

pub fn open_files(probe: &Probe) -> CheckResult {
    let limit = probe
        .backend
        .open_file_limit()
        .map_err(|error| format!("cannot read the open file limit: {error}"))?;
    let show = |value: u64| {
        if value == u64::MAX {
            "unlimited".to_owned()
        } else {
            value.to_string()
        }
    };
    let detail = format!("soft {}, hard {}", show(limit.soft), show(limit.hard));
    if limit.soft >= NOFILE_SOFT_MIN && limit.hard >= NOFILE_HARD_MIN {
        Ok(Verdict::Healthy(detail))
    } else {
        Err(format!(
            "{detail}; needs soft {NOFILE_SOFT_MIN} and hard {NOFILE_HARD_MIN}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::doctor::Status;
    use crate::doctor::backend::FileLimit;
    use crate::doctor::mock::assert_check;

    #[test]
    fn each_sysctl_is_enforced() {
        assert_check("limits.sysctls", Status::Ok, "4 sysctls", |_| {});
        for (path, value, detail) in [
            (
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                "1\n",
                "userns is 1, not 0",
            ),
            (
                "/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined",
                "1\n",
                "unconfined is 1, not 0",
            ),
            (
                "/proc/sys/fs/inotify/max_user_watches",
                "524287\n",
                "below 524288",
            ),
            ("/proc/sys/vm/max_map_count", "65530\n", "below 1048576"),
            ("/proc/sys/vm/max_map_count", "many", "not a number"),
        ] {
            assert_check("limits.sysctls", Status::Fail, detail, |backend| {
                backend.file(path, value);
            });
            assert_check("limits.sysctls", Status::Fail, "cannot read", |backend| {
                backend.remove(path);
            });
        }
    }

    #[test]
    fn open_file_limits_need_both_bounds() {
        for (soft, hard, status) in [
            (65_536, 1_048_576, Status::Ok),
            (u64::MAX, u64::MAX, Status::Ok),
            (65_535, 1_048_576, Status::Fail),
            (65_536, 1_048_575, Status::Fail),
        ] {
            assert_check("limits.nofile", status, "soft", |backend| {
                backend.open_files = FileLimit { soft, hard };
            });
        }
    }
}
