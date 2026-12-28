use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::LazyLock;

const LINGER_DIRECTORY: &str = "/var/lib/systemd/linger";
const INIT_PID: u32 = 1;
const SUPERVISORS: [&str; 2] = ["systemd", "launchd"];
const MULTIPLEXERS: [&str; 3] = ["tmux", "screen", "SCREEN"];
const TMUX_PROCESS_TITLES: [&str; 2] = ["tmux: server", "tmux: client"];
const LEAKING_SERVICE: &str = "t3code.service";
const SECONDS_PER_DAY: u64 = 86_400;

static DEV_SERVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:vite|next dev|next-server|webpack|astro dev|wrangler dev|(?:pnpm|npm|bun|yarn) (?:run )?dev|http\.server|serve -)(?P<rest>\S*)",
    )
    .expect("the dev server pattern compiles")
});
static LOG_FILE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.log\b").expect("the log suffix pattern compiles"));

pub fn user_services(probe: &Probe) -> CheckResult {
    let account = probe.backend.account()?;
    let linger = PathBuf::from(LINGER_DIRECTORY).join(&account.name);
    let lingers = probe
        .backend
        .entry(&linger)
        .map_err(|error| format!("cannot inspect {}: {error}", linger.display()))?
        .is_some();
    if !lingers {
        return Err(format!(
            "{} does not linger, so its services stop with its last session",
            account.name
        ));
    }
    let manager = probe.backend.run(&Invocation::new(
        "systemctl",
        ["--user", "is-system-running"],
    ));
    match manager.text().as_str() {
        state @ ("running" | "degraded") => Ok(Verdict::Healthy(format!(
            "{} lingers, user manager {state}",
            account.name
        ))),
        "" => Err(format!(
            "the user manager is unreachable: {}",
            manager.failure()
        )),
        state => Err(format!("the user manager is {state}")),
    }
}

struct Process<'a> {
    pid: u32,
    parent: u32,
    age_seconds: u64,
    command: &'a str,
}

pub fn orphans(probe: &Probe) -> CheckResult {
    let listing = probe
        .backend
        .run(&Invocation::new(
            "ps",
            ["-eo", "pid=,ppid=,etime=,comm=,args="],
        ))
        .required("ps")?;
    let listing = String::from_utf8_lossy(&listing.stdout);
    let processes: Vec<Process> = listing
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_process)
        .collect::<Result<_, _>>()?;
    if processes.is_empty() {
        return Err("ps listed no processes".to_owned());
    }
    let supervisors: BTreeSet<u32> = processes
        .iter()
        .filter(|process| is_supervisor(process.command))
        .map(|process| process.pid)
        .chain([INIT_PID])
        .collect();
    let orphans: BTreeMap<u32, u64> = processes
        .iter()
        .filter(|process| {
            process.age_seconds > SECONDS_PER_DAY
                && supervisors.contains(&process.parent)
                && is_dev_server(process.command)
                && !is_multiplexer(process.command)
                && !runs_as_dedicated_service(probe, process.pid)
        })
        .map(|process| (process.pid, process.age_seconds))
        .collect();
    let Some(oldest) = orphans.values().max() else {
        return Ok(Verdict::Healthy(
            "no dev server older than a day is orphaned".to_owned(),
        ));
    };
    let pids: Vec<String> = orphans.keys().map(u32::to_string).collect();
    Ok(Verdict::Suspect(format!(
        "{} orphaned dev servers, oldest {} days, PID {}",
        orphans.len(),
        oldest / SECONDS_PER_DAY,
        pids.join(", ")
    )))
}

fn parse_process(line: &str) -> Result<Process<'_>, String> {
    let malformed = || format!("ps printed an unknown row: {line:?}");
    let (pid, rest) = next_field(line).ok_or_else(malformed)?;
    let (parent, rest) = next_field(rest).ok_or_else(malformed)?;
    let (age, command) = next_field(rest).ok_or_else(malformed)?;
    Ok(Process {
        pid: pid.parse().map_err(|_| malformed())?,
        parent: parent.parse().map_err(|_| malformed())?,
        age_seconds: parse_elapsed(age).ok_or_else(malformed)?,
        command: command.trim(),
    })
}

fn next_field(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    Some(text.split_once(char::is_whitespace).unwrap_or((text, "")))
}

fn parse_elapsed(text: &str) -> Option<u64> {
    let (days, clock) = match text.split_once('-') {
        Some((days, clock)) => (days.parse().ok()?, clock),
        None => (0, text),
    };
    let parts: Vec<u64> = clock
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let (hours, minutes, seconds) = match parts.as_slice() {
        [hours, minutes, seconds] => (*hours, *minutes, *seconds),
        [minutes, seconds] => (0, *minutes, *seconds),
        _ => return None,
    };
    Some(days * SECONDS_PER_DAY + hours * 3600 + minutes * 60 + seconds)
}

fn identities(command: &str) -> [&str; 2] {
    let (name, arguments) = next_field(command).unwrap_or((command, ""));
    let program = next_field(arguments).map_or("", |(program, _)| program);
    [name, program].map(|path| path.rsplit('/').next().unwrap_or(path))
}

fn is_supervisor(command: &str) -> bool {
    identities(command)
        .iter()
        .any(|identity| SUPERVISORS.contains(identity))
}

fn is_multiplexer(command: &str) -> bool {
    TMUX_PROCESS_TITLES
        .iter()
        .any(|title| command.starts_with(title))
        || identities(command)
            .iter()
            .any(|identity| MULTIPLEXERS.contains(identity))
}

fn is_dev_server(command: &str) -> bool {
    DEV_SERVER
        .captures_iter(command)
        .any(|found| !LOG_FILE_SUFFIX.is_match(&found["rest"]))
}

fn runs_as_dedicated_service(probe: &Probe, pid: u32) -> bool {
    let cgroup = probe
        .backend
        .read(&PathBuf::from(format!("/proc/{pid}/cgroup")))
        .unwrap_or_default();
    let unit = cgroup.trim_end().rsplit('/').next().unwrap_or_default();
    unit.ends_with(".service") && unit != LEAKING_SERVICE
}

#[cfg(test)]
mod tests {
    use super::{is_dev_server, parse_elapsed};
    use crate::doctor::Status;
    use crate::doctor::mock::{MockBackend, assert_check, exited};

    #[test]
    fn user_services_need_linger_and_a_manager() {
        assert_check("jobs.user-services", Status::Ok, "manager running", |_| {});
        assert_check(
            "jobs.user-services",
            Status::Fail,
            "does not linger",
            |backend| {
                backend.remove("/var/lib/systemd/linger/agent");
            },
        );
        for (state, code, status) in [
            ("degraded\n", 1, Status::Ok),
            ("starting\n", 1, Status::Fail),
            ("", 1, Status::Fail),
        ] {
            assert_check("jobs.user-services", status, "manager", |backend| {
                backend.command("systemctl --user is-system-running", exited(code, state));
            });
        }
    }

    fn assert_orphan(expected: bool, adjust: impl Fn(&mut MockBackend)) {
        let (status, detail) = if expected {
            (
                Status::Warn,
                "1 orphaned dev servers, oldest 2 days, PID 900",
            )
        } else {
            (Status::Ok, "no dev server")
        };
        assert_check("jobs.orphans", status, detail, adjust);
    }

    #[test]
    fn leaked_dev_servers_are_flagged() {
        for (name, arguments) in [
            ("node", "node /srv/app/node_modules/.bin/vite --port 3000"),
            ("next-server (v1", "next-server (v15.1.0)"),
            ("python3", "python3 -m http.server 8000"),
            ("pnpm", "pnpm run dev"),
            ("bun", "bun dev"),
            ("node", "node serve -l 4000"),
            ("node", "node vite --name tmux"),
            ("node", "node /srv/screen/vite"),
        ] {
            assert_orphan(true, |backend| backend.add_orphan(name, arguments));
        }
    }

    #[test]
    fn multiplexers_are_recognized_by_executable() {
        for (name, arguments) in [
            ("tmux: server", "tmux new-session -d npm run dev"),
            ("tmux", "tmux new-session -d npm run dev"),
            ("screen", "SCREEN -dmS web npm run dev"),
            ("screen", "/usr/bin/screen -dmS web npm run dev"),
        ] {
            assert_orphan(false, |backend| backend.add_orphan(name, arguments));
        }
    }

    #[test]
    fn dedicated_services_are_excluded_except_t3code() {
        for (unit, expected) in [
            ("web.service", false),
            ("t3code.service", true),
            ("run-u42.scope", true),
        ] {
            assert_orphan(expected, |backend| {
                backend.add_orphan("node", "node vite");
                backend.file(
                    "/proc/900/cgroup",
                    &format!("0::/user.slice/user@1000.service/app.slice/{unit}\n"),
                );
            });
        }
    }

    #[test]
    fn young_supervised_and_unrelated_processes_are_ignored() {
        for listing in [
            "1 0 9-00:00:00 systemd /sbin/init\n900 1 23:59:59 node node vite\n",
            "1 0 9-00:00:00 systemd /sbin/init\n900 700 2-00:00:00 node node vite\n",
            "1 0 9-00:00:00 systemd /sbin/init\n900 1 2-00:00:00 tail tail -f vite.log\n",
        ] {
            assert_orphan(false, |backend| {
                backend.command("ps", exited(0, listing));
            });
        }
    }

    #[test]
    fn a_user_manager_counts_as_init() {
        assert_orphan(true, |backend| {
            backend.command(
                "ps",
                exited(
                    0,
                    "  1 0 9-00:00:00 systemd         /sbin/init\n\
                     \x20 50 1 9-00:00:00 systemd         /usr/lib/systemd/systemd --user\n\
                     \x20900 50 2-01:00:00 node            node vite\n",
                ),
            );
        });
    }

    #[test]
    fn an_unusable_process_listing_fails() {
        assert_check("jobs.orphans", Status::Fail, "ps failed", |backend| {
            backend.fail_command("ps");
        });
        assert_check("jobs.orphans", Status::Fail, "no processes", |backend| {
            backend.command("ps", exited(0, "\n"));
        });
        for listing in ["1 0 soon init init\n", "one 0 00:01 init init\n", "1 0\n"] {
            assert_check("jobs.orphans", Status::Fail, "unknown row", |backend| {
                backend.command("ps", exited(0, listing));
            });
        }
    }

    #[test]
    fn elapsed_times_parse_with_and_without_days() {
        for (text, expected) in [
            ("00:05", Some(5)),
            ("01:02:03", Some(3723)),
            ("2-03:04:05", Some(183_845)),
            ("120-00:00:00", Some(10_368_000)),
            ("5", None),
            ("x-00:00:01", None),
            ("1:2:3:4", None),
        ] {
            assert_eq!(parse_elapsed(text), expected, "{text}");
        }
    }

    #[test]
    fn log_files_do_not_look_like_dev_servers() {
        assert!(is_dev_server("node vite"));
        assert!(is_dev_server("tail -f vite.log ; node vite"));
        assert!(!is_dev_server("tail -f vite.log"));
        assert!(!is_dev_server("less /tmp/webpack-build.log"));
        assert!(!is_dev_server("invited"));
    }
}
