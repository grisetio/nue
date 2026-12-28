use super::state::PRIVATE_FILE_MODE;
use super::values::Argv;
use crate::doctor::backend::{DoctorBackend, Invocation, last_line};
use crate::doctor::system::SystemBackend;
use serde::de::DeserializeOwned;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_LOG_TAIL_BYTES: u64 = 4096;
const EXIT_POLL: Duration = Duration::from_millis(10);

pub struct Job<'a> {
    pub argv: &'a Argv,
    pub environment: &'a [(&'a str, Option<String>)],
    pub timeout: Duration,
}

impl Job<'_> {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        let program = self.argv.program();
        let mut invocation = Invocation::new(program, self.argv.arguments().to_vec());
        invocation.timeout = self.timeout;
        for (name, value) in self.environment {
            invocation = match value {
                Some(value) => invocation.set(name, value),
                None => invocation.unset(name),
            };
        }
        let execution = SystemBackend.run(&invocation).required(program)?;
        serde_json::from_slice(&execution.stdout)
            .map_err(|error| format!("{program} printed unexpected JSON: {error}"))
    }

    pub fn logged(&self, log: &Path) -> Result<(), String> {
        let program = self.argv.program();
        let log = OutputLog::open(log)?;
        let (stdout, stderr) = log.streams()?;
        let mut command = Command::new(program);
        for (name, value) in self.environment {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let mut child = command
            .args(self.argv.arguments())
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0)
            .spawn()
            .map_err(|error| format!("cannot run {program}: {error}"))?;
        match wait_until(&mut child, Instant::now() + self.timeout) {
            Ok(Some(status)) if status.success() => Ok(()),
            Ok(Some(status)) => Err(log.explain(&format!("{program} failed with {status}"))),
            Ok(None) => {
                kill_group(&mut child);
                let limit = self.timeout.as_secs_f64();
                Err(log.explain(&format!("{program} was killed after {limit}s")))
            }
            Err(error) => Err(format!("cannot wait for {program}: {error}")),
        }
    }
}

fn wait_until(
    child: &mut Child,
    deadline: Instant,
) -> io::Result<Option<std::process::ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(EXIT_POLL);
    }
}

fn kill_group(child: &mut Child) {
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
    }
    let _ = child.wait();
}

pub struct OutputLog {
    path: PathBuf,
    file: File,
    start: u64,
}

impl OutputLog {
    pub fn open(path: &Path) -> Result<Self, String> {
        let describe = |error: io::Error| format!("cannot open {}: {error}", path.display());
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(describe)?;
        let start = file.metadata().map_err(describe)?.size();
        Ok(Self {
            path: path.to_owned(),
            file,
            start,
        })
    }

    pub fn streams(&self) -> Result<(Stdio, Stdio), String> {
        let duplicate = || {
            self.file
                .try_clone()
                .map(Stdio::from)
                .map_err(|error| format!("cannot share {}: {error}", self.path.display()))
        };
        Ok((duplicate()?, duplicate()?))
    }

    pub fn explain(&self, reason: &str) -> String {
        match self.last_line() {
            Ok(Some(line)) => format!("{reason}: {line}"),
            _ => format!("{reason}; see {}", self.path.display()),
        }
    }

    fn last_line(&self) -> io::Result<Option<String>> {
        let mut file = File::open(&self.path)?;
        let end = file.metadata()?.size();
        let start = self.start.max(end.saturating_sub(MAX_LOG_TAIL_BYTES));
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        file.take(MAX_LOG_TAIL_BYTES).read_to_end(&mut tail)?;
        Ok(last_line(&tail))
    }
}

pub fn find_program(program: &str) -> Result<PathBuf, String> {
    let path = Path::new(program);
    let found = if path.is_absolute() {
        SystemBackend
            .entry(path)
            .ok()
            .flatten()
            .filter(|entry| entry.executable)
            .map(|_| path.to_owned())
    } else {
        SystemBackend.find_program(program)
    };
    found.ok_or_else(|| format!("{program} is not an executable program on this host"))
}

#[cfg(test)]
mod tests {
    use super::{Argv, Job, find_program};
    use serde_json::{Value as Json, json};
    use std::fs;
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(20);

    fn shell(script: &str) -> Argv {
        let words = ["/bin/sh", "-c", script].map(str::to_owned);
        Argv::try_from(words.to_vec()).expect("valid command")
    }

    fn job<'a>(argv: &'a Argv, environment: &'a [(&'a str, Option<String>)]) -> Job<'a> {
        Job {
            argv,
            environment,
            timeout: PATIENCE,
        }
    }

    #[test]
    fn json_commands_see_their_environment() {
        let argv = shell("printf '{\"profile\":\"%s\"}' \"$NUE_PROBE\"");
        let environment = [("NUE_PROBE", Some("large".to_owned()))];
        let reply: Json = job(&argv, &environment).json().expect("JSON");
        assert_eq!(reply, json!({"profile": "large"}));
    }

    #[test]
    fn commands_never_inherit_a_removed_variable() {
        let root = tempfile::tempdir().expect("temporary directory");
        let log = root.path().join("inference.log");
        let argv = shell("printf '\"%s\"' \"${CARGO_MANIFEST_DIR-absent}\"");
        let inherited: Json = job(&argv, &[]).json().expect("JSON");
        assert_eq!(inherited, env!("CARGO_MANIFEST_DIR"));

        let environment = [("CARGO_MANIFEST_DIR", None)];
        let removed: Json = job(&argv, &environment).json().expect("JSON");
        assert_eq!(removed, "absent");
        job(&argv, &environment).logged(&log).expect("logged");
        assert_eq!(fs::read_to_string(&log).expect("log"), "\"absent\"");
    }

    #[test]
    fn json_commands_fail_on_a_bad_status_or_reply() {
        let failed = job(&shell("echo broken >&2; exit 3"), &[]).json::<Json>();
        assert!(failed.expect_err("status").contains("exit 3: broken"));
        let malformed = job(&shell("echo nonsense"), &[]).json::<Json>();
        assert!(malformed.expect_err("reply").contains("unexpected JSON"));
    }

    #[test]
    fn logged_commands_leave_background_children_running_with_their_output() {
        let root = tempfile::tempdir().expect("temporary directory");
        let log = root.path().join("inference.log");
        let done = root.path().join("done");
        let script = format!(
            "(sleep 0.2; echo late; touch {}) & echo early",
            done.display()
        );
        let started = Instant::now();
        job(&shell(&script), &[]).logged(&log).expect("started");
        while !done.exists() {
            assert!(started.elapsed() < PATIENCE, "the child was killed");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::read_to_string(&log).expect("log"), "early\nlate\n");
    }

    #[test]
    fn logged_failures_quote_only_their_own_output() {
        let root = tempfile::tempdir().expect("temporary directory");
        let log = root.path().join("inference.log");
        fs::write(&log, "older line\n").expect("seed log");
        let problem = job(&shell("echo no memory >&2; exit 1"), &[])
            .logged(&log)
            .expect_err("failure");
        assert!(problem.ends_with(": no memory"), "{problem}");
        let silent = job(&shell("exit 1"), &[])
            .logged(&log)
            .expect_err("failure");
        assert!(!silent.contains("no memory"), "{silent}");
        assert!(silent.contains("inference.log"), "{silent}");
    }

    #[test]
    fn a_hung_command_is_killed_with_its_children() {
        let root = tempfile::tempdir().expect("temporary directory");
        let log = root.path().join("inference.log");
        let survived = root.path().join("survived");
        let script = format!("(sleep 1; touch {}) & sleep 60", survived.display());
        let started = Instant::now();
        let argv = shell(&script);
        let mut hung = job(&argv, &[]);
        hung.timeout = Duration::from_millis(200);
        let problem = hung.logged(&log).expect_err("timeout");
        assert!(problem.contains("killed after 0.2s"), "{problem}");
        assert!(started.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!survived.exists());
    }

    #[test]
    fn programs_resolve_by_name_or_path() {
        assert!(find_program("/bin/sh").is_ok());
        assert!(find_program("sh").expect("sh is on PATH").is_absolute());
        assert!(find_program("/absent/program").is_err());
        assert!(find_program("nue-absent-program").is_err());
        assert!(find_program("/tmp").is_err());
    }
}
