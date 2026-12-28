use serde_json::Value as Json;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub name: String,
    pub home: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File,
    Socket,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub owner: u32,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLimit {
    pub soft: u64,
    pub hard: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloneEvidence {
    pub clone_matches_source: bool,
    pub clone_accepts_writes: bool,
    pub source_survives_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub program: String,
    pub arguments: Vec<String>,
    pub environment: Vec<(String, Option<String>)>,
    pub directory: Option<PathBuf>,
    pub input: Vec<u8>,
    pub timeout: Duration,
}

impl Invocation {
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

    pub fn new<S: Into<String>>(
        program: impl Into<String>,
        arguments: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            program: program.into(),
            arguments: arguments.into_iter().map(Into::into).collect(),
            environment: Vec::new(),
            directory: None,
            input: Vec::new(),
            timeout: Self::DEFAULT_TIMEOUT,
        }
    }

    pub fn within_seconds(mut self, seconds: u64) -> Self {
        self.timeout = Duration::from_secs(seconds);
        self
    }

    pub fn in_directory(mut self, directory: &Path) -> Self {
        self.directory = Some(directory.to_owned());
        self
    }

    pub fn with_input(mut self, input: Vec<u8>) -> Self {
        self.input = input;
        self
    }

    pub fn set(mut self, name: &str, value: impl Into<String>) -> Self {
        self.environment.push((name.to_owned(), Some(value.into())));
        self
    }

    pub fn unset(mut self, name: &str) -> Self {
        self.environment.push((name.to_owned(), None));
        self
    }

    pub fn command_line(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.arguments.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ending {
    Exited(i32),
    Signalled,
    TimedOut(Duration),
    NotStarted(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    pub ending: Ending,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Execution {
    pub fn succeeded(&self) -> bool {
        self.ending == Ending::Exited(0)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }

    pub fn failure(&self) -> String {
        let reason = match &self.ending {
            Ending::Exited(code) => format!("exit {code}"),
            Ending::Signalled => "killed by a signal".to_owned(),
            Ending::TimedOut(limit) => format!("timed out after {}s", limit.as_secs()),
            Ending::NotStarted(error) => format!("did not start: {error}"),
        };
        match last_line(&self.stderr) {
            Some(line) => format!("{reason}: {line}"),
            None => reason,
        }
    }

    pub fn required(self, action: &str) -> Result<Self, String> {
        if self.succeeded() {
            Ok(self)
        } else {
            Err(format!("{action} failed: {}", self.failure()))
        }
    }
}

const DETAIL_CHARACTERS: usize = 200;

pub fn last_line(output: &[u8]) -> Option<String> {
    String::from_utf8_lossy(output)
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().take(DETAIL_CHARACTERS).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    StandardStreams(Invocation),
    DevToolsPipe(Invocation),
    Socket(PathBuf),
}

pub trait Session {
    fn send(&mut self, message: &Json) -> Result<(), String>;
    fn receive(&mut self, timeout: Duration) -> Result<Json, String>;
    fn finish(self: Box<Self>, patience: Duration) -> Result<(), String>;
}

#[derive(Debug)]
pub struct Scratch {
    path: PathBuf,
    owned: bool,
}

impl Scratch {
    pub fn owned(path: PathBuf) -> Self {
        Self { path, owned: true }
    }

    #[cfg(test)]
    pub fn unowned(path: PathBuf) -> Self {
        Self { path, owned: false }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn text(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.owned {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub trait DoctorBackend {
    fn is_linux(&self) -> bool;
    fn platform(&self) -> String;
    fn nix_system(&self) -> String;
    fn account(&self) -> Result<Account, String>;
    fn variable(&self, name: &str) -> Option<String>;
    fn read(&self, path: &Path) -> io::Result<String>;
    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()>;
    fn create_directories(&self, path: &Path) -> io::Result<()>;
    fn entry(&self, path: &Path) -> io::Result<Option<Entry>>;
    fn list(&self, path: &Path) -> io::Result<Vec<String>>;
    fn resolve(&self, path: &Path) -> io::Result<PathBuf>;
    fn find_program(&self, name: &str) -> Option<PathBuf>;
    fn mount_id(&self, path: &Path) -> io::Result<u64>;
    fn volume_bytes(&self, path: &Path) -> io::Result<u64>;
    fn page_size(&self) -> io::Result<u64>;
    fn open_file_limit(&self) -> io::Result<FileLimit>;
    fn unix_seconds(&self) -> f64;
    fn pause(&self, duration: Duration);
    fn token(&self) -> String;
    fn scratch(&self, parent: Option<&Path>) -> io::Result<Scratch>;
    fn clone_and_mutate(&self, source: &Path, clone: &Path) -> io::Result<CloneEvidence>;
    fn run(&self, invocation: &Invocation) -> Execution;
    fn connect(&self, endpoint: &Endpoint) -> Result<Box<dyn Session>, String>;
}

#[cfg(test)]
mod tests {
    use super::{Ending, Execution, Scratch, last_line};
    use std::time::Duration;

    #[test]
    fn failures_carry_the_reason_and_the_last_error_line() {
        let execution = |ending| Execution {
            ending,
            stdout: Vec::new(),
            stderr: b"first\nlast\n\n".to_vec(),
        };
        assert_eq!(execution(Ending::Exited(3)).failure(), "exit 3: last");
        assert_eq!(
            execution(Ending::TimedOut(Duration::from_secs(2))).failure(),
            "timed out after 2s: last"
        );
        assert!(execution(Ending::Exited(1)).required("probe").is_err());
        assert!(execution(Ending::Exited(0)).required("probe").is_ok());
        assert_eq!(last_line(b" \n"), None);
    }

    #[test]
    fn owned_scratch_directories_are_removed() {
        let parent = tempfile::tempdir().expect("temporary directory");
        let path = parent.path().join("scratch");
        std::fs::create_dir(&path).expect("create scratch");
        drop(Scratch::unowned(path.clone()));
        assert!(path.is_dir());
        drop(Scratch::owned(path.clone()));
        assert!(!path.exists());
    }
}
