use super::clock::{SystemClock, wait_for};
use super::http::{Connection, Endpoint};
use super::values::HostPath;
use crate::files::parent_directory;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
pub const PRIVATE_FILE_MODE: u32 = 0o600;
const SHARED_ACCESS_BITS: u32 = 0o077;
const LOCK_PATIENCE: Duration = Duration::from_millis(500);
const LOCK_POLL: Duration = Duration::from_millis(20);
const SOCKET_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

const HOST_LOCK: &str = "host.lock";
const ARBITER_LOCK: &str = "arbiter.lock";
const DISK_LOCK: &str = "disk.lock";
const PROCESS_RECORD: &str = "vm.pid.json";
const JOURNAL: &str = "journal.json";
const HYPERVISOR_LOG: &str = "hypervisor.log";
const INFERENCE_LOG: &str = "inference.log";
const VZ_CONFIG: &str = "nue-vz.json";

pub const RESERVED_NAMES: [&str; 8] = [
    HOST_LOCK,
    ARBITER_LOCK,
    DISK_LOCK,
    PROCESS_RECORD,
    JOURNAL,
    HYPERVISOR_LOG,
    INFERENCE_LOG,
    VZ_CONFIG,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDirectory {
    root: PathBuf,
}

impl StateDirectory {
    pub fn new(root: &HostPath) -> Self {
        Self {
            root: root.as_path().to_owned(),
        }
    }

    pub fn ensure(&self) -> Result<(), String> {
        ensure_private_directory(&self.root)
    }

    pub fn host_lock(&self) -> PathBuf {
        self.root.join(HOST_LOCK)
    }

    pub fn arbiter_lock(&self) -> PathBuf {
        self.root.join(ARBITER_LOCK)
    }

    pub fn disk_lock(&self) -> PathBuf {
        self.root.join(DISK_LOCK)
    }

    pub fn process_record(&self) -> PathBuf {
        self.root.join(PROCESS_RECORD)
    }

    pub fn journal(&self) -> PathBuf {
        self.root.join(JOURNAL)
    }

    pub fn hypervisor_log(&self) -> PathBuf {
        self.root.join(HYPERVISOR_LOG)
    }

    pub fn inference_log(&self) -> PathBuf {
        self.root.join(INFERENCE_LOG)
    }

    pub fn vz_config(&self) -> PathBuf {
        self.root.join(VZ_CONFIG)
    }
}

pub fn ensure_private_directory(path: &Path) -> Result<(), String> {
    let describe = |error: io::Error| format!("cannot use directory {}: {error}", path.display());
    match DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIRECTORY_MODE)
        .create(path)
    {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(describe(error)),
        _ => {}
    }
    let metadata = fs::symlink_metadata(path).map_err(describe)?;
    let user = unsafe { libc::geteuid() };
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    if metadata.uid() != user || metadata.mode() & SHARED_ACCESS_BITS != 0 {
        return Err(format!(
            "{} must belong to user {user} with mode 0700, not user {} with mode {:04o}",
            path.display(),
            metadata.uid(),
            metadata.mode() & 0o7777
        ));
    }
    Ok(())
}

pub fn ensure_private_parent(path: &Path) -> Result<(), String> {
    ensure_private_directory(parent_directory(path))
}

pub fn remove_dead_socket(path: &Path) -> Result<(), String> {
    let endpoint = Endpoint::Unix(path.to_owned());
    match Connection::open(&endpoint, SOCKET_PROBE_TIMEOUT) {
        Ok(_) => Err(format!("{endpoint} is served by an unrecorded process")),
        Err(_) => remove_socket(path),
    }
}

fn remove_socket(path: &Path) -> Result<(), String> {
    let describe = |error: io::Error| format!("cannot remove {}: {error}", path.display());
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(describe(error)),
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path).map_err(describe),
        Ok(_) => Err(format!("{} exists and is not a socket", path.display())),
    }
}

#[derive(Debug)]
pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn acquire(path: &Path) -> Result<Option<Self>, String> {
        wait_for(&SystemClock::new(), LOCK_PATIENCE, LOCK_POLL, || {
            Self::try_acquire(path).transpose()
        })
        .transpose()
    }

    fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        let describe = |error: io::Error| format!("cannot lock {}: {error}", path.display());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(describe)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(describe(error)),
        }
    }

    pub fn is_held(path: &Path) -> Result<bool, String> {
        let describe = |error: io::Error| format!("cannot inspect {}: {error}", path.display());
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(describe(error)),
        };
        match file.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(describe(error)),
        }
    }
}

impl AsRawFd for FileLock {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::super::clock::{SystemClock, wait_for};
    use super::{FileLock, LOCK_PATIENCE, LOCK_POLL, ensure_private_directory, remove_dead_socket};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    #[test]
    fn private_directories_are_created_and_shared_ones_refused() {
        let root = tempfile::tempdir().expect("temporary directory");
        let state = root.path().join("nue/state");
        ensure_private_directory(&state).expect("created");
        let mode = fs::metadata(&state).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        ensure_private_directory(&state).expect("reused");

        fs::set_permissions(&state, Permissions::from_mode(0o750)).expect("share");
        let problem = ensure_private_directory(&state).expect_err("shared");
        assert!(problem.contains("mode 0700"), "{problem}");

        let link = root.path().join("link");
        symlink(root.path().join("nue"), &link).expect("symlink");
        assert!(ensure_private_directory(&link).is_err());
        let file = root.path().join("file");
        fs::write(&file, b"").expect("file");
        assert!(ensure_private_directory(&file).is_err());
    }

    #[test]
    fn locks_exclude_each_other_and_release_on_drop() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("host.lock");
        assert_eq!(FileLock::is_held(&path), Ok(false));
        let lock = FileLock::acquire(&path).expect("lock").expect("free");
        assert_eq!(FileLock::is_held(&path), Ok(true));
        assert!(FileLock::acquire(&path).expect("lockable").is_none());
        drop(lock);
        let released = wait_for(&SystemClock::new(), LOCK_PATIENCE, LOCK_POLL, || {
            (FileLock::is_held(&path) == Ok(false)).then_some(())
        });
        assert!(released.is_some());
        assert!(FileLock::acquire(&path).expect("lockable").is_some());
    }

    #[test]
    fn lock_files_are_never_followed_through_links() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("host.lock");
        symlink(root.path().join("elsewhere"), &path).expect("symlink");
        FileLock::acquire(&path).expect_err("a link");
    }

    #[test]
    fn only_dead_sockets_are_removed() {
        let root = tempfile::tempdir().expect("temporary directory");
        let socket = root.path().join("api.sock");
        remove_dead_socket(&socket).expect("nothing to remove");
        let listener = UnixListener::bind(&socket).expect("bind");
        let problem = remove_dead_socket(&socket).expect_err("a live socket");
        assert!(problem.contains("is served by"), "{problem}");
        assert!(socket.exists());
        drop(listener);
        remove_dead_socket(&socket).expect("stale socket");
        assert!(!socket.exists());
        fs::write(&socket, b"data").expect("file");
        remove_dead_socket(&socket).expect_err("a regular file");
        assert!(socket.exists());
    }
}
