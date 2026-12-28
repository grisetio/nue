use super::backend::{
    Account, CloneEvidence, DoctorBackend, Endpoint, Entry, EntryKind, Execution, FileLimit,
    Invocation, Scratch, Session,
};
use super::process::{self, ChildSession, SocketSession};
use crate::files::unique_token;
use std::env;
use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder};
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PASSWD_BUFFER_BYTES: usize = 16 * 1024;

pub struct SystemBackend;

impl DoctorBackend for SystemBackend {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn platform(&self) -> String {
        format!("{}-{}", env::consts::OS, env::consts::ARCH)
    }

    fn nix_system(&self) -> String {
        let os = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            env::consts::OS
        };
        format!("{}-{os}", env::consts::ARCH)
    }

    fn account(&self) -> Result<Account, String> {
        let uid = unsafe { libc::getuid() };
        let (name, home) =
            passwd_entry(uid).map_err(|error| format!("cannot look up user {uid}: {error}"))?;
        let home = env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map_or(home, PathBuf::from);
        Ok(Account { uid, name, home })
    }

    fn variable(&self, name: &str) -> Option<String> {
        env::var(name).ok().filter(|value| !value.is_empty())
    }

    fn read(&self, path: &Path) -> io::Result<String> {
        fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        fs::write(path, contents)
    }

    fn create_directories(&self, path: &Path) -> io::Result<()> {
        fs::create_dir_all(path)
    }

    fn entry(&self, path: &Path) -> io::Result<Option<Entry>> {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            EntryKind::Directory
        } else if file_type.is_file() {
            EntryKind::File
        } else if file_type.is_socket() {
            EntryKind::Socket
        } else {
            EntryKind::Other
        };
        Ok(Some(Entry {
            kind,
            owner: metadata.uid(),
            executable: file_type.is_file() && metadata.permissions().mode() & 0o111 != 0,
        }))
    }

    fn list(&self, path: &Path) -> io::Result<Vec<String>> {
        let mut names = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    fn resolve(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }

    fn find_program(&self, name: &str) -> Option<PathBuf> {
        let search_path = env::var_os("PATH")?;
        env::split_paths(&search_path)
            .map(|directory| directory.join(name))
            .find(|candidate| {
                self.entry(candidate)
                    .is_ok_and(|entry| entry.is_some_and(|entry| entry.executable))
            })
    }

    fn mount_id(&self, path: &Path) -> io::Result<u64> {
        platform::mount_id(path)
    }

    fn volume_bytes(&self, path: &Path) -> io::Result<u64> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        let mut facts = MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), facts.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let facts = unsafe { facts.assume_init() };
        let blocks: u128 = facts.f_blocks.into();
        let block_size: u128 = facts.f_frsize.into();
        u64::try_from(blocks * block_size).map_err(io::Error::other)
    }

    fn page_size(&self) -> io::Result<u64> {
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(size).map_err(|_| io::Error::last_os_error())
    }

    fn open_file_limit(&self) -> io::Result<FileLimit> {
        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let limit = unsafe { limit.assume_init() };
        let finite = |value| {
            if value == libc::RLIM_INFINITY {
                u64::MAX
            } else {
                value
            }
        };
        Ok(FileLimit {
            soft: finite(limit.rlim_cur),
            hard: finite(limit.rlim_max),
        })
    }

    fn unix_seconds(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |elapsed| elapsed.as_secs_f64())
    }

    fn pause(&self, duration: Duration) {
        thread::sleep(duration);
    }

    fn token(&self) -> String {
        unique_token()
    }

    fn scratch(&self, parent: Option<&Path>) -> io::Result<Scratch> {
        let parent = parent.map_or_else(env::temp_dir, Path::to_owned);
        let path = parent.join(format!(".nue-doctor-{}", unique_token()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Scratch::owned(path))
    }

    fn clone_and_mutate(&self, source: &Path, clone: &Path) -> io::Result<CloneEvidence> {
        platform::clone_and_mutate(source, clone)
    }

    fn run(&self, invocation: &Invocation) -> Execution {
        process::run(invocation)
    }

    fn connect(&self, endpoint: &Endpoint) -> Result<Box<dyn Session>, String> {
        Ok(match endpoint {
            Endpoint::StandardStreams(invocation) => {
                Box::new(ChildSession::over_standard_streams(invocation)?)
            }
            Endpoint::DevToolsPipe(invocation) => {
                Box::new(ChildSession::over_devtools_pipe(invocation)?)
            }
            Endpoint::Socket(path) => Box::new(SocketSession::connect(path)?),
        })
    }
}

fn passwd_entry(uid: libc::uid_t) -> io::Result<(String, PathBuf)> {
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0; PASSWD_BUFFER_BYTES];
    let mut found = ptr::null_mut();
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if found.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let (name, home) = unsafe {
        let entry = entry.assume_init();
        (CStr::from_ptr(entry.pw_name), CStr::from_ptr(entry.pw_dir))
    };
    Ok((
        name.to_string_lossy().into_owned(),
        PathBuf::from(home.to_string_lossy().into_owned()),
    ))
}

#[cfg(target_os = "linux")]
mod platform {
    use super::CloneEvidence;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    use std::path::Path;

    const FICLONE: u32 = 0x4004_9409;
    const MUTATED_BYTES: usize = 4096;

    pub fn mount_id(path: &Path) -> io::Result<u64> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let facts = fs::read_to_string(format!("/proc/self/fdinfo/{}", handle.as_raw_fd()))?;
        facts
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .and_then(|id| id.trim().parse().ok())
            .ok_or_else(|| io::Error::other("the kernel reports no mount ID"))
    }

    pub fn clone_and_mutate(source: &Path, clone: &Path) -> io::Result<CloneEvidence> {
        let original = fs::read(source)?;
        let source_file = File::open(source)?;
        let clone_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(clone)?;
        let status = unsafe {
            libc::ioctl(
                clone_file.as_raw_fd(),
                FICLONE as _,
                source_file.as_raw_fd(),
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        clone_file.sync_all()?;
        let clone_matches_source = fs::read(clone)? == original;

        let start = original.len() / 2;
        let end = original.len().min(start + MUTATED_BYTES);
        let inverted: Vec<u8> = original[start..end].iter().map(|byte| !byte).collect();
        clone_file.write_all_at(&inverted, u64::try_from(start).map_err(io::Error::other)?)?;
        clone_file.sync_all()?;

        let mut expected = original.clone();
        expected[start..end].copy_from_slice(&inverted);
        Ok(CloneEvidence {
            clone_matches_source,
            clone_accepts_writes: !inverted.is_empty() && fs::read(clone)? == expected,
            source_survives_writes: fs::read(source)? == original,
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::CloneEvidence;
    use std::io;
    use std::path::Path;

    pub fn mount_id(_path: &Path) -> io::Result<u64> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn clone_and_mutate(_source: &Path, _clone: &Path) -> io::Result<CloneEvidence> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{DoctorBackend, SystemBackend};
    use crate::doctor::backend::EntryKind;
    use std::path::Path;

    #[test]
    fn reports_facts_about_this_machine() {
        let backend = SystemBackend;
        assert!(backend.page_size().expect("page size").is_power_of_two());
        let limit = backend.open_file_limit().expect("limit");
        assert!(limit.soft > 0 && limit.soft <= limit.hard);
        assert!(backend.volume_bytes(Path::new("/")).expect("volume") > 0);
        assert!(backend.unix_seconds() > 1.7e9);
        assert_ne!(backend.token(), backend.token());
        assert!(backend.nix_system().contains('-'));
    }

    #[test]
    fn finds_programs_and_classifies_entries() {
        let backend = SystemBackend;
        let program = backend.find_program("ls").expect("ls is on PATH");
        let entry = backend.entry(&program).expect("entry").expect("exists");
        assert!(entry.executable);
        assert_eq!(entry.kind, EntryKind::File);
        assert_eq!(backend.find_program("nue-doctor-absent-program"), None);
        assert_eq!(
            backend.entry(Path::new("/absent/file")).expect("entry"),
            None
        );
    }

    #[test]
    fn scratch_directories_are_private_and_temporary() {
        let backend = SystemBackend;
        let parent = tempfile::tempdir().expect("temporary directory");
        let scratch = backend.scratch(Some(parent.path())).expect("scratch");
        let path = scratch.path().to_owned();
        assert!(path.starts_with(parent.path()));
        backend.write(&path.join("file"), b"data").expect("write");
        assert_eq!(backend.list(&path).expect("list"), ["file"]);
        drop(scratch);
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_ids_resolve_in_mountinfo() {
        let backend = SystemBackend;
        let id = backend.mount_id(Path::new("/proc")).expect("mount ID");
        let table = backend
            .read(Path::new("/proc/self/mountinfo"))
            .expect("mountinfo");
        assert!(table.lines().any(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            fields[0] == id.to_string() && fields[4] == "/proc"
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reflinks_are_independent_or_unsupported() {
        let backend = SystemBackend;
        let test_binary = std::env::current_exe().expect("test binary");
        let build_directory = test_binary.parent().expect("build directory");
        let directory = tempfile::tempdir_in(build_directory).expect("temporary directory");
        let source = directory.path().join("source");
        backend.write(&source, &vec![7; 1 << 20]).expect("source");
        match backend.clone_and_mutate(&source, &directory.path().join("clone")) {
            Ok(evidence) => assert!(
                evidence.clone_matches_source
                    && evidence.clone_accepts_writes
                    && evidence.source_survives_writes
            ),
            Err(error) => assert!(
                matches!(
                    error.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOSYS)
                ),
                "{error}"
            ),
        }
    }
}
