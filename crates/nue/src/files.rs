use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_ATTEMPTS: usize = 16;

pub fn unique_token() -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{:x}-{nanos:x}-{sequence:x}", process::id())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    let directory = parent_directory(path);
    let (staged, mut file) = create_staged_file(directory, name.to_owned())?;
    let published = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&staged, path));
    if let Err(error) = published {
        let _ = fs::remove_file(&staged);
        return Err(error);
    }
    File::open(directory)?.sync_all()
}

fn create_staged_file(directory: &Path, name: OsString) -> io::Result<(PathBuf, File)> {
    let mut last_error = None;
    for _ in 0..CREATE_ATTEMPTS {
        let mut staged_name = OsString::from(".");
        staged_name.push(&name);
        staged_name.push(format!(".{}", unique_token()));
        let staged = directory.join(staged_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
        {
            Ok(file) => return Ok((staged, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::ErrorKind::AlreadyExists.into()))
}

#[cfg(test)]
mod tests {
    use super::{sha256_hex, write_atomically};
    use std::fs;

    #[test]
    fn digests_match_the_published_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn replaces_the_target_and_leaves_no_staged_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let target = directory.path().join("kernel.Image");
        fs::write(&target, b"old").expect("seed target");
        write_atomically(&target, b"new").expect("atomic write");
        assert_eq!(fs::read(&target).expect("read target"), b"new");
        assert_eq!(fs::read_dir(directory.path()).expect("list").count(), 1);
    }

    #[test]
    fn a_failed_publish_removes_the_staged_file_and_keeps_the_target() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let target = directory.path().join("occupied");
        fs::create_dir(&target).expect("occupy target");
        fs::write(target.join("keep"), b"keep").expect("seed directory");
        write_atomically(&target, b"new").expect_err("a file cannot replace a directory");
        assert!(target.join("keep").is_file());
        assert_eq!(fs::read_dir(directory.path()).expect("list").count(), 1);
    }

    #[test]
    fn a_missing_parent_directory_fails() {
        let directory = tempfile::tempdir().expect("temporary directory");
        write_atomically(&directory.path().join("missing/file"), b"new").expect_err("no parent");
    }
}
