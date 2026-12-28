use crate::host::CONTAINER_EXTENSIONS;
use serde::Serialize;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const SECTOR_BYTES: u64 = 512;
const SAMPLE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiskIdentity {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
}

impl From<&Metadata> for DiskIdentity {
    fn from(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
        }
    }
}

impl DiskIdentity {
    pub fn is_same_file(&self, other: &Self) -> bool {
        (self.dev, self.ino) == (other.dev, other.ino)
    }
}

#[derive(Clone, Copy)]
enum Region {
    Head,
    Tail,
}

const SIGNATURES: [(&str, Region, usize, &[u8]); 13] = [
    ("QCOW2", Region::Head, 0, b"QFI\xfb"),
    ("QED", Region::Head, 0, b"QED\0"),
    ("VMDK", Region::Head, 0, b"KDMV"),
    ("VMDK", Region::Head, 0, b"COWD"),
    ("VMDK", Region::Head, 0, b"# Disk DescriptorFile"),
    ("VHDX", Region::Head, 0, b"vhdxfile"),
    ("VDI", Region::Head, 0, b"<<< "),
    ("VDI", Region::Head, 0x40, &[0x7f, 0x10, 0xda, 0xbe]),
    ("VHD", Region::Head, 0, b"conectix"),
    ("VHD", Region::Tail, 0, b"conectix"),
    ("VHD", Region::Tail, 1, b"conectix"),
    ("ASIF", Region::Head, 0, b"shdw"),
    ("DMG", Region::Tail, 0, b"koly"),
];

pub fn identify(path: &Path) -> Result<DiskIdentity, String> {
    fs::metadata(path)
        .map(|metadata| DiskIdentity::from(&metadata))
        .map_err(|error| format!("cannot inspect disk {}: {error}", path.display()))
}

pub fn inspect_raw_disk(path: &Path) -> Result<DiskIdentity, String> {
    let name = path.display();
    let describe = |error: io::Error| format!("cannot open disk {name}: {error}");
    let entry = fs::symlink_metadata(path).map_err(describe)?;
    let resolved = if entry.is_symlink() {
        fs::canonicalize(path).map_err(describe)?
    } else {
        path.to_owned()
    };
    if let Some(extension) = container_extension(path).or_else(|| container_extension(&resolved)) {
        return Err(format!("disk {name} is a .{extension} container, not raw"));
    }
    let metadata = fs::metadata(&resolved).map_err(describe)?;
    if !metadata.is_file() {
        return Err(format!("disk {name} is not a regular file"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&resolved)
        .map_err(|error| format!("disk {name} is not writable: {error}"))?;
    let opened = file.metadata().map_err(describe)?;
    let identity = DiskIdentity::from(&opened);
    if !opened.is_file() || !identity.is_same_file(&DiskIdentity::from(&metadata)) {
        return Err(format!("disk {name} changed while it was opened"));
    }
    if identity.len == 0 {
        return Err(format!("disk {name} is empty"));
    }
    if let Some(format) = container_format(&file, identity.len).map_err(describe)? {
        return Err(format!("disk {name} holds a {format} container, not raw"));
    }
    if !identity.len.is_multiple_of(SECTOR_BYTES) {
        return Err(format!(
            "disk {name} has {} bytes, which is not a whole number of {SECTOR_BYTES} byte sectors",
            identity.len
        ));
    }
    Ok(identity)
}

fn container_extension(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    CONTAINER_EXTENSIONS
        .into_iter()
        .find(|known| *known == extension)
}

fn container_format(file: &File, length: u64) -> io::Result<Option<&'static str>> {
    let available = usize::try_from(length).unwrap_or(usize::MAX);
    let mut head = vec![0; SAMPLE_BYTES.min(available)];
    let mut tail = head.clone();
    file.read_exact_at(&mut head, 0)?;
    let tail_length = u64::try_from(tail.len()).map_err(io::Error::other)?;
    file.read_exact_at(&mut tail, length - tail_length)?;
    Ok(SIGNATURES
        .iter()
        .find(|(_, region, offset, magic)| {
            let sample = match region {
                Region::Head => &head,
                Region::Tail => &tail,
            };
            sample
                .get(*offset..)
                .is_some_and(|sample| sample.starts_with(magic))
        })
        .map(|(format, ..)| *format))
}

#[cfg(test)]
mod tests {
    use super::{identify, inspect_raw_disk};
    use std::fs;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    fn directory() -> TempDir {
        tempfile::tempdir().expect("temporary directory")
    }

    fn disk(root: &TempDir, name: &str, contents: &[u8]) -> PathBuf {
        let path = root.path().join(name);
        fs::write(&path, contents).expect("write disk");
        path
    }

    fn with(offset: usize, magic: &[u8]) -> Vec<u8> {
        let mut contents = vec![0; 4096];
        contents[offset..offset + magic.len()].copy_from_slice(magic);
        contents
    }

    #[track_caller]
    fn assert_refused(path: &Path, reason: &str) {
        let problem = inspect_raw_disk(path).expect_err(reason);
        assert!(problem.contains(reason), "{problem}");
    }

    #[test]
    fn raw_disks_pass_directly_and_through_a_link() {
        let root = directory();
        let mut contents = vec![0; 1 << 20];
        contents[510..512].copy_from_slice(&[0x55, 0xaa]);
        contents[512..520].copy_from_slice(b"EFI PART");
        let raw = disk(&root, "wild.raw", &contents);
        let identity = inspect_raw_disk(&raw).expect("raw disk");
        assert_eq!(identity.len, 1 << 20);
        assert_eq!(identify(&raw), Ok(identity));
        let link = root.path().join("current");
        symlink(&raw, &link).expect("symlink");
        assert_eq!(inspect_raw_disk(&link), Ok(identity));
        assert_eq!(fs::read(&raw).expect("unchanged"), contents);
    }

    #[test]
    fn container_signatures_are_refused_whatever_the_name_says() {
        let root = directory();
        for (format, offset, magic) in [
            ("QCOW2", 0, &b"QFI\xfb\0\0\0\x03"[..]),
            ("QED", 0, b"QED\0"),
            ("VMDK", 0, b"KDMV"),
            ("VMDK", 0, b"COWD"),
            ("VMDK", 0, b"# Disk DescriptorFile\nversion=1"),
            ("VHDX", 0, b"vhdxfile"),
            ("VDI", 0, b"<<< QEMU VM Virtual Disk Image >>>"),
            ("VDI", 0x40, &[0x7f, 0x10, 0xda, 0xbe]),
            ("VHD", 0, b"conectix"),
            ("VHD", 4096 - 512, b"conectix"),
            ("ASIF", 0, b"shdw"),
            ("DMG", 4096 - 512, b"koly"),
        ] {
            let path = disk(&root, "wild.raw", &with(offset, magic));
            assert_refused(&path, &format!("holds a {format} container"));
        }
        let mut short_footer = vec![0; 4096];
        short_footer.extend_from_slice(b"conectix");
        short_footer.resize(4096 + 511, 0);
        assert_refused(&disk(&root, "wild.raw", &short_footer), "holds a VHD");
        assert_refused(&disk(&root, "wild.raw", b"QFI\xfb"), "holds a QCOW2");
    }

    #[test]
    fn container_extensions_are_refused_whatever_the_bytes_say() {
        let root = directory();
        for extension in [
            "qcow2", "qcow", "vmdk", "vhdx", "vhd", "vdi", "qed", "asif", "dmg", "QCOW2",
        ] {
            let path = disk(&root, &format!("wild.{extension}"), &[0; 4096]);
            assert_refused(&path, "container");
        }
        let link = root.path().join("wild.raw");
        symlink(root.path().join("wild.qcow2"), &link).expect("symlink");
        assert_refused(&link, ".qcow2 container");
    }

    #[test]
    fn special_missing_empty_and_partial_files_are_refused() {
        let root = directory();
        assert_refused(&root.path().join("absent.raw"), "cannot open");
        assert_refused(root.path(), "not a regular file");
        assert_refused(Path::new("/dev/null"), "not a regular file");
        let device_link = root.path().join("device.raw");
        symlink("/dev/null", &device_link).expect("symlink");
        assert_refused(&device_link, "not a regular file");
        let dangling = root.path().join("dangling.raw");
        symlink(root.path().join("absent"), &dangling).expect("symlink");
        assert_refused(&dangling, "cannot open");

        let fifo = root.path().join("fifo.raw");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("name");
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_refused(&fifo, "not a regular file");

        assert_refused(&disk(&root, "empty.raw", b""), "is empty");
        assert_refused(&disk(&root, "partial.raw", &[0; 4097]), "whole number");
    }

    #[test]
    fn a_replaced_disk_has_another_identity() {
        let root = directory();
        let path = disk(&root, "wild.raw", &[0; 4096]);
        let before = inspect_raw_disk(&path).expect("raw disk");
        let replacement = disk(&root, "other.raw", &[0; 4096]);
        fs::rename(&replacement, &path).expect("replace");
        assert!(!identify(&path).expect("identity").is_same_file(&before));

        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        let replaced = identify(&path).expect("identity");
        file.write_all(&[0; 512]).expect("grow");
        assert!(identify(&path).expect("identity").is_same_file(&replaced));
    }
}
