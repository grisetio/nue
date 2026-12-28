use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_TOKEN_BYTES: u64 = 4096;

pub fn read_token(path: &Path) -> Result<String, String> {
    let name = path.display();
    let describe = |error: io::Error| format!("cannot read the token {name}: {error}");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(describe)?;
    let facts = file.metadata().map_err(describe)?;
    let user = unsafe { libc::geteuid() };
    if !facts.is_file() || facts.uid() != user || facts.mode() & 0o177 != 0 {
        return Err(format!(
            "the token {name} must be a regular file of user {user} with mode 0600"
        ));
    }
    let mut text = String::new();
    let length = file
        .take(MAX_TOKEN_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(describe)?;
    if u64::try_from(length).is_ok_and(|length| length <= MAX_TOKEN_BYTES) {
        Ok(text)
    } else {
        Err(format!("the token {name} exceeds {MAX_TOKEN_BYTES} bytes"))
    }
}

pub struct BearerToken(String);

impl BearerToken {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = read_token(path)?;
        let token = text.trim_end_matches(['\r', '\n']);
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "the token {} must be one line of printable ASCII without spaces",
                path.display()
            ));
        }
        Ok(Self(token.to_owned()))
    }

    pub fn header(&self) -> String {
        format!("Authorization: Bearer {}\r\n", self.0)
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken")
    }
}

#[cfg(test)]
pub mod fixtures {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub fn write_token(path: &Path, contents: impl AsRef<[u8]>, mode: u32) {
        fs::write(path, contents).expect("token");
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("mode");
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::write_token;
    use super::{BearerToken, MAX_TOKEN_BYTES};
    use std::fs;
    use std::os::unix::fs::symlink;

    const SECRET: &str = "s3cret-0123456789";

    #[test]
    fn only_trailing_line_ends_are_trimmed() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("token");
        for ending in ["", "\n", "\r\n", "\n\r\n\n"] {
            write_token(&path, format!("{SECRET}{ending}"), 0o600);
            let token = BearerToken::load(&path).expect("valid token");
            assert_eq!(
                token.header(),
                format!("Authorization: Bearer {SECRET}\r\n")
            );
            assert_eq!(format!("{token:?}"), "BearerToken");
        }
        write_token(&path, SECRET, 0o400);
        assert!(BearerToken::load(&path).is_ok());
    }

    #[test]
    fn unusable_tokens_are_refused_without_quoting_them() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("token");
        let oversized = SECRET.repeat(usize::try_from(MAX_TOKEN_BYTES).expect("size") / 8);
        for contents in [
            String::new(),
            "\r\n".to_owned(),
            " \t ".to_owned(),
            format!(" {SECRET}"),
            format!("{SECRET} \n"),
            format!("{SECRET}\nX-Injected: {SECRET}"),
            format!("{SECRET}\r{SECRET}"),
            format!("{SECRET}\0"),
            format!("{SECRET}\x1b"),
            format!("{SECRET}\x7f"),
            format!("{SECRET}\u{85}"),
            format!("{SECRET}\u{e9}"),
            oversized,
        ] {
            write_token(&path, &contents, 0o600);
            let problem = BearerToken::load(&path).expect_err("unusable");
            assert!(problem.contains("the token"), "{problem}");
            assert!(!problem.contains(SECRET), "{problem}");
        }
        write_token(&path, [SECRET.as_bytes(), b"\xff"].concat(), 0o600);
        let problem = BearerToken::load(&path).expect_err("not UTF-8");
        assert!(!problem.contains(SECRET), "{problem}");
    }

    #[test]
    fn only_a_private_regular_file_is_read() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("token");
        let problem = BearerToken::load(&path).expect_err("absent");
        assert!(problem.contains("cannot read the token"), "{problem}");
        for mode in [0o640, 0o604, 0o700] {
            write_token(&path, SECRET, mode);
            let problem = BearerToken::load(&path).expect_err("shared");
            assert!(problem.contains("mode 0600"), "{problem}");
        }
        write_token(&path, SECRET, 0o600);
        let link = root.path().join("link");
        symlink(&path, &link).expect("symlink");
        assert!(BearerToken::load(&link).is_err());
        assert!(BearerToken::load(root.path()).is_err());
        fs::remove_file(&path).expect("remove");
        assert!(BearerToken::load(&path).is_err());
    }
}
