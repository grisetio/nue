use std::cmp::Ordering;
use std::fmt;

pub const FLOOR_TEXT: &str = "7.0.0-31.31";

const GENERIC_FLAVOUR: &str = "generic";
const FIRST_DERIVATIVE_ABI: u64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVersion {
    upstream: [u64; 3],
    abi: u64,
    upload: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimumKernel {
    version: KernelVersion,
    upload: String,
}

impl KernelVersion {
    pub fn parse(text: &str) -> Result<Self, String> {
        let tokens: Vec<&str> = text.split_whitespace().collect();
        let package_version = match tokens.as_slice() {
            [version] => version,
            ["Ubuntu", version, _mainline] => version,
            _ => return Err(format!("unsupported kernel version form {text:?}")),
        };
        Self::parse_package_version(package_version)
            .map_err(|reason| format!("unsupported kernel version {package_version:?}: {reason}"))
    }

    fn parse_package_version(text: &str) -> Result<Self, String> {
        let (upstream_text, revision) = text
            .split_once('-')
            .ok_or("expected <major>.<minor>.<patch>-<abi>.<upload>")?;
        let components: Vec<u64> = upstream_text
            .split('.')
            .map(parse_number)
            .collect::<Result<_, _>>()?;
        let upstream: [u64; 3] = components
            .try_into()
            .map_err(|_| "the upstream version needs exactly three numbers".to_owned())?;

        let body = match revision.split_once('-') {
            None => revision,
            Some((body, GENERIC_FLAVOUR)) => body,
            Some((_, flavour)) => {
                return Err(format!(
                    "flavour {flavour:?} numbers its ABI separately from the generic kernel"
                ));
            }
        };
        let (abi_text, upload) = match body.split_once('.') {
            None => (body, None),
            Some((abi, upload)) => (abi, Some(upload)),
        };
        if abi_text.len() > 1 && abi_text.starts_with('0') {
            return Err("a zero-padded ABI marks a mainline build without Ubuntu patches".into());
        }
        let abi = parse_number(abi_text)?;
        if abi >= FIRST_DERIVATIVE_ABI {
            return Err(format!("ABI {abi} belongs to a derivative kernel"));
        }
        if let Some(upload) = upload {
            validate_upload(upload)?;
        }
        Ok(Self {
            upstream,
            abi,
            upload: upload.map(str::to_owned),
        })
    }

    pub fn check_minimum(&self, minimum: &MinimumKernel) -> Result<(), String> {
        let floor = &minimum.version;
        match (self.upstream, self.abi).cmp(&(floor.upstream, floor.abi)) {
            Ordering::Greater => Ok(()),
            Ordering::Less => Err(format!("kernel {self} is older than {minimum}")),
            Ordering::Equal => match &self.upload {
                None => Err(format!(
                    "kernel {self} has the ABI of {minimum} but no upload revision, so the fix is unverified"
                )),
                Some(upload) if compare_debian(upload, &minimum.upload) == Ordering::Less => {
                    Err(format!("kernel {self} is older than {minimum}"))
                }
                Some(_) => Ok(()),
            },
        }
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.upstream;
        write!(formatter, "{major}.{minor}.{patch}-{}", self.abi)?;
        match &self.upload {
            Some(upload) => write!(formatter, ".{upload}"),
            None => Ok(()),
        }
    }
}

impl MinimumKernel {
    pub fn floor() -> Self {
        Self::from_version(FLOOR_TEXT).expect("the compiled-in kernel floor parses")
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let minimum = Self::from_version(text)?;
        minimum.version.check_minimum(&Self::floor()).map_err(|_| {
            format!("minimum kernel {minimum} is below the hard floor {FLOOR_TEXT}")
        })?;
        Ok(minimum)
    }

    fn from_version(text: &str) -> Result<Self, String> {
        let version = KernelVersion::parse(text)?;
        let upload = version
            .upload
            .clone()
            .ok_or_else(|| format!("minimum kernel {version} needs an upload revision"))?;
        Ok(Self { version, upload })
    }
}

impl fmt::Display for MinimumKernel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.version.fmt(formatter)
    }
}

fn parse_number(text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{text:?} is not a number"));
    }
    text.parse()
        .map_err(|_| format!("{text:?} is out of range"))
}

fn validate_upload(upload: &str) -> Result<(), String> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'~');
    let starts_with_digit = upload
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_digit());
    if starts_with_digit && upload.bytes().all(allowed) {
        Ok(())
    } else {
        Err(format!("{upload:?} is not an upload revision"))
    }
}

pub fn compare_debian(left: &str, right: &str) -> Ordering {
    let mut left = left.as_bytes();
    let mut right = right.as_bytes();
    while !left.is_empty() || !right.is_empty() {
        let ordering = compare_lexical_run(&mut left, &mut right)
            .then_with(|| compare_numeric_run(&mut left, &mut right));
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

fn compare_lexical_run(left: &mut &[u8], right: &mut &[u8]) -> Ordering {
    loop {
        let left_weight = lexical_weight(left.first().copied());
        let right_weight = lexical_weight(right.first().copied());
        if left_weight != right_weight {
            return left_weight.cmp(&right_weight);
        }
        if left_weight == END_OF_RUN {
            return Ordering::Equal;
        }
        *left = &left[1..];
        *right = &right[1..];
    }
}

const END_OF_RUN: i32 = 0;
const TILDE_WEIGHT: i32 = -1;
const PUNCTUATION_OFFSET: i32 = 256;

fn lexical_weight(byte: Option<u8>) -> i32 {
    match byte {
        None => END_OF_RUN,
        Some(byte) if byte.is_ascii_digit() => END_OF_RUN,
        Some(b'~') => TILDE_WEIGHT,
        Some(byte) if byte.is_ascii_alphabetic() => i32::from(byte),
        Some(byte) => i32::from(byte) + PUNCTUATION_OFFSET,
    }
}

fn compare_numeric_run(left: &mut &[u8], right: &mut &[u8]) -> Ordering {
    let left_digits = take_significant_digits(left);
    let right_digits = take_significant_digits(right);
    left_digits
        .len()
        .cmp(&right_digits.len())
        .then_with(|| left_digits.cmp(right_digits))
}

fn take_significant_digits<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let end = input
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(input.len());
    let (digits, rest) = input.split_at(end);
    *input = rest;
    let first_significant = digits
        .iter()
        .position(|byte| *byte != b'0')
        .unwrap_or(digits.len());
    &digits[first_significant..]
}

#[cfg(test)]
mod tests {
    use super::{FLOOR_TEXT, KernelVersion, MinimumKernel, compare_debian};
    use std::cmp::Ordering;

    fn passes_floor(text: &str) -> bool {
        KernelVersion::parse(text)
            .and_then(|version| version.check_minimum(&MinimumKernel::floor()))
            .is_ok()
    }

    #[test]
    fn accepts_the_exact_floor_in_every_spelling() {
        for text in [
            FLOOR_TEXT,
            "7.0.0-31.31-generic",
            "Ubuntu 7.0.0-31.31-generic 7.0.0",
        ] {
            assert!(passes_floor(text), "{text}");
        }
    }

    #[test]
    fn accepts_versions_above_the_floor() {
        for text in [
            "7.0.0-31.32",
            "7.0.0-31.100",
            "7.0.0-31.31.1",
            "7.0.0-31.31+1",
            "7.0.0-32-generic",
            "7.0.0-56.56",
            "7.0.1-1.1",
            "7.3.0-23.23~26.04.1",
            "8.0.0-1.1",
            "7.0.0-100.100",
        ] {
            assert!(passes_floor(text), "{text}");
        }
    }

    #[test]
    fn rejects_versions_below_the_floor() {
        for text in [
            "7.0.0-31.30",
            "7.0.0-31.4",
            "7.0.0-30.99",
            "7.0.0-30-generic",
            "6.17.0-99.99",
            "6.99.99-999.999",
        ] {
            assert!(!passes_floor(text), "{text}");
        }
    }

    #[test]
    fn same_abi_without_an_upload_revision_is_unverified() {
        let error = KernelVersion::parse("7.0.0-31-generic")
            .expect("parses")
            .check_minimum(&MinimumKernel::floor())
            .expect_err("the upload is unknown");
        assert!(error.contains("unverified"), "{error}");
    }

    #[test]
    fn tilde_sorts_below_the_release() {
        assert!(!passes_floor("7.0.0-31.31~24.04.1"));
        assert!(!passes_floor("7.0.0-31.31~rc1"));
        assert!(passes_floor("7.0.0-31.32~24.04.1"));
        assert!(passes_floor("7.0.0-32.32~24.04.1"));
    }

    #[test]
    fn rejects_forms_whose_abi_is_not_comparable() {
        for text in [
            "",
            "7.0.0",
            "7.0-31.31",
            "7.0.0.1-31.31",
            "v7.0.0-31.31",
            "7.0.0-31.",
            "7.0.0-31.x",
            "7.0.0-31~1",
            "7.0.0-rc1",
            "1:7.0.0-31.31",
            "7.0.0-070000-generic",
            "7.0.0-070000.202608",
            "7.0.0-1019-nvidia",
            "7.0.0-1019.19",
            "7.0.0-56-generic-64k",
            "7.0.0-56.56-aws",
            "Ubuntu 7.0.0-31.31-generic",
            "Debian 7.0.0-31.31 7.0.0",
            "7.0.0-99999999999999999999.1",
        ] {
            assert!(KernelVersion::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn minimum_override_cannot_lower_the_floor() {
        assert!(MinimumKernel::parse(FLOOR_TEXT).is_ok());
        assert!(MinimumKernel::parse("7.0.0-56.56").is_ok());
        for text in ["7.0.0-31.30", "7.0.0-30.99", "6.8.0-1.1", "7.0.0-31.31~1"] {
            let error = MinimumKernel::parse(text).expect_err(text);
            assert!(error.contains("below the hard floor"), "{error}");
        }
        assert!(MinimumKernel::parse("7.0.0-32").is_err());
    }

    #[test]
    fn a_raised_minimum_rejects_the_compiled_floor() {
        let raised = MinimumKernel::parse("7.0.0-56.56").expect("valid minimum");
        let floor = KernelVersion::parse(FLOOR_TEXT).expect("valid version");
        assert!(floor.check_minimum(&raised).is_err());
    }

    #[test]
    fn debian_ordering_matches_dpkg() {
        let ascending = [
            "1~~", "1~~a", "1~", "1", "1a", "1a1", "1a2", "1a10", "1b", "1+1", "1.1", "2", "10",
        ];
        for (index, left) in ascending.iter().enumerate() {
            for (other, right) in ascending.iter().enumerate() {
                assert_eq!(
                    compare_debian(left, right),
                    index.cmp(&other),
                    "{left} {right}"
                );
            }
        }
        assert_eq!(compare_debian("007", "7"), Ordering::Equal);
    }

    #[test]
    fn display_round_trips() {
        for text in ["7.0.0-31.31", "7.3.0-23.23~26.04.1", "7.0.0-32"] {
            let version = KernelVersion::parse(text).expect("parses");
            assert_eq!(version.to_string(), text);
        }
    }
}
