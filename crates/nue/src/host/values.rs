use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

const MAX_SLUG_BYTES: usize = 63;
const MAX_INTERFACE_BYTES: usize = 15;
const MAX_BOUNDARY_NAME_BYTES: usize = 63;
const MAX_COMMAND_LINE_BYTES: usize = 2047;
const OPTION_DELIMITERS: [char; 4] = [',', '"', '[', ']'];
const URL_SCHEME: &str = "http://";

macro_rules! text_value {
    ($name:ident, $check:path) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(text: String) -> Result<Self, String> {
                $check(&text)?;
                Ok(Self(text))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

text_value!(Slug, check_slug);
text_value!(HostPath, check_host_path);
text_value!(Program, check_program);
text_value!(InterfaceName, check_interface_name);
text_value!(BoundaryName, check_boundary_name);
text_value!(KernelCommandLine, check_command_line);

impl HostPath {
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.as_path().join(name)
    }
}

fn check_slug(text: &str) -> Result<(), String> {
    let valid = text.len() <= MAX_SLUG_BYTES
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    require(valid, || {
        format!(
            "{text:?} is not a lowercase name of letters, digits and dashes up to {MAX_SLUG_BYTES} bytes"
        )
    })
}

fn check_host_path(text: &str) -> Result<(), String> {
    let normalized = text.starts_with('/')
        && text
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."));
    require(normalized, || {
        format!("{text:?} is not a normalized absolute path")
    })?;
    let portable = !text.contains(char::is_control)
        && !text.contains(OPTION_DELIMITERS)
        && !text.ends_with(char::is_whitespace);
    require(portable, || {
        format!(
            "path {text:?} must not contain control characters, commas, quotes or brackets, or end with a space"
        )
    })
}

fn check_program(text: &str) -> Result<(), String> {
    let clean = !text.is_empty()
        && !text.starts_with('-')
        && !text.contains(|character: char| character.is_whitespace() || character.is_control());
    require(clean, || {
        format!("{text:?} is not a program name or an absolute program path")
    })?;
    if text.contains('/') {
        check_host_path(text)?;
    }
    Ok(())
}

fn check_interface_name(text: &str) -> Result<(), String> {
    let valid = text.len() <= MAX_INTERFACE_BYTES
        && text.starts_with(|first: char| first.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'));
    require(valid, || {
        format!("{text:?} is not a network interface name")
    })
}

fn check_boundary_name(text: &str) -> Result<(), String> {
    let valid = text.len() <= MAX_BOUNDARY_NAME_BYTES
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        });
    require(valid, || {
        format!("{text:?} is not a firewall table or anchor name")
    })
}

fn check_command_line(text: &str) -> Result<(), String> {
    let valid = !text.trim().is_empty()
        && text.len() <= MAX_COMMAND_LINE_BYTES
        && !text.starts_with('-')
        && text.bytes().all(|byte| (b' '..=b'~').contains(&byte));
    require(valid, || {
        format!(
            "{text:?} is not a printable ASCII kernel command line of at most {MAX_COMMAND_LINE_BYTES} bytes"
        )
    })
}

fn require(holds: bool, problem: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(problem()) }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct Argv {
    program: Program,
    arguments: Vec<String>,
}

impl Argv {
    pub fn program(&self) -> &str {
        self.program.as_str()
    }

    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }
}

impl TryFrom<Vec<String>> for Argv {
    type Error = String;

    fn try_from(words: Vec<String>) -> Result<Self, String> {
        let mut words = words.into_iter();
        let program = words.next().ok_or("a command needs a program")?;
        let program = Program::try_from(program)?;
        let arguments: Vec<String> = words.collect();
        require(arguments.iter().all(|word| !word.contains('\0')), || {
            "a command argument contains a NUL byte".to_owned()
        })?;
        Ok(Self { program, arguments })
    }
}

impl From<Argv> for Vec<String> {
    fn from(argv: Argv) -> Self {
        std::iter::once(argv.program.into())
            .chain(argv.arguments)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct MacAddress([u8; 6]);

impl TryFrom<String> for MacAddress {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not a MAC address such as 52:54:00:12:34:56");
        let octets: Vec<u8> = text
            .split(':')
            .map(|octet| {
                let digits = octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit());
                digits
                    .then(|| u8::from_str_radix(octet, 16).ok())
                    .flatten()
                    .ok_or_else(invalid)
            })
            .collect::<Result<_, _>>()?;
        let octets: [u8; 6] = octets.try_into().map_err(|_| invalid())?;
        require(octets[0] & 1 == 0 && octets != [0; 6], || {
            format!("{text:?} is not a unicast MAC address")
        })?;
        Ok(Self(octets))
    }
}

impl From<MacAddress> for String {
    fn from(address: MacAddress) -> Self {
        address.to_string()
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let octets = self.0.map(|octet| format!("{octet:02x}"));
        formatter.write_str(&octets.join(":"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct LoopbackUrl {
    address: SocketAddr,
    target: String,
}

impl LoopbackUrl {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn target(&self) -> &str {
        &self.target
    }
}

impl TryFrom<String> for LoopbackUrl {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let invalid =
            || format!("{text:?} is not a loopback URL such as http://127.0.0.1:8080/turns");
        let rest = text.strip_prefix(URL_SCHEME).ok_or_else(invalid)?;
        let (authority, target) = match rest.find('/') {
            Some(start) => rest.split_at(start),
            None => (rest, "/"),
        };
        let address: SocketAddr = authority.parse().map_err(|_| invalid())?;
        let printable = target.bytes().all(|byte| (b'!'..=b'~').contains(&byte));
        require(
            is_loopback_host(address.ip()) && address.port() != 0 && printable,
            invalid,
        )?;
        require(!target.contains('#'), invalid)?;
        Ok(Self {
            address,
            target: target.to_owned(),
        })
    }
}

impl From<LoopbackUrl> for String {
    fn from(url: LoopbackUrl) -> Self {
        url.to_string()
    }
}

impl fmt::Display for LoopbackUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{URL_SCHEME}{}{}", self.address, self.target)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct LoopbackBind(SocketAddr);

impl LoopbackBind {
    pub fn address(self) -> SocketAddr {
        self.0
    }
}

impl TryFrom<String> for LoopbackBind {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
            .ok()
            .filter(|address: &SocketAddr| is_loopback_host(address.ip()))
            .map(Self)
            .ok_or_else(|| format!("{text:?} is not a loopback address such as 127.0.0.1:7878"))
    }
}

impl From<LoopbackBind> for String {
    fn from(bind: LoopbackBind) -> Self {
        bind.0.to_string()
    }
}

fn is_loopback_host(address: IpAddr) -> bool {
    address == Ipv4Addr::LOCALHOST || address == Ipv6Addr::LOCALHOST
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts<T: TryFrom<String, Error = String>>(texts: &[&str]) {
        for text in texts {
            if let Err(problem) = T::try_from((*text).to_owned()) {
                panic!("{text:?} is refused: {problem}");
            }
        }
    }

    fn rejects<T: TryFrom<String, Error = String>>(texts: &[&str]) {
        for text in texts {
            assert!(T::try_from((*text).to_owned()).is_err(), "{text:?}");
        }
    }

    #[test]
    fn paths_are_normalized_and_free_of_option_delimiters() {
        accepts::<HostPath>(&["/srv/nue/disk.raw", "/Volumes/VM Images/disk.raw"]);
        rejects::<HostPath>(&[
            "",
            "/",
            "disk.raw",
            "/srv/",
            "/srv//disk",
            "/srv/./disk",
            "/srv/../disk",
            "/srv/a,readonly=on",
            "/srv/a\"b",
            "/srv/[a]",
            "/srv/a\nb",
            "/srv/a\0b",
            "/srv/a ",
        ]);
    }

    #[test]
    fn programs_are_names_or_absolute_paths() {
        accepts::<Program>(&["cloud-hypervisor", "/opt/nue/bin/nue-vz"]);
        rejects::<Program>(&[
            "",
            "-x",
            "a b",
            "./tool",
            "bin/tool",
            "/opt/../tool",
            "a\tb",
        ]);
    }

    #[test]
    fn interface_names_cannot_carry_rules_or_options() {
        accepts::<InterfaceName>(&["nue-tap0", "en0", "eth0.100", "br_lan"]);
        rejects::<InterfaceName>(&[
            "",
            "-a",
            ".",
            "..",
            "eth0*",
            "eth0\"",
            "a b",
            "interface-name-too-long",
            "eth0;",
        ]);
    }

    #[test]
    fn boundary_names_and_slugs_are_plain_words() {
        accepts::<BoundaryName>(&["nue_wild_boundary", "com.nue.wild-boundary"]);
        rejects::<BoundaryName>(&["", "1a", "a b", "a;b", "a{", "A"]);
        accepts::<Slug>(&["gpu-host", "a1"]);
        rejects::<Slug>(&["", "1a", "a_b", "A", "a.b"]);
    }

    #[test]
    fn command_lines_are_printable() {
        accepts::<KernelCommandLine>(&["root=LABEL=nue-root rw console=ttyS0"]);
        rejects::<KernelCommandLine>(&["", "  ", "--api-socket", "a\nb", "a\0b", "é"]);
    }

    #[test]
    fn commands_need_a_program_and_keep_their_arguments() {
        let words = |words: &[&str]| {
            Argv::try_from(
                words
                    .iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let argv = words(&["engine", "--flag", "two words", ""]).expect("valid");
        assert_eq!(argv.program(), "engine");
        assert_eq!(argv.arguments(), ["--flag", "two words", ""]);
        for invalid in [&[][..], &[""], &["a b"], &["engine", "a\0b"]] {
            assert!(words(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn mac_addresses_are_unicast_and_normalized() {
        let address = MacAddress::try_from("52:54:00:AB:cd:01".to_owned()).expect("valid");
        assert_eq!(address.to_string(), "52:54:00:ab:cd:01");
        rejects::<MacAddress>(&[
            "",
            "52:54:00:ab:cd",
            "52:54:00:ab:cd:01:02",
            "53:54:00:ab:cd:01",
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00",
            "+2:54:00:ab:cd:01",
            "5254.00ab.cd01",
        ]);
    }

    #[test]
    fn urls_and_binds_stay_on_loopback() {
        let url =
            LoopbackUrl::try_from("http://127.0.0.1:8080/turns?x=1".to_owned()).expect("valid");
        assert_eq!(url.address(), "127.0.0.1:8080".parse().expect("address"));
        assert_eq!(url.target(), "/turns?x=1");
        accepts::<LoopbackUrl>(&["http://[::1]:9/close", "http://127.0.0.1:1"]);
        rejects::<LoopbackUrl>(&[
            "http://10.0.0.1:80/",
            "http://localhost:80/",
            "https://127.0.0.1:80/",
            "http://127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://user@127.0.0.1:80/",
            "http://127.0.0.1:80/a b",
            "http://127.0.0.1:80/a\r\nX: y",
            "http://127.0.0.1:80/#part",
        ]);
        accepts::<LoopbackBind>(&["127.0.0.1:7878", "127.0.0.1:0", "[::1]:7878"]);
        rejects::<LoopbackBind>(&["0.0.0.0:7878", "10.0.0.1:1", "127.0.0.1", "localhost:1"]);
    }
}
