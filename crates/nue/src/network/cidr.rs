use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPV4_BITS: u8 = 32;
const IPV6_BITS: u8 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

pub const PRIVATE_NETWORKS: [Cidr; 3] = [
    Cidr::ipv4([10, 0, 0, 0], 8),
    Cidr::ipv4([172, 16, 0, 0], 12),
    Cidr::ipv4([192, 168, 0, 0], 16),
];

const LOOPBACK: Cidr = Cidr::ipv4([127, 0, 0, 0], 8);
const LINK_LOCAL: Cidr = Cidr::ipv4([169, 254, 0, 0], 16);
const CARRIER_GRADE_NAT: Cidr = Cidr::ipv4([100, 64, 0, 0], 10);
const UNSPECIFIED: Cidr = Cidr::ipv4([0, 0, 0, 0], 8);
const MULTICAST: Cidr = Cidr::ipv4([224, 0, 0, 0], 4);
const RESERVED: Cidr = Cidr::ipv4([240, 0, 0, 0], 4);

pub const ALWAYS_DENIED: [Cidr; 9] = [
    PRIVATE_NETWORKS[0],
    PRIVATE_NETWORKS[1],
    PRIVATE_NETWORKS[2],
    LOOPBACK,
    LINK_LOCAL,
    CARRIER_GRADE_NAT,
    UNSPECIFIED,
    MULTICAST,
    RESERVED,
];

const NEVER_ALLOWED: [(Cidr, &str); 10] = [
    (LOOPBACK, "loopback"),
    (LINK_LOCAL, "link-local"),
    (UNSPECIFIED, "unspecified"),
    (MULTICAST, "multicast"),
    (RESERVED, "reserved"),
    (Cidr::ipv6(Ipv6Addr::LOCALHOST, 128), "loopback"),
    (Cidr::ipv6(Ipv6Addr::UNSPECIFIED, 128), "unspecified"),
    (
        Cidr::ipv6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        "link-local",
    ),
    (
        Cidr::ipv6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        "multicast",
    ),
    (
        Cidr::ipv6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
        "IPv4-mapped",
    ),
];

pub fn never_allowed_class(address: IpAddr) -> Option<&'static str> {
    NEVER_ALLOWED
        .iter()
        .find(|(network, _)| network.contains(address))
        .map(|(_, class)| *class)
}

impl Cidr {
    const fn ipv4([a, b, c, d]: [u8; 4], prefix: u8) -> Self {
        Self {
            address: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            prefix,
        }
    }

    const fn ipv6(address: Ipv6Addr, prefix: u8) -> Self {
        Self {
            address: IpAddr::V6(address),
            prefix,
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not a network such as 10.200.0.0/24");
        let (address, prefix) = text.split_once('/').ok_or_else(invalid)?;
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if prefix > bits(address) {
            return Err(invalid());
        }
        let canonical = Self {
            address: masked(address, prefix),
            prefix,
        };
        if canonical.to_string() == text {
            Ok(canonical)
        } else {
            Err(format!("{text:?} is not canonical; write {canonical}"))
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.address.is_ipv4()
    }

    pub fn is_single_host(&self) -> bool {
        self.prefix == bits(self.address)
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.address.is_ipv4() == address.is_ipv4() && masked(address, self.prefix) == self.address
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.prefix <= other.prefix && self.contains(other.address)
    }

    pub fn ipv4_range(&self) -> Option<(u32, u32)> {
        let IpAddr::V4(address) = self.address else {
            return None;
        };
        let first = address.to_bits();
        let hosts = u32::MAX.checked_shr(self.prefix.into()).unwrap_or(0);
        Some((first, first | hosts))
    }
}

fn bits(address: IpAddr) -> u8 {
    if address.is_ipv4() {
        IPV4_BITS
    } else {
        IPV6_BITS
    }
}

fn masked(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX
                .checked_shl(u32::from(IPV4_BITS - prefix))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from_bits(address.to_bits() & mask))
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX
                .checked_shl(u32::from(IPV6_BITS - prefix))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & mask))
        }
    }
}

impl TryFrom<String> for Cidr {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        Self::parse(&text)
    }
}

impl From<Cidr> for String {
    fn from(cidr: Cidr) -> Self {
        cidr.to_string()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::{ALWAYS_DENIED, Cidr, PRIVATE_NETWORKS, never_allowed_class};
    use std::net::IpAddr;

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).expect("valid network")
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("valid address")
    }

    #[test]
    fn accepts_canonical_networks_only() {
        for text in [
            "10.200.0.0/24",
            "10.0.0.5/32",
            "0.0.0.0/0",
            "fd00::/8",
            "::1/128",
        ] {
            assert_eq!(cidr(text).to_string(), text);
        }
        for text in [
            "",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.1/24",
            "010.0.0.0/8",
            "10.0.0.0/08",
            "10.0.0.0/+8",
            "fd00:0::/8",
            "FD00::/8",
            "::/129",
            "10.0.0.0/8 ",
            "10.0.0.0/8; accept",
        ] {
            assert!(Cidr::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn containment_respects_the_prefix_and_family() {
        assert!(cidr("10.0.0.0/8").contains(address("10.255.0.1")));
        assert!(!cidr("10.0.0.0/8").contains(address("11.0.0.0")));
        assert!(!cidr("0.0.0.0/0").contains(address("::1")));
        assert!(cidr("::/0").contains(address("fe80::1")));
        assert!(cidr("10.0.0.0/8").covers(&cidr("10.5.0.0/16")));
        assert!(!cidr("10.5.0.0/16").covers(&cidr("10.0.0.0/8")));
    }

    #[test]
    fn ranges_span_the_whole_network() {
        assert_eq!(
            cidr("10.0.0.0/24").ipv4_range(),
            Some((0x0a00_0000, 0x0a00_00ff))
        );
        assert_eq!(cidr("0.0.0.0/0").ipv4_range(), Some((0, u32::MAX)));
        assert_eq!(
            cidr("255.255.255.255/32").ipv4_range(),
            Some((u32::MAX, u32::MAX))
        );
        assert_eq!(cidr("fd00::/8").ipv4_range(), None);
    }

    #[test]
    fn built_in_networks_are_canonical() {
        for network in ALWAYS_DENIED.iter().chain(&PRIVATE_NETWORKS) {
            assert_eq!(cidr(&network.to_string()), *network);
        }
    }

    #[test]
    fn special_addresses_have_a_class() {
        for (text, class) in [
            ("127.0.0.53", "loopback"),
            ("169.254.169.254", "link-local"),
            ("0.0.0.0", "unspecified"),
            ("224.0.0.251", "multicast"),
            ("255.255.255.255", "reserved"),
            ("::1", "loopback"),
            ("::", "unspecified"),
            ("fe80::1", "link-local"),
            ("ff02::1", "multicast"),
            ("::ffff:10.0.0.1", "IPv4-mapped"),
        ] {
            assert_eq!(never_allowed_class(address(text)), Some(class), "{text}");
        }
        for text in ["10.0.0.5", "100.64.0.5", "8.8.8.8", "fd00::1"] {
            assert_eq!(never_allowed_class(address(text)), None, "{text}");
        }
    }
}
