use super::{denied_ipv4, joined, require_valid};
use crate::host::config::{
    FirewallBackend, FirewallConfig, Ipv6Mode, NetworkConfig, NetworkMode, Protocol,
};
use std::collections::BTreeMap;

pub fn render_pf(firewall: &FirewallConfig, network: &NetworkConfig) -> Result<String, String> {
    let rules = filter_rules(firewall)?;
    let mut text = nat_rule(firewall, network)
        .map(|rule| rule + "\n")
        .unwrap_or_default();
    for rule in rules {
        text.push_str(&rule.source());
        text.push('\n');
    }
    Ok(text)
}

pub fn nat_rule(firewall: &FirewallConfig, network: &NetworkConfig) -> Option<String> {
    let uplink = &firewall.uplink_interface;
    (network.mode != NetworkMode::VzNat).then(|| {
        format!(
            "nat on {uplink} inet from {} to any -> ({uplink})",
            firewall.vm_subnet
        )
    })
}

pub fn parent_rules(firewall: &FirewallConfig, network: &NetworkConfig) -> Vec<String> {
    let anchor = firewall.boundary_name();
    nat_rule(firewall, network)
        .map(|_| format!("nat-anchor \"{anchor}\""))
        .into_iter()
        .chain([format!("anchor \"{anchor}\"")])
        .collect()
}

struct Rule {
    text: String,
    ports: Vec<u16>,
}

impl Rule {
    fn block(text: String) -> Self {
        Self {
            text: format!("block drop {text}"),
            ports: Vec::new(),
        }
    }

    fn pass(text: String, ports: &[u16]) -> Self {
        Self {
            text: format!("pass in quick {text}"),
            ports: ports.to_vec(),
        }
    }

    fn source(&self) -> String {
        let ports = if self.ports.is_empty() {
            String::new()
        } else {
            format!(" port {{ {} }}", joined(&self.ports))
        };
        let state = if self.text.starts_with("pass") {
            " keep state"
        } else {
            ""
        };
        format!("{}{ports}{state}", self.text)
    }

    fn loaded(&self) -> Vec<String> {
        if self.ports.is_empty() {
            vec![self.text.clone()]
        } else {
            self.ports
                .iter()
                .map(|port| format!("{} port {port}", self.text))
                .collect()
        }
    }
}

fn filter_rules(firewall: &FirewallConfig) -> Result<Vec<Rule>, String> {
    if firewall.backend != FirewallBackend::Pf {
        return Err("firewall.backend is not pf".to_owned());
    }
    require_valid(firewall)?;
    let interface = &firewall.vm_interface;
    let subnet = &firewall.vm_subnet;
    let gateway = firewall.vm_gateway_ip;
    let mut rules = vec![Rule::block(format!(
        "out quick on {interface} inet from ! (self) to any"
    ))];
    match firewall.ipv6_mode {
        Ipv6Mode::Drop => rules.push(Rule::block(format!("in quick on {interface} inet6 all"))),
    }
    if firewall.allow_dhcp {
        for (source, destination) in [
            ("0.0.0.0".to_owned(), "255.255.255.255".to_owned()),
            (subnet.to_string(), gateway.to_string()),
        ] {
            rules.push(Rule::pass(
                format!("on {interface} inet proto udp from {source} port 68 to {destination}"),
                &[67],
            ));
        }
    }
    if firewall.allow_dns {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            rules.push(Rule::pass(
                format!(
                    "on {interface} inet proto {} from {subnet} to {gateway}",
                    protocol.as_str()
                ),
                &[53],
            ));
        }
    }
    rules.push(Rule::block(format!(
        "in quick on {interface} from any to (self)"
    )));
    for endpoint in &firewall.allowlist {
        rules.push(Rule::pass(
            format!(
                "on {interface} inet proto {} from {subnet} to {}",
                endpoint.protocol.as_str(),
                endpoint.cidr.address()
            ),
            &endpoint.ports,
        ));
    }
    for denied in denied_ipv4(firewall) {
        rules.push(Rule::block(format!(
            "in quick on {interface} inet from any to {denied}"
        )));
    }
    rules.push(Rule::pass(
        format!("on {interface} inet from {subnet} to any"),
        &[],
    ));
    rules.push(Rule::block(format!("in quick on {interface} all")));
    Ok(rules)
}

pub fn compare_loaded(
    firewall: &FirewallConfig,
    listing: &str,
    services: &str,
) -> Result<(), String> {
    let anchor = firewall.boundary_name();
    let services = Services::parse(services);
    let expected: Vec<String> = filter_rules(firewall)?
        .iter()
        .flat_map(Rule::loaded)
        .collect();
    let loaded: Vec<String> = rule_lines(listing)
        .map(|line| normalize(line, &services))
        .collect();
    let lines = expected.len().max(loaded.len());
    for index in 0..lines {
        let [expected, found] = [&expected, &loaded].map(|rules| rules.get(index));
        if expected != found {
            let describe = |rule: Option<&String>| rule.cloned().unwrap_or("nothing".to_owned());
            return Err(format!(
                "anchor {anchor} differs at rule {}: expected {:?}, found {:?}",
                index + 1,
                describe(expected),
                describe(found)
            ));
        }
    }
    Ok(())
}

pub fn check_attachment(firewall: &FirewallConfig, main_ruleset: &str) -> Result<(), String> {
    let anchor = firewall.boundary_name();
    let attached = format!("anchor \"{anchor}\" all");
    for line in rule_lines(main_ruleset) {
        if line == attached {
            return Ok(());
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let other_interface = words
            .windows(2)
            .any(|pair| pair[0] == "on" && pair[1] != firewall.vm_interface.as_str());
        if matches!(words.first(), Some(&("pass" | "anchor"))) && !other_interface {
            return Err(format!(
                "pf evaluates {line:?} before anchor \"{anchor}\"; attach the anchor first"
            ));
        }
    }
    Err(format!(
        "the main pf ruleset does not attach anchor \"{anchor}\""
    ))
}

pub fn is_enabled(status: &str) -> bool {
    status
        .lines()
        .any(|line| line.trim_start().starts_with("Status: Enabled"))
}

fn rule_lines(listing: &str) -> impl Iterator<Item = &str> {
    listing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
}

struct Services<'a>(BTreeMap<(&'a str, &'a str), u16>);

impl<'a> Services<'a> {
    fn parse(text: &'a str) -> Self {
        let entries = text.lines().filter_map(|line| {
            let line = line.split('#').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            let (port, protocol) = fields.next()?.split_once('/')?;
            Some(((name, protocol), port.parse().ok()?))
        });
        Self(entries.collect())
    }

    fn port(&self, name: &str, protocol: &str) -> Option<u16> {
        name.parse()
            .ok()
            .or_else(|| self.0.get(&(name, protocol)).copied())
    }
}

fn normalize(line: &str, services: &Services) -> String {
    let spaced = line.replace("!(", "! (");
    let words: Vec<&str> = spaced.split_whitespace().collect();
    let protocol = words
        .windows(2)
        .find(|pair| pair[0] == "proto")
        .map_or("", |pair| pair[1]);
    let mut normal: Vec<String> = Vec::new();
    let mut rest = words.as_slice();
    loop {
        rest = match rest {
            [] => return normal.join(" "),
            ["flags", "S/SA", rest @ ..] | ["keep", "state", rest @ ..] => rest,
            ["port", "=", name, rest @ ..] => {
                let port = services
                    .port(name, protocol)
                    .map_or_else(|| (*name).to_owned(), |port| port.to_string());
                normal.push(format!("port {port}"));
                rest
            }
            [word, rest @ ..] => {
                normal.push((*word).to_owned());
                rest
            }
        };
    }
}

#[cfg(test)]
pub mod fixtures {
    use crate::network::cidr::PRIVATE_NETWORKS;

    pub const SERVICES: &str = "\
domain           53/udp     # Domain Name Server
domain           53/tcp     # Domain Name Server
bootps           67/udp     # Bootstrap Protocol Server
bootpc           68/udp     # Bootstrap Protocol Client
https           443/tcp     # http protocol over TLS/SSL
";

    pub const STATUS: &str = "\
Status: Enabled for 3 days 04:05:06           Debug: Urgent

State Table                          Total             Rate
  current entries                       12
";

    pub const MAIN_RULESET: &str = "\
scrub-anchor \"com.apple/*\" all fragment reassemble
pass quick on lo0 all flags S/SA keep state
anchor \"com.nue.wild-boundary\" all
anchor \"com.apple/*\" all
";

    pub fn anchor_listing() -> String {
        let private = PRIVATE_NETWORKS[2];
        format!(
            "\
block drop out quick on bridge100 inet from ! (self) to any
block drop in quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from 0.0.0.0 port = bootpc to 255.255.255.255 port = bootps keep state
pass in quick on bridge100 inet proto udp from 10.201.0.0/24 port = bootpc to 10.201.0.1 port = bootps keep state
pass in quick on bridge100 inet proto tcp from 10.201.0.0/24 to 10.201.0.1 port = domain flags S/SA keep state
pass in quick on bridge100 inet proto udp from 10.201.0.0/24 to 10.201.0.1 port = domain keep state
block drop in quick on bridge100 from any to (self)
pass in quick on bridge100 inet proto tcp from 10.201.0.0/24 to 10.0.0.10 port = 8443 flags S/SA keep state
block drop in quick on bridge100 inet from any to 10.0.0.0/8
block drop in quick on bridge100 inet from any to 172.16.0.0/12
block drop in quick on bridge100 inet from any to {private}
block drop in quick on bridge100 inet from any to 127.0.0.0/8
block drop in quick on bridge100 inet from any to 169.254.0.0/16
block drop in quick on bridge100 inet from any to 100.64.0.0/10
block drop in quick on bridge100 inet from any to 0.0.0.0/8
block drop in quick on bridge100 inet from any to 224.0.0.0/4
block drop in quick on bridge100 inet from any to 240.0.0.0/4
block drop in quick on bridge100 inet from any to 203.0.113.0/24
pass in quick on bridge100 inet from 10.201.0.0/24 to any flags S/SA keep state
block drop in quick on bridge100 all
"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{MAIN_RULESET, SERVICES, STATUS, anchor_listing};
    use super::{check_attachment, compare_loaded, is_enabled, parent_rules, render_pf};
    use crate::host::config::{FirewallBackend, FirewallConfig, NetworkConfig, NetworkMode};
    use crate::host::fixtures::darwin;
    use crate::host::values::InterfaceName;
    use crate::network::cidr::PRIVATE_NETWORKS;

    fn configs() -> (FirewallConfig, NetworkConfig) {
        let config = darwin();
        (config.firewall, config.network)
    }

    #[test]
    fn renders_quick_rules_in_evaluation_order() {
        let (firewall, network) = configs();
        let private = PRIVATE_NETWORKS[2];
        let expected = format!(
            "\
block drop out quick on bridge100 inet from ! (self) to any
block drop in quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from 0.0.0.0 port 68 to 255.255.255.255 port {{ 67 }} keep state
pass in quick on bridge100 inet proto udp from 10.201.0.0/24 port 68 to 10.201.0.1 port {{ 67 }} keep state
pass in quick on bridge100 inet proto tcp from 10.201.0.0/24 to 10.201.0.1 port {{ 53 }} keep state
pass in quick on bridge100 inet proto udp from 10.201.0.0/24 to 10.201.0.1 port {{ 53 }} keep state
block drop in quick on bridge100 from any to (self)
pass in quick on bridge100 inet proto tcp from 10.201.0.0/24 to 10.0.0.10 port {{ 8443 }} keep state
block drop in quick on bridge100 inet from any to 10.0.0.0/8
block drop in quick on bridge100 inet from any to 172.16.0.0/12
block drop in quick on bridge100 inet from any to {private}
block drop in quick on bridge100 inet from any to 127.0.0.0/8
block drop in quick on bridge100 inet from any to 169.254.0.0/16
block drop in quick on bridge100 inet from any to 100.64.0.0/10
block drop in quick on bridge100 inet from any to 0.0.0.0/8
block drop in quick on bridge100 inet from any to 224.0.0.0/4
block drop in quick on bridge100 inet from any to 240.0.0.0/4
block drop in quick on bridge100 inet from any to 203.0.113.0/24
pass in quick on bridge100 inet from 10.201.0.0/24 to any keep state
block drop in quick on bridge100 all
"
        );
        assert_eq!(render_pf(&firewall, &network), Ok(expected));
        assert_eq!(
            parent_rules(&firewall, &network),
            ["anchor \"com.nue.wild-boundary\""]
        );
    }

    #[test]
    fn networks_without_apple_nat_translate_before_filtering() {
        let (firewall, mut network) = configs();
        network.mode = NetworkMode::VzFileHandle;
        let rules = render_pf(&firewall, &network).expect("rules");
        assert!(
            rules.starts_with(
                "nat on en0 inet from 10.201.0.0/24 to any -> (en0)\nblock drop out quick"
            ),
            "{rules}"
        );
        assert_eq!(
            parent_rules(&firewall, &network),
            [
                "nat-anchor \"com.nue.wild-boundary\"",
                "anchor \"com.nue.wild-boundary\""
            ]
        );
    }

    #[test]
    fn unsafe_configs_never_render() {
        let (firewall, network) = configs();
        let mut keyword = firewall.clone();
        keyword.vm_interface = InterfaceName::try_from("any".to_owned()).expect("interface");
        assert!(render_pf(&keyword, &network).is_err());
        let mut no_ports = firewall.clone();
        no_ports.allowlist[0].ports.clear();
        assert!(render_pf(&no_ports, &network).is_err());
        let mut egress = firewall.clone();
        egress.allowlist[0].egress_interface = Some(firewall.uplink_interface.clone());
        let problem = render_pf(&egress, &network).expect_err("an unenforced egress");
        assert!(
            problem.contains("only supported with nftables"),
            "{problem}"
        );
        let mut wrong_backend = firewall;
        wrong_backend.backend = FirewallBackend::Nftables;
        assert!(render_pf(&wrong_backend, &network).is_err());
    }

    #[test]
    fn the_loaded_anchor_matches_with_service_names_and_expanded_ports() {
        let (mut firewall, _) = configs();
        assert_eq!(
            compare_loaded(&firewall, &anchor_listing(), SERVICES),
            Ok(())
        );
        firewall.allowlist[0].ports = vec![443, 8443];
        let first = "to 10.0.0.10 port = 8443 flags S/SA keep state\n";
        let expanded = anchor_listing().replace(
            first,
            &format!(
                "to 10.0.0.10 port = https flags S/SA keep state\npass in quick on bridge100 inet proto tcp from 10.201.0.0/24 {first}"
            ),
        );
        assert_eq!(compare_loaded(&firewall, &expanded, SERVICES), Ok(()));
    }

    #[test]
    fn every_drift_in_the_anchor_is_reported() {
        let (firewall, _) = configs();
        let listing = anchor_listing();
        for (from, to) in [
            (
                "block drop in quick on bridge100 inet from any to 100.64.0.0/10\n",
                "",
            ),
            ("block drop in quick on bridge100 inet6 all\n", ""),
            ("to 10.0.0.10 port = 8443", "to 10.0.0.0/8 port = 8443"),
            (
                "to any flags S/SA keep state\nblock drop in quick on bridge100 all\n",
                "to any flags S/SA keep state\n",
            ),
            (
                "to any flags S/SA keep state\nblock drop in quick on bridge100 all\n",
                "to any flags S/SA keep state\nblock drop in quick on bridge100 all\npass in quick all\n",
            ),
            (
                "block drop out quick on bridge100 inet from ! (self)",
                "block drop out quick on bridge101 inet from ! (self)",
            ),
        ] {
            assert_eq!(listing.matches(from).count(), 1, "{from}");
            let changed = listing.replace(from, to);
            assert!(
                compare_loaded(&firewall, &changed, SERVICES).is_err(),
                "{from}"
            );
        }
        assert!(compare_loaded(&firewall, "", SERVICES).is_err());
        assert!(compare_loaded(&firewall, &listing, "").is_err());
    }

    #[test]
    fn the_anchor_must_come_before_broad_rules() {
        let (firewall, _) = configs();
        assert_eq!(check_attachment(&firewall, MAIN_RULESET), Ok(()));
        for ruleset in [
            "",
            "anchor \"com.apple/*\" all\n",
            "anchor \"com.apple/*\" all\nanchor \"com.nue.wild-boundary\" all\n",
            "pass all flags S/SA keep state\nanchor \"com.nue.wild-boundary\" all\n",
            "pass in quick on bridge100 all\nanchor \"com.nue.wild-boundary\" all\n",
            "anchor \"com.nue.wild-boundary\" on en0 all\n",
        ] {
            assert!(check_attachment(&firewall, ruleset).is_err(), "{ruleset}");
        }
    }

    #[test]
    fn pf_must_be_enabled() {
        assert!(is_enabled(STATUS));
        assert!(!is_enabled("Status: Disabled\n"));
        assert!(!is_enabled(""));
    }
}
