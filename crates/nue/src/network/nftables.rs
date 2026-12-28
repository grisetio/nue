use super::cidr::Cidr;
use super::{denied_ipv4, egress_interfaces, joined, require_valid};
use crate::host::config::{FirewallBackend, FirewallConfig, Ipv6Mode, NetworkConfig, NetworkMode};
use std::collections::BTreeMap;

const FILTER_PRIORITY: i64 = 0;
const SOURCE_NAT_PRIORITY: i64 = 100;
const BOUNDARY_PRIORITY: i64 = -10;

pub fn render_nftables(
    firewall: &FirewallConfig,
    network: &NetworkConfig,
) -> Result<String, String> {
    let name = firewall.boundary_name();
    let table = render_table(firewall, network)?;
    Ok(format!(
        "table inet {name} {{}}\nflush table inet {name}\n{table}"
    ))
}

fn render_table(firewall: &FirewallConfig, network: &NetworkConfig) -> Result<String, String> {
    if firewall.backend != FirewallBackend::Nftables {
        return Err("firewall.backend is not nftables".to_owned());
    }
    require_valid(firewall)?;
    let hook = |hook: &str| {
        format!("type filter hook {hook} priority {BOUNDARY_PRIORITY}; policy accept;")
    };
    let mut chains = vec![
        ("input", hook("input"), input_rules(firewall)),
        ("forward", hook("forward"), forward_rules(firewall)),
    ];
    if network.mode != NetworkMode::VzNat {
        chains.push((
            "postrouting",
            "type nat hook postrouting priority srcnat; policy accept;".to_owned(),
            masquerade_rules(firewall),
        ));
    }
    let mut table = format!("table inet {} {{\n", firewall.boundary_name());
    for (name, header, rules) in chains {
        table.push_str(&format!("\tchain {name} {{\n\t\t{header}\n"));
        for rule in rules {
            table.push_str(&format!("\t\t{rule}\n"));
        }
        table.push_str("\t}\n");
    }
    table.push_str("}\n");
    Ok(table)
}

fn input_rules(firewall: &FirewallConfig) -> Vec<String> {
    let from_vm = format!("iifname \"{}\"", firewall.vm_interface);
    let to_gateway = format!(
        "ip saddr {} ip daddr {}",
        firewall.vm_subnet, firewall.vm_gateway_ip
    );
    let mut rules = vec![format!("{from_vm} ct state established,related accept")];
    if firewall.allow_dhcp {
        for addresses in [
            "ip saddr 0.0.0.0 ip daddr 255.255.255.255",
            to_gateway.as_str(),
        ] {
            rules.push(format!(
                "{from_vm} {addresses} udp sport 68 udp dport 67 accept"
            ));
        }
    }
    if firewall.allow_dns {
        rules.push(format!(
            "{from_vm} {to_gateway} meta l4proto {{ tcp, udp }} th dport 53 accept"
        ));
    }
    rules.push(format!("{from_vm} drop"));
    rules
}

fn forward_rules(firewall: &FirewallConfig) -> Vec<String> {
    let subnet = &firewall.vm_subnet;
    let uplink = &firewall.uplink_interface;
    let from_vm = format!("iifname \"{}\"", firewall.vm_interface);
    let to_vm = format!("oifname \"{}\"", firewall.vm_interface);
    let mut rules = vec![
        format!("{to_vm} ip daddr {subnet} ct state established,related accept"),
        format!("{to_vm} drop"),
    ];
    match firewall.ipv6_mode {
        Ipv6Mode::Drop => rules.push(format!("{from_vm} meta nfproto ipv6 drop")),
    }
    rules.push(format!("{from_vm} ip saddr != {subnet} drop"));
    for endpoint in &firewall.allowlist {
        rules.push(format!(
            "{from_vm} oifname \"{}\" ip saddr {subnet} ip daddr {} {} dport {{ {} }} accept",
            endpoint.egress_interface.as_ref().unwrap_or(uplink),
            endpoint.cidr.address(),
            endpoint.protocol.as_str(),
            joined(&endpoint.ports),
        ));
    }
    rules.push(format!(
        "{from_vm} ip daddr {{ {} }} drop",
        joined(&denied_ipv4(firewall))
    ));
    rules.push(format!(
        "{from_vm} oifname \"{uplink}\" ip saddr {subnet} accept"
    ));
    rules.push(format!("{from_vm} drop"));
    rules
}

fn masquerade_rules(firewall: &FirewallConfig) -> Vec<String> {
    egress_interfaces(firewall)
        .into_iter()
        .map(|egress| {
            format!(
                "iifname \"{}\" ip saddr {} oifname \"{egress}\" masquerade",
                firewall.vm_interface, firewall.vm_subnet
            )
        })
        .collect()
}

pub fn compare_loaded(
    firewall: &FirewallConfig,
    network: &NetworkConfig,
    listing: &str,
) -> Result<(), String> {
    let name = firewall.boundary_name();
    let expected = Ruleset::parse(&render_table(firewall, network)?)?;
    let loaded = Ruleset::parse(listing)?;
    if loaded.name != expected.name {
        return Err(format!("nft listed table {:?}, not {name}", loaded.name));
    }
    for (chain, rules) in &expected.chains {
        let found = loaded
            .chains
            .get(chain)
            .ok_or_else(|| format!("table {name} has no chain {chain}"))?;
        for (index, rule) in rules.iter().enumerate() {
            if found.get(index) != Some(rule) {
                let found = found.get(index).map_or("nothing", String::as_str);
                return Err(format!(
                    "chain {chain} of table {name} differs at line {}: expected {rule:?}, found {found:?}",
                    index + 1
                ));
            }
        }
        if let Some(extra) = found.get(rules.len()) {
            return Err(format!(
                "chain {chain} of table {name} has an unexpected rule: {extra:?}"
            ));
        }
    }
    match loaded
        .chains
        .keys()
        .find(|chain| !expected.chains.contains_key(*chain))
    {
        Some(extra) => Err(format!("table {name} has an unexpected chain {extra}")),
        None => Ok(()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Ruleset {
    name: String,
    chains: BTreeMap<String, Vec<String>>,
}

impl Ruleset {
    fn parse(text: &str) -> Result<Self, String> {
        let unexpected = |line: &str| Err(format!("unexpected line in the nft table: {line:?}"));
        let mut name = None;
        let mut chains = BTreeMap::new();
        let mut open: Option<(String, Vec<String>)> = None;
        let mut closed = false;
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match (words.as_slice(), &mut open) {
                _ if closed => return unexpected(line),
                (["table", "inet", table, "{"], None) if name.is_none() => {
                    name = Some((*table).to_owned());
                }
                (["chain", chain, "{"], None) if name.is_some() => {
                    open = Some(((*chain).to_owned(), Vec::new()));
                }
                (["}"], current) => match current.take() {
                    Some((chain, rules)) => {
                        chains.insert(chain, rules);
                    }
                    None => closed = true,
                },
                (_, Some((_, rules))) => rules.push(normalize(line)),
                _ => return unexpected(line),
            }
        }
        match name {
            Some(name) if closed => Ok(Self { name, chains }),
            _ => Err("nft listed no complete table".to_owned()),
        }
    }
}

fn normalize(line: &str) -> String {
    let spaced = line
        .replace(['{', '}', ','], " ")
        .replace(';', " ; ")
        .replace("filter -", "filter - ");
    let mut words = spaced.split_whitespace().peekable();
    let mut normal: Vec<String> = Vec::new();
    while let Some(word) = words.next() {
        normal.push(word.to_owned());
        match word {
            "saddr" | "daddr" | "sport" | "dport" | "l4proto" | "state" => {
                if words.peek() == Some(&"!=") {
                    normal.extend(words.next().map(str::to_owned));
                }
                let mut operands = Vec::new();
                while let Some(operand) = words.peek().and_then(|text| Operand::parse(word, text)) {
                    operands.push(operand);
                    words.next();
                }
                normal.push(Operand::summarize(operands));
            }
            "priority" => {
                let mut expression = Vec::new();
                while let Some(part) = words.next_if(|part| *part != ";") {
                    expression.push(part);
                }
                normal.push(priority(&expression));
            }
            _ => {}
        }
    }
    normal.join(" ")
}

fn priority(expression: &[&str]) -> String {
    let base = |name: &str| match name {
        "filter" => Some(FILTER_PRIORITY),
        "srcnat" => Some(SOURCE_NAT_PRIORITY),
        number => number.parse().ok(),
    };
    let value = match expression {
        [name] => base(name),
        [name, "-", offset] => base(name)
            .zip(offset.parse::<i64>().ok())
            .map(|(a, b)| a - b),
        [name, "+", offset] => base(name)
            .zip(offset.parse::<i64>().ok())
            .map(|(a, b)| a + b),
        _ => None,
    };
    value.map_or_else(|| expression.join(" "), |value| value.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Operand {
    Range(u32, u32),
    Word(String),
}

impl Operand {
    fn parse(selector: &str, text: &str) -> Option<Self> {
        match (selector, text) {
            ("state", "established" | "related" | "new" | "invalid" | "untracked")
            | ("l4proto", "tcp" | "udp") => Some(Self::Word(text.to_owned())),
            ("l4proto", "6") => Some(Self::Word("tcp".to_owned())),
            ("l4proto", "17") => Some(Self::Word("udp".to_owned())),
            ("saddr" | "daddr", _) => {
                span(text, ipv4_range).map(|(first, last)| Self::Range(first, last))
            }
            ("sport" | "dport", _) => {
                let port = |text: &str| text.parse::<u16>().ok().map(|port| (port, port));
                span(text, port).map(|(first, last)| Self::Range(first.into(), last.into()))
            }
            _ => None,
        }
    }

    fn summarize(mut operands: Vec<Self>) -> String {
        operands.sort();
        operands.dedup();
        let mut merged: Vec<Self> = Vec::new();
        for operand in operands {
            match (merged.last_mut(), &operand) {
                (Some(Self::Range(_, last)), Self::Range(first, end))
                    if *first <= last.saturating_add(1) =>
                {
                    *last = (*last).max(*end);
                }
                _ => merged.push(operand),
            }
        }
        let texts: Vec<String> = merged
            .into_iter()
            .map(|operand| match operand {
                Self::Range(first, last) => format!("{first}-{last}"),
                Self::Word(word) => word,
            })
            .collect();
        format!("{{{}}}", texts.join(","))
    }
}

fn span<T>(text: &str, parse: impl Fn(&str) -> Option<(T, T)>) -> Option<(T, T)> {
    match text.split_once('-') {
        Some((first, last)) => Some((parse(first)?.0, parse(last)?.1)),
        None => parse(text),
    }
}

fn ipv4_range(text: &str) -> Option<(u32, u32)> {
    if text.contains('/') {
        Cidr::parse(text).ok()?.ipv4_range()
    } else {
        Cidr::parse(&format!("{text}/32")).ok()?.ipv4_range()
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::render_table;
    use crate::host::config::{FirewallConfig, NetworkConfig};
    use crate::network::cidr::PRIVATE_NETWORKS;

    pub fn kernel_listing(firewall: &FirewallConfig, network: &NetworkConfig) -> String {
        let private = PRIVATE_NETWORKS[2];
        let rendered = format!(
            "{{ 10.0.0.0/8, 172.16.0.0/12, {private}, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10, 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4, 203.0.113.0/24 }}"
        );
        let listed = format!(
            "{{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, {private}, 203.0.113.0/24, 224.0.0.0/3 }}"
        );
        let table = render_table(firewall, network).expect("table");
        assert!(table.contains(&rendered), "{table}");
        table
            .replace(&rendered, &listed)
            .replace("priority -10;", "priority filter - 10;")
            .replace("{ 8443 }", "8443")
            .replace("{ 443 }", "443")
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::kernel_listing;
    use super::{compare_loaded, normalize, render_nftables};
    use crate::host::config::{FirewallBackend, FirewallConfig, NetworkConfig};
    use crate::host::fixtures::linux;
    use crate::host::values::InterfaceName;
    use crate::network::cidr::{Cidr, PRIVATE_NETWORKS};

    fn configs() -> (FirewallConfig, NetworkConfig) {
        let config = linux();
        (config.firewall, config.network)
    }

    #[test]
    fn renders_the_whole_boundary_in_evaluation_order() {
        let (firewall, network) = configs();
        let private = PRIVATE_NETWORKS[2];
        let expected = format!(
            r#"table inet nue_wild_boundary {{}}
flush table inet nue_wild_boundary
table inet nue_wild_boundary {{
	chain input {{
		type filter hook input priority -10; policy accept;
		iifname "nue-tap0" ct state established,related accept
		iifname "nue-tap0" ip saddr 0.0.0.0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
		iifname "nue-tap0" ip saddr 10.200.0.0/24 ip daddr 10.200.0.1 udp sport 68 udp dport 67 accept
		iifname "nue-tap0" ip saddr 10.200.0.0/24 ip daddr 10.200.0.1 meta l4proto {{ tcp, udp }} th dport 53 accept
		iifname "nue-tap0" drop
	}}
	chain forward {{
		type filter hook forward priority -10; policy accept;
		oifname "nue-tap0" ip daddr 10.200.0.0/24 ct state established,related accept
		oifname "nue-tap0" drop
		iifname "nue-tap0" meta nfproto ipv6 drop
		iifname "nue-tap0" ip saddr != 10.200.0.0/24 drop
		iifname "nue-tap0" oifname "eth0" ip saddr 10.200.0.0/24 ip daddr 10.0.0.10 tcp dport {{ 8443 }} accept
		iifname "nue-tap0" oifname "tailscale0" ip saddr 10.200.0.0/24 ip daddr 100.64.0.10 tcp dport {{ 443 }} accept
		iifname "nue-tap0" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, {private}, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10, 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4, 203.0.113.0/24 }} drop
		iifname "nue-tap0" oifname "eth0" ip saddr 10.200.0.0/24 accept
		iifname "nue-tap0" drop
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		iifname "nue-tap0" ip saddr 10.200.0.0/24 oifname "eth0" masquerade
		iifname "nue-tap0" ip saddr 10.200.0.0/24 oifname "tailscale0" masquerade
	}}
}}
"#
        );
        assert_eq!(render_nftables(&firewall, &network), Ok(expected));
    }

    #[test]
    fn gateway_services_stay_closed_unless_enabled() {
        let (mut firewall, network) = configs();
        firewall.allow_dhcp = false;
        firewall.allow_dns = false;
        let rules = render_nftables(&firewall, &network).expect("rules");
        assert!(!rules.contains("dport 67") && !rules.contains("dport 53"));
        assert!(rules.contains("\t\tiifname \"nue-tap0\" drop\n"));
    }

    #[test]
    fn an_unsafe_or_mismatched_config_never_renders() {
        let (firewall, network) = configs();
        let mut subnet_wide = firewall.clone();
        subnet_wide.allowlist[0].cidr = Cidr::parse("10.0.0.0/8").expect("network");
        assert!(render_nftables(&subnet_wide, &network).is_err());

        let mut same_interface = firewall.clone();
        same_interface.uplink_interface =
            InterfaceName::try_from("nue-tap0".to_owned()).expect("interface");
        assert!(render_nftables(&same_interface, &network).is_err());

        let mut wrong_backend = firewall;
        wrong_backend.backend = FirewallBackend::Pf;
        assert!(render_nftables(&wrong_backend, &network).is_err());
    }

    #[test]
    fn the_kernel_spelling_of_the_same_table_matches() {
        let (firewall, network) = configs();
        let listing = kernel_listing(&firewall, &network);
        assert!(listing.contains("224.0.0.0/3"));
        assert_eq!(compare_loaded(&firewall, &network, &listing), Ok(()));
        let numeric = listing
            .replace("{ tcp, udp }", "{ 6, 17 }")
            .replace("filter - 10", "-10")
            .replace("priority srcnat", "priority 100");
        assert_eq!(compare_loaded(&firewall, &network, &numeric), Ok(()));
    }

    #[test]
    fn every_drift_from_the_config_is_reported() {
        let (firewall, network) = configs();
        let listing = kernel_listing(&firewall, &network);
        for (from, to, problem) in [
            ("127.0.0.0/8, ", "", "chain forward"),
            ("224.0.0.0/3", "224.0.0.0/4", "chain forward"),
            (
                "\t\tiifname \"nue-tap0\" meta nfproto ipv6 drop\n",
                "",
                "chain forward",
            ),
            (
                "oifname \"nue-tap0\" drop",
                "oifname \"nue-tap0\" accept",
                "chain forward",
            ),
            (
                "ip saddr != 10.200.0.0/24",
                "ip saddr 10.200.0.0/24",
                "chain forward",
            ),
            ("dport 8443", "dport { 22, 8443 }", "chain forward"),
            ("daddr 10.0.0.10", "daddr 10.0.0.11", "chain forward"),
            (
                "hook input priority filter - 10",
                "hook input priority filter + 10",
                "chain input",
            ),
            ("\tchain postrouting {", "\tchain other {", "no chain"),
            (
                "\tchain input {\n",
                "\tflags dormant\n\tchain input {\n",
                "unexpected line",
            ),
            (
                "\tchain input {\n",
                "\tchain extra {\n\t}\n\tchain input {\n",
                "unexpected chain",
            ),
            (
                "table inet nue_wild_boundary",
                "table inet nue_other",
                "listed table",
            ),
        ] {
            assert_eq!(listing.matches(from).count(), 1, "{from}");
            let changed = listing.replace(from, to);
            let found = compare_loaded(&firewall, &network, &changed).expect_err(from);
            assert!(found.contains(problem), "{from}: {found}");
        }
        for incomplete in ["", "table inet nue_wild_boundary {\n"] {
            assert!(compare_loaded(&firewall, &network, incomplete).is_err());
        }
    }

    #[test]
    fn a_rule_appended_to_a_chain_is_drift() {
        let (firewall, network) = configs();
        let listing = kernel_listing(&firewall, &network).replacen(
            "\t}\n",
            "\t\tiifname \"nue-tap0\" accept\n\t}\n",
            1,
        );
        let found = compare_loaded(&firewall, &network, &listing).expect_err("extra rule");
        assert!(found.contains("unexpected rule"), "{found}");
    }

    #[test]
    fn stale_interfaces_are_drift() {
        let (firewall, network) = configs();
        let listing = kernel_listing(&firewall, &network);
        let mut renamed = firewall;
        renamed.vm_interface = InterfaceName::try_from("nue-tap1".to_owned()).expect("interface");
        assert!(compare_loaded(&renamed, &network, &listing).is_err());
    }

    #[test]
    fn normalization_compares_meaning_not_spelling() {
        for (left, right) in [
            ("tcp dport { 443, 80 }", "tcp dport { 80, 443 }"),
            (
                "ip daddr { 10.0.0.0/9, 10.128.0.0/9 }",
                "ip daddr 10.0.0.0/8",
            ),
            ("ip daddr 10.0.0.1", "ip daddr 10.0.0.1/32"),
            ("ip daddr 10.0.0.0-10.0.0.255", "ip daddr 10.0.0.0/24"),
            (
                "ct state related,established",
                "ct state { established, related }",
            ),
        ] {
            assert_eq!(normalize(left), normalize(right));
        }
        for (left, right) in [
            ("ip daddr 10.0.0.1", "ip saddr 10.0.0.1"),
            ("ip daddr 10.0.0.1", "ip daddr != 10.0.0.1"),
            ("tcp dport 80", "udp dport 80"),
            ("ip daddr 10.0.0.0/8 drop", "ip daddr drop"),
            ("ip daddr @allowed drop", "ip daddr drop"),
        ] {
            assert_ne!(normalize(left), normalize(right));
        }
    }
}
