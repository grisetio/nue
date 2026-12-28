pub mod cidr;
pub mod nftables;
pub mod pf;
pub mod verify;

use crate::host::config::FirewallConfig;
use crate::host::firewall_problems;
use crate::host::values::InterfaceName;
use cidr::{ALWAYS_DENIED, Cidr};

fn denied_ipv4(firewall: &FirewallConfig) -> Vec<Cidr> {
    let mut denied = ALWAYS_DENIED.to_vec();
    for cidr in firewall
        .extra_deny_cidrs
        .iter()
        .filter(|cidr| cidr.is_ipv4())
    {
        if !denied.iter().any(|known| known.covers(cidr)) {
            denied.retain(|known| !cidr.covers(known));
            denied.push(*cidr);
        }
    }
    denied
}

fn egress_interfaces(firewall: &FirewallConfig) -> Vec<&InterfaceName> {
    let mut interfaces = vec![&firewall.uplink_interface];
    for endpoint in &firewall.allowlist {
        if let Some(egress) = &endpoint.egress_interface
            && !interfaces.contains(&egress)
        {
            interfaces.push(egress);
        }
    }
    interfaces
}

fn require_valid(firewall: &FirewallConfig) -> Result<(), String> {
    let problems = firewall_problems(firewall);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn joined<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(T::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::cidr::{ALWAYS_DENIED, Cidr};
    use super::denied_ipv4;
    use crate::host::fixtures::linux;

    #[test]
    fn denials_keep_every_mandatory_network_and_drop_redundant_extras() {
        let mut firewall = linux().firewall;
        let cidr = |text| Cidr::parse(text).expect("network");
        firewall.extra_deny_cidrs = [
            "10.5.0.0/16",
            "198.51.100.0/24",
            "198.51.100.7/32",
            "fd00::/8",
        ]
        .map(cidr)
        .to_vec();
        let denied = denied_ipv4(&firewall);
        assert!(
            ALWAYS_DENIED
                .iter()
                .all(|mandatory| denied.contains(mandatory))
        );
        assert_eq!(denied[ALWAYS_DENIED.len()..], [cidr("198.51.100.0/24")]);
    }
}
