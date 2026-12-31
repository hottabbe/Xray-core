//! Platform-independent Windows policy. Keep all WFP precedence and address
//! decisions here; only the final translation to SDK structures needs FFI.
use super::{InterfaceInfo, leaks::parse_leaks};
use crate::IpPrefix;
use md5::{Digest, Md5};
use std::{io, net::IpAddr};
use xrustcore_util::Uuid;

pub(super) fn adapter_guid(name: &str, guid: &str) -> io::Result<u128> {
    let bytes = if guid.is_empty() {
        // Go interprets the digest as the in-memory Windows GUID, whose
        // first three fields are little endian.
        let mut bytes: [u8; 16] = Md5::digest(name.as_bytes()).into();
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        bytes
    } else {
        let id = guid
            .parse::<Uuid>()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        if guid.len() != 36 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        *id.as_bytes()
    };
    Ok(u128::from_be_bytes(bytes))
}

pub(super) fn best_default(
    tun: u32,
    candidates: impl Iterator<Item = (InterfaceInfo, bool, u32, u32)>,
) -> io::Result<InterfaceInfo> {
    candidates
        .filter(|(iface, ..)| iface.index != tun && iface.index != 0 && iface.up && !iface.loopback)
        // Go prefers any usable Wi-Fi default, then the lowest combined metric.
        .min_by_key(|(_, wifi, route, link)| (!wifi, u64::from(*route) + u64::from(*link)))
        .map(|(iface, ..)| iface)
        .ok_or_else(|| io::Error::other("physical default route not found"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Weight {
    ExceptLan,
    Lan,
    DnsClient,
    LocalLink,
    Block,
    Permit,
    Xray,
}

impl Weight {
    pub(super) fn permit(self) -> bool {
        matches!(
            self,
            Self::Lan | Self::LocalLink | Self::Permit | Self::Xray
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Condition {
    Application,
    Loopback,
    LocalInterface,
    Arrival,
    NextHop,
    DnsService,
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    Range(u16, u16),
    Remote(IpPrefix),
    DhcpV6Servers,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Filter {
    pub ipv6: bool,
    pub outbound: bool,
    pub name: String,
    pub weight: Weight,
    pub conditions: Vec<Condition>,
}

fn remote(prefixes: &[IpPrefix]) -> Vec<Condition> {
    if prefixes.iter().any(|p| p.bits() == 0) {
        return vec![];
    }
    prefixes.iter().copied().map(Condition::Remote).collect()
}

fn lan_within(prefixes: &[IpPrefix]) -> Vec<IpPrefix> {
    let mut parts = vec![];
    for lan in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ] {
        let lan: IpPrefix = lan.parse().unwrap();
        for &prefix in prefixes {
            let part = if lan.contains(prefix.address()) && lan.bits() < prefix.bits() {
                prefix
            } else if prefix.contains(lan.address()) {
                lan
            } else {
                continue;
            };
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
    }
    parts
}

pub(super) struct Policy {
    pub filters: Vec<Filter>,
    pub outside_dns: Vec<IpAddr>,
}

pub(super) fn policy(
    values: &[String],
    routes: &[IpPrefix],
    addresses: &[IpPrefix],
    dns: &[IpAddr],
    off6: bool,
    build: u32,
) -> io::Result<Policy> {
    use Condition::*;
    let mut leaks = parse_leaks(values)?;
    if !leaks.is_empty() && routes.is_empty() {
        return Err(io::Error::other(
            "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set",
        ));
    }
    if leaks.iter().any(|l| l.blocks_dns()) && dns.is_empty() {
        return Err(io::Error::other(
            "autoSystemWfpBlockLeak needs dns to be set",
        ));
    }
    // Older versions share the DNS Client process with unrelated services.
    leaks.retain(|l| l.name != "windnsclient" || build >= 20348);
    let mut filters = Vec::new();
    let mut outside_dns = Vec::new();
    for ipv6 in [false, true] {
        let all: IpPrefix = if ipv6 { "::/0" } else { "0.0.0.0/0" }.parse().unwrap();
        let routed = !(ipv6 && off6) && routes.iter().any(|r| r.address().is_ipv6() == ipv6);
        let mut rules = Vec::new();
        for leak in &leaks {
            let prefix = leak.prefix.unwrap_or(all);
            if prefix.address().is_ipv6() != ipv6 || (leak.name == "misconfigtun" && routed) {
                continue;
            }
            let mut rule = leak.clone();
            rule.prefix = Some(prefix);
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        for server in dns.iter().map(IpAddr::to_canonical) {
            if !server.is_loopback()
                && !addresses.iter().chain(routes).any(|p| p.contains(server))
                && rules.iter().any(|l| {
                    (l.blocks_dns() || l.name == "misconfigtun")
                        && l.prefix.unwrap().contains(server)
                })
            {
                outside_dns.push(server);
            }
        }
        let prefixes = |name| {
            rules
                .iter()
                .filter(|l| l.name == name)
                .filter_map(|l| l.prefix)
                .collect::<Vec<_>>()
        };
        for outbound in [true, false] {
            let mut add = |name: &str, weight, conditions| {
                filters.push(Filter {
                    ipv6,
                    outbound,
                    name: name.into(),
                    weight,
                    conditions,
                });
            };
            add("permit Xray", Weight::Xray, vec![Application]);
            add("permit loopback", Weight::Permit, vec![Loopback]);
            if ipv6 {
                let mut discovery = vec![Protocol(58)];
                discovery.extend([130, 131, 132, 133, 134, 135, 136, 137, 143].map(LocalPort));
                discovery.push(RemotePort(0));
                add("permit IPv6 discovery", Weight::Permit, discovery);
                let mut dhcp = vec![Protocol(17), LocalPort(546), RemotePort(547)];
                if outbound {
                    dhcp.push(DhcpV6Servers);
                }
                add("permit DHCPv6", Weight::Permit, dhcp);
            } else {
                add(
                    "permit DHCP",
                    Weight::Permit,
                    vec![Protocol(17), LocalPort(68), RemotePort(67)],
                );
            }
            add(
                "permit through the TUN",
                Weight::Permit,
                vec![LocalInterface, if outbound { NextHop } else { Arrival }],
            );
            for rule in &rules {
                // Consecutive conditions on the same field are ORed by WFP.
                let mut conditions = match rule.name.as_str() {
                    "tcp" => vec![Protocol(6)],
                    "udp" => vec![Protocol(17)],
                    "" => vec![Protocol(6), Protocol(17)],
                    "icmp" => vec![Protocol(if ipv6 { 58 } else { 1 })],
                    "all" | "misconfigtun" => vec![],
                    _ => continue,
                };
                if let Some((lo, hi)) = rule.ports {
                    conditions.push(if lo == hi {
                        RemotePort(lo)
                    } else {
                        Range(lo, hi)
                    });
                }
                conditions.extend(remote(rule.prefix.as_slice()));
                add(&format!("block {rule}"), Weight::Block, conditions);
            }
            let except = prefixes("allexceptlan");
            if !except.is_empty() {
                let lan = lan_within(&except);
                if !lan.is_empty() {
                    add("permit the local network", Weight::Lan, remote(&lan));
                }
                add("block allexceptlan", Weight::ExceptLan, remote(&except));
            }
            let client = prefixes("windnsclient");
            if outbound && !client.is_empty() {
                let mut link = vec![DnsService, RemotePort(5353), RemotePort(5355)];
                link.extend(remote(&lan_within(&[all])));
                add("permit mDNS and LLMNR", Weight::LocalLink, link);
                let mut service = vec![DnsService];
                service.extend(remote(&client));
                add("block the DNS Client service", Weight::DnsClient, service);
            }
        }
    }
    // Do not install even a self permit if all requested blocks disappeared.
    if filters.iter().all(|f| f.weight.permit()) {
        filters.clear();
    }
    Ok(Policy {
        filters,
        outside_dns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Condition::*;

    #[test]
    fn guid_byte_order_and_wifi_preference() {
        assert_eq!(
            adapter_guid("xray0", "").unwrap(),
            0xa91db175_713f_e621_641e_efa14a1f6426
        );
        assert_eq!(
            adapter_guid("", "01020304-0506-0708-090a-0b0c0d0e0f10").unwrap(),
            0x01020304_0506_0708_090a_0b0c0d0e0f10
        );
        assert!(adapter_guid("", "bad").is_err());
        let row = |index, wifi, route, link| {
            (
                InterfaceInfo {
                    index,
                    name: String::new(),
                    up: index != 5,
                    loopback: index == 1,
                },
                wifi,
                route,
                link,
            )
        };
        let selected = best_default(
            9,
            [
                row(1, true, 0, 0),
                row(9, true, 0, 0),
                row(5, true, 0, 0),
                row(2, false, 1, 1),
                row(3, true, 20, 1),
                row(4, true, 5, 20),
            ]
            .into_iter(),
        )
        .unwrap();
        assert_eq!(selected.index, 3);
    }

    #[test]
    fn misconfigured_family_and_old_dns_client() {
        let routes = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let values = ["misconfigtun", "[::/0]:misconfigtun", "windnsclient"].map(String::from);
        let dns = ["::1".parse().unwrap()];
        assert!(
            policy(&values, &routes, &[], &dns, false, 19045)
                .unwrap()
                .filters
                .is_empty()
        );
        let plan = policy(&values, &routes, &[], &dns, true, 19045).unwrap();
        let blocked: Vec<_> = plan.filters.iter().filter(|f| !f.weight.permit()).collect();
        assert_eq!(blocked.len(), 2);
        assert!(blocked.iter().all(|f| f.ipv6 && f.conditions.is_empty()));
        assert!(policy(&values, &routes, &[], &[], false, 20348).is_err());
        assert!(policy(&values, &[], &[], &dns, false, 20348).is_err());
    }

    #[test]
    fn full_block_keeps_only_the_intended_link_exceptions() {
        let plan = policy(
            &["all".into()],
            &["0.0.0.0/0".parse().unwrap()],
            &[],
            &["192.0.2.1".parse().unwrap()],
            false,
            20348,
        )
        .unwrap();
        for ipv6 in [false, true] {
            for outbound in [false, true] {
                let layer: Vec<_> = plan
                    .filters
                    .iter()
                    .filter(|f| f.ipv6 == ipv6 && f.outbound == outbound)
                    .collect();
                let accepts = |conditions: &[Condition]| {
                    layer
                        .iter()
                        .any(|f| f.weight.permit() && f.conditions == conditions)
                };
                assert!(
                    layer
                        .iter()
                        .any(|f| f.weight == Weight::Block && f.conditions.is_empty())
                );
                assert!(!accepts(&[]));
                assert!(accepts(&[Application]));
                assert!(accepts(&[Loopback]));
                assert!(accepts(&[
                    LocalInterface,
                    if outbound { NextHop } else { Arrival }
                ]));
                assert!(!accepts(&[LocalInterface]));
                if ipv6 {
                    let mut dhcp = vec![Protocol(17), LocalPort(546), RemotePort(547)];
                    if outbound {
                        dhcp.push(DhcpV6Servers);
                    }
                    assert!(accepts(&dhcp));
                    assert!(layer.iter().any(|f| {
                        f.conditions.starts_with(&[Protocol(58), LocalPort(130)])
                            && f.conditions.ends_with(&[LocalPort(143), RemotePort(0)])
                    }));
                } else {
                    assert!(accepts(&[Protocol(17), LocalPort(68), RemotePort(67)]));
                }
            }
        }
    }

    #[test]
    fn lan_exceptions_and_dns_are_scoped() {
        let plan = policy(
            &["10.1.1.1/16:allexceptlan", "[2001:db8::/32]:10-20"].map(String::from),
            &["192.0.2.0/24".parse().unwrap()],
            &[],
            &["10.1.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
            false,
            20348,
        )
        .unwrap();
        assert_eq!(plan.outside_dns, ["10.1.0.1".parse::<IpAddr>().unwrap()]);
        let lan = Remote("10.1.0.0/16".parse().unwrap());
        assert!(
            plan.filters
                .iter()
                .any(|f| f.weight == Weight::Lan && f.conditions == [lan])
        );
        assert!(plan.filters.iter().any(|f| f.weight == Weight::Block
            && f.conditions == [Protocol(6), Protocol(17), RemotePort(53), lan]));
        assert!(plan.filters.iter().any(|f| f.ipv6
            && f.conditions
                == [
                    Protocol(6),
                    Protocol(17),
                    Range(10, 20),
                    Remote("2001:db8::/32".parse().unwrap())
                ]));
        assert_eq!(
            plan.filters
                .iter()
                .filter(|f| f.conditions.contains(&DnsService))
                .count(),
            2
        );
        assert!(
            plan.filters
                .iter()
                .all(|f| !f.conditions.contains(&DnsService) || f.outbound && !f.ipv6)
        );
    }
}
