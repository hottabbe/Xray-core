//! Shared JSON/protobuf and Windows WFP policy parser.
use super::SystemRoute;
use crate::IpPrefix;
use std::{collections::HashSet, fmt, io};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Leak {
    pub prefix: Option<IpPrefix>,
    pub name: String,
    pub ports: Option<(u16, u16)>,
}

impl Leak {
    fn parse(value: &str) -> Option<Self> {
        let (prefix, rule) = match value.rsplit_once(':') {
            None => (None, value),
            Some((cidr, rule)) => {
                let bracketed = cidr.starts_with('[');
                let cidr = if bracketed {
                    cidr.strip_prefix('[')?.strip_suffix(']')?
                } else {
                    cidr
                };
                let prefix = cidr.parse::<IpPrefix>().ok()?;
                let bits = cidr.split_once('/')?.1;
                if (bits.len() > 1 && bits.starts_with('0'))
                    || prefix.address().is_ipv6() != bracketed
                    || prefix.address().to_canonical() != prefix.address()
                {
                    return None;
                }
                (Some(SystemRoute::new(prefix, 0).masked_prefix()), rule)
            }
        };
        let (name, ports) = match rule {
            "dns" | "allexceptlan" | "all" | "icmp" | "misconfigtun" | "windnsclient" | "tcp"
            | "udp" => (rule, None),
            _ => {
                let (name, ports) = match rule.split_once('/') {
                    Some(pair @ ("tcp" | "udp", _)) => pair,
                    Some(_) => return None,
                    None => ("", rule),
                };
                let (lo, hi) = ports.split_once('-').unwrap_or((ports, ports));
                if !lo.bytes().chain(hi.bytes()).all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let range = (lo.parse::<u16>().ok()?, hi.parse::<u16>().ok()?);
                if range.0 == 0 || range.1 < range.0 {
                    return None;
                }
                (
                    name,
                    (name.is_empty() || range != (1, 65535)).then_some(range),
                )
            }
        };
        Some(Self {
            prefix,
            name: name.into(),
            ports,
        })
    }

    pub(super) fn blocks_dns(&self) -> bool {
        match self.name.as_str() {
            "windnsclient" | "all" => true,
            "tcp" | "udp" | "" => self.ports.is_none_or(|(lo, hi)| (lo..=hi).contains(&53)),
            _ => false,
        }
    }
}

impl fmt::Display for Leak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(prefix) = self.prefix {
            if prefix.address().is_ipv6() {
                write!(f, "[{prefix}]:")?;
            } else {
                write!(f, "{prefix}:")?;
            }
        }
        f.write_str(&self.name)?;
        if let Some((lo, hi)) = self.ports {
            if !self.name.is_empty() {
                f.write_str("/")?;
            }
            write!(f, "{lo}")?;
            if hi != lo {
                write!(f, "-{hi}")?;
            }
        }
        Ok(())
    }
}

pub(super) fn parse_leaks(values: &[String]) -> io::Result<Vec<Leak>> {
    let mut seen = HashSet::new();
    let mut expanded = Vec::new();
    let mut add = |leak: Leak| {
        if seen.insert(leak.clone()) {
            expanded.push(leak);
        }
    };
    for value in values {
        let leak = Leak::parse(&value.to_ascii_lowercase()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown autoSystemWfpBlockLeak value: {value}"),
            )
        })?;
        if leak.name != "dns" {
            add(leak.clone());
        }
        if matches!(leak.name.as_str(), "dns" | "allexceptlan") {
            for rule in ["53", "853", "windnsclient"] {
                add(Leak {
                    prefix: leak.prefix,
                    ..Leak::parse(rule).unwrap()
                });
            }
        }
    }
    Ok(expanded)
}

/// Go ExpandWfpBlockLeak and BlocksSystemDNS, including CIDR-scoped rules.
pub fn expand_leaks(values: &[String]) -> io::Result<(Vec<String>, bool)> {
    let leaks = parse_leaks(values)?;
    Ok((
        leaks.iter().map(ToString::to_string).collect(),
        leaks.iter().any(Leak::blocks_dns),
    ))
}
