use std::net::IpAddr;

use xrustcore_geodata::GeoIpMatcher;
use xrustcore_proto::xray::common::geodata::{IpRule, ip_rule::Value};

use super::{InvalidMask, TransportError, UnsupportedSetting, proto::filter::Config};

pub(super) struct Filter {
    blocked: Vec<GeoIpMatcher>,
    allowed: Vec<GeoIpMatcher>,
}

impl Filter {
    pub(super) fn new(config: Config) -> Result<Self, TransportError> {
        Ok(Self {
            blocked: compile(config.blocked_source_ips)?,
            allowed: compile(config.allowed_source_ips)?,
        })
    }

    pub(super) fn allows(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return self.allowed.is_empty();
        };
        !self.blocked.iter().any(|m| m.contains(ip))
            && (self.allowed.is_empty() || self.allowed.iter().any(|m| m.contains(ip)))
    }
}

// buildOptimizedIPMatcher inverts the union of negative rules, not each
// entry. GeoIpMatcher also handles mapped IPv4 and missing address families.
fn compile(rules: Vec<IpRule>) -> Result<Vec<GeoIpMatcher>, TransportError> {
    let mut groups = [Vec::new(), Vec::new()];
    for rule in rules {
        match rule.value {
            Some(Value::Custom(c)) => groups[c.reverse_match as usize]
                .push(c.cidr.ok_or(InvalidMask("missing filter CIDR"))?),
            Some(Value::Geoip(_)) => {
                return Err(UnsupportedSetting("finalmask filter GeoIP asset"));
            }
            None => return Err(InvalidMask("missing filter rule")),
        }
    }
    groups
        .into_iter()
        .enumerate()
        .filter(|(_, group)| !group.is_empty())
        .map(|(index, group)| {
            GeoIpMatcher::new(group, index == 1).map_err(|_| InvalidMask("invalid filter CIDR"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_proto::xray::common::geodata::{Cidr, CidrRule};

    fn rule(ip: &str, prefix: u32, reverse_match: bool) -> IpRule {
        let ip = match ip.parse().unwrap() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        IpRule {
            value: Some(Value::Custom(CidrRule {
                cidr: Some(Cidr { ip, prefix }),
                reverse_match,
            })),
        }
    }

    #[test]
    fn block_precedes_allow_mapped_and_unknown_sources() {
        let filter = Filter::new(Config {
            blocked_source_ips: vec![
                rule("::ffff:192.0.2.1", 128, false),
                rule("2001:db8:1::", 48, false),
            ],
            allowed_source_ips: vec![rule("192.0.2.0", 24, false), rule("2001:db8::", 32, false)],
        })
        .unwrap();
        assert!(!filter.allows(None));
        for ip in [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "192.0.3.2",
            "2001:db8:1::42",
            "::1",
        ] {
            assert!(!filter.allows(Some(ip.parse().unwrap())));
        }
        for ip in ["192.0.2.42", "::ffff:192.0.2.42", "2001:db8:2::1"] {
            assert!(filter.allows(Some(ip.parse().unwrap())));
        }
    }

    #[test]
    fn reversed_union_and_invalid_cidrs() {
        let filter = Filter::new(Config {
            blocked_source_ips: vec![rule("10.0.0.0", 8, true), rule("127.0.0.0", 8, true)],
            ..Default::default()
        })
        .unwrap();
        for ip in ["127.0.0.1", "10.3.2.1", "::1"] {
            assert!(filter.allows(Some(ip.parse().unwrap())));
        }
        assert!(filter.allows(None));
        assert!(!filter.allows(Some("192.0.2.1".parse().unwrap())));
        for r in [
            IpRule::default(),
            rule("127.0.0.1", 33, false),
            rule("::", 129, true),
        ] {
            assert!(compile(vec![r]).is_err());
        }
    }
}
