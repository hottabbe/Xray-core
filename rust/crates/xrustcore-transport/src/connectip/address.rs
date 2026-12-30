//! IP prefixes and address assignment types used by CONNECT-IP.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use super::iprange::{last_ip_in_prefix, next_ip};

/// A masked IPv4 or IPv6 prefix.
///
/// Unlike `netip.Prefix` from Go, this type always stores the masked network
/// address. Parsing rejects host bits outside the prefix length, matching the
/// CONNECT-IP wire requirement.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpPrefix {
    pub(super) addr: IpAddr,
    pub(super) bits: u8,
}

impl IpPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> Option<Self> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max {
            return None;
        }
        let masked = mask_addr(addr, bits);
        if masked != addr {
            return None;
        }
        Some(Self { addr, bits })
    }

    /// Mask host bits instead of rejecting them. Used for configuration
    /// inputs such as WARP addresses.
    pub fn from_unmasked(addr: IpAddr, bits: u8) -> Option<Self> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max {
            return None;
        }
        Some(Self {
            addr: mask_addr(addr, bits),
            bits,
        })
    }

    pub fn parse(value: &str) -> Option<Self> {
        let (addr, bits) = value.split_once('/')?;
        let addr = IpAddr::from_str(addr).ok()?;
        let bits = bits.parse::<u8>().ok()?;
        Self::new(addr, bits)
    }

    pub fn parse_unmasked(value: &str) -> Option<Self> {
        if let Some(prefix) = Self::parse(value) {
            return Some(prefix);
        }
        if let Some((addr, bits)) = value.split_once('/') {
            let addr = IpAddr::from_str(addr).ok()?;
            let bits = bits.parse::<u8>().ok()?;
            return Self::from_unmasked(addr, bits);
        }
        let addr = IpAddr::from_str(value).ok()?;
        let bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self::new(addr, bits)
    }

    pub fn addr(self) -> IpAddr {
        self.addr
    }

    pub fn bits(self) -> u8 {
        self.bits
    }

    pub fn is_v4(self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn bit_len(self) -> u8 {
        if self.is_v4() { 32 } else { 128 }
    }

    pub fn contains(self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask_addr(addr, self.bits) == self.addr
            }
            _ => false,
        }
    }

    pub fn last(self) -> IpAddr {
        last_ip_in_prefix(self)
    }

    /// The unspecified host address rejection marker.
    pub fn rejected(self) -> bool {
        self == REJECTED_V4 || self == REJECTED_V6
    }

    pub fn is_unspecified_v4(self) -> bool {
        self == Self {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bits: 32,
        }
    }

    pub fn is_unspecified_v6(self) -> bool {
        self == Self {
            addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            bits: 128,
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

pub(crate) const REJECTED_V4: IpPrefix = IpPrefix {
    addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    bits: 32,
};

pub(crate) const REJECTED_V6: IpPrefix = IpPrefix {
    addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    bits: 128,
};

pub(crate) fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(ip) => {
            let value = u32::from(ip);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits.min(32)))
            };
            IpAddr::V4(Ipv4Addr::from(value & mask))
        }
        IpAddr::V6(ip) => {
            let value = u128::from(ip);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits.min(128)))
            };
            IpAddr::V6(Ipv6Addr::from(value & mask))
        }
    }
}

/// Return the client's local addresses from an ADDRESS_ASSIGN capsule, using
/// the same rule as Go's `masque.localAddrs` (the first address of each family,
/// skipped when the assignment is rejected).
pub fn assigned_local_addrs(assigned: &[super::capsule::AssignedAddress]) -> Vec<IpAddr> {
    let mut local = Vec::new();
    let mut has4 = false;
    let mut has6 = false;
    for assigned in assigned {
        if assigned.rejected() {
            continue;
        }
        let mut addr = assigned.prefix.addr();
        if assigned.prefix.bits() != assigned.prefix.bit_len() {
            addr = assigned.prefix.addr();
            // For prefixes narrower than a single address Go picks the first
            // usable address (`Masked().Addr().Next()`). Our prefix already
            // stores the masked network address.
            if let Some(next) = next_ip(addr) {
                addr = next;
            }
        }
        if addr.is_ipv4() && !has4 {
            has4 = true;
            local.push(addr);
        } else if addr.is_ipv6() && !has6 {
            has6 = true;
            local.push(addr);
        }
    }
    local
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_masked_and_rejects_host_bits() {
        assert_eq!(
            IpPrefix::parse("1.2.3.0/24").unwrap().to_string(),
            "1.2.3.0/24"
        );
        assert!(IpPrefix::parse("1.2.3.4/24").is_none());
        assert!(IpPrefix::parse("1.2.3.0/33").is_none());
        assert!(IpPrefix::parse("2001:db8::1/128").is_some());
        assert!(IpPrefix::parse("2001:db8::1/64").is_none());
        assert!(IpPrefix::parse_unmasked("172.16.0.2").is_some());
        assert_eq!(
            IpPrefix::parse_unmasked("2001:db8::1/64")
                .unwrap()
                .to_string(),
            "2001:db8::/64"
        );
    }

    #[test]
    fn contains_matches_family_and_prefix() {
        let p = IpPrefix::parse("192.0.2.0/24").unwrap();
        assert!(p.contains("192.0.2.255".parse().unwrap()));
        assert!(!p.contains("192.0.3.0".parse().unwrap()));
        assert!(!p.contains("::ffff:192.0.2.1".parse().unwrap()));
        assert!(REJECTED_V4.rejected());
        assert!(REJECTED_V6.rejected());
        assert!(!IpPrefix::parse("0.0.0.0/0").unwrap().rejected());
    }

    #[test]
    fn local_addresses_follow_go() {
        use super::super::capsule::AssignedAddress;
        let a = |p: &str| AssignedAddress {
            request_id: 0,
            prefix: IpPrefix::parse(p).unwrap(),
        };
        let list = vec![
            a("192.0.2.2/32"),
            a("2001:db8::2/128"),
            a("198.51.100.0/24"),
        ];
        assert_eq!(
            assigned_local_addrs(&list),
            vec![
                "192.0.2.2".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
        let wide = vec![a("2001:db8::/64"), a("192.0.2.0/24")];
        assert_eq!(
            assigned_local_addrs(&wide),
            vec![
                "2001:db8::1".parse::<IpAddr>().unwrap(),
                "192.0.2.1".parse().unwrap()
            ]
        );
        assert!(assigned_local_addrs(&[a("0.0.0.0/32"), a("::/128")]).is_empty());
    }
}
