use std::net::{IpAddr, Ipv6Addr};

use crate::{Cidr, MatcherError};

/// Membership in a union of IPv4 and IPv6 CIDRs.
#[derive(Debug, Default)]
pub struct GeoIpMatcher {
    pub(super) live: Option<crate::registry::LiveIp>,
    ipv4: Vec<IpRange>,
    ipv6: Vec<IpRange>,
    reverse_match: bool,
}

impl GeoIpMatcher {
    /// Compile CIDRs. In reverse mode, a family with no CIDRs never matches.
    pub fn new(
        cidrs: impl IntoIterator<Item = Cidr>,
        reverse_match: bool,
    ) -> Result<Self, MatcherError> {
        let mut builder = IpBuilder::new(reverse_match);
        for cidr in cidrs {
            builder.push(&cidr.ip, cidr.prefix)?;
        }
        Ok(builder.finish())
    }

    /// Test a single address. IPv4-mapped IPv6 addresses use the IPv4 set.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.contains_with_inversion(ip, false)
    }

    /// Toggle the configured inversion for this query. An absent family
    /// still never matches.
    pub fn contains_with_inversion(&self, ip: IpAddr, invert: bool) -> bool {
        if let Some(live) = &self.live {
            return live.current().contains_with_inversion(ip, invert);
        }
        self.raw_membership(ip)
            .is_some_and(|matched| matched ^ self.reverse_match ^ invert)
    }

    /// CIDR membership before applying the entry's reverse bit. A missing
    /// family is distinct from a miss when a caller inverts a union of codes.
    pub fn raw_membership(&self, ip: IpAddr) -> Option<bool> {
        if let Some(live) = &self.live {
            return live.current().raw_membership(ip);
        }
        let (ranges, address) = match ip.to_canonical() {
            IpAddr::V4(ip) => (&self.ipv4, u128::from(ip.to_bits())),
            IpAddr::V6(ip) => (&self.ipv6, ip.to_bits()),
        };
        let index = ranges.partition_point(|range| range.last < address);
        let matched = ranges
            .get(index)
            .is_some_and(|range| range.first <= address);
        (!ranges.is_empty()).then_some(matched)
    }
}

/// Incremental CIDR-to-range builder shared by owned and streaming loaders.
pub(crate) struct IpBuilder {
    ipv4: Vec<IpRange>,
    ipv6: Vec<IpRange>,
    reverse_match: bool,
    index: usize,
}

impl IpBuilder {
    pub(crate) fn new(reverse_match: bool) -> Self {
        Self {
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            reverse_match,
            index: 0,
        }
    }

    pub(crate) fn push(&mut self, ip: &[u8], prefix: u32) -> Result<(), MatcherError> {
        let index = self.index;
        self.index += 1;
        let (address, width) = match ip {
            &[a, b, c, d] => (u128::from(u32::from_be_bytes([a, b, c, d])), 32),
            bytes => {
                let octets = <[u8; 16]>::try_from(bytes).map_err(|_| MatcherError::IpLength {
                    index,
                    length: bytes.len(),
                })?;
                (u128::from_be_bytes(octets), 128)
            }
        };
        if prefix > width {
            return Err(MatcherError::IpPrefix {
                index,
                prefix,
                max: width,
            });
        }
        // A mapped prefix wholly inside ::ffff:0:0/96 represents IPv4.
        let host_bits = width - prefix;
        let mapped = width == 128
            && host_bits <= 32
            && Ipv6Addr::from_bits(address).to_ipv4_mapped().is_some();
        if width == 32 || mapped {
            self.ipv4
                .push(IpRange::new(address & u128::from(u32::MAX), host_bits));
        } else {
            self.ipv6.push(IpRange::new(address, host_bits));
        }
        Ok(())
    }

    pub(crate) fn set_reverse_match(&mut self, reverse_match: bool) {
        self.reverse_match = reverse_match;
    }

    pub(crate) fn finish(mut self) -> GeoIpMatcher {
        merge_ranges(&mut self.ipv4);
        merge_ranges(&mut self.ipv6);
        GeoIpMatcher {
            live: None,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            reverse_match: self.reverse_match,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct IpRange {
    first: u128,
    last: u128,
}

impl IpRange {
    fn new(address: u128, host_bits: u32) -> Self {
        let host_mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
        Self {
            first: address & !host_mask,
            last: address | host_mask,
        }
    }
}

fn merge_ranges(ranges: &mut Vec<IpRange>) {
    ranges.sort_unstable_by_key(|range| range.first);
    let mut merged = 0;
    for index in 0..ranges.len() {
        let next = ranges[index];
        if merged > 0 && next.first <= ranges[merged - 1].last.saturating_add(1) {
            let current = &mut ranges[merged - 1];
            current.last = current.last.max(next.last);
        } else {
            ranges[merged] = next;
            merged += 1;
        }
    }
    ranges.truncate(merged);
}
