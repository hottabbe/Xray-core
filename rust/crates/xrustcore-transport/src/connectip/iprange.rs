//! Conversion of inclusive IP ranges to prefixes (port of Go `iprange.go`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::address::IpPrefix;

fn to_u128(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    }
}

fn from_u128(value: u128, bits: u8) -> IpAddr {
    if bits == 32 {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}

pub(crate) fn next_ip(addr: IpAddr) -> Option<IpAddr> {
    let (value, bits) = to_u128(addr);
    let max = if bits == 32 {
        u128::from(u32::MAX)
    } else {
        u128::MAX
    };
    if value == max {
        return None;
    }
    Some(from_u128(value + 1, bits))
}

pub(crate) fn prev_ip(addr: IpAddr) -> Option<IpAddr> {
    let (value, bits) = to_u128(addr);
    if value == 0 {
        return None;
    }
    Some(from_u128(value - 1, bits))
}

/// The last address contained in `prefix`.
pub fn last_ip_in_prefix(prefix: IpPrefix) -> IpAddr {
    let (value, bits) = to_u128(prefix.addr());
    let host_bits = u32::from(bits - prefix.bits());
    let mask = if host_bits == 128 {
        u128::MAX
    } else if host_bits == 0 {
        0
    } else {
        (1u128 << host_bits) - 1
    };
    from_u128(value | mask, bits)
}

fn is_aligned(value: u128, bits: u8, prefix_len: u8) -> bool {
    let host_bits = u32::from(bits - prefix_len);
    if host_bits == 0 {
        return true;
    }
    if host_bits >= bits as u32 {
        return value == 0;
    }
    let mask = (1u128 << host_bits) - 1;
    value & mask == 0
}

fn prefix_mask(bits: u8, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        return 0;
    }
    if prefix_len >= bits {
        return if bits == 32 {
            u128::from(u32::MAX)
        } else {
            u128::MAX
        };
    }
    if bits == 32 {
        u128::from(u32::MAX << (32 - u32::from(prefix_len)))
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    }
}

fn find_largest_prefix(start: u128, end: u128, bits: u8) -> IpPrefix {
    if start == end {
        return IpPrefix {
            addr: from_u128(start, bits),
            bits,
        };
    }
    let mut prefix_len = bits;
    for candidate in (0..bits).rev() {
        let masked = start & prefix_mask(bits, candidate);
        let prefix = IpPrefix {
            addr: from_u128(masked, bits),
            bits: candidate,
        };
        let last = to_u128(last_ip_in_prefix(prefix)).0;
        if last > end || !is_aligned(start, bits, candidate) {
            break;
        }
        prefix_len = candidate;
    }
    IpPrefix {
        addr: from_u128(start & prefix_mask(bits, prefix_len), bits),
        bits: prefix_len,
    }
}

/// Convert an inclusive address range to the minimal list of prefixes.
///
/// Both addresses must have the same family; `start <= end`.
pub fn range_to_prefixes(start: IpAddr, end: IpAddr) -> Vec<IpPrefix> {
    let (mut current, bits) = to_u128(start);
    let (last, end_bits) = to_u128(end);
    if bits != end_bits || current > last {
        return Vec::new();
    }
    let mut prefixes = Vec::new();
    loop {
        let prefix = find_largest_prefix(current, last, bits);
        prefixes.push(prefix);
        let prefix_last = to_u128(last_ip_in_prefix(prefix)).0;
        if prefix_last >= last {
            break;
        }
        current = prefix_last + 1;
    }
    prefixes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(start: &str, end: &str, want: &[&str]) {
        let start: IpAddr = start.parse().unwrap();
        let end: IpAddr = end.parse().unwrap();
        let got: Vec<String> = range_to_prefixes(start, end)
            .into_iter()
            .map(|p| p.to_string())
            .collect();
        assert_eq!(got, want, "{start}-{end}");
    }

    #[test]
    fn matches_go_ranges() {
        check("192.168.1.1", "192.168.1.1", &["192.168.1.1/32"]);
        check("192.168.1.0", "192.168.1.1", &["192.168.1.0/31"]);
        check(
            "192.168.1.1",
            "192.168.1.2",
            &["192.168.1.1/32", "192.168.1.2/32"],
        );
        check("192.168.1.0", "192.168.1.255", &["192.168.1.0/24"]);
        check("10.0.0.0", "10.1.0.255", &["10.0.0.0/16", "10.1.0.0/24"]);
        check(
            "2001:db8::",
            "2001:db8::ffff:ffff:ffff:ffff",
            &["2001:db8::/64"],
        );
        check(
            "2001:db8::1",
            "2001:db8::2",
            &["2001:db8::1/128", "2001:db8::2/128"],
        );
        check(
            "2001:db8:1234:5678::",
            "2001:db8:1234:5679::",
            &["2001:db8:1234:5678::/64", "2001:db8:1234:5679::/128"],
        );
        check("0.0.0.0", "255.255.255.255", &["0.0.0.0/0"]);
        check("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &["::/0"]);
    }

    #[test]
    fn next_and_prev_at_boundaries() {
        assert_eq!(next_ip("255.255.255.255".parse().unwrap()), None);
        assert_eq!(prev_ip("::".parse().unwrap()), None);
        assert_eq!(
            prev_ip("0.0.0.1".parse().unwrap()),
            Some("0.0.0.0".parse().unwrap())
        );
    }
}
