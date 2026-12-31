//! Internet checksum (RFC 1071) and TCP/UDP pseudo-header helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Adds `data` to an accumulated one's-complement sum.
///
/// bytes are read as big-endian 16-bit words; an odd trailing byte is padded
/// with zero on the right. The accumulator may already contain a pseudo-header
/// sum and is folded by [`checksum_from_sum`].
pub fn sum(data: &[u8], initial: u64) -> u64 {
    let mut acc = initial;
    let (words, rest) = data.as_chunks::<2>();
    for word in words {
        acc = acc.wrapping_add(u64::from(u16::from_be_bytes(*word)));
    }
    if let Some(&last) = rest.first() {
        acc = acc.wrapping_add(u64::from(last) << 8);
    }
    acc
}

/// Folds an accumulated one's-complement sum into 16 bits without
/// complementing it. Used for partial transport checksums in virtio-net
/// `NEEDS_CSUM` packets and for GRO coalescing.
pub fn fold_sum(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Folds a one's-complement sum and returns the checksum field value
/// (the complement of the folded sum).
pub fn checksum_from_sum(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 1071 checksum of `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    checksum_from_sum(sum(data, 0))
}

/// Returns true when `data` includes a valid checksum field.
pub fn verify_checksum(data: &[u8]) -> bool {
    checksum_from_sum(sum(data, 0)) == 0
}

/// Pseudo-header sum for IPv4 TCP/UDP/ICMPv6-style checksums.
pub fn pseudo_header_sum_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: usize) -> u64 {
    let mut acc = u64::from(protocol) + length as u64;
    acc = sum(&src.octets(), acc);
    sum(&dst.octets(), acc)
}

/// Pseudo-header sum for IPv6 TCP/UDP/ICMPv6 checksums.
pub fn pseudo_header_sum_v6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, length: usize) -> u64 {
    let mut acc = u64::from(protocol) + length as u64;
    acc = sum(&src.octets(), acc);
    sum(&dst.octets(), acc)
}

/// Folded (un-inverted) pseudo-header sum for IPv4 TCP/UDP/ICMPv6 checksums.
pub fn pseudo_header_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: usize) -> u16 {
    fold_sum(pseudo_header_sum_v4(src, dst, protocol, length))
}

/// Folded (un-inverted) pseudo-header sum for IPv6 TCP/UDP/ICMPv6 checksums.
pub fn pseudo_header_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, length: usize) -> u16 {
    fold_sum(pseudo_header_sum_v6(src, dst, protocol, length))
}

/// Computes an IPv4 transport checksum. The checksum field inside `segment`
/// must be zero (or absent from the supplied slice).
pub fn transport_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let initial = pseudo_header_sum_v4(src, dst, protocol, segment.len());
    checksum_from_sum(sum(segment, initial))
}

/// Computes an IPv6 transport checksum. The checksum field inside `segment`
/// must be zero (or absent from the supplied slice).
pub fn transport_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, segment: &[u8]) -> u16 {
    let initial = pseudo_header_sum_v6(src, dst, protocol, segment.len());
    checksum_from_sum(sum(segment, initial))
}

/// Verifies an IPv4 transport checksum over a segment that includes its field.
pub fn verify_transport_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> bool {
    let initial = pseudo_header_sum_v4(src, dst, protocol, segment.len());
    checksum_from_sum(sum(segment, initial)) == 0
}

/// Verifies an IPv6 transport checksum over a segment that includes its field.
pub fn verify_transport_v6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, segment: &[u8]) -> bool {
    let initial = pseudo_header_sum_v6(src, dst, protocol, segment.len());
    checksum_from_sum(sum(segment, initial)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x00, 0x00];
        assert_eq!(internet_checksum(&data), 0x220d);
        // The checksum field itself uses the same algorithm in network order.
        let mut with = data.to_vec();
        with.extend_from_slice(&[0x22, 0x0d]);
        assert!(verify_checksum(&with));
    }

    #[test]
    fn odd_length_pads_low_byte() {
        let mut expected = 0u32;
        let bytes = [0x12u8, 0x34, 0x56];
        expected += 0x1234 + 0x5600;
        let folded = (expected & 0xffff) + (expected >> 16);
        assert_eq!(internet_checksum(&bytes), !(folded as u16));
    }

    #[test]
    fn zero_checksum_special_case() {
        // Checksum of all-zero data is 0xffff; nonzero value is 0x0000? RFC says
        // verify is 0 for a valid zero result only after complement handling.
        assert_eq!(internet_checksum(&[0, 0]), 0xffff);
        assert!(verify_checksum(&[0, 0, 0xff, 0xff]));
    }
}
