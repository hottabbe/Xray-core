//! One's-complement checksums for IPv4 and ICMP/ICMPv6.

/// Checksum of an IPv4 header. The checksum field (bytes 10..12) is skipped.
pub fn calculate_ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < header.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        }
        i += 2;
    }
    if i < header.len() {
        sum += u32::from(header[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// True when an IPv4 header (with its checksum field populated) sums to zero.
pub fn ipv4_checksum_valid(header: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        i += 2;
    }
    if i < header.len() {
        sum += u32::from(header[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// One's complement sum helper used for ICMP and ICMPv6 checksums.
pub(crate) fn checksum_accumulate(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

pub(crate) fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum over an ICMPv4 message (checksum field zeroed by the caller).
pub(crate) fn icmp_checksum(message: &[u8]) -> u16 {
    checksum_finish(checksum_accumulate(0, message))
}

/// Checksum over the IPv6 pseudo-header and ICMPv6 message.
pub(crate) fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], message: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = checksum_accumulate(sum, src);
    sum = checksum_accumulate(sum, dst);
    let len = message.len() as u32;
    sum += len >> 16;
    sum += len & 0xffff;
    // Three zero bytes plus next header 58.
    sum += 58;
    sum = checksum_accumulate(sum, message);
    checksum_finish(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_checksum_vector() {
        let data = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(calculate_ipv4_checksum(&data), 0xb861);
    }

    #[test]
    fn ipv4_checksum_with_options() {
        let mut data = [
            0x46, 0x00, 0x00, 0x77, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7, 0x94, 0x04, 0x00, 0x00,
        ];
        let checksum = calculate_ipv4_checksum(&data);
        data[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert!(ipv4_checksum_valid(&data));
        assert_ne!(checksum, calculate_ipv4_checksum(&data[..20]));
    }
}
