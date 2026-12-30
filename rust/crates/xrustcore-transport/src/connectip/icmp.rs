//! ICMP / ICMPv6 Packet Too Big generation (RFC 4443, RFC 1191).

use super::{
    checksum::{calculate_ipv4_checksum, icmp_checksum, icmpv6_checksum},
    ip::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPV4_HEADER_LEN, IPV6_HEADER_LEN, IpVersion},
};

pub const IPV4_MIN_MTU: usize = 68;
pub const IPV6_MIN_MTU: usize = 1280;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IcmpError {
    #[error("connect-ip: empty packet")]
    Empty,
    #[error("connect-ip: IPv4 packet too short")]
    Ipv4TooShort,
    #[error("connect-ip: IPv6 packet too short")]
    Ipv6TooShort,
    #[error("connect-ip: unknown IP version: {0}")]
    UnknownVersion(u8),
    #[error("connect-ip: tunnel MTU below the minimum link MTU: {0} bytes")]
    MtuTooSmall(usize),
}

/// Build an ICMP Packet Too Big response for the original IP packet.
///
/// IPv4: ICMP Destination Unreachable / Fragmentation Needed (type 3 code 4)
/// with a 32-bit big-endian MTU followed by the original header + 8 bytes.
/// IPv6: ICMPv6 Packet Too Big (type 2 code 0) with a 32-bit big-endian MTU
/// and up to 1232 bytes of the original packet, with checksum.
pub fn compose_icmp_too_large_packet(packet: &[u8], mtu: i64) -> Result<Vec<u8>, IcmpError> {
    if packet.is_empty() {
        return Err(IcmpError::Empty);
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return Err(IcmpError::Ipv4TooShort);
            }
            if mtu < IPV4_MIN_MTU as i64 {
                let shown = if mtu < 0 { 0 } else { mtu as usize };
                return Err(IcmpError::MtuTooSmall(shown));
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let data_len = packet.len().min(ihl.max(IPV4_HEADER_LEN) + 8);
            let mtu32 = mtu as u32;
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.extend_from_slice(&[3, 4, 0, 0]);
            icmp.extend_from_slice(&mtu32.to_be_bytes());
            icmp.extend_from_slice(&packet[..data_len]);
            let checksum = icmp_checksum(&icmp);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

            let total = IPV4_HEADER_LEN + icmp.len();
            let mut header = [0u8; IPV4_HEADER_LEN];
            header[0] = 0x45;
            let total = u16::try_from(total).unwrap_or(u16::MAX);
            header[2..4].copy_from_slice(&total.to_be_bytes());
            header[8] = 64;
            header[9] = IPPROTO_ICMP;
            // Reply to the original destination from the original source.
            header[12..16].copy_from_slice(&packet[16..20]);
            header[16..20].copy_from_slice(&packet[12..16]);
            let checksum = calculate_ipv4_checksum(&header);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            let mut out = Vec::with_capacity(header.len() + icmp.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return Err(IcmpError::Ipv6TooShort);
            }
            if mtu < IPV6_MIN_MTU as i64 {
                let shown = if mtu < 0 { 0 } else { mtu as usize };
                return Err(IcmpError::MtuTooSmall(shown));
            }
            let data_len = packet.len().min(1232);
            let mtu32 = mtu as u32;
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.extend_from_slice(&[2, 0, 0, 0]);
            icmp.extend_from_slice(&mtu32.to_be_bytes());
            icmp.extend_from_slice(&packet[..data_len]);
            let src: [u8; 16] = packet[24..40]
                .try_into()
                .map_err(|_| IcmpError::Ipv6TooShort)?;
            let dst: [u8; 16] = packet[8..24]
                .try_into()
                .map_err(|_| IcmpError::Ipv6TooShort)?;
            let checksum = icmpv6_checksum(&src, &dst, &icmp);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

            let mut header = [0u8; IPV6_HEADER_LEN];
            header[0] = 6 << 4;
            let len = u16::try_from(icmp.len()).unwrap_or(u16::MAX);
            header[4..6].copy_from_slice(&len.to_be_bytes());
            header[6] = IPPROTO_ICMPV6;
            header[7] = 64;
            header[8..24].copy_from_slice(&packet[24..40]);
            header[24..40].copy_from_slice(&packet[8..24]);
            let mut out = Vec::with_capacity(header.len() + icmp.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        version => Err(IcmpError::UnknownVersion(version)),
    }
}

/// MTU minimum for a packet's IP version.
pub fn min_mtu(version: IpVersion) -> usize {
    match version {
        IpVersion::V4 => IPV4_MIN_MTU,
        IpVersion::V6 => IPV6_MIN_MTU,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectip::checksum::{icmpv6_checksum, ipv4_checksum_valid};

    fn ipv4_packet(options: &[u8], payload: &[u8]) -> Vec<u8> {
        let header_len = 20 + options.len();
        let mut b = vec![0u8; header_len];
        b[0] = 0x40 | (header_len as u8 / 4);
        b[2..4].copy_from_slice(&((header_len + payload.len()) as u16).to_be_bytes());
        b[8] = 64;
        b[9] = 6;
        b[12..16].copy_from_slice(&[192, 168, 1, 1]);
        b[16..20].copy_from_slice(&[8, 8, 8, 8]);
        b[20..].copy_from_slice(options);
        b.extend_from_slice(payload);
        b
    }

    fn ipv6_packet(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        b[6] = 17;
        b[7] = 64;
        b[8..24].copy_from_slice(&src.parse::<std::net::Ipv6Addr>().unwrap().octets());
        b[24..40].copy_from_slice(&dst.parse::<std::net::Ipv6Addr>().unwrap().octets());
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn ipv4_packet_too_big() {
        let orig = ipv4_packet(&[], &[0u8; 40]);
        let data = compose_icmp_too_large_packet(&orig, 1200).unwrap();
        assert_eq!(data[0] >> 4, 4);
        assert_eq!(data[9], 1);
        assert_eq!(&data[12..16], &[8, 8, 8, 8]);
        assert_eq!(&data[16..20], &[192, 168, 1, 1]);
        assert!(ipv4_checksum_valid(&data[..20]));
        let icmp = &data[20..];
        assert_eq!(&icmp[..2], &[3, 4]);
        assert_eq!(u32::from_be_bytes(icmp[4..8].try_into().unwrap()), 1200);
        assert_eq!(&icmp[8..], &orig[..28]);
        let mut check = icmp.to_vec();
        check[2] = 0;
        check[3] = 0;
        assert_eq!(
            u16::from_be_bytes([icmp[2], icmp[3]]),
            icmp_checksum(&check)
        );
    }

    #[test]
    fn ipv4_options_are_copied() {
        let options = [0x94, 0x04, 0x00, 0x00];
        let orig = ipv4_packet(&options, &[0u8; 20]);
        let data = compose_icmp_too_large_packet(&orig, 1200).unwrap();
        assert_eq!(&data[28..], &orig[..32]);
    }

    #[test]
    fn ipv6_packet_too_big() {
        let src = "2001:db8::1";
        let dst = "1:2:3:4::5";
        let orig = ipv6_packet(src, dst, b"foobar");
        let data = compose_icmp_too_large_packet(&orig, 1337).unwrap();
        assert_eq!(data[0] >> 4, 6);
        assert_eq!(data[6], 58);
        assert_eq!(&data[8..24], &orig[24..40]);
        assert_eq!(&data[24..40], &orig[8..24]);
        let icmp = &data[40..];
        assert_eq!(icmp[0], 2);
        assert_eq!(u32::from_be_bytes(icmp[4..8].try_into().unwrap()), 1337);
        assert_eq!(&icmp[8..], &orig[..]);
        let mut check = icmp.to_vec();
        check[2] = 0;
        check[3] = 0;
        let expected = icmpv6_checksum(
            data[8..24].try_into().unwrap(),
            data[24..40].try_into().unwrap(),
            &check,
        );
        assert_eq!(u16::from_be_bytes([icmp[2], icmp[3]]), expected);
    }

    #[test]
    fn minimum_mtu_and_errors() {
        let v4 = ipv4_packet(&[], &[0u8; 100]);
        let v6 = ipv6_packet("2001:db8::1", "2001:db8::2", &[0u8; 1300]);
        assert!(compose_icmp_too_large_packet(&v4, 68).is_ok());
        assert_eq!(
            compose_icmp_too_large_packet(&v4, 67),
            Err(IcmpError::MtuTooSmall(67))
        );
        assert!(compose_icmp_too_large_packet(&v6, 1280).is_ok());
        assert_eq!(
            compose_icmp_too_large_packet(&v6, 1279),
            Err(IcmpError::MtuTooSmall(1279))
        );
        assert_eq!(compose_icmp_too_large_packet(&[], 1), Err(IcmpError::Empty));
        assert_eq!(
            compose_icmp_too_large_packet(&v4[..19], 1200),
            Err(IcmpError::Ipv4TooShort)
        );
        assert_eq!(
            compose_icmp_too_large_packet(&v6[..39], 1280),
            Err(IcmpError::Ipv6TooShort)
        );
        assert_eq!(
            compose_icmp_too_large_packet(&[0x30, 0, 0, 0], 1),
            Err(IcmpError::UnknownVersion(3))
        );
    }
}
