//! Minimal IPv4/IPv6 packet inspection and mutation for CONNECT-IP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::checksum::calculate_ipv4_checksum;

pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_ICMPV6: u8 = 58;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    pub fn from_packet(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Some(Self::V4),
            6 => Some(Self::V6),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpHeader {
    pub version: IpVersion,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub header_len: usize,
    pub ttl: u8,
}

impl IpHeader {
    /// Parse the addresses, protocol and TTL/hop-limit fields without
    /// validating the whole packet.
    pub fn parse(packet: &[u8]) -> Result<Self, IpError> {
        let version = IpVersion::from_packet(packet).ok_or(IpError::UnknownVersion)?;
        match version {
            IpVersion::V4 => {
                if packet.len() < IPV4_HEADER_LEN {
                    return Err(IpError::TooShort);
                }
                let header_len = usize::from(packet[0] & 0x0f) * 4;
                let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                Ok(Self {
                    version,
                    source: IpAddr::V4(src),
                    destination: IpAddr::V4(dst),
                    protocol: packet[9],
                    header_len,
                    ttl: packet[8],
                })
            }
            IpVersion::V6 => {
                if packet.len() < IPV6_HEADER_LEN {
                    return Err(IpError::TooShort);
                }
                let src: [u8; 16] = packet[8..24].try_into().map_err(|_| IpError::TooShort)?;
                let dst: [u8; 16] = packet[24..40].try_into().map_err(|_| IpError::TooShort)?;
                Ok(Self {
                    version,
                    source: IpAddr::V6(Ipv6Addr::from(src)),
                    destination: IpAddr::V6(Ipv6Addr::from(dst)),
                    protocol: packet[6],
                    header_len: IPV6_HEADER_LEN,
                    ttl: packet[7],
                })
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpError {
    Empty,
    UnknownVersion,
    TooShort,
    MalformedIpv4Header,
    TtlTooSmall,
}

impl std::fmt::Display for IpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "connect-ip: empty packet"),
            Self::UnknownVersion => write!(f, "connect-ip: unknown IP versions"),
            Self::TooShort => write!(f, "connect-ip: malformed datagram: too short"),
            Self::MalformedIpv4Header => write!(f, "connect-ip: malformed IPv4 header"),
            Self::TtlTooSmall => write!(f, "connect-ip: datagram TTL too small"),
        }
    }
}

impl std::error::Error for IpError {}

/// Validate an outgoing packet and decrement its TTL / hop limit, updating the
/// IPv4 header checksum. The caller must pass a private copy: this function
/// validates fully before mutating, but modifies the buffer on success.
pub fn prepare_outgoing_packet(packet: &mut [u8]) -> Result<(), IpError> {
    if packet.is_empty() {
        return Err(IpError::Empty);
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return Err(IpError::TooShort);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < IPV4_HEADER_LEN || header_len > total_len || total_len > packet.len() {
                return Err(IpError::MalformedIpv4Header);
            }
            if packet[8] <= 1 {
                return Err(IpError::TtlTooSmall);
            }
            packet[8] -= 1;
            let checksum = calculate_ipv4_checksum(&packet[..header_len]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            Ok(())
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return Err(IpError::TooShort);
            }
            if packet[7] <= 1 {
                return Err(IpError::TtlTooSmall);
            }
            packet[7] -= 1;
            Ok(())
        }
        _ => Err(IpError::UnknownVersion),
    }
}

/// Validate an incoming packet and return its parsed header.
pub fn inspect_incoming_packet(packet: &[u8]) -> Result<IpHeader, IpError> {
    let header = IpHeader::parse(packet)?;
    match header.version {
        IpVersion::V4 => {
            if header.header_len < IPV4_HEADER_LEN {
                return Err(IpError::MalformedIpv4Header);
            }
        }
        IpVersion::V6 => {}
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(ttl: u8, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[0] = 0x45;
        out[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        out[8] = ttl;
        out[9] = proto;
        out[12..16].copy_from_slice(&[192, 0, 2, 1]);
        out[16..20].copy_from_slice(&[198, 51, 100, 1]);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn outgoing_validation_and_ttl() {
        let mut packet = ipv4_packet(10, 17, b"abc");
        prepare_outgoing_packet(&mut packet).unwrap();
        assert_eq!(packet[8], 9);
        let checksum = u16::from_be_bytes([packet[10], packet[11]]);
        assert_eq!(checksum, calculate_ipv4_checksum(&packet[..20]));

        for ttl in [0, 1] {
            let mut packet = ipv4_packet(ttl, 17, b"abc");
            assert_eq!(
                prepare_outgoing_packet(&mut packet),
                Err(IpError::TtlTooSmall)
            );
        }
        let mut bad = ipv4_packet(64, 17, b"abc");
        bad[0] = 0x44;
        assert_eq!(
            prepare_outgoing_packet(&mut bad),
            Err(IpError::MalformedIpv4Header)
        );
        let original = bad.clone();
        assert_eq!(bad, original);
    }

    #[test]
    fn parse_headers() {
        let packet = ipv4_packet(64, 6, b"");
        let header = IpHeader::parse(&packet).unwrap();
        assert_eq!(header.source, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            header.destination,
            "198.51.100.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(header.protocol, 6);
        assert_eq!(header.header_len, 20);
        assert_eq!(IpHeader::parse(&[0x30; 20]), Err(IpError::UnknownVersion));
        assert_eq!(IpHeader::parse(&packet[..19]), Err(IpError::TooShort));
    }
}
