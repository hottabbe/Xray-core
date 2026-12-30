//! UDP header parsing and building.

use std::net::IpAddr;

use crate::{
    checksum::{transport_checksum_v4, transport_checksum_v6},
    error::PacketError,
};

pub const UDP_HEADER: usize = 8;
pub const UDP_MAX_PAYLOAD: usize = u16::MAX as usize - UDP_HEADER;

/// A parsed UDP datagram borrowing its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    /// UDP length field (header + payload), not including IP padding.
    pub length: u16,
    pub payload: &'a [u8],
}

/// Parses a UDP datagram from its transport bytes. Bytes after the UDP length
/// field (IP-level padding) are ignored.
pub fn parse_udp_datagram(data: &[u8]) -> Result<UdpDatagram<'_>, PacketError> {
    if data.len() < UDP_HEADER {
        return Err(PacketError::Truncated);
    }
    let length = u16::from_be_bytes([data[4], data[5]]);
    let length_usize = usize::from(length);
    if length_usize < UDP_HEADER || length_usize > data.len() {
        return Err(PacketError::Length);
    }
    Ok(UdpDatagram {
        source_port: u16::from_be_bytes([data[0], data[1]]),
        destination_port: u16::from_be_bytes([data[2], data[3]]),
        length,
        payload: &data[UDP_HEADER..length_usize],
    })
}

/// Builds a UDP datagram (header + payload) with its checksum set. A computed
/// zero checksum is transmitted as `0xffff` (RFC 768).
pub fn build_udp_datagram(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, PacketError> {
    if payload.len() > UDP_MAX_PAYLOAD {
        return Err(PacketError::Length);
    }
    let length = u16::try_from(UDP_HEADER + payload.len()).map_err(|_| PacketError::Length)?;
    let mut out = vec![0u8; UDP_HEADER + payload.len()];
    out[0..2].copy_from_slice(&source_port.to_be_bytes());
    out[2..4].copy_from_slice(&destination_port.to_be_bytes());
    out[4..6].copy_from_slice(&length.to_be_bytes());
    out[UDP_HEADER..].copy_from_slice(payload);
    let mut checksum = match (source, destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => transport_checksum_v4(src, dst, 17, &out),
        (IpAddr::V6(src), IpAddr::V6(dst)) => transport_checksum_v6(src, dst, 17, &out),
        _ => return Err(PacketError::Length),
    };
    if checksum == 0 {
        checksum = 0xffff;
    }
    out[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(out)
}

/// Checks that a UDP length field is legal for the available bytes.
pub fn udp_length_valid(data: &[u8]) -> bool {
    data.len() >= UDP_HEADER
        && usize::from(u16::from_be_bytes([data[4], data[5]])) >= UDP_HEADER
        && usize::from(u16::from_be_bytes([data[4], data[5]])) <= data.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::{verify_transport_v4, verify_transport_v6};

    #[test]
    fn roundtrip_v4_v6() {
        let payload = b"hello udp";
        for (src, dst) in [
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()),
            ("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap()),
        ] {
            let datagram = build_udp_datagram(src, dst, 1234, 53, payload).unwrap();
            assert_eq!(datagram.len(), 8 + payload.len());
            assert_eq!(
                datagram[4..6].to_vec(),
                (datagram.len() as u16).to_be_bytes()
            );
            assert!(datagram[6] | datagram[7] != 0);
            let parsed = parse_udp_datagram(&datagram).unwrap();
            assert_eq!(parsed.source_port, 1234);
            assert_eq!(parsed.destination_port, 53);
            assert_eq!(parsed.payload, payload);
            match (src, dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    assert!(verify_transport_v4(s, d, 17, &datagram))
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    assert!(verify_transport_v6(s, d, 17, &datagram))
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn padding_and_bad_lengths() {
        let mut datagram = build_udp_datagram(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1,
            2,
            b"abc",
        )
        .unwrap();
        let real_len = datagram.len();
        datagram.extend_from_slice(&[0, 0, 0, 0]);
        let parsed = parse_udp_datagram(&datagram).unwrap();
        assert_eq!(parsed.payload, b"abc");
        assert_eq!(usize::from(parsed.length), real_len);

        assert_eq!(parse_udp_datagram(&[0u8; 7]), Err(PacketError::Truncated));
        let mut short = [0u8; 8];
        short[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(parse_udp_datagram(&short), Err(PacketError::Length));
        let mut long = [0u8; 8];
        long[4..6].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(parse_udp_datagram(&long), Err(PacketError::Length));
    }

    #[test]
    fn oversized_payload_rejected() {
        let payload = vec![0u8; UDP_MAX_PAYLOAD + 1];
        assert_eq!(
            build_udp_datagram(
                "10.0.0.1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
                1,
                2,
                &payload
            ),
            Err(PacketError::Length)
        );
    }

    #[test]
    fn zero_checksum_becomes_ffff() {
        // Find a payload whose raw checksum is zero for this pseudo header to
        // cover the 0xffff substitution branch deterministically.
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mut payload = vec![0u8; 2];
        let mut found = false;
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                payload[0] = a;
                payload[1] = b;
                let mut probe = Vec::with_capacity(10);
                probe.extend_from_slice(&1u16.to_be_bytes());
                probe.extend_from_slice(&2u16.to_be_bytes());
                probe.extend_from_slice(&10u16.to_be_bytes());
                probe.extend_from_slice(&[0, 0]);
                probe.extend_from_slice(&payload);
                let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
                    unreachable!()
                };
                if crate::checksum::transport_checksum_v4(s, d, 17, &probe) == 0 {
                    let datagram = build_udp_datagram(src, dst, 1, 2, &payload).unwrap();
                    assert_eq!(&datagram[6..8], &[0xff, 0xff]);
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
        }
        assert!(found);
    }
}
