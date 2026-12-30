//! ICMPv4 and ICMPv6 echo and error messages.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    checksum::{internet_checksum, transport_checksum_v6, verify_checksum, verify_transport_v6},
    error::PacketError,
    ip::{
        IPV4_HEADER, IPV4_SMALLEST_MTU, IPV6_HEADER, IPV6_SMALLEST_MTU, PROTO_ICMPV6,
        build_ip_packet,
    },
};

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_DESTINATION_UNREACHABLE: u8 = 3;
pub const ICMP_ECHO_REQUEST: u8 = 8;

pub const ICMP_CODE_PORT_UNREACHABLE: u8 = 3;
pub const ICMP_CODE_FRAGMENTATION_NEEDED: u8 = 4;

pub const ICMPV6_DESTINATION_UNREACHABLE: u8 = 1;
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;
pub const ICMPV6_CODE_PORT_UNREACHABLE: u8 = 4;

/// Parsed echo request/reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpEcho<'a> {
    pub icmpv6: bool,
    pub reply: bool,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: &'a [u8],
}

/// Parses an echo request or reply; other ICMP types return `Ok(None)`.
pub fn parse_icmp_echo(data: &[u8], icmpv6: bool) -> Result<Option<IcmpEcho<'_>>, PacketError> {
    if data.len() < 8 {
        return Err(PacketError::Truncated);
    }
    let (request, reply) = if icmpv6 {
        (ICMPV6_ECHO_REQUEST, ICMPV6_ECHO_REPLY)
    } else {
        (ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY)
    };
    let is_reply = match data[0] {
        t if t == request && data[1] == 0 => false,
        t if t == reply && data[1] == 0 => true,
        _ => return Ok(None),
    };
    Ok(Some(IcmpEcho {
        icmpv6,
        reply: is_reply,
        identifier: u16::from_be_bytes([data[4], data[5]]),
        sequence: u16::from_be_bytes([data[6], data[7]]),
        payload: &data[8..],
    }))
}

/// Builds an echo reply from a received echo request message (type, code,
/// checksum, identifier, sequence and payload), recomputing the checksum.
pub fn build_echo_reply(
    source: IpAddr,
    destination: IpAddr,
    request: &[u8],
    icmpv6: bool,
) -> Result<Vec<u8>, PacketError> {
    let echo = parse_icmp_echo(request, icmpv6)?.ok_or(PacketError::Transport)?;
    if echo.reply {
        return Err(PacketError::Transport);
    }
    let mut reply = request.to_vec();
    reply[0] = if icmpv6 {
        ICMPV6_ECHO_REPLY
    } else {
        ICMP_ECHO_REPLY
    };
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 0;
    let checksum = match (icmpv6, source, destination) {
        (false, IpAddr::V4(src), IpAddr::V4(dst)) => {
            // ICMPv4 checksum does not use a pseudo header.
            let _ = (src, dst);
            internet_checksum(&reply)
        }
        (true, IpAddr::V6(src), IpAddr::V6(dst)) => {
            transport_checksum_v6(src, dst, PROTO_ICMPV6, &reply)
        }
        _ => return Err(PacketError::Length),
    };
    reply[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(reply)
}

/// Parsed ICMP error (destination unreachable or packet too big).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpError<'a> {
    pub icmpv6: bool,
    pub icmp_type: u8,
    pub code: u8,
    /// Type/code specific 4-byte field: for ICMPv4 frag-needed bytes 6..8 of
    /// the message hold the next-hop MTU; for ICMPv6 PTB all 4 bytes are MTU.
    pub rest: [u8; 4],
    /// Quoted original packet (starting at its IP header).
    pub quoted: &'a [u8],
}

/// Parses an ICMP error message. Returns `None` for non-error messages or
/// messages shorter than 8 bytes.
pub fn parse_icmp_error(data: &[u8], icmpv6: bool) -> Option<IcmpError<'_>> {
    if data.len() < 8 {
        return None;
    }
    let is_error = if icmpv6 {
        matches!(
            data[0],
            ICMPV6_DESTINATION_UNREACHABLE | ICMPV6_PACKET_TOO_BIG
        )
    } else {
        data[0] == ICMP_DESTINATION_UNREACHABLE
    };
    if !is_error {
        return None;
    }
    Some(IcmpError {
        icmpv6,
        icmp_type: data[0],
        code: data[1],
        rest: [data[4], data[5], data[6], data[7]],
        quoted: &data[8..],
    })
}

impl IcmpError<'_> {
    /// Returns MTU (clamped to the protocol minimum) if this is a packet-too-big
    /// message, or `None` for an unreachable error.
    pub fn mtu(&self) -> Option<usize> {
        if !self.icmpv6
            && self.icmp_type == ICMP_DESTINATION_UNREACHABLE
            && self.code == ICMP_CODE_FRAGMENTATION_NEEDED
        {
            let mtu = usize::from(u16::from_be_bytes([self.rest[2], self.rest[3]]));
            Some(mtu.max(IPV4_SMALLEST_MTU))
        } else if self.icmpv6 && self.icmp_type == ICMPV6_PACKET_TOO_BIG {
            let mtu = u32::from_be_bytes(self.rest) as usize;
            Some(mtu.max(IPV6_SMALLEST_MTU))
        } else {
            None
        }
    }

    /// True when this message means the destination is unreachable (not a
    /// packet-too-big message).
    pub fn is_unreachable(&self) -> bool {
        (!self.icmpv6
            && self.icmp_type == ICMP_DESTINATION_UNREACHABLE
            && self.code != ICMP_CODE_FRAGMENTATION_NEEDED)
            || (self.icmpv6 && self.icmp_type == ICMPV6_DESTINATION_UNREACHABLE)
    }

    /// Verifies the checksum for a standalone message with the given outer
    /// source/destination addresses.
    pub fn checksum_valid(&self, raw: &[u8], source: IpAddr, destination: IpAddr) -> bool {
        if self.icmpv6 {
            match (source, destination) {
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    verify_transport_v6(src, dst, PROTO_ICMPV6, raw)
                }
                _ => false,
            }
        } else {
            verify_checksum(raw)
        }
    }
}

fn build_error_message(icmp_type: u8, code: u8, rest: [u8; 4], quoted: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(8 + quoted.len());
    message.extend_from_slice(&[icmp_type, code, 0, 0]);
    message.extend_from_slice(&rest);
    message.extend_from_slice(quoted);
    message
}

fn quote_length_v4(quoted: &[u8]) -> usize {
    if quoted.len() < IPV4_HEADER || quoted[0] >> 4 != 4 {
        return quoted.len().min(IPV4_HEADER + 8);
    }
    let ihl = usize::from(quoted[0] & 0x0f) * 4;
    (ihl + 8).min(quoted.len())
}

fn quote_length_v6(quoted: &[u8]) -> usize {
    (IPV6_HEADER + 8).min(quoted.len())
}

/// Builds an IPv4 ICMP error packet (type/code/rest + quote of the original
/// IPv4 header and first 8 transport bytes).
pub fn build_icmpv4_error(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    icmp_type: u8,
    code: u8,
    rest: [u8; 4],
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let quoted_len = quote_length_v4(quoted_packet);
    let mut message = build_error_message(icmp_type, code, rest, &quoted_packet[..quoted_len]);
    let checksum = internet_checksum(&message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    build_ip_packet(
        IpAddr::V4(source),
        IpAddr::V4(destination),
        crate::ip::PROTO_ICMP,
        &message,
    )
}

/// Builds an IPv4 Destination Unreachable / Port Unreachable packet.
pub fn build_icmpv4_port_unreachable(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    build_icmpv4_error(
        source,
        destination,
        ICMP_DESTINATION_UNREACHABLE,
        ICMP_CODE_PORT_UNREACHABLE,
        [0; 4],
        quoted_packet,
    )
}

/// Builds an IPv4 Destination Unreachable / Fragmentation Needed packet.
pub fn build_icmpv4_fragmentation_needed(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    mtu: u16,
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let [hi, lo] = mtu.to_be_bytes();
    build_icmpv4_error(
        source,
        destination,
        ICMP_DESTINATION_UNREACHABLE,
        ICMP_CODE_FRAGMENTATION_NEEDED,
        [0, 0, hi, lo],
        quoted_packet,
    )
}

/// Builds an IPv6 ICMPv6 error packet with a pseudo-header checksum.
pub fn build_icmpv6_error(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    icmp_type: u8,
    code: u8,
    rest: [u8; 4],
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let quoted_len = quote_length_v6(quoted_packet);
    let mut message = build_error_message(icmp_type, code, rest, &quoted_packet[..quoted_len]);
    let checksum = transport_checksum_v6(source, destination, PROTO_ICMPV6, &message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    build_ip_packet(
        IpAddr::V6(source),
        IpAddr::V6(destination),
        PROTO_ICMPV6,
        &message,
    )
}

/// Builds an ICMPv6 Packet Too Big message.
pub fn build_icmpv6_packet_too_big(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    mtu: u32,
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    build_icmpv6_error(
        source,
        destination,
        ICMPV6_PACKET_TOO_BIG,
        0,
        mtu.to_be_bytes(),
        quoted_packet,
    )
}

/// Builds an ICMPv6 Destination Unreachable / Port Unreachable message.
pub fn build_icmpv6_port_unreachable(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    quoted_packet: &[u8],
) -> Result<Vec<u8>, PacketError> {
    build_icmpv6_error(
        source,
        destination,
        ICMPV6_DESTINATION_UNREACHABLE,
        ICMPV6_CODE_PORT_UNREACHABLE,
        [0; 4],
        quoted_packet,
    )
}

/// Maps an ICMPv6 raw type/code to the standard pair.
pub fn icmpv6_type_for_echo(request: bool) -> u8 {
    if request {
        ICMPV6_ECHO_REQUEST
    } else {
        ICMPV6_ECHO_REPLY
    }
}

/// Maps an ICMPv4 raw type for echo.
pub fn icmpv4_type_for_echo(request: bool) -> u8 {
    if request {
        ICMP_ECHO_REQUEST
    } else {
        ICMP_ECHO_REPLY
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::parse_ip_packet;

    fn echo_request_v4() -> Vec<u8> {
        let mut msg = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
        msg.extend_from_slice(b"ping");
        let checksum = internet_checksum(&msg);
        msg[2..4].copy_from_slice(&checksum.to_be_bytes());
        msg
    }

    #[test]
    fn echo_v4_roundtrip() {
        let request = echo_request_v4();
        let echo = parse_icmp_echo(&request, false).unwrap().unwrap();
        assert!(!echo.reply);
        assert_eq!(echo.identifier, 0x1234);
        assert_eq!(echo.sequence, 1);
        assert_eq!(echo.payload, b"ping");
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let reply = build_echo_reply(src, dst, &request, false).unwrap();
        assert_eq!(reply[0], 0);
        assert!(verify_checksum(&reply));
        assert_eq!(&reply[8..], b"ping");
        let parsed = parse_icmp_echo(&reply, false).unwrap().unwrap();
        assert!(parsed.reply);
        let packet = build_ip_packet(dst, src, 1, &reply).unwrap();
        assert!(parse_ip_packet(&packet).unwrap().verify_transport());
    }

    #[test]
    fn echo_v6_roundtrip_with_pseudo_checksum() {
        let src: Ipv6Addr = "fd00::2".parse().unwrap();
        let dst: Ipv6Addr = "fd00::1".parse().unwrap();
        let mut request = vec![128, 0, 0, 0, 0, 1, 0, 2];
        request.extend_from_slice(b"abc");
        let checksum = transport_checksum_v6(dst, src, PROTO_ICMPV6, &request);
        request[2..4].copy_from_slice(&checksum.to_be_bytes());
        let reply = build_echo_reply(IpAddr::V6(src), IpAddr::V6(dst), &request, true).unwrap();
        assert_eq!(reply[0], 129);
        assert!(verify_transport_v6(dst, src, PROTO_ICMPV6, &reply));
        assert_eq!(parse_icmp_echo(&reply, true).unwrap().unwrap().sequence, 2);
    }

    #[test]
    fn error_builders_and_parsing() {
        let quoted_v4 = {
            let mut p = vec![0u8; IPV4_HEADER + 8];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(28u16).to_be_bytes());
            p[8] = 64;
            p[9] = 17;
            p[12..16].copy_from_slice(&[10, 0, 0, 1]);
            p[16..20].copy_from_slice(&[10, 0, 0, 2]);
            p
        };
        let src: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let packet = build_icmpv4_fragmentation_needed(src, dst, 1000, &quoted_v4).unwrap();
        let ip = parse_ip_packet(&packet).unwrap();
        assert!(ip.verify_transport());
        let error = parse_icmp_error(ip.payload, false).unwrap();
        assert_eq!(error.icmp_type, 3);
        assert_eq!(error.code, 4);
        assert_eq!(error.mtu(), Some(1000));
        assert!(!error.is_unreachable());
        assert!(error.checksum_valid(ip.payload, IpAddr::V4(src), IpAddr::V4(dst)));

        let port = build_icmpv4_port_unreachable(src, dst, &quoted_v4).unwrap();
        let ip = parse_ip_packet(&port).unwrap();
        let error = parse_icmp_error(ip.payload, false).unwrap();
        assert_eq!(error.code, 3);
        assert_eq!(error.mtu(), None);
        assert!(error.is_unreachable());
        // MTU is clamped to the IPv4 minimum.
        let tiny = build_icmpv4_fragmentation_needed(src, dst, 100, &quoted_v4).unwrap();
        let ip = parse_ip_packet(&tiny).unwrap();
        assert_eq!(
            parse_icmp_error(ip.payload, false).unwrap().mtu(),
            Some(576)
        );

        let src6: Ipv6Addr = "fd00::2".parse().unwrap();
        let dst6: Ipv6Addr = "fd00::1".parse().unwrap();
        let mut quoted_v6 = vec![0u8; IPV6_HEADER + 8];
        quoted_v6[0] = 0x60;
        quoted_v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        let ptb = build_icmpv6_packet_too_big(src6, dst6, 1280, &quoted_v6).unwrap();
        let ip = parse_ip_packet(&ptb).unwrap();
        assert!(ip.verify_transport());
        let error = parse_icmp_error(ip.payload, true).unwrap();
        assert_eq!(error.icmp_type, 2);
        assert_eq!(error.mtu(), Some(1280));
        assert!(!error.is_unreachable());
        assert!(error.checksum_valid(ip.payload, IpAddr::V6(src6), IpAddr::V6(dst6)));
        let unreachable = build_icmpv6_port_unreachable(src6, dst6, &quoted_v6).unwrap();
        let ip = parse_ip_packet(&unreachable).unwrap();
        let error = parse_icmp_error(ip.payload, true).unwrap();
        assert!(error.is_unreachable());
        assert!(ip.verify_transport());
    }

    #[test]
    fn malformed_icmp() {
        assert_eq!(
            parse_icmp_echo(&[8, 0, 0], false),
            Err(PacketError::Truncated)
        );
        let mut reply = echo_request_v4();
        reply[0] = 0;
        let checksum = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert!(parse_icmp_echo(&reply, false).unwrap().unwrap().reply);
        assert!(
            build_echo_reply(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                &reply,
                false
            )
            .is_err()
        );
    }
}
