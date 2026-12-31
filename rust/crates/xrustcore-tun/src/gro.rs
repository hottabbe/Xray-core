//! Optional egress GRO coalescing for virtio-net TUN devices.
//!
//! Adjacent TCP or UDP segments of the same flow in one egress batch are
//! merged into a GSO superpacket carrying a `NEEDS_CSUM` virtio-net header,
//! mirroring the userspace-to-kernel GRO path of `wireguard-go` and the Linux
//! TUN offload contract. Coalescing is conservative: packets with different
//! IP/transport headers, acknowledgements, TCP options, windows, flags or
//! non-contiguous sequence numbers are never merged, and invalid packets are
//! emitted unchanged. Only base IPv4/IPv6 headers (no IPv6 extension headers
//! or IPv4 options) are coalesced.
//!
//! A coalesced superpacket carries the folded pseudo-header checksum in the
//! transport checksum field, so both the Linux kernel and this crate's
//! [`crate::virtio::VirtioNetHdr::segment_payload`] split it back into ordinary
//! packets with complete checksums.

use std::{collections::HashMap, net::IpAddr};

use crate::{
    async_stack::TunPacket,
    checksum::{
        pseudo_header_checksum_v4, pseudo_header_checksum_v6, verify_checksum, verify_transport_v4,
        verify_transport_v6,
    },
    ip::{IPV4_HEADER, IPV6_HEADER, PROTO_TCP, PROTO_UDP},
    tcp::{TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG},
    virtio::{
        TUN_F_CSUM, TUN_F_TSO_ECN, TUN_F_TSO4, TUN_F_TSO6, TUN_F_USO4, TUN_F_USO6,
        VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_TCPV4,
        VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
    },
};

/// Maximum number of segments merged into one GRO superpacket.
pub const MAX_GRO_SEGMENTS: usize = 64;

/// Which GSO superpacket types may be emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroOptions {
    pub tcp_ipv4: bool,
    pub tcp_ipv6: bool,
    pub udp_ipv4: bool,
    pub udp_ipv6: bool,
    pub ecn: bool,
}

impl GroOptions {
    /// All supported types, including ECN-tagged TCP.
    pub const ALL: Self = Self {
        tcp_ipv4: true,
        tcp_ipv6: true,
        udp_ipv4: true,
        udp_ipv6: true,
        ecn: true,
    };

    /// Derives supported types from `TUNSETOFFLOAD` feature bits.
    pub fn from_tun_features(features: u32) -> Self {
        let csum = features & TUN_F_CSUM != 0;
        Self {
            tcp_ipv4: csum && features & TUN_F_TSO4 != 0,
            tcp_ipv6: csum && features & TUN_F_TSO6 != 0,
            udp_ipv4: csum && features & TUN_F_USO4 != 0,
            udp_ipv6: csum && features & TUN_F_USO6 != 0,
            ecn: csum && features & TUN_F_TSO_ECN != 0,
        }
    }
}

/// Coalesces egress batches into GSO superpackets.
#[derive(Clone, Debug, Default)]
pub struct GroCoalescer;

impl GroCoalescer {
    pub fn new() -> Self {
        Self
    }

    /// Coalesces a batch assuming every GSO type is supported.
    pub fn coalesce(&mut self, packets: Vec<Vec<u8>>) -> Vec<TunPacket> {
        self.coalesce_with_options(packets, GroOptions::ALL)
    }

    /// Coalesces a batch only into GSO types supported by `features`.
    pub fn coalesce_with_features(
        &mut self,
        packets: Vec<Vec<u8>>,
        features: u32,
    ) -> Vec<TunPacket> {
        self.coalesce_with_options(packets, GroOptions::from_tun_features(features))
    }

    /// Coalesces a batch with explicit options.
    pub fn coalesce_with_options(
        &mut self,
        packets: Vec<Vec<u8>>,
        options: GroOptions,
    ) -> Vec<TunPacket> {
        let mut slots: Vec<Slot> = Vec::with_capacity(packets.len());
        let mut open: HashMap<FlowKey, usize> = HashMap::new();
        for packet in packets {
            let Some(candidate) = Candidate::parse(&packet) else {
                slots.push(Slot::Raw(packet));
                continue;
            };
            if !candidate.enabled(&options) {
                slots.push(Slot::Raw(packet));
                continue;
            }
            let mut merged = false;
            if let Some(&index) = open.get(&candidate.key)
                && let Some(Slot::Group(group)) = slots.get_mut(index)
                && group.matches(&candidate, &options)
                && group.merge(&candidate)
            {
                merged = true;
                if group.closed {
                    open.remove(&candidate.key);
                }
            }
            if !merged {
                let index = slots.len();
                let group = Group::new(&packet, &candidate);
                let closed = group.closed;
                slots.push(Slot::Group(group));
                open.insert(candidate.key, index);
                if closed {
                    open.remove(&candidate.key);
                }
            }
        }
        slots
            .into_iter()
            .map(|slot| match slot {
                Slot::Raw(packet) => TunPacket::raw(packet),
                Slot::Group(group) => group.finish(),
            })
            .collect()
    }
}

enum Slot {
    Raw(Vec<u8>),
    Group(Group),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    version: u8,
    protocol: u8,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    ack: u32,
}

struct Candidate<'a> {
    key: FlowKey,
    version: u8,
    protocol: u8,
    ip_header_len: usize,
    transport_offset: usize,
    transport_header_len: usize,
    transport_header: &'a [u8],
    payload: &'a [u8],
    seq: u32,
    flags: u8,
    tos: u8,
    hop_limit: u8,
    flags_fragment: u16,
    ecn: u8,
}

impl Candidate<'_> {
    fn parse(packet: &[u8]) -> Option<Candidate<'_>> {
        if packet.len() < IPV4_HEADER {
            return None;
        }
        let version = packet[0] >> 4;
        let (
            ip_header_len,
            total_len,
            protocol,
            source,
            destination,
            tos,
            hop_limit,
            flags_fragment,
            ecn,
        ) = match version {
            4 => {
                let ihl = usize::from(packet[0] & 0x0f) * 4;
                if ihl != IPV4_HEADER {
                    return None;
                }
                let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                if total < IPV4_HEADER
                    || total > packet.len()
                    || !verify_checksum(&packet[..IPV4_HEADER])
                {
                    return None;
                }
                let flags_fragment = u16::from_be_bytes([packet[6], packet[7]]);
                if flags_fragment & 0x3fff != 0 {
                    return None;
                }
                let protocol = packet[9];
                if !matches!(protocol, PROTO_TCP | PROTO_UDP) {
                    return None;
                }
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src[..4].copy_from_slice(&packet[12..16]);
                dst[..4].copy_from_slice(&packet[16..20]);
                let tos = packet[1];
                (
                    IPV4_HEADER,
                    total,
                    protocol,
                    src,
                    dst,
                    tos,
                    packet[8],
                    flags_fragment,
                    tos & 0x03,
                )
            }
            6 => {
                if packet.len() < IPV6_HEADER {
                    return None;
                }
                let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                let total = IPV6_HEADER.checked_add(payload_len)?;
                if total > packet.len() {
                    return None;
                }
                let protocol = packet[6];
                if !matches!(protocol, PROTO_TCP | PROTO_UDP) {
                    return None;
                }
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&packet[8..24]);
                dst.copy_from_slice(&packet[24..40]);
                let tos = ((packet[0] & 0x0f) << 4) | (packet[1] >> 4);
                (
                    IPV6_HEADER,
                    total,
                    protocol,
                    src,
                    dst,
                    tos,
                    packet[7],
                    0,
                    tos & 0x03,
                )
            }
            _ => return None,
        };
        let data = &packet[..total_len];
        let transport = &data[ip_header_len..];
        let source_addr = if version == 4 {
            IpAddr::from([source[0], source[1], source[2], source[3]])
        } else {
            IpAddr::from(source)
        };
        let destination_addr = if version == 4 {
            IpAddr::from([
                destination[0],
                destination[1],
                destination[2],
                destination[3],
            ])
        } else {
            IpAddr::from(destination)
        };
        match protocol {
            PROTO_TCP => {
                if transport.len() < 20 {
                    return None;
                }
                let header_len = usize::from(transport[12] >> 4) * 4;
                if !(20..=60).contains(&header_len) || header_len > transport.len() {
                    return None;
                }
                let flags = transport[13];
                if flags & (TCP_SYN | TCP_RST | TCP_URG) != 0 {
                    return None;
                }
                if u16::from_be_bytes([transport[18], transport[19]]) != 0 {
                    return None;
                }
                let payload = &transport[header_len..];
                if payload.is_empty() || payload.len() > usize::from(u16::MAX) {
                    return None;
                }
                let valid = match (version, source_addr, destination_addr) {
                    (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
                        verify_transport_v4(src, dst, PROTO_TCP, transport)
                    }
                    (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
                        verify_transport_v6(src, dst, PROTO_TCP, transport)
                    }
                    _ => false,
                };
                if !valid {
                    return None;
                }
                let seq =
                    u32::from_be_bytes([transport[4], transport[5], transport[6], transport[7]]);
                let ack =
                    u32::from_be_bytes([transport[8], transport[9], transport[10], transport[11]]);
                let source_port = u16::from_be_bytes([transport[0], transport[1]]);
                let destination_port = u16::from_be_bytes([transport[2], transport[3]]);
                Some(Candidate {
                    key: FlowKey {
                        version,
                        protocol,
                        source,
                        destination,
                        source_port,
                        destination_port,
                        ack,
                    },
                    version,
                    protocol,
                    ip_header_len,
                    transport_offset: ip_header_len,
                    transport_header_len: header_len,
                    transport_header: &transport[..header_len],
                    payload,
                    seq,
                    flags,
                    tos,
                    hop_limit,
                    flags_fragment,
                    ecn,
                })
            }
            PROTO_UDP => {
                if transport.len() < 8 {
                    return None;
                }
                let udp_len = usize::from(u16::from_be_bytes([transport[4], transport[5]]));
                if udp_len < 8 || udp_len > transport.len() {
                    return None;
                }
                if (transport[6] | transport[7]) == 0 {
                    return None;
                }
                let payload = &transport[8..udp_len];
                if payload.is_empty() || payload.len() > usize::from(u16::MAX) {
                    return None;
                }
                let valid = match (version, source_addr, destination_addr) {
                    (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
                        verify_transport_v4(src, dst, PROTO_UDP, &transport[..udp_len])
                    }
                    (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
                        verify_transport_v6(src, dst, PROTO_UDP, &transport[..udp_len])
                    }
                    _ => false,
                };
                if !valid {
                    return None;
                }
                let source_port = u16::from_be_bytes([transport[0], transport[1]]);
                let destination_port = u16::from_be_bytes([transport[2], transport[3]]);
                Some(Candidate {
                    key: FlowKey {
                        version,
                        protocol,
                        source,
                        destination,
                        source_port,
                        destination_port,
                        ack: 0,
                    },
                    version,
                    protocol,
                    ip_header_len,
                    transport_offset: ip_header_len,
                    transport_header_len: 8,
                    transport_header: &transport[..8],
                    payload,
                    seq: 0,
                    flags: 0,
                    tos,
                    hop_limit,
                    flags_fragment,
                    ecn,
                })
            }
            _ => None,
        }
    }

    fn enabled(&self, options: &GroOptions) -> bool {
        match (self.protocol, self.version) {
            (PROTO_TCP, 4) => options.tcp_ipv4 && (self.ecn == 0 || options.ecn),
            (PROTO_TCP, 6) => options.tcp_ipv6 && (self.ecn == 0 || options.ecn),
            (PROTO_UDP, 4) => options.udp_ipv4 && self.ecn == 0,
            (PROTO_UDP, 6) => options.udp_ipv6 && self.ecn == 0,
            _ => false,
        }
    }
}

struct Group {
    version: u8,
    protocol: u8,
    ip_header_len: usize,
    transport_offset: usize,
    transport_header_len: usize,
    gso_size: usize,
    segments: usize,
    data: Vec<u8>,
    next_seq: u32,
    base_flags: u8,
    tos: u8,
    hop_limit: u8,
    flags_fragment: u16,
    ecn: u8,
    closed: bool,
}

impl Group {
    fn new(packet: &[u8], candidate: &Candidate<'_>) -> Self {
        let total_len =
            candidate.transport_offset + candidate.transport_header_len + candidate.payload.len();
        let mut data = Vec::with_capacity(total_len);
        data.extend_from_slice(&packet[..total_len]);
        let base_flags = candidate.flags & !(TCP_PSH | TCP_FIN);
        let closed = candidate.flags & (TCP_PSH | TCP_FIN) != 0;
        Self {
            version: candidate.version,
            protocol: candidate.protocol,
            ip_header_len: candidate.ip_header_len,
            transport_offset: candidate.transport_offset,
            transport_header_len: candidate.transport_header_len,
            gso_size: candidate.payload.len(),
            segments: 1,
            data,
            next_seq: candidate.seq.wrapping_add(candidate.payload.len() as u32),
            base_flags,
            tos: candidate.tos,
            hop_limit: candidate.hop_limit,
            flags_fragment: candidate.flags_fragment,
            ecn: candidate.ecn,
            closed,
        }
    }

    fn matches(&self, candidate: &Candidate<'_>, options: &GroOptions) -> bool {
        if self.closed
            || self.version != candidate.version
            || self.protocol != candidate.protocol
            || self.transport_header_len != candidate.transport_header_len
            || self.tos != candidate.tos
            || self.hop_limit != candidate.hop_limit
            || self.flags_fragment != candidate.flags_fragment
            || self.segments >= MAX_GRO_SEGMENTS
            || (candidate.ecn != 0 && !options.ecn)
        {
            return false;
        }
        if self.protocol == PROTO_TCP {
            let existing = &self.data
                [self.transport_offset..self.transport_offset + self.transport_header_len];
            let incoming = candidate.transport_header;
            if existing[0..4] != incoming[0..4]
                || existing[8..12] != incoming[8..12]
                || existing[12] != incoming[12]
                || existing[14..16] != incoming[14..16]
                || existing[18..20] != incoming[18..20]
                || existing[20..] != incoming[20..]
            {
                return false;
            }
            if candidate.flags & !(TCP_PSH | TCP_FIN) != self.base_flags {
                return false;
            }
            if candidate.seq != self.next_seq || candidate.payload.len() > self.gso_size {
                return false;
            }
        } else {
            let existing = &self.data[self.transport_offset..self.transport_offset + 4];
            if existing != &candidate.transport_header[..4] {
                return false;
            }
            if candidate.payload.len() > self.gso_size {
                return false;
            }
        }
        self.grow_by(candidate.payload.len()).is_some()
    }

    fn grow_by(&self, payload_len: usize) -> Option<usize> {
        let new_total = self.data.len().checked_add(payload_len)?;
        let max_total = match self.version {
            4 => usize::from(u16::MAX),
            6 => IPV6_HEADER + usize::from(u16::MAX),
            _ => return None,
        };
        if new_total > max_total {
            return None;
        }
        if new_total - self.transport_offset > usize::from(u16::MAX) {
            return None;
        }
        Some(new_total)
    }

    fn merge(&mut self, candidate: &Candidate<'_>) -> bool {
        if self.grow_by(candidate.payload.len()).is_none() {
            return false;
        }
        self.data.extend_from_slice(candidate.payload);
        self.segments += 1;
        self.next_seq = self.next_seq.wrapping_add(candidate.payload.len() as u32);
        if self.protocol == PROTO_TCP {
            self.data[self.transport_offset + 13] = candidate.flags;
            if candidate.flags & (TCP_PSH | TCP_FIN) != 0 {
                self.closed = true;
            }
        }
        if candidate.payload.len() < self.gso_size {
            self.closed = true;
        }
        true
    }

    fn finish(mut self) -> TunPacket {
        if self.segments == 1 {
            return TunPacket::raw(self.data);
        }
        let total_len = self.data.len();
        if self.version == 4 {
            let total = total_len as u16;
            self.data[2..4].copy_from_slice(&total.to_be_bytes());
            self.data[10] = 0;
            self.data[11] = 0;
            let checksum = crate::checksum::internet_checksum(&self.data[..self.ip_header_len]);
            self.data[10..12].copy_from_slice(&checksum.to_be_bytes());
        } else {
            let payload_len = (total_len - IPV6_HEADER) as u16;
            self.data[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        let transport_length = total_len - self.transport_offset;
        let transport_checksum = match (self.version, self.protocol) {
            (4, PROTO_TCP) | (4, PROTO_UDP) => {
                let src = std::net::Ipv4Addr::new(
                    self.data[12],
                    self.data[13],
                    self.data[14],
                    self.data[15],
                );
                let dst = std::net::Ipv4Addr::new(
                    self.data[16],
                    self.data[17],
                    self.data[18],
                    self.data[19],
                );
                pseudo_header_checksum_v4(src, dst, self.protocol, transport_length)
            }
            (6, PROTO_TCP) | (6, PROTO_UDP) => {
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&self.data[8..24]);
                dst.copy_from_slice(&self.data[24..40]);
                pseudo_header_checksum_v6(
                    std::net::Ipv6Addr::from(src),
                    std::net::Ipv6Addr::from(dst),
                    self.protocol,
                    transport_length,
                )
            }
            _ => 0,
        };
        let mut header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: 0,
            hdr_len: 0,
            gso_size: self.gso_size as u16,
            csum_start: self.transport_offset as u16,
            csum_offset: 0,
            num_buffers: 0,
        };
        match self.protocol {
            PROTO_TCP => {
                let csum_at = self.transport_offset + 16;
                self.data[csum_at] = 0;
                self.data[csum_at + 1] = 0;
                self.data[csum_at..csum_at + 2].copy_from_slice(&transport_checksum.to_be_bytes());
                header.gso_type = match self.version {
                    4 => VIRTIO_NET_HDR_GSO_TCPV4,
                    6 => VIRTIO_NET_HDR_GSO_TCPV6,
                    _ => VIRTIO_NET_HDR_GSO_TCPV4,
                };
                if self.ecn != 0 {
                    header.gso_type |= VIRTIO_NET_HDR_GSO_ECN;
                }
                header.hdr_len = (self.transport_offset + self.transport_header_len) as u16;
                header.csum_offset = 16;
            }
            PROTO_UDP => {
                let udp_len = transport_length as u16;
                self.data[self.transport_offset + 4..self.transport_offset + 6]
                    .copy_from_slice(&udp_len.to_be_bytes());
                let csum_at = self.transport_offset + 6;
                self.data[csum_at] = 0;
                self.data[csum_at + 1] = 0;
                self.data[csum_at..csum_at + 2].copy_from_slice(&transport_checksum.to_be_bytes());
                header.gso_type = VIRTIO_NET_HDR_GSO_UDP_L4;
                header.hdr_len = (self.transport_offset + 8) as u16;
                header.csum_offset = 6;
            }
            _ => {}
        }
        TunPacket {
            header: Some(header),
            payload: self.data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ip::{build_ip_packet, parse_ip_packet},
        tcp::{TCP_ACK, TCP_FIN, TCP_PSH, TcpFlags, build_tcp_segment},
        udp::build_udp_datagram,
    };

    fn tcp_packet(
        src: &str,
        dst: &str,
        seq: u32,
        flags: u8,
        options: &[u8],
        payload: &[u8],
        window: u16,
    ) -> Vec<u8> {
        let s: IpAddr = src.parse().unwrap();
        let d: IpAddr = dst.parse().unwrap();
        let segment = build_tcp_segment(
            s,
            d,
            1111,
            2222,
            seq,
            77,
            TcpFlags(flags),
            window,
            options,
            payload,
        )
        .unwrap();
        build_ip_packet(s, d, PROTO_TCP, &segment).unwrap()
    }

    fn udp_packet(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        let s: IpAddr = src.parse().unwrap();
        let d: IpAddr = dst.parse().unwrap();
        let segment = build_udp_datagram(s, d, 5555, 53, payload).unwrap();
        build_ip_packet(s, d, PROTO_UDP, &segment).unwrap()
    }

    fn verify_gso_split(packet: &TunPacket, expected_payloads: &[&[u8]]) {
        let header = packet.header.expect("coalesced GSO header");
        let segments = header.segment_payload(&packet.payload).unwrap();
        assert_eq!(segments.len(), expected_payloads.len());
        for (segment, expected) in segments.iter().zip(expected_payloads) {
            let ip = parse_ip_packet(segment).unwrap();
            assert!(ip.verify_transport());
            if ip.version == 4 {
                assert!(crate::ip::ipv4_header_checksum_valid(segment).unwrap());
            }
            let parsed = if ip.protocol == PROTO_TCP {
                crate::tcp::parse_tcp_segment(ip.payload).unwrap().payload
            } else {
                crate::udp::parse_udp_datagram(ip.payload).unwrap().payload
            };
            assert_eq!(parsed, *expected);
        }
    }

    #[test]
    fn coalesces_tcp_ipv4_and_roundtrips_through_gso_split() {
        let data: Vec<u8> = (0..300).map(|value| value as u8).collect();
        let packets = vec![
            tcp_packet(
                "10.0.0.1",
                "10.0.0.2",
                1000,
                TCP_ACK,
                &[],
                &data[..100],
                4096,
            ),
            tcp_packet(
                "10.0.0.1",
                "10.0.0.2",
                1100,
                TCP_ACK,
                &[],
                &data[100..200],
                4096,
            ),
            tcp_packet(
                "10.0.0.1",
                "10.0.0.2",
                1200,
                TCP_ACK | TCP_PSH,
                &[],
                &data[200..300],
                4096,
            ),
        ];
        let out = GroCoalescer::new().coalesce(packets);
        assert_eq!(out.len(), 1);
        let packet = &out[0];
        let header = packet.header.unwrap();
        assert_eq!(header.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(header.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(header.gso_size, 100);
        assert_eq!(header.hdr_len, 40);
        assert_eq!(header.csum_start, 20);
        assert_eq!(header.csum_offset, 16);
        assert_eq!(packet.payload.len(), 40 + 300);
        verify_gso_split(packet, &[&data[..100], &data[100..200], &data[200..300]]);
    }

    #[test]
    fn coalesces_tcp_ipv6_with_options_last_shorter_and_fin() {
        let data: Vec<u8> = (0..250u16).map(|i| (i % 251) as u8).collect();
        let options = [1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 1];
        let packets = vec![
            tcp_packet(
                "2001:db8::1",
                "2001:db8::2",
                500,
                TCP_ACK,
                &options,
                &data[..100],
                8192,
            ),
            tcp_packet(
                "2001:db8::1",
                "2001:db8::2",
                600,
                TCP_ACK | TCP_FIN,
                &options,
                &data[100..180],
                8192,
            ),
        ];
        let out = GroCoalescer::new().coalesce(packets);
        assert_eq!(out.len(), 1);
        let header = out[0].header.unwrap();
        assert_eq!(header.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(header.gso_size, 100);
        assert_eq!(header.hdr_len, 72);
        assert_eq!(header.csum_start, 40);
        let segments = header.segment_payload(&out[0].payload).unwrap();
        assert_eq!(segments.len(), 2);
        let ip = parse_ip_packet(&segments[1]).unwrap();
        let seg = crate::tcp::parse_tcp_segment(ip.payload).unwrap();
        assert!(seg.flags.contains(TcpFlags(TCP_FIN)));
        assert!(ip.verify_transport());
        assert_eq!(seg.payload, &data[100..180]);
    }

    #[test]
    fn does_not_coalesce_different_flows_acks_windows_options_or_gaps() {
        let data = [42u8; 60];
        let packets = vec![
            tcp_packet("10.0.0.1", "10.0.0.2", 10, TCP_ACK, &[], &data[..30], 100),
            // gap in sequence
            tcp_packet("10.0.0.1", "10.0.0.2", 41, TCP_ACK, &[], &data[..30], 100),
            // different window
            tcp_packet("10.0.0.1", "10.0.0.2", 40, TCP_ACK, &[], &data[..30], 200),
            // different options
            tcp_packet(
                "10.0.0.1",
                "10.0.0.2",
                70,
                TCP_ACK,
                &[1, 1, 1, 1],
                &data[..30],
                100,
            ),
            // different flow
            tcp_packet("10.0.0.3", "10.0.0.2", 10, TCP_ACK, &[], &data[..30], 100),
        ];
        let out = GroCoalescer::new().coalesce(packets);
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|packet| packet.header.is_none()));
    }

    #[test]
    fn coalesces_udp_l4_and_honours_features() {
        let payloads: Vec<Vec<u8>> = (0..3)
            .map(|i| (0..64u8).map(|b| b.wrapping_add(i * 7)).collect())
            .collect();
        let packets: Vec<Vec<u8>> = payloads
            .iter()
            .map(|payload| udp_packet("10.0.0.1", "10.0.0.2", payload))
            .collect();
        let out = GroCoalescer::new().coalesce(packets.clone());
        assert_eq!(out.len(), 1);
        let header = out[0].header.unwrap();
        assert_eq!(header.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
        assert_eq!(header.gso_size, 64);
        assert_eq!(header.hdr_len, 28);
        assert_eq!(header.csum_start, 20);
        assert_eq!(header.csum_offset, 6);
        verify_gso_split(
            &out[0],
            &[
                payloads[0].as_slice(),
                payloads[1].as_slice(),
                payloads[2].as_slice(),
            ],
        );
        // Without USO the packets pass through unchanged.
        let tcp_only = GroOptions::from_tun_features(crate::virtio::TCP_OFFLOAD_FEATURES);
        let out = GroCoalescer::new().coalesce_with_options(packets, tcp_only);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|packet| packet.header.is_none()));

        // IPv6 UDP with a shorter final datagram.
        let a = udp_packet("2001:db8::1", "2001:db8::2", &payloads[0]);
        let b = udp_packet("2001:db8::1", "2001:db8::2", &payloads[1][..20]);
        let out = GroCoalescer::new().coalesce(vec![a, b]);
        assert_eq!(out.len(), 1);
        let header = out[0].header.unwrap();
        assert_eq!(header.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
        assert_eq!(header.gso_size, 64);
        verify_gso_split(&out[0], &[&payloads[0], &payloads[1][..20]]);
    }

    #[test]
    fn ecn_tcp_sets_ecn_gso_type_and_requires_feature() {
        let mut packet1 = tcp_packet("10.0.0.1", "10.0.0.2", 1, TCP_ACK, &[], b"abcd", 1000);
        let mut packet2 = tcp_packet("10.0.0.1", "10.0.0.2", 5, TCP_ACK, &[], b"efgh", 1000);
        for packet in [&mut packet1, &mut packet2] {
            packet[1] |= 0x02; // ECT(0)
            packet[10] = 0;
            packet[11] = 0;
            let csum = crate::checksum::internet_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        let out = GroCoalescer::new().coalesce(vec![packet1.clone(), packet2.clone()]);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].header.unwrap().gso_type,
            VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN
        );
        let options = GroOptions {
            ecn: false,
            ..GroOptions::ALL
        };
        let out = GroCoalescer::new().coalesce_with_options(vec![packet1, packet2], options);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn invalid_packets_are_emitted_unchanged() {
        let mut bad = tcp_packet("10.0.0.1", "10.0.0.2", 1, TCP_ACK, &[], b"hello", 100);
        bad[13] ^= 0xff; // corrupt TCP checksum
        let good = tcp_packet("10.0.0.1", "10.0.0.2", 6, TCP_ACK, &[], b"world", 100);
        let truncated = vec![0u8; 12];
        let out = GroCoalescer::new().coalesce(vec![bad.clone(), good, truncated.clone()]);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|packet| packet.header.is_none()));
        assert_eq!(out[0].payload, bad);
        assert_eq!(out[2].payload, truncated);
    }

    #[test]
    fn random_inputs_never_panic() {
        let mut state = 0xdead_beef_cafe_babeu64;
        let mut packets = Vec::new();
        for _ in 0..300 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state as usize) % 128;
            let mut packet = vec![0u8; len];
            for byte in &mut packet {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *byte = (state >> 24) as u8;
            }
            packets.push(packet);
        }
        let out = GroCoalescer::new().coalesce(packets);
        for packet in out {
            if let Some(header) = packet.header {
                let _ = header.segment_payload(&packet.payload);
            }
        }
    }
}
