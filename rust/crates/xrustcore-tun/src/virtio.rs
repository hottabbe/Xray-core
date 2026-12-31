//! Linux TUN `virtio_net_hdr` framing, GSO/TSO segmentation and checksum
//! offload.
//!
//! The header layout matches `include/uapi/linux/virtio_net.h` and the Go
//! implementations (`golang.zx2c4.com/wireguard/tun` and Xray's `proxy/tun`):
//! 10-byte `virtio_net_hdr` or 12-byte `virtio_net_hdr_v1` with native-endian
//! 16-bit fields. Linux defaults to the host byte order (`TUNSETVNETBE` is not
//! detected by `tokio-tun`; a device configured for big-endian headers must be
//! decoded by its owner).
//!
//! GSO superpackets received from a TUN device are split into ordinary IPv4 /
//! IPv6 packets with complete transport checksums before entering the stack.
//! Non-GSO packets carrying `VIRTIO_NET_HDR_F_NEEDS_CSUM` get their partial
//! checksum completed. Malformed headers or packets are rejected with a
//! [`VirtioError`] and never panic.

use std::net::IpAddr;

use crate::{
    checksum::{
        checksum_from_sum, fold_sum, internet_checksum, pseudo_header_sum_v4, pseudo_header_sum_v6,
        sum, transport_checksum_v4, transport_checksum_v6,
    },
    ip::{IPV4_HEADER, IPV6_HEADER, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP},
    tcp::{TCP_FIN, TCP_PSH},
    udp::UDP_HEADER,
};

/// Size of the legacy 10-byte `virtio_net_hdr` used by Linux TUN by default.
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// Size of the 12-byte `virtio_net_hdr_v1` (adds `num_buffers`).
pub const VIRTIO_NET_HDR_V1_LEN: usize = 12;

/// The checksum in the packet is partial and must be completed.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 0x01;
/// The checksum in the packet has already been validated.
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 0x02;
/// Receive-side coalescing information is present (not supported here).
pub const VIRTIO_NET_HDR_F_RSC_INFO: u8 = 0x04;

/// No segmentation offload.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0x00;
/// TCP segmentation offload over IPv4.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 0x01;
/// Legacy UDP fragmentation offload (not supported).
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 0x03;
/// TCP segmentation offload over IPv6.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 0x04;
/// UDP segmentation offload (Linux `UDP_SEGMENT`, IPv4/IPv6).
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 0x05;
/// ECN bit OR-ed into `gso_type`.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// Linux `TUNSETOFFLOAD` checksum offload feature.
pub const TUN_F_CSUM: u32 = 0x01;
/// Linux `TUNSETOFFLOAD` IPv4 TCP segmentation offload feature.
pub const TUN_F_TSO4: u32 = 0x02;
/// Linux `TUNSETOFFLOAD` IPv6 TCP segmentation offload feature.
pub const TUN_F_TSO6: u32 = 0x04;
/// Linux `TUNSETOFFLOAD` ECN support for TSO.
pub const TUN_F_TSO_ECN: u32 = 0x08;
/// Linux `TUNSETOFFLOAD` legacy UDP fragmentation offload (deprecated).
pub const TUN_F_UFO: u32 = 0x10;
/// Linux `TUNSETOFFLOAD` IPv4 UDP segmentation offload feature.
pub const TUN_F_USO4: u32 = 0x20;
/// Linux `TUNSETOFFLOAD` IPv6 UDP segmentation offload feature.
pub const TUN_F_USO6: u32 = 0x40;

/// TCP-only offload features supported by Linux 2.6+ kernels.
pub const TCP_OFFLOAD_FEATURES: u32 = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
/// All offload features handled by this module (requires Linux 6.2+ for USO).
pub const DEFAULT_OFFLOAD_FEATURES: u32 = TCP_OFFLOAD_FEATURES | TUN_F_USO4 | TUN_F_USO6;

/// Maximum number of segments produced from one GSO superpacket. Bounds work
/// and allocations for malformed packets with a tiny `gso_size`.
pub const MAX_GSO_SEGMENTS: usize = 4096;

const KNOWN_FLAGS: u8 = VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID;

/// A malformed virtio-net header or GSO/checksum-offload packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VirtioError {
    #[error("virtio-net header is truncated")]
    Truncated,
    #[error("virtio-net header has trailing bytes")]
    TrailingBytes,
    #[error("invalid virtio-net header length")]
    InvalidHeaderLength,
    #[error("invalid virtio-net header flags {0:#04x}")]
    InvalidFlags(u8),
    #[error("unsupported virtio GSO type {0:#04x}")]
    UnsupportedGsoType(u8),
    #[error("invalid virtio GSO size")]
    InvalidGsoSize,
    #[error("invalid virtio header length field")]
    InvalidHdrLen,
    #[error("invalid virtio checksum offset")]
    InvalidChecksum,
    #[error("GSO type does not match the IP packet")]
    GsoMismatch,
    #[error("malformed GSO packet")]
    Malformed,
    #[error("too many GSO segments")]
    TooManySegments,
}

/// Parsed Linux `virtio_net_hdr` / `virtio_net_hdr_v1`.
///
/// `num_buffers` is only present in the 12-byte v1 header; it is zero when a
/// 10-byte header was decoded. All 16-bit fields are in host byte order,
/// matching Linux `TUNSETVNETHDRSZ`/`TUNSETVNETLE` defaults and the Go
/// reference implementations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    /// Length of the headers up to and including the transport header.
    pub hdr_len: u16,
    /// Payload size of each GSO segment.
    pub gso_size: u16,
    /// Offset from the start of the packet to the checksum start.
    pub csum_start: u16,
    /// Offset from `csum_start` to the checksum field.
    pub csum_offset: u16,
    /// `num_buffers` from `virtio_net_hdr_v1` (zero for the 10-byte header).
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    /// Parses a standalone header. Accepts exactly 10 or 12 bytes; shorter or
    /// longer buffers are rejected (the second tuple item is the header size).
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), VirtioError> {
        match bytes.len() {
            VIRTIO_NET_HDR_LEN | VIRTIO_NET_HDR_V1_LEN => {
                let header_len = bytes.len();
                let (header, rest) = Self::parse_prefix(bytes, header_len)?;
                debug_assert!(rest.is_empty());
                Ok((header, header_len))
            }
            len if len < VIRTIO_NET_HDR_LEN => Err(VirtioError::Truncated),
            _ => Err(VirtioError::TrailingBytes),
        }
    }

    /// Parses a header of `header_len` (10 or 12) bytes from the start of a
    /// packet and returns the header with the remaining payload.
    pub fn parse_prefix(frame: &[u8], header_len: usize) -> Result<(Self, &[u8]), VirtioError> {
        if !matches!(header_len, VIRTIO_NET_HDR_LEN | VIRTIO_NET_HDR_V1_LEN) {
            return Err(VirtioError::InvalidHeaderLength);
        }
        if frame.len() < header_len {
            return Err(VirtioError::Truncated);
        }
        let bytes = &frame[..header_len];
        let header = Self {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: u16::from_ne_bytes([bytes[2], bytes[3]]),
            gso_size: u16::from_ne_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_ne_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_ne_bytes([bytes[8], bytes[9]]),
            num_buffers: if header_len == VIRTIO_NET_HDR_V1_LEN {
                u16::from_ne_bytes([bytes[10], bytes[11]])
            } else {
                0
            },
        };
        Ok((header, &frame[header_len..]))
    }

    /// Serializes a header of `header_len` (10 or 12) bytes into `out` and
    /// returns the number of bytes written.
    pub fn encode(&self, out: &mut [u8], header_len: usize) -> Result<usize, VirtioError> {
        if !matches!(header_len, VIRTIO_NET_HDR_LEN | VIRTIO_NET_HDR_V1_LEN) {
            return Err(VirtioError::InvalidHeaderLength);
        }
        if out.len() < header_len {
            return Err(VirtioError::Truncated);
        }
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        if header_len == VIRTIO_NET_HDR_V1_LEN {
            out[10..12].copy_from_slice(&self.num_buffers.to_ne_bytes());
        }
        Ok(header_len)
    }

    /// Serializes the 10-byte header.
    pub fn to_bytes_10(&self) -> Result<[u8; VIRTIO_NET_HDR_LEN], VirtioError> {
        let mut out = [0u8; VIRTIO_NET_HDR_LEN];
        self.encode(&mut out, VIRTIO_NET_HDR_LEN)?;
        Ok(out)
    }

    /// Serializes the 12-byte v1 header.
    pub fn to_bytes_12(&self) -> Result<[u8; VIRTIO_NET_HDR_V1_LEN], VirtioError> {
        let mut out = [0u8; VIRTIO_NET_HDR_V1_LEN];
        self.encode(&mut out, VIRTIO_NET_HDR_V1_LEN)?;
        Ok(out)
    }

    /// Wraps a single raw IP packet with a zero/normal virtio header.
    pub fn segment_payload(&self, payload: &[u8]) -> Result<Vec<Vec<u8>>, VirtioError> {
        self.validate_flags()?;
        let (base, _ecn) = self.gso_base()?;
        if base == VIRTIO_NET_HDR_GSO_NONE {
            if self.gso_size != 0 {
                return Err(VirtioError::InvalidGsoSize);
            }
            return Ok(vec![self.complete_non_gso(payload)?]);
        }
        self.split_gso(payload, base)
    }

    fn validate_flags(&self) -> Result<(), VirtioError> {
        if self.flags & !KNOWN_FLAGS != 0 {
            return Err(VirtioError::InvalidFlags(self.flags));
        }
        if self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
            && self.flags & VIRTIO_NET_HDR_F_DATA_VALID != 0
        {
            return Err(VirtioError::InvalidFlags(self.flags));
        }
        Ok(())
    }

    /// Returns the GSO base type and whether the ECN bit is set.
    fn gso_base(&self) -> Result<(u8, bool), VirtioError> {
        let ecn = self.gso_type & VIRTIO_NET_HDR_GSO_ECN != 0;
        let base = self.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        if base == VIRTIO_NET_HDR_GSO_NONE {
            if ecn {
                return Err(VirtioError::UnsupportedGsoType(self.gso_type));
            }
            return Ok((base, false));
        }
        match base {
            VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => Ok((base, ecn)),
            VIRTIO_NET_HDR_GSO_UDP_L4 if !ecn => Ok((base, false)),
            _ => Err(VirtioError::UnsupportedGsoType(self.gso_type)),
        }
    }

    fn complete_non_gso(&self, payload: &[u8]) -> Result<Vec<u8>, VirtioError> {
        if self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
            return Ok(payload.to_vec());
        }
        let layout = IpLayout::parse(payload)?;
        let csum_start = usize::from(self.csum_start);
        let csum_offset = usize::from(self.csum_offset);
        if csum_start != layout.transport_offset {
            return Err(VirtioError::InvalidChecksum);
        }
        let expected = match layout.protocol {
            PROTO_TCP => 16,
            PROTO_UDP => 6,
            PROTO_ICMP | PROTO_ICMPV6 => 2,
            _ => return Err(VirtioError::GsoMismatch),
        };
        if csum_offset != expected {
            return Err(VirtioError::InvalidChecksum);
        }
        let csum_at = csum_start
            .checked_add(csum_offset)
            .ok_or(VirtioError::InvalidChecksum)?;
        if csum_at + 2 > layout.logical_len {
            return Err(VirtioError::InvalidChecksum);
        }
        let mut out = payload.to_vec();
        let initial = u16::from_be_bytes([out[csum_at], out[csum_at + 1]]);
        out[csum_at] = 0;
        out[csum_at + 1] = 0;
        let mut checksum = checksum_from_sum(sum(
            &out[csum_start..layout.logical_len],
            u64::from(initial),
        ));
        if layout.protocol == PROTO_UDP && checksum == 0 {
            checksum = 0xffff;
        }
        out[csum_at..csum_at + 2].copy_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    fn split_gso(&self, payload: &[u8], base: u8) -> Result<Vec<Vec<u8>>, VirtioError> {
        if self.gso_size == 0 {
            return Err(VirtioError::InvalidGsoSize);
        }
        let layout = IpLayout::parse(payload)?;
        match (base, layout.version) {
            (VIRTIO_NET_HDR_GSO_TCPV4, 4) | (VIRTIO_NET_HDR_GSO_TCPV6, 6) => {}
            (VIRTIO_NET_HDR_GSO_UDP_L4, 4 | 6) => {}
            _ => return Err(VirtioError::GsoMismatch),
        }
        let transport_offset = layout.transport_offset;
        if usize::from(self.csum_start) != transport_offset {
            return Err(VirtioError::InvalidChecksum);
        }
        let (transport_hlen, expected_csum_offset) = match base {
            VIRTIO_NET_HDR_GSO_UDP_L4 => {
                if layout.protocol != PROTO_UDP {
                    return Err(VirtioError::GsoMismatch);
                }
                if transport_offset + UDP_HEADER > layout.logical_len {
                    return Err(VirtioError::Malformed);
                }
                (UDP_HEADER, 6)
            }
            _ => {
                if layout.protocol != PROTO_TCP {
                    return Err(VirtioError::GsoMismatch);
                }
                if transport_offset + 20 > layout.logical_len {
                    return Err(VirtioError::Malformed);
                }
                let tcp_header_len = usize::from(payload[transport_offset + 12] >> 4) * 4;
                if !(20..=60).contains(&tcp_header_len)
                    || transport_offset + tcp_header_len > layout.logical_len
                {
                    return Err(VirtioError::Malformed);
                }
                (tcp_header_len, 16)
            }
        };
        if usize::from(self.csum_offset) != expected_csum_offset {
            return Err(VirtioError::InvalidChecksum);
        }
        let effective_hdr_len = transport_offset + transport_hlen;
        let declared_hdr_len = usize::from(self.hdr_len);
        // The kernel can report the whole first segment in hdr_len when
        // forwarding (wireguard-go ignores it too); never trust a value that
        // does not even cover the headers.
        if declared_hdr_len != 0 && declared_hdr_len < effective_hdr_len {
            return Err(VirtioError::InvalidHdrLen);
        }
        if effective_hdr_len >= layout.logical_len {
            return Err(VirtioError::InvalidGsoSize);
        }
        let data_total = layout.logical_len - effective_hdr_len;
        let gso_size = usize::from(self.gso_size);
        let segment_count = data_total.div_ceil(gso_size);
        if segment_count == 0 || segment_count > MAX_GSO_SEGMENTS {
            return Err(VirtioError::TooManySegments);
        }
        let max_segment_total = effective_hdr_len + gso_size.min(data_total);
        validate_ip_total_length(layout.version, max_segment_total)?;

        let first_seq = if layout.protocol == PROTO_TCP {
            u32::from_be_bytes([
                payload[transport_offset + 4],
                payload[transport_offset + 5],
                payload[transport_offset + 6],
                payload[transport_offset + 7],
            ])
        } else {
            0
        };
        let mut segments = Vec::with_capacity(segment_count);
        for index in 0..segment_count {
            let data_start = effective_hdr_len + index * gso_size;
            let data_end = (data_start + gso_size).min(layout.logical_len);
            let segment_data = &payload[data_start..data_end];
            let total_len = effective_hdr_len + segment_data.len();
            validate_ip_total_length(layout.version, total_len)?;
            let last = index + 1 == segment_count;
            let mut packet = vec![0u8; total_len];
            packet[..effective_hdr_len].copy_from_slice(&payload[..effective_hdr_len]);
            packet[effective_hdr_len..].copy_from_slice(segment_data);

            match layout.version {
                4 => {
                    let total = u16::try_from(total_len).map_err(|_| VirtioError::Malformed)?;
                    packet[2..4].copy_from_slice(&total.to_be_bytes());
                    let id = u16::from_be_bytes([packet[4], packet[5]]).wrapping_add(index as u16);
                    packet[4..6].copy_from_slice(&id.to_be_bytes());
                }
                6 => {
                    let payload_len = u16::try_from(total_len - IPV6_HEADER)
                        .map_err(|_| VirtioError::Malformed)?;
                    packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
                }
                _ => return Err(VirtioError::Malformed),
            }

            match base {
                VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => {
                    let seq = first_seq
                        .wrapping_add((index as u32).wrapping_mul(u32::from(self.gso_size)));
                    packet[transport_offset + 4..transport_offset + 8]
                        .copy_from_slice(&seq.to_be_bytes());
                    if !last {
                        packet[transport_offset + 13] &= !(TCP_FIN | TCP_PSH);
                    }
                    let csum_at = transport_offset + 16;
                    packet[csum_at] = 0;
                    packet[csum_at + 1] = 0;
                    let segment = &packet[transport_offset..];
                    let checksum = match (layout.source, layout.destination) {
                        (IpAddr::V4(src), IpAddr::V4(dst)) => {
                            transport_checksum_v4(src, dst, PROTO_TCP, segment)
                        }
                        (IpAddr::V6(src), IpAddr::V6(dst)) => {
                            transport_checksum_v6(src, dst, PROTO_TCP, segment)
                        }
                        _ => return Err(VirtioError::Malformed),
                    };
                    packet[csum_at..csum_at + 2].copy_from_slice(&checksum.to_be_bytes());
                }
                VIRTIO_NET_HDR_GSO_UDP_L4 => {
                    let udp_len = u16::try_from(UDP_HEADER + segment_data.len())
                        .map_err(|_| VirtioError::InvalidGsoSize)?;
                    packet[transport_offset + 4..transport_offset + 6]
                        .copy_from_slice(&udp_len.to_be_bytes());
                    let csum_at = transport_offset + 6;
                    packet[csum_at] = 0;
                    packet[csum_at + 1] = 0;
                    let segment = &packet[transport_offset..];
                    let mut checksum = match (layout.source, layout.destination) {
                        (IpAddr::V4(src), IpAddr::V4(dst)) => {
                            transport_checksum_v4(src, dst, PROTO_UDP, segment)
                        }
                        (IpAddr::V6(src), IpAddr::V6(dst)) => {
                            transport_checksum_v6(src, dst, PROTO_UDP, segment)
                        }
                        _ => return Err(VirtioError::Malformed),
                    };
                    if checksum == 0 {
                        checksum = 0xffff;
                    }
                    packet[csum_at..csum_at + 2].copy_from_slice(&checksum.to_be_bytes());
                }
                _ => return Err(VirtioError::UnsupportedGsoType(self.gso_type)),
            }

            if layout.version == 4 {
                let header_len = layout.transport_offset;
                packet[10] = 0;
                packet[11] = 0;
                let checksum = internet_checksum(&packet[..header_len]);
                packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            segments.push(packet);
        }
        Ok(segments)
    }
}

fn validate_ip_total_length(version: u8, total_len: usize) -> Result<(), VirtioError> {
    let limit = match version {
        4 => usize::from(u16::MAX),
        6 => IPV6_HEADER + usize::from(u16::MAX),
        _ => return Err(VirtioError::Malformed),
    };
    if total_len == 0 || total_len > limit {
        return Err(VirtioError::InvalidGsoSize);
    }
    Ok(())
}

struct IpLayout {
    version: u8,
    transport_offset: usize,
    protocol: u8,
    logical_len: usize,
    source: IpAddr,
    destination: IpAddr,
}

impl IpLayout {
    fn parse(payload: &[u8]) -> Result<Self, VirtioError> {
        let Some(&first) = payload.first() else {
            return Err(VirtioError::Malformed);
        };
        match first >> 4 {
            4 => Self::parse_v4(payload),
            6 => Self::parse_v6(payload),
            _ => Err(VirtioError::Malformed),
        }
    }

    fn parse_v4(payload: &[u8]) -> Result<Self, VirtioError> {
        if payload.len() < IPV4_HEADER {
            return Err(VirtioError::Malformed);
        }
        let header_len = usize::from(payload[0] & 0x0f) * 4;
        if header_len < IPV4_HEADER || header_len > payload.len() {
            return Err(VirtioError::Malformed);
        }
        let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
        if total_len < header_len || total_len > payload.len() {
            return Err(VirtioError::Malformed);
        }
        let flags_fragment = u16::from_be_bytes([payload[6], payload[7]]);
        // GSO and checksum offload never apply to non-initial fragments.
        if flags_fragment & 0x3fff != 0 {
            return Err(VirtioError::Malformed);
        }
        Ok(Self {
            version: 4,
            transport_offset: header_len,
            protocol: payload[9],
            logical_len: total_len,
            source: IpAddr::from([payload[12], payload[13], payload[14], payload[15]]),
            destination: IpAddr::from([payload[16], payload[17], payload[18], payload[19]]),
        })
    }

    fn parse_v6(payload: &[u8]) -> Result<Self, VirtioError> {
        if payload.len() < IPV6_HEADER {
            return Err(VirtioError::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
        let total_len = IPV6_HEADER + payload_len;
        if total_len > payload.len() {
            return Err(VirtioError::Malformed);
        }
        let mut protocol = payload[6];
        let mut offset = IPV6_HEADER;
        let mut extensions = 0usize;
        while matches!(protocol, 0 | 43 | 60) {
            extensions += 1;
            if extensions > 16 || offset + 2 > total_len {
                return Err(VirtioError::Malformed);
            }
            let size = (usize::from(payload[offset + 1]) + 1) * 8;
            if offset + size > total_len {
                return Err(VirtioError::Malformed);
            }
            protocol = payload[offset];
            offset += size;
        }
        if protocol == 44 {
            return Err(VirtioError::Malformed);
        }
        let mut source = [0u8; 16];
        let mut destination = [0u8; 16];
        source.copy_from_slice(&payload[8..24]);
        destination.copy_from_slice(&payload[24..40]);
        Ok(Self {
            version: 6,
            transport_offset: offset,
            protocol,
            logical_len: total_len,
            source: IpAddr::from(source),
            destination: IpAddr::from(destination),
        })
    }
}

/// Computes the folded (un-inverted) pseudo-header sum used as the partial
/// checksum value in virtio-net `NEEDS_CSUM` packets.
pub fn folded_pseudo_header_checksum(
    version: u8,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    length: usize,
) -> Result<u16, VirtioError> {
    match (version, source, destination) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
            Ok(fold_sum(pseudo_header_sum_v4(src, dst, protocol, length)))
        }
        (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
            Ok(fold_sum(pseudo_header_sum_v6(src, dst, protocol, length)))
        }
        _ => Err(VirtioError::Malformed),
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

    fn tcp_super(
        src: &str,
        dst: &str,
        payload: &[u8],
        seq: u32,
        flags: u8,
        options: &[u8],
    ) -> Vec<u8> {
        let s: IpAddr = src.parse().unwrap();
        let d: IpAddr = dst.parse().unwrap();
        let segment = build_tcp_segment(
            s,
            d,
            1234,
            80,
            seq,
            7,
            TcpFlags(flags),
            4096,
            options,
            payload,
        )
        .unwrap();
        build_ip_packet(s, d, PROTO_TCP, &segment).unwrap()
    }

    fn udp_super(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        let s: IpAddr = src.parse().unwrap();
        let d: IpAddr = dst.parse().unwrap();
        let segment = build_udp_datagram(s, d, 1234, 53, payload).unwrap();
        build_ip_packet(s, d, PROTO_UDP, &segment).unwrap()
    }

    #[test]
    fn parse_encode_roundtrip_10_and_12() {
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1448,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 0,
        };
        let bytes10 = header.to_bytes_10().unwrap();
        assert_eq!(bytes10.len(), VIRTIO_NET_HDR_LEN);
        // Native-endian 16-bit fields.
        assert_eq!(u16::from_ne_bytes([bytes10[2], bytes10[3]]), 54);
        let (parsed10, size10) = VirtioNetHdr::parse(&bytes10).unwrap();
        assert_eq!(size10, VIRTIO_NET_HDR_LEN);
        assert_eq!(parsed10, header);

        let mut header12 = header;
        header12.num_buffers = 0x1234;
        let bytes12 = header12.to_bytes_12().unwrap();
        assert_eq!(bytes12.len(), VIRTIO_NET_HDR_V1_LEN);
        let (parsed12, size12) = VirtioNetHdr::parse(&bytes12).unwrap();
        assert_eq!(size12, VIRTIO_NET_HDR_V1_LEN);
        assert_eq!(parsed12, header12);

        let mut frame = bytes12.to_vec();
        frame.extend_from_slice(&[0xaa, 0xbb]);
        let (parsed, payload) = VirtioNetHdr::parse_prefix(&frame, 12).unwrap();
        assert_eq!(parsed, header12);
        assert_eq!(payload, &[0xaa, 0xbb]);
    }

    #[test]
    fn parse_rejects_malformed_sizes() {
        assert_eq!(VirtioNetHdr::parse(&[0u8; 9]), Err(VirtioError::Truncated));
        assert_eq!(
            VirtioNetHdr::parse(&[0u8; 13]),
            Err(VirtioError::TrailingBytes)
        );
        assert_eq!(
            VirtioNetHdr::parse_prefix(&[0u8; 16], 11),
            Err(VirtioError::InvalidHeaderLength)
        );
        assert_eq!(
            VirtioNetHdr::parse_prefix(&[0u8; 5], 10),
            Err(VirtioError::Truncated)
        );
        let mut small = [0u8; 8];
        assert_eq!(
            VirtioNetHdr::default().encode(&mut small, 10),
            Err(VirtioError::Truncated)
        );
        let mut out = [0u8; 10];
        assert_eq!(
            VirtioNetHdr::default().encode(&mut out, 9),
            Err(VirtioError::InvalidHeaderLength)
        );
    }

    #[test]
    fn flags_and_gso_validation() {
        let payload = tcp_super("10.0.0.1", "10.0.0.2", &[0u8; 200], 1, TCP_ACK, &[]);
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
            num_buffers: 0,
        };
        assert_eq!(header.segment_payload(&payload).unwrap().len(), 2);

        // NEEDS_CSUM and DATA_VALID are mutually exclusive; RSC_INFO and
        // unknown bits are unsupported.
        for flags in [
            VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
            VIRTIO_NET_HDR_F_RSC_INFO,
            0x80,
        ] {
            let bad = VirtioNetHdr { flags, ..header };
            assert_eq!(
                bad.segment_payload(&payload),
                Err(VirtioError::InvalidFlags(flags))
            );
        }
        for gso_type in [
            2u8,
            VIRTIO_NET_HDR_GSO_UDP,
            0x06,
            VIRTIO_NET_HDR_GSO_ECN,
            VIRTIO_NET_HDR_GSO_UDP_L4 | VIRTIO_NET_HDR_GSO_ECN,
        ] {
            let bad = VirtioNetHdr { gso_type, ..header };
            assert!(matches!(
                bad.segment_payload(&payload),
                Err(VirtioError::UnsupportedGsoType(_))
            ));
        }
        let bad = VirtioNetHdr {
            gso_size: 0,
            ..header
        };
        assert_eq!(
            bad.segment_payload(&payload),
            Err(VirtioError::InvalidGsoSize)
        );
        let bad = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            gso_size: 100,
            ..header
        };
        assert_eq!(
            bad.segment_payload(&payload),
            Err(VirtioError::InvalidGsoSize)
        );
        // Header length smaller than the real headers is malformed.
        let bad = VirtioNetHdr {
            hdr_len: 30,
            ..header
        };
        assert_eq!(
            bad.segment_payload(&payload),
            Err(VirtioError::InvalidHdrLen)
        );
        // csum_start/csum_offset must address the TCP checksum field.
        let bad = VirtioNetHdr {
            csum_start: 21,
            ..header
        };
        assert_eq!(
            bad.segment_payload(&payload),
            Err(VirtioError::InvalidChecksum)
        );
        let bad = VirtioNetHdr {
            csum_offset: 15,
            ..header
        };
        assert_eq!(
            bad.segment_payload(&payload),
            Err(VirtioError::InvalidChecksum)
        );
        let bad = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            ..header
        };
        assert_eq!(bad.segment_payload(&payload), Err(VirtioError::GsoMismatch));
        let bad = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            csum_offset: 6,
            hdr_len: 28,
            ..header
        };
        assert_eq!(bad.segment_payload(&payload), Err(VirtioError::GsoMismatch));
    }

    #[test]
    fn segments_ipv4_tcp_with_flags_seq_options_and_checksums() {
        let payload: Vec<u8> = (0..250u16).map(|i| (i % 251) as u8).collect();
        let options = [1, 1, 8, 10, 0, 0, 0, 5, 0, 0, 0, 1];
        let superpacket = tcp_super(
            "10.0.0.1",
            "10.0.0.2",
            &payload,
            1000,
            TCP_ACK | TCP_PSH | TCP_FIN,
            &options,
        );
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 52,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
            num_buffers: 0,
        };
        let segments = header.segment_payload(&superpacket).unwrap();
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].len(), 20 + 32 + 100);
        assert_eq!(segments[1].len(), 20 + 32 + 100);
        assert_eq!(segments[2].len(), 20 + 32 + 50);
        for (index, segment) in segments.iter().enumerate() {
            let ip = parse_ip_packet(segment).unwrap();
            assert_eq!(ip.version, 4);
            assert_eq!(ip.protocol, PROTO_TCP);
            assert_eq!(ip.source, "10.0.0.1".parse::<IpAddr>().unwrap());
            assert_eq!(ip.destination, "10.0.0.2".parse::<IpAddr>().unwrap());
            assert!(crate::ip::ipv4_header_checksum_valid(segment).unwrap());
            assert!(ip.verify_transport(), "segment {index} checksum");
            let seg = crate::tcp::parse_tcp_segment(ip.payload).unwrap();
            assert_eq!(seg.seq, 1000 + (index as u32) * 100);
            assert_eq!(seg.ack, 7);
            assert_eq!(seg.window, 4096);
            assert_eq!(seg.options_raw, options);
            let last = index == 2;
            assert_eq!(seg.flags.bits() & TCP_PSH != 0, last);
            assert_eq!(seg.flags.bits() & TCP_FIN != 0, last);
            assert_eq!(seg.payload.len(), [100, 100, 50][index]);
            let id = u16::from_be_bytes([segment[4], segment[5]]);
            assert_eq!(
                id,
                u16::from_be_bytes([superpacket[4], superpacket[5]]) + index as u16
            );
            assert_eq!(
                seg.payload,
                &payload[index * 100..index * 100 + seg.payload.len()]
            );
        }
    }

    #[test]
    fn segments_ipv6_tcp_with_timestamps() {
        let payload: Vec<u8> = (0..300u16).map(|i| (i % 239) as u8).collect();
        let options = [1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 3];
        let superpacket = tcp_super(
            "2001:db8::1",
            "2001:db8::2",
            &payload,
            0xffff_fff0,
            TCP_ACK | TCP_PSH,
            &options,
        );
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6 | VIRTIO_NET_HDR_GSO_ECN,
            hdr_len: 72,
            gso_size: 120,
            csum_start: 40,
            csum_offset: 16,
            num_buffers: 0,
        };
        let segments = header.segment_payload(&superpacket).unwrap();
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].len(), 40 + 32 + 120);
        assert_eq!(segments[2].len(), 40 + 32 + 60);
        for (index, segment) in segments.iter().enumerate() {
            let ip = parse_ip_packet(segment).unwrap();
            assert_eq!(ip.version, 6);
            assert_eq!(ip.payload.len(), 32 + [120, 120, 60][index]);
            assert!(ip.verify_transport());
            let seg = crate::tcp::parse_tcp_segment(ip.payload).unwrap();
            assert_eq!(seg.seq, 0xffff_fff0u32.wrapping_add((index as u32) * 120));
            assert_eq!(seg.options_raw, options);
            assert_eq!(seg.payload.len(), [120, 120, 60][index]);
            assert_eq!(
                seg.payload,
                &payload[index * 120..index * 120 + seg.payload.len()]
            );
        }
    }

    #[test]
    fn segments_udp_l4_ipv4_and_ipv6() {
        for (src, dst, gso_type) in [
            ("10.0.0.1", "10.0.0.2", VIRTIO_NET_HDR_GSO_UDP_L4),
            ("2001:db8::1", "2001:db8::2", VIRTIO_NET_HDR_GSO_UDP_L4),
        ] {
            let payload: Vec<u8> = (0..150u16).map(|i| (i % 251) as u8).collect();
            let superpacket = udp_super(src, dst, &payload);
            let is_v6 = src.contains(':');
            let ip_header = if is_v6 { 40 } else { 20 };
            let header = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type,
                hdr_len: (ip_header + 8) as u16,
                gso_size: 64,
                csum_start: ip_header as u16,
                csum_offset: 6,
                num_buffers: 0,
            };
            let segments = header.segment_payload(&superpacket).unwrap();
            assert_eq!(segments.len(), 3);
            for (index, segment) in segments.iter().enumerate() {
                let ip = parse_ip_packet(segment).unwrap();
                let datagram = crate::udp::parse_udp_datagram(ip.payload).unwrap();
                assert_eq!(datagram.source_port, 1234);
                assert_eq!(datagram.destination_port, 53);
                let expected_len = [64, 64, 22][index];
                assert_eq!(datagram.payload.len(), expected_len);
                assert_eq!(datagram.length as usize, 8 + expected_len);
                assert_eq!(segment.len(), ip_header + 8 + expected_len);
                assert!(ip.verify_transport());
                assert_eq!(
                    datagram.payload,
                    &payload[index * 64..index * 64 + expected_len]
                );
            }
        }
    }

    #[test]
    fn ipv4_options_and_ipv6_extension_headers_are_preserved() {
        // IPv4 packet with four bytes of NOP options (IHL = 24).
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let payload: Vec<u8> = (0..130u8).collect();
        let tcp = build_tcp_segment(
            src,
            dst,
            1,
            2,
            10,
            0,
            TcpFlags(TCP_ACK | TCP_PSH),
            1000,
            &[],
            &payload,
        )
        .unwrap();
        let mut superpacket = vec![0u8; 24 + tcp.len()];
        superpacket[0] = 0x46; // version 4, IHL 6 (24 bytes)
        let super_len = superpacket.len() as u16;
        superpacket[2..4].copy_from_slice(&super_len.to_be_bytes());
        superpacket[8] = 64;
        superpacket[9] = PROTO_TCP;
        superpacket[12..16].copy_from_slice(&[10, 0, 0, 1]);
        superpacket[16..20].copy_from_slice(&[10, 0, 0, 2]);
        superpacket[20..24].copy_from_slice(&[1, 1, 1, 1]);
        superpacket[24..].copy_from_slice(&tcp);
        let csum = internet_checksum(&superpacket[..24]);
        superpacket[10..12].copy_from_slice(&csum.to_be_bytes());
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 44,
            gso_size: 70,
            csum_start: 24,
            csum_offset: 16,
            num_buffers: 0,
        };
        let segments = header.segment_payload(&superpacket).unwrap();
        assert_eq!(segments.len(), 2);
        for segment in &segments {
            assert_eq!(segment[0], 0x46);
            assert_eq!(&segment[20..24], &[1, 1, 1, 1]);
            assert!(crate::ip::ipv4_header_checksum_valid(segment).unwrap());
            let ip = parse_ip_packet(segment).unwrap();
            assert!(ip.verify_transport());
        }
        assert_eq!(segments[0][24 + 20..].len(), 70);
        assert_eq!(segments[1][24 + 20..].len(), 60);

        // IPv6 packet with an 8-byte hop-by-hop extension header before TCP.
        let src6: IpAddr = "2001:db8::1".parse().unwrap();
        let dst6: IpAddr = "2001:db8::2".parse().unwrap();
        let tcp6 = build_tcp_segment(
            src6,
            dst6,
            1,
            2,
            20,
            0,
            TcpFlags(TCP_ACK),
            1000,
            &[],
            &payload,
        )
        .unwrap();
        let mut super6 = vec![0u8; 48 + tcp6.len()];
        super6[0] = 0x60;
        let payload_len = u16::try_from(super6.len() - 40).unwrap();
        super6[4..6].copy_from_slice(&payload_len.to_be_bytes());
        super6[6] = 0; // hop-by-hop
        super6[7] = 64;
        super6[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        super6[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        super6[40] = PROTO_TCP; // next header
        super6[41] = 0; // 8-byte extension
        super6[48..].copy_from_slice(&tcp6);
        let header = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 68,
            gso_size: 70,
            csum_start: 48,
            csum_offset: 16,
            num_buffers: 0,
        };
        let segments = header.segment_payload(&super6).unwrap();
        assert_eq!(segments.len(), 2);
        for segment in &segments {
            assert_eq!(&segment[40..48], &super6[40..48]);
            let ip = parse_ip_packet(segment).unwrap();
            assert_eq!(ip.protocol, PROTO_TCP);
            assert!(ip.verify_transport());
        }
    }

    #[test]
    fn completes_partial_checksum_for_non_gso() {
        for (src, dst, offset) in [
            ("10.0.0.1", "10.0.0.2", 20usize),
            ("2001:db8::1", "2001:db8::2", 40usize),
        ] {
            let s: IpAddr = src.parse().unwrap();
            let d: IpAddr = dst.parse().unwrap();
            let payload = b"hello checksum offload";
            let mut segment = build_tcp_segment(
                s,
                d,
                111,
                222,
                5,
                0,
                TcpFlags(TCP_ACK | TCP_PSH),
                2048,
                &[],
                payload,
            )
            .unwrap();
            let folded = folded_pseudo_header_checksum(
                if offset == 20 { 4 } else { 6 },
                s,
                d,
                PROTO_TCP,
                segment.len(),
            )
            .unwrap();
            segment[16..18].copy_from_slice(&folded.to_be_bytes());
            let packet = build_ip_packet(s, d, PROTO_TCP, &segment).unwrap();
            assert!(!parse_ip_packet(&packet).unwrap().verify_transport());
            let header = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start: offset as u16,
                csum_offset: 16,
                num_buffers: 0,
            };
            let fixed = header.segment_payload(&packet).unwrap();
            assert_eq!(fixed.len(), 1);
            assert_eq!(fixed[0].len(), packet.len());
            assert!(parse_ip_packet(&fixed[0]).unwrap().verify_transport());

            let valid = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_DATA_VALID,
                ..header
            };
            let unchanged = valid.segment_payload(&fixed[0]).unwrap();
            assert_eq!(unchanged, vec![fixed[0].clone()]);
        }
    }

    #[test]
    fn non_gso_malformed_offsets() {
        let packet = tcp_super("10.0.0.1", "10.0.0.2", b"abcd", 1, TCP_ACK, &[]);
        for header in [
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 19,
                csum_offset: 16,
                ..Default::default()
            },
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 20,
                csum_offset: 15,
                ..Default::default()
            },
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 65000,
                csum_offset: 16,
                ..Default::default()
            },
        ] {
            assert!(header.segment_payload(&packet).is_err());
        }
        assert_eq!(
            VirtioNetHdr::default().segment_payload(&[]),
            Ok(vec![Vec::new()])
        );
    }

    #[test]
    fn malformed_and_random_inputs_never_panic() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for iteration in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state as usize) % 96;
            let mut bytes = vec![0u8; len];
            for (i, b) in bytes.iter_mut().enumerate() {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (state >> (i % 8 * 8)) as u8;
            }
            let header = VirtioNetHdr {
                flags: (state & 0xff) as u8,
                gso_type: ((state >> 8) & 0xff) as u8,
                hdr_len: (state >> 16) as u16,
                gso_size: (state >> 32) as u16,
                csum_start: (state >> 40) as u16,
                csum_offset: (state >> 48) as u16,
                num_buffers: (state >> 56) as u16,
            };
            let _ = header.segment_payload(&bytes);
            let _ = VirtioNetHdr::parse(&bytes);
            if iteration & 1 == 0 {
                let _ = VirtioNetHdr::parse_prefix(&bytes, VIRTIO_NET_HDR_LEN);
            }
        }
    }
}
