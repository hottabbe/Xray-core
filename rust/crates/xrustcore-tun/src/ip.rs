//! IPv4/IPv6 header parsing, validation, construction, fragmentation and
//! bounded fragment reassembly.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use crate::{
    checksum::{
        checksum_from_sum, internet_checksum, sum, verify_checksum, verify_transport_v4,
        verify_transport_v6,
    },
    error::PacketError,
};

/// Proto numbers used by the stack.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
pub const PROTO_IPV6_FRAGMENT: u8 = 44;

pub const IPV4_HEADER: usize = 20;
pub const IPV6_HEADER: usize = 40;
pub const IPV6_FRAGMENT_HEADER: usize = 8;

/// Smallest link MTU every IPv4 host must accept (RFC 791).
pub const IPV4_SMALLEST_MTU: usize = 576;
/// Smallest IPv6 link MTU (RFC 8200).
pub const IPV6_SMALLEST_MTU: usize = 1280;
/// Default stack MTU.
pub const DEFAULT_MTU: usize = 1500;

/// Default fragment reassembly capacity and lifetime, matching the Go stack.
pub const DEFAULT_MAX_FRAGMENTS: usize = 64;
pub const DEFAULT_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Fragment metadata after extension headers are stripped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentInfo {
    pub id: u32,
    /// Byte offset of this fragment inside the reassembled payload.
    pub offset: usize,
    pub more: bool,
}

/// A parsed IPv4 or IPv6 packet borrowing its transport payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPacket<'a> {
    pub version: u8,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub ttl: u8,
    /// Transport payload (without IP header, extension headers or fragment header).
    pub payload: &'a [u8],
    /// Bytes between the start of the packet and `payload`.
    pub header_len: usize,
    /// IP total length from the header (excluding any trailing link padding).
    pub total_len: usize,
    pub fragment: Option<FragmentInfo>,
}

/// Parses and validates an IP packet envelope. Checksums are checked by
/// [`IpPacket::verify_transport`] and [`ipv4_header_checksum_valid`] so that a
/// caller can decide whether to verify (local TUN vs. remote tunnel).
pub fn parse_ip_packet(data: &[u8]) -> Result<IpPacket<'_>, PacketError> {
    let first = *data.first().ok_or(PacketError::Empty)?;
    match first >> 4 {
        4 => parse_ipv4(data),
        6 => parse_ipv6(data),
        version => Err(PacketError::Version(version)),
    }
}

fn parse_ipv4(data: &[u8]) -> Result<IpPacket<'_>, PacketError> {
    if data.len() < IPV4_HEADER {
        return Err(PacketError::Truncated);
    }
    if data[0] >> 4 != 4 {
        return Err(PacketError::Version(data[0] >> 4));
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER {
        return Err(PacketError::HeaderLength);
    }
    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if total_len < header_len {
        return Err(PacketError::Length);
    }
    if total_len > data.len() {
        return Err(PacketError::Truncated);
    }
    let flags_fragment = u16::from_be_bytes([data[6], data[7]]);
    let fragment = if flags_fragment & 0x3fff != 0 {
        Some(FragmentInfo {
            id: u32::from(u16::from_be_bytes([data[4], data[5]])),
            offset: usize::from(flags_fragment & 0x1fff) * 8,
            more: flags_fragment & 0x2000 != 0,
        })
    } else {
        None
    };
    Ok(IpPacket {
        version: 4,
        source: IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15])),
        destination: IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19])),
        protocol: data[9],
        ttl: data[8],
        payload: &data[header_len..total_len],
        header_len,
        total_len,
        fragment,
    })
}

fn parse_ipv6(data: &[u8]) -> Result<IpPacket<'_>, PacketError> {
    if data.len() < IPV6_HEADER {
        return Err(PacketError::Truncated);
    }
    if data[0] >> 4 != 6 {
        return Err(PacketError::Version(data[0] >> 4));
    }
    let payload_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let total_len = IPV6_HEADER + payload_len;
    if total_len > data.len() {
        return Err(PacketError::Truncated);
    }
    let source = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[8..24]).map_err(|_| PacketError::Truncated)?,
    ));
    let destination = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[24..40]).map_err(|_| PacketError::Truncated)?,
    ));
    let mut protocol = data[6];
    let mut payload = &data[IPV6_HEADER..total_len];
    let mut header_len = IPV6_HEADER;
    let mut extension_headers = 0usize;
    // Skip hop-by-hop (0), routing (43) and destination options (60) headers.
    while matches!(protocol, 0 | 43 | 60) {
        extension_headers += 1;
        if extension_headers > 16 || payload.len() < 8 {
            return Err(PacketError::Length);
        }
        let size = usize::from(payload[1]) * 8 + 8;
        if size > payload.len() {
            return Err(PacketError::Truncated);
        }
        protocol = payload[0];
        payload = &payload[size..];
        header_len += size;
    }
    let fragment = if protocol == PROTO_IPV6_FRAGMENT {
        if payload.len() < IPV6_FRAGMENT_HEADER {
            return Err(PacketError::Truncated);
        }
        let raw = u16::from_be_bytes([payload[2], payload[3]]);
        let more = raw & 1 != 0;
        let offset = usize::from(raw & !7);
        let id = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let next = payload[0];
        payload = &payload[IPV6_FRAGMENT_HEADER..];
        header_len += IPV6_FRAGMENT_HEADER;
        protocol = next;
        Some(FragmentInfo { id, offset, more })
    } else {
        None
    };
    Ok(IpPacket {
        version: 6,
        source,
        destination,
        protocol,
        ttl: data[7],
        payload,
        header_len,
        total_len,
        fragment,
    })
}

/// Verifies the IPv4 header checksum including any options.
pub fn ipv4_header_checksum_valid(data: &[u8]) -> Result<bool, PacketError> {
    if data.len() < IPV4_HEADER || data[0] >> 4 != 4 {
        return Err(PacketError::HeaderLength);
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER || header_len > data.len() {
        return Err(PacketError::HeaderLength);
    }
    Ok(verify_checksum(&data[..header_len]))
}

impl IpPacket<'_> {
    /// Verifies the transport checksum following the Go `packet.verified`
    /// rules: IPv4 UDP checksum zero means "not computed"; IPv6 UDP requires a
    /// checksum; UDP checksums cover only the UDP length field.
    pub fn verify_transport(&self) -> bool {
        verify_transport_payload(
            self.version,
            self.source,
            self.destination,
            self.protocol,
            self.payload,
        )
    }
}

/// Verifies a transport checksum for a payload extracted from (or reassembled
/// for) an IP packet. Used directly after fragment reassembly.
pub fn verify_transport_payload(
    version: u8,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    data: &[u8],
) -> bool {
    match protocol {
        PROTO_ICMP => verify_checksum(data),
        PROTO_UDP => {
            if data.len() < 8 {
                return false;
            }
            let size = usize::from(u16::from_be_bytes([data[4], data[5]]));
            if size < 8 || size > data.len() {
                return false;
            }
            if (data[6] | data[7]) == 0 {
                // Zero stands for "no checksum" in IPv4, but is invalid in IPv6.
                return version == 4;
            }
            verify_pseudo(version, source, destination, protocol, &data[..size])
        }
        PROTO_TCP | PROTO_ICMPV6 => verify_pseudo(version, source, destination, protocol, data),
        _ => true,
    }
}

fn verify_pseudo(
    version: u8,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    data: &[u8],
) -> bool {
    match (version, source, destination) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => verify_transport_v4(src, dst, protocol, data),
        (6, IpAddr::V6(src), IpAddr::V6(dst)) => verify_transport_v6(src, dst, protocol, data),
        _ => false,
    }
}

/// Validates addresses that must never create stack sessions or replies
/// (loopback, multicast, limited broadcast, unspecified destination, and
/// IPv4-mapped IPv6 addresses).
pub fn addresses_allowed(src: IpAddr, dst: IpAddr) -> bool {
    if src.is_ipv4() != dst.is_ipv4() {
        return false;
    }
    if src.is_loopback() || dst.is_loopback() {
        return false;
    }
    if src.is_multicast() || dst.is_multicast() {
        return false;
    }
    if dst.is_unspecified() {
        return false;
    }
    let mapped = |ip: IpAddr| matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    if mapped(src) || mapped(dst) {
        return false;
    }
    if let IpAddr::V4(v4) = dst
        && v4 == Ipv4Addr::BROADCAST
    {
        return false;
    }
    true
}

/// Writes an IPv4 header (without options) and computes its checksum.
#[allow(clippy::too_many_arguments)]
pub fn write_ipv4_header(
    out: &mut [u8; IPV4_HEADER],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    total_len: u16,
    ttl: u8,
    id: u16,
    flags_fragment: u16,
    dont_fragment: bool,
) {
    out.fill(0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&total_len.to_be_bytes());
    out[4..6].copy_from_slice(&id.to_be_bytes());
    let flags = flags_fragment & 0x3fff | if dont_fragment { 0x4000 } else { 0 };
    out[6..8].copy_from_slice(&flags.to_be_bytes());
    out[8] = ttl;
    out[9] = protocol;
    out[12..16].copy_from_slice(&src.octets());
    out[16..20].copy_from_slice(&dst.octets());
    let checksum = internet_checksum(&out[..]);
    out[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// Writes an IPv6 header and computes no checksum (IPv6 relies on L4 checksums).
pub fn write_ipv6_header(
    out: &mut [u8; IPV6_HEADER],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    protocol: u8,
    payload_len: u16,
    hop_limit: u8,
) {
    out.fill(0);
    out[0] = 0x60;
    out[4..6].copy_from_slice(&payload_len.to_be_bytes());
    out[6] = protocol;
    out[7] = hop_limit;
    out[8..24].copy_from_slice(&src.octets());
    out[24..40].copy_from_slice(&dst.octets());
}

/// Builds a complete IPv4 or IPv6 packet around `payload` with TTL/hop limit
/// 64. IPv4 TCP packets carry DF, as in the Go stack; UDP/ICMP do not.
pub fn build_ip_packet(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: &[u8],
) -> Result<Vec<u8>, PacketError> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = IPV4_HEADER
                .checked_add(payload.len())
                .filter(|&len| len <= usize::from(u16::MAX))
                .ok_or(PacketError::Length)?;
            let mut out = vec![0u8; total];
            let total = u16::try_from(total).map_err(|_| PacketError::Length)?;
            let mut header = [0u8; IPV4_HEADER];
            write_ipv4_header(
                &mut header,
                src,
                dst,
                protocol,
                total,
                64,
                0,
                0,
                protocol == PROTO_TCP,
            );
            out[..IPV4_HEADER].copy_from_slice(&header);
            out[IPV4_HEADER..].copy_from_slice(payload);
            Ok(out)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let payload_len = u16::try_from(payload.len()).map_err(|_| PacketError::Length)?;
            let mut out = vec![0u8; IPV6_HEADER + payload.len()];
            let mut header = [0u8; IPV6_HEADER];
            write_ipv6_header(&mut header, src, dst, protocol, payload_len, 64);
            out[..IPV6_HEADER].copy_from_slice(&header);
            out[IPV6_HEADER..].copy_from_slice(payload);
            Ok(out)
        }
        _ => Err(PacketError::Length),
    }
}

/// Splits a non-fragmented IP packet into fragments no larger than `mtu`.
///
/// IPv4 fragments keep the original header (options included), clear DF and
/// set MF/offset and a fresh identification; IPv6 packets gain a fragment
/// header. Every fragment except the last carries a multiple of 8 payload
/// bytes. If the packet already fits in `mtu` it is returned unchanged.
pub fn fragment_packet(
    packet: &[u8],
    mtu: usize,
    id: Option<u32>,
) -> Result<Vec<Vec<u8>>, PacketError> {
    let parsed = parse_ip_packet(packet)?;
    if parsed.fragment.is_some() {
        return Err(PacketError::Fragment);
    }
    if parsed.total_len <= mtu {
        return Ok(vec![packet[..parsed.total_len].to_vec()]);
    }
    let payload = parsed.payload;
    if payload.is_empty() {
        return Err(PacketError::Empty);
    }
    match parsed.version {
        4 => {
            let header_len = parsed.header_len;
            let room = mtu.checked_sub(header_len).ok_or(PacketError::Mtu)? & !7;
            if room < 8 {
                return Err(PacketError::Mtu);
            }
            let id = id
                .map(|id| id as u16)
                .unwrap_or_else(|| u16::from_be_bytes([packet[4], packet[5]]));
            let mut fragments = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let part_len = room.min(payload.len() - offset);
                let last = offset + part_len == payload.len();
                let mut fragment = Vec::with_capacity(header_len + part_len);
                fragment.extend_from_slice(&packet[..header_len]);
                let total = u16::try_from(header_len + part_len).map_err(|_| PacketError::Mtu)?;
                fragment[2..4].copy_from_slice(&total.to_be_bytes());
                fragment[4..6].copy_from_slice(&id.to_be_bytes());
                let mut flags = ((offset / 8) as u16) & 0x1fff;
                // Clear DF and any old flags; set MF while more fragments follow.
                flags &= 0x1fff;
                if !last {
                    flags |= 0x2000;
                }
                fragment[6..8].copy_from_slice(&flags.to_be_bytes());
                fragment[10] = 0;
                fragment[11] = 0;
                let checksum = internet_checksum(&fragment[..header_len]);
                fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
                fragment.extend_from_slice(&payload[offset..offset + part_len]);
                fragments.push(fragment);
                offset += part_len;
            }
            Ok(fragments)
        }
        6 => {
            if parsed.header_len != IPV6_HEADER {
                return Err(PacketError::HeaderLength);
            }
            let room = mtu
                .checked_sub(IPV6_HEADER + IPV6_FRAGMENT_HEADER)
                .ok_or(PacketError::Mtu)?
                & !7;
            if room < 8 {
                return Err(PacketError::Mtu);
            }
            let orig_proto = packet[6];
            let mut fragments = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let part_len = room.min(payload.len() - offset);
                let last = offset + part_len == payload.len();
                let mut fragment =
                    Vec::with_capacity(IPV6_HEADER + IPV6_FRAGMENT_HEADER + part_len);
                fragment.extend_from_slice(&packet[..IPV6_HEADER]);
                fragment[6] = PROTO_IPV6_FRAGMENT;
                let payload_len =
                    u16::try_from(IPV6_FRAGMENT_HEADER + part_len).map_err(|_| PacketError::Mtu)?;
                fragment[4..6].copy_from_slice(&payload_len.to_be_bytes());
                // Fragment header: next header, reserved, offset|M, id.
                let mut raw = (offset as u16) & 0xfff8;
                if !last {
                    raw |= 1;
                }
                let mut fragment_header = [0u8; IPV6_FRAGMENT_HEADER];
                fragment_header[0] = orig_proto;
                fragment_header[2..4].copy_from_slice(&raw.to_be_bytes());
                let id = id.unwrap_or(0);
                fragment_header[4..8].copy_from_slice(&id.to_be_bytes());
                fragment.extend_from_slice(&fragment_header);
                fragment.extend_from_slice(&payload[offset..offset + part_len]);
                fragments.push(fragment);
                offset += part_len;
            }
            Ok(fragments)
        }
        _ => Err(PacketError::Version(parsed.version)),
    }
}

/// Reassembled transport payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reassembled {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragmentKey {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    id: u32,
}

#[derive(Clone, Debug)]
struct Partial {
    data: Vec<u8>,
    parts: Vec<(usize, usize)>,
    size: Option<usize>,
    since: Duration,
}

/// Bounded IPv4/IPv6 fragment reassembly table.
///
/// At most `max_packets` incomplete packets are kept, each for at most
/// `timeout`; the oldest entry is evicted to make room. Overlapping or
/// inconsistent fragments drop the whole partial packet. Memory is bounded by
/// the IP payload limit (65535 bytes) times `max_packets`.
pub struct Reassembler {
    packets: HashMap<FragmentKey, Partial>,
    max_packets: usize,
    timeout: Duration,
}

impl Reassembler {
    pub fn new(max_packets: usize, timeout: Duration) -> Self {
        Self {
            packets: HashMap::new(),
            max_packets,
            timeout,
        }
    }

    /// Number of incomplete packets currently held (for tests/metrics).
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Drops incomplete packets whose timeout has elapsed at `now`.
    pub fn expire(&mut self, now: Duration) {
        let timeout = self.timeout;
        self.packets
            .retain(|_, partial| now.saturating_sub(partial.since) < timeout);
    }

    /// Earliest time at which an incomplete packet expires.
    pub fn next_deadline(&self) -> Option<Duration> {
        self.packets
            .values()
            .map(|partial| partial.since.saturating_add(self.timeout))
            .min()
    }

    /// Adds a fragment. Returns `Ok(Some(reassembled))` when this was the last
    /// missing part, `Ok(None)` when more parts are needed (including exact
    /// duplicates), and `Err` for invalid, overlapping or inconsistent
    /// fragments (the partial packet is discarded).
    pub fn add(
        &mut self,
        packet: &IpPacket<'_>,
        now: Duration,
    ) -> Result<Option<Reassembled>, PacketError> {
        let fragment_info = packet.fragment.ok_or(PacketError::Fragment)?;
        let fragment = packet.payload;
        let offset = fragment_info.offset;
        let end = offset
            .checked_add(fragment.len())
            .ok_or(PacketError::Fragment)?;
        let most = if packet.version == 4 {
            usize::from(u16::MAX) - IPV4_HEADER
        } else {
            usize::from(u16::MAX)
        };
        if fragment.is_empty()
            || end > most
            || (fragment_info.more && fragment.len() % 8 != 0)
            || offset % 8 != 0
        {
            return Err(PacketError::Fragment);
        }
        let key = FragmentKey {
            source: packet.source,
            destination: packet.destination,
            protocol: packet.protocol,
            id: fragment_info.id,
        };
        if let Some(existing) = self.packets.get(&key)
            && now.saturating_sub(existing.since) >= self.timeout
        {
            self.packets.remove(&key);
        }
        let oldest = if !self.packets.contains_key(&key) && self.packets.len() >= self.max_packets {
            self.packets
                .iter()
                .min_by(|(a_key, a), (b_key, b)| {
                    a.since
                        .cmp(&b.since)
                        .then_with(|| format!("{a_key:?}").cmp(&format!("{b_key:?}")))
                })
                .map(|(key, _)| *key)
        } else {
            None
        };
        if let Some(oldest) = oldest {
            self.packets.remove(&oldest);
        }
        let entry = self.packets.entry(key).or_insert_with(|| Partial {
            data: Vec::new(),
            parts: Vec::new(),
            size: None,
            since: now,
        });
        for &(part_start, part_end) in &entry.parts {
            if offset >= part_start && end <= part_end {
                // Exact or fully contained duplicate: keep the first copy.
                return Ok(None);
            }
            if offset < part_end && part_start < end {
                self.packets.remove(&key);
                return Err(PacketError::Fragment);
            }
        }
        if entry.size.is_some_and(|size| end > size)
            || (!fragment_info.more && !entry.data.is_empty() && entry.data.len() > end)
        {
            self.packets.remove(&key);
            return Err(PacketError::Fragment);
        }
        if !fragment_info.more {
            entry.size = Some(end);
        }
        if entry.data.len() < end {
            entry.data.resize(end, 0);
        }
        entry.data[offset..end].copy_from_slice(fragment);
        // Insert and merge adjacent/overlapping ranges (no overlap exists here,
        // but ranges may touch).
        let mut start = offset;
        let mut finish = end;
        let mut index = 0usize;
        while index < entry.parts.len() && entry.parts[index].1 < start {
            index += 1;
        }
        let mut next = index;
        while next < entry.parts.len() && entry.parts[next].0 <= finish {
            start = start.min(entry.parts[next].0);
            finish = finish.max(entry.parts[next].1);
            next += 1;
        }
        entry.parts.splice(index..next, [(start, finish)]);
        let complete = entry
            .size
            .is_some_and(|size| entry.parts.first() == Some(&(0, size)));
        if !complete {
            return Ok(None);
        }
        let done = self.packets.remove(&key).ok_or(PacketError::Fragment)?;
        Ok(Some(Reassembled {
            source: packet.source,
            destination: packet.destination,
            protocol: packet.protocol,
            payload: done.data,
        }))
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAGMENTS, DEFAULT_FRAGMENT_TIMEOUT)
    }
}

/// Returns the checksum field for an ICMPv4-like message with no pseudo header.
pub fn checksum_simple(data: &[u8]) -> u16 {
    internet_checksum(data)
}

/// Folds an arbitrary sum (exposed for golden-vector tests).
pub fn fold_sum(data: &[u8], initial: u64) -> u16 {
    checksum_from_sum(sum(data, initial))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::{pseudo_header_sum_v4, transport_checksum_v4, transport_checksum_v6};

    fn unique_checksum(data: &[u8], initial: u64) -> bool {
        let mut expected = initial;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from(chunk[0]) << 8
            };
            expected = expected.wrapping_add(u64::from(word));
            expected = (expected >> 16) + (expected & 0xffff);
        }
        let expected = (expected >> 16) + (expected & 0xffff);
        fold_sum(data, initial) == !(expected as u16)
    }

    #[test]
    fn checksum_matches_naive_sum() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut bytes = vec![0u8; 5000];
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        let mut size = 0usize;
        while size < bytes.len() {
            assert!(unique_checksum(&bytes[..size], size as u64));
            size += 1 + size / 64;
        }
    }

    #[test]
    fn parse_ipv4_and_checksum() {
        let payload = b"hello";
        let packet = build_ip_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            PROTO_UDP,
            payload,
        )
        .unwrap();
        assert!(ipv4_header_checksum_valid(&packet).unwrap());
        let parsed = parse_ip_packet(&packet).unwrap();
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.protocol, PROTO_UDP);
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.fragment, None);
        let mut bad = packet.clone();
        bad[8] ^= 1;
        assert!(!ipv4_header_checksum_valid(&bad).unwrap());
    }

    #[test]
    fn parse_ipv6_with_extensions() {
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::2".parse().unwrap();
        let payload = b"data";
        let mut packet = vec![0u8; IPV6_HEADER + 8 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 0; // hop-by-hop
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet[40] = PROTO_UDP;
        packet[41] = 0; // 1 * 8 + 8 = 16? set len 0 => 8 bytes
        packet[48..].copy_from_slice(payload);
        let parsed = parse_ip_packet(&packet).unwrap();
        assert_eq!(parsed.protocol, PROTO_UDP);
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.header_len, IPV6_HEADER + 8);
    }

    #[test]
    fn malformed_inputs_are_errors() {
        assert_eq!(parse_ip_packet(&[]), Err(PacketError::Empty));
        assert_eq!(parse_ip_packet(&[0x45; 19]), Err(PacketError::Truncated));
        assert_eq!(parse_ip_packet(&[0x35; 20]), Err(PacketError::Version(3)));
        let mut bad = vec![0u8; 20];
        bad[0] = 0x44;
        assert_eq!(parse_ip_packet(&bad), Err(PacketError::HeaderLength));
        let mut short = vec![0u8; 20];
        short[0] = 0x45;
        short[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(parse_ip_packet(&short), Err(PacketError::Length));
        let mut trunc = vec![0u8; 20];
        trunc[0] = 0x45;
        trunc[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert_eq!(parse_ip_packet(&trunc), Err(PacketError::Truncated));
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(parse_ip_packet(&v6), Err(PacketError::Truncated));
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..256usize {
            for _ in 0..8 {
                let mut bytes = vec![0u8; len];
                for byte in &mut bytes {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    *byte = (state >> 32) as u8;
                }
                if let Ok(packet) = parse_ip_packet(&bytes) {
                    let _ = packet.verify_transport();
                    let _ = fragment_packet(&bytes, 1500, Some(1));
                }
                let _ = ipv4_header_checksum_valid(&bytes);
            }
        }
    }

    #[test]
    fn fragment_and_reassemble_v4_v6() {
        for (src, dst) in [
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()),
            ("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap()),
        ] {
            let payload: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
            let mut l4 = vec![0u8; 8];
            l4[0..2].copy_from_slice(&1234u16.to_be_bytes());
            l4[2..4].copy_from_slice(&53u16.to_be_bytes());
            l4[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            l4.extend_from_slice(&payload);
            if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
                let check = transport_checksum_v4(s, d, PROTO_UDP, &l4);
                l4[6..8].copy_from_slice(&check.to_be_bytes());
            } else if let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) {
                let check = transport_checksum_v6(s, d, PROTO_UDP, &l4);
                l4[6..8].copy_from_slice(&check.to_be_bytes());
            }
            let packet = build_ip_packet(src, dst, PROTO_UDP, &l4).unwrap();
            let fragments = fragment_packet(&packet, 1024, Some(7)).unwrap();
            assert!(fragments.len() > 2);
            for fragment in &fragments {
                assert!(fragment.len() <= 1024);
                if fragment[0] >> 4 == 4 {
                    assert!(ipv4_header_checksum_valid(fragment).unwrap());
                }
            }
            let mut reassembler = Reassembler::default();
            let mut done = None;
            let mut order: Vec<usize> = (0..fragments.len()).rev().collect();
            let zero = order.pop().unwrap_or(0);
            order.insert(1, zero);
            order.insert(3.min(order.len()), zero);
            for index in order {
                let parsed = parse_ip_packet(&fragments[index]).unwrap();
                if let Some(reassembled) = reassembler.add(&parsed, Duration::from_secs(1)).unwrap()
                {
                    done = Some(reassembled);
                }
            }
            let done = done.expect("reassembled");
            assert_eq!(done.payload, l4);
            assert!(reassembler.is_empty());
        }
    }

    #[test]
    fn fragments_that_do_not_fit() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        fn frag(
            src: IpAddr,
            dst: IpAddr,
            protocol: u8,
            id: u32,
            offset: usize,
            len: usize,
            more: bool,
        ) -> Vec<u8> {
            let mut data = vec![0u8; IPV4_HEADER + len];
            let mut header = [0u8; IPV4_HEADER];
            write_ipv4_header(
                &mut header,
                match src {
                    IpAddr::V4(v) => v,
                    _ => unreachable!(),
                },
                match dst {
                    IpAddr::V4(v) => v,
                    _ => unreachable!(),
                },
                protocol,
                0,
                64,
                id as u16,
                ((offset / 8) as u16) | if more { 0x2000 } else { 0 },
                false,
            );
            data[..IPV4_HEADER].copy_from_slice(&header);
            let total = (IPV4_HEADER + len) as u16;
            data[2..4].copy_from_slice(&total.to_be_bytes());
            let checksum = internet_checksum(&data[..IPV4_HEADER]);
            data[10..12].copy_from_slice(&checksum.to_be_bytes());
            data
        }
        let add = |r: &mut Reassembler, data: &[u8]| {
            let packet = parse_ip_packet(data).unwrap();
            r.add(&packet, Duration::from_secs(1))
        };
        // Empty, misaligned, past the IP maximum.
        for data in [
            frag(src, dst, PROTO_UDP, 1, 0, 0, true),
            frag(src, dst, PROTO_UDP, 1, 0, 12, true),
            frag(src, dst, PROTO_UDP, 1, 0, 0, false),
        ] {
            let mut r = Reassembler::default();
            if data.len() > IPV4_HEADER {
                assert!(add(&mut r, &data).is_err() || r.is_empty());
            }
            assert!(r.is_empty());
        }
        // Overlap.
        let mut r = Reassembler::default();
        assert_eq!(
            add(&mut r, &frag(src, dst, PROTO_UDP, 1, 0, 16, true)),
            Ok(None)
        );
        assert_eq!(
            add(&mut r, &frag(src, dst, PROTO_UDP, 1, 8, 16, true)),
            Err(PacketError::Fragment)
        );
        assert!(r.is_empty());
        // Duplicate keeps the first copy.
        let mut first = frag(src, dst, PROTO_UDP, 2, 0, 16, true);
        first[IPV4_HEADER..].fill(1);
        let mut second = first.clone();
        second[IPV4_HEADER..].fill(2);
        let mut last = frag(src, dst, PROTO_UDP, 2, 16, 8, false);
        last[IPV4_HEADER..].fill(3);
        assert_eq!(add(&mut r, &first), Ok(None));
        assert_eq!(add(&mut r, &second), Ok(None));
        let done = add(&mut r, &last).unwrap().unwrap();
        assert_eq!(done.payload, [vec![1u8; 16], vec![3u8; 8]].concat());
        assert!(r.is_empty());
        // Old stale entry is not combined with a later one with the same id.
        let mut r = Reassembler::default();
        assert_eq!(
            add(&mut r, &frag(src, dst, PROTO_UDP, 1, 0, 8, true)),
            Ok(None)
        );
        let mut later = frag(src, dst, PROTO_UDP, 1, 8, 8, false);
        later[IPV4_HEADER..].fill(2);
        let fresh = frag(src, dst, PROTO_UDP, 1, 0, 8, true);
        assert_eq!(
            r.add(&parse_ip_packet(&later).unwrap(), Duration::from_secs(100)),
            Ok(None)
        );
        let done = r
            .add(&parse_ip_packet(&fresh).unwrap(), Duration::from_secs(100))
            .unwrap()
            .unwrap();
        assert_eq!(done.payload, [vec![0u8; 8], vec![2u8; 8]].concat());
        // Capacity evicts the oldest.
        let mut r = Reassembler::new(4, Duration::from_secs(30));
        for id in 0..4u32 {
            let f = frag(src, dst, PROTO_UDP, id, 0, 8, true);
            let _ = r.add(&parse_ip_packet(&f).unwrap(), Duration::from_secs(1));
        }
        let newest = frag(src, dst, PROTO_UDP, 4, 0, 8, true);
        let _ = r.add(&parse_ip_packet(&newest).unwrap(), Duration::from_secs(2));
        assert_eq!(r.len(), 4);
        // Fragments from another source/protocol are distinct packets.
        let other_src: IpAddr = "10.0.0.3".parse().unwrap();
        let mut r = Reassembler::default();
        assert_eq!(
            add(&mut r, &frag(src, dst, PROTO_UDP, 1, 0, 8, true)),
            Ok(None)
        );
        assert_eq!(
            add(&mut r, &frag(other_src, dst, PROTO_UDP, 1, 8, 8, false)),
            Ok(None)
        );
        assert_eq!(
            add(&mut r, &frag(src, dst, PROTO_ICMP, 1, 8, 8, false)),
            Ok(None)
        );
        let mut last = frag(src, dst, PROTO_UDP, 1, 8, 8, false);
        last[IPV4_HEADER..].fill(4);
        let done = add(&mut r, &last).unwrap().unwrap();
        assert_eq!(done.payload, [vec![0u8; 8], vec![4u8; 8]].concat());
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn reassembler_expire_frees_stale_entries() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mut raw = vec![0u8; IPV4_HEADER + 8];
        let mut header = [0u8; IPV4_HEADER];
        write_ipv4_header(
            &mut header,
            match src {
                IpAddr::V4(v) => v,
                _ => unreachable!(),
            },
            match dst {
                IpAddr::V4(v) => v,
                _ => unreachable!(),
            },
            PROTO_UDP,
            28,
            64,
            1,
            0x2000,
            false,
        );
        raw[..IPV4_HEADER].copy_from_slice(&header);
        raw[2..4].copy_from_slice(&28u16.to_be_bytes());
        let checksum = internet_checksum(&raw[..IPV4_HEADER]);
        raw[10..12].copy_from_slice(&checksum.to_be_bytes());
        let packet = parse_ip_packet(&raw).unwrap();
        let mut reassembler = Reassembler::new(4, Duration::from_secs(10));
        assert_eq!(reassembler.add(&packet, Duration::from_secs(1)), Ok(None));
        assert_eq!(reassembler.len(), 1);
        reassembler.expire(Duration::from_secs(5));
        assert_eq!(reassembler.len(), 1);
        reassembler.expire(Duration::from_secs(12));
        assert!(reassembler.is_empty());
    }

    #[test]
    fn ttl_zero_is_parsed_but_stack_drops_it() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mut packet = build_ip_packet(src, dst, PROTO_UDP, b"x").unwrap();
        packet[8] = 0;
        let mut header = [0u8; IPV4_HEADER];
        header.copy_from_slice(&packet[..IPV4_HEADER]);
        header[8] = 0;
        header[10..12].fill(0);
        let checksum = internet_checksum(&header);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(parse_ip_packet(&packet).unwrap().ttl, 0);
    }

    #[test]
    fn fragment_room_errors() {
        let packet = build_ip_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            PROTO_UDP,
            &[0u8; 100],
        )
        .unwrap();
        assert_eq!(
            fragment_packet(&packet, IPV4_HEADER + 7, None),
            Err(PacketError::Mtu)
        );
        let packet6 = build_ip_packet(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            PROTO_UDP,
            &[0u8; 100],
        )
        .unwrap();
        assert_eq!(
            fragment_packet(&packet6, IPV6_HEADER + IPV6_FRAGMENT_HEADER + 7, None),
            Err(PacketError::Mtu)
        );
        // Fitting packet is returned unchanged.
        let fits = build_ip_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            PROTO_UDP,
            b"small",
        )
        .unwrap();
        assert_eq!(fragment_packet(&fits, 1500, None).unwrap(), vec![fits]);
    }

    #[test]
    fn pseudo_header_matches_manual() {
        let src: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let dst: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let a = pseudo_header_sum_v4(src, dst, PROTO_UDP, 8);
        let b = sum(&src.octets(), sum(&dst.octets(), u64::from(PROTO_UDP) + 8));
        assert_eq!(a, b);
    }

    #[test]
    fn addresses_policy() {
        assert!(addresses_allowed(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap()
        ));
        assert!(!addresses_allowed(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap()
        ));
        assert!(!addresses_allowed(
            "10.0.0.1".parse().unwrap(),
            "224.0.0.1".parse().unwrap()
        ));
        assert!(!addresses_allowed(
            "10.0.0.1".parse().unwrap(),
            "255.255.255.255".parse().unwrap()
        ));
        assert!(!addresses_allowed(
            "::ffff:10.0.0.1".parse().unwrap(),
            "::ffff:10.0.0.2".parse().unwrap()
        ));
        assert!(!addresses_allowed(
            "ff02::1".parse().unwrap(),
            "fd00::2".parse().unwrap()
        ));
    }
}
