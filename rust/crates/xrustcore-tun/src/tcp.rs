//! TCP header and option parsing/building.
//!
//! Supported options: MSS (2), window scale (3), SACK permitted (4), SACK
//! blocks (5), timestamps RFC 7323 (8); NOP (1) and end-of-list (0) are
//! handled and unknown options are skipped. Malformed option lists are
//! rejected with [`PacketError::Option`].

use std::net::IpAddr;

use crate::{
    checksum::{transport_checksum_v4, transport_checksum_v6},
    error::PacketError,
};

pub const TCP_HEADER: usize = 20;
pub const TCP_MAX_HEADER: usize = 60;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;
pub const TCP_ECE: u8 = 0x40;
pub const TCP_CWR: u8 = 0x80;

/// TCP control flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: Self = Self(TCP_FIN);
    pub const SYN: Self = Self(TCP_SYN);
    pub const RST: Self = Self(TCP_RST);
    pub const PSH: Self = Self(TCP_PSH);
    pub const ACK: Self = Self(TCP_ACK);
    pub const URG: Self = Self(TCP_URG);

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitOr for TcpFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for TcpFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Parsed TCP options. Unknown options are skipped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    /// SACK blocks as absolute sequence intervals `[left, right)`.
    pub sack_blocks: Vec<(u32, u32)>,
    /// `(tsval, tsecr)` from an RFC 7323 timestamp option.
    pub timestamps: Option<(u32, u32)>,
}

/// Parses a TCP option list (the bytes between the fixed header and payload).
pub fn parse_tcp_options(options: &[u8]) -> Result<TcpOptions, PacketError> {
    parse_options(options, true)
}

fn parse_options(mut options: &[u8], strict: bool) -> Result<TcpOptions, PacketError> {
    let mut parsed = TcpOptions::default();
    let mut blocks = Vec::new();
    while let Some(&kind) = options.first() {
        if kind == 0 {
            // End of option list; the remaining bytes are padding.
            break;
        }
        if kind == 1 {
            options = &options[1..];
            continue;
        }
        let len = options.get(1).copied().map_or(0, usize::from);
        if len < 2 || len > options.len() {
            if strict {
                return Err(PacketError::Option);
            }
            // Go keeps the options already read and stops at a broken TLV.
            break;
        }
        let value = &options[2..len];
        match kind {
            2 if len == 4 => {
                let mss = u16::from_be_bytes([value[0], value[1]]);
                parsed.mss = Some(if strict {
                    mss
                } else {
                    mss.min(parsed.mss.unwrap_or(mss))
                });
            }
            3 if len == 3 => {
                parsed.window_scale = Some(value[0]);
            }
            4 if len == 2 || !strict => {
                parsed.sack_permitted = true;
            }
            5 if !strict || (len >= 10 && (len - 2) % 8 == 0) => {
                for block in value.as_chunks::<8>().0 {
                    let left = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
                    let right = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
                    blocks.push((left, right));
                }
            }
            8 if len == 10 => {
                let tsval = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                let tsecr = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
                parsed.timestamps = Some((tsval, tsecr));
            }
            2 | 3 | 4 | 5 | 8 if strict => return Err(PacketError::Option),
            // Unknown options, and bounded options of unusable length in the
            // Go stack, are skipped.
            _ => {}
        }
        options = &options[len..];
    }
    parsed.sack_blocks = blocks;
    Ok(parsed)
}

/// Encodes the MSS option as `[2, 4, mss_hi, mss_lo]`.
pub fn encode_mss_option(mss: u16) -> [u8; 4] {
    let [hi, lo] = mss.to_be_bytes();
    [2, 4, hi, lo]
}

/// Encodes `NOP NOP SACK-permitted`.
pub fn encode_sack_permitted_option() -> [u8; 4] {
    [1, 1, 4, 2]
}

/// Encodes `NOP WINDOW_SCALE <shift>` (as used by the Go stack).
pub fn encode_window_scale_option(shift: u8) -> [u8; 4] {
    [1, 3, 3, shift]
}

/// Encodes `NOP NOP TIMESTAMP <tsval> <tsecr>`.
pub fn encode_timestamp_option(tsval: u32, tsecr: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&[1, 1, 8, 10]);
    out[4..8].copy_from_slice(&tsval.to_be_bytes());
    out[8..12].copy_from_slice(&tsecr.to_be_bytes());
    out
}

/// Encodes `NOP NOP SACK <blocks>`. At most 4 blocks fit in TCP options.
pub fn encode_sack_option(blocks: &[(u32, u32)]) -> Result<Vec<u8>, PacketError> {
    if blocks.is_empty() || blocks.len() > 4 {
        return Err(PacketError::Option);
    }
    let len = 2 + 8 * blocks.len();
    let mut out = Vec::with_capacity(2 + len);
    out.extend_from_slice(&[1, 1, 5, len as u8]);
    for &(left, right) in blocks {
        out.extend_from_slice(&left.to_be_bytes());
        out.extend_from_slice(&right.to_be_bytes());
    }
    Ok(out)
}

/// Encodes a [`TcpOptions`] into a 4-byte aligned option list (may be empty).
/// Timestamps are placed first, as RFC 7323 recommends and as the stack does.
pub fn encode_tcp_options(options: &TcpOptions) -> Result<Vec<u8>, PacketError> {
    let mut out = Vec::new();
    if let Some((tsval, tsecr)) = options.timestamps {
        out.extend_from_slice(&encode_timestamp_option(tsval, tsecr));
    }
    if let Some(mss) = options.mss {
        out.extend_from_slice(&encode_mss_option(mss));
    }
    if options.sack_permitted {
        out.extend_from_slice(&encode_sack_permitted_option());
    }
    if let Some(shift) = options.window_scale {
        out.extend_from_slice(&encode_window_scale_option(shift));
    }
    if !options.sack_blocks.is_empty() {
        out.extend_from_slice(&encode_sack_option(&options.sack_blocks)?);
    }
    while out.len() % 4 != 0 {
        out.push(1);
    }
    if out.len() > 40 {
        return Err(PacketError::Option);
    }
    Ok(out)
}

/// A parsed TCP segment borrowing its raw options and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub urgent_pointer: u16,
    pub options: TcpOptions,
    pub options_raw: &'a [u8],
    pub payload: &'a [u8],
    /// Header length in bytes including options (`data offset * 4`).
    pub header_len: usize,
}

/// Parses a TCP segment from its transport payload.
pub fn parse_tcp_segment(data: &[u8]) -> Result<TcpSegment<'_>, PacketError> {
    parse_segment(data, true)
}

pub(crate) fn parse_stack_segment(data: &[u8]) -> Result<TcpSegment<'_>, PacketError> {
    parse_segment(data, false)
}

fn parse_segment(data: &[u8], strict: bool) -> Result<TcpSegment<'_>, PacketError> {
    if data.len() < TCP_HEADER {
        return Err(PacketError::Truncated);
    }
    let header_len = usize::from(data[12] >> 4) * 4;
    if !(TCP_HEADER..=TCP_MAX_HEADER).contains(&header_len) {
        return Err(PacketError::Transport);
    }
    if header_len > data.len() {
        return Err(PacketError::Truncated);
    }
    let options_raw = &data[TCP_HEADER..header_len];
    let options = parse_options(options_raw, strict)?;
    Ok(TcpSegment {
        source_port: u16::from_be_bytes([data[0], data[1]]),
        destination_port: u16::from_be_bytes([data[2], data[3]]),
        seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        flags: TcpFlags(data[13]),
        window: u16::from_be_bytes([data[14], data[15]]),
        urgent_pointer: u16::from_be_bytes([data[18], data[19]]),
        options,
        options_raw,
        payload: &data[header_len..],
        header_len,
    })
}

/// Writes a TCP header (with options) into `out` (at least 20 + options.len()
/// bytes), leaving the checksum field zero. `options` must be 4-byte aligned
/// and at most 40 bytes.
#[allow(clippy::too_many_arguments)]
pub fn write_tcp_header(
    out: &mut [u8],
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    options: &[u8],
) -> Result<usize, PacketError> {
    if options.len() > 40 || options.len() % 4 != 0 {
        return Err(PacketError::Option);
    }
    let header_len = TCP_HEADER + options.len();
    if out.len() < header_len {
        return Err(PacketError::Truncated);
    }
    out[..header_len].fill(0);
    out[0..2].copy_from_slice(&source_port.to_be_bytes());
    out[2..4].copy_from_slice(&destination_port.to_be_bytes());
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&ack.to_be_bytes());
    out[12] = ((header_len / 4) as u8) << 4;
    out[13] = flags.bits();
    out[14..16].copy_from_slice(&window.to_be_bytes());
    out[TCP_HEADER..header_len].copy_from_slice(options);
    Ok(header_len)
}

/// Builds a TCP segment (header + options + payload) with its checksum set.
/// The returned bytes are transport-layer bytes; wrap them in an IP packet.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_segment(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let header_len = TCP_HEADER + options.len();
    let total = header_len
        .checked_add(payload.len())
        .filter(|&len| len <= usize::from(u16::MAX))
        .ok_or(PacketError::Length)?;
    let mut segment = vec![0u8; total];
    write_tcp_header(
        &mut segment,
        source_port,
        destination_port,
        seq,
        ack,
        flags,
        window,
        options,
    )?;
    segment[header_len..].copy_from_slice(payload);
    let checksum = match (source, destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => transport_checksum_v4(src, dst, 6, &segment),
        (IpAddr::V6(src), IpAddr::V6(dst)) => transport_checksum_v6(src, dst, 6, &segment),
        _ => return Err(PacketError::Length),
    };
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    Ok(segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_golden_syn_options() {
        // Vectors from proxy/tun/stack_test.go TestTCPHandshakeAndClose/TestTCPDial.
        let options = parse_tcp_options(&[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7]).unwrap();
        assert_eq!(options.mss, Some(1460));
        assert!(options.sack_permitted);
        assert_eq!(options.window_scale, Some(7));
        assert_eq!(options.sack_blocks, vec![]);
        let encoded = encode_tcp_options(&options).unwrap();
        assert_eq!(encoded, [2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7]);

        let options = parse_tcp_options(&[2, 4, 0x05, 0xa0, 1, 3, 3, 7]).unwrap();
        assert_eq!(options.mss, Some(1440));
        assert_eq!(options.window_scale, Some(7));
        assert!(!options.sack_permitted);
        assert_eq!(
            encode_tcp_options(&options).unwrap(),
            [2, 4, 5, 0xa0, 1, 3, 3, 7]
        );
    }

    #[test]
    fn golden_timestamp_and_sack() {
        let raw = [
            1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0, 2, 4, 5, 0xb4, 4, 2, 0, 0,
        ];
        let options = parse_tcp_options(&raw).unwrap();
        assert_eq!(options.timestamps, Some((100, 0)));
        assert_eq!(options.mss, Some(1460));
        assert_eq!(options.window_scale, None);
        assert!(options.sack_permitted);
        let encoded = encode_tcp_options(&options).unwrap();
        assert_eq!(
            encoded,
            [
                1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0, 2, 4, 5, 0xb4, 1, 1, 4, 2
            ]
        );
        // The raw Go vector uses the compact SACK-permitted form [4, 2] with
        // zero padding; parsing yields the same option semantics.
        assert_eq!(parse_tcp_options(&encoded).unwrap(), options);

        let sack = parse_tcp_options(&[1, 1, 5, 10, 0, 0, 0, 3, 0, 0, 0, 9]).unwrap();
        assert_eq!(sack.sack_blocks, vec![(3, 9)]);
        assert_eq!(
            encode_sack_option(&[(3, 9)]).unwrap(),
            [1, 1, 5, 10, 0, 0, 0, 3, 0, 0, 0, 9]
        );
        assert_eq!(
            encode_timestamp_option(100, 200),
            [1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 200]
        );
    }

    #[test]
    fn unknown_options_are_skipped() {
        let options = parse_tcp_options(&[30, 4, 0xaa, 0xbb, 2, 4, 5, 0xb4]).unwrap();
        assert_eq!(options.mss, Some(1460));
        let options = parse_tcp_options(&[0, 2, 4, 5, 0xb4]).unwrap();
        assert_eq!(options, TcpOptions::default());
        let options = parse_tcp_options(&[1, 1, 1, 1]).unwrap();
        assert_eq!(options, TcpOptions::default());
    }

    #[test]
    fn malformed_options_are_errors() {
        for bad in [
            &[2u8][..],
            &[2, 4, 0][..],
            &[2, 5, 0, 0, 0][..],
            &[2, 3, 0][..],
            &[3, 3][..],
            &[5, 8, 0, 0, 0, 0, 0, 0][..],
            &[5, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &[8, 9, 0, 0, 0, 0, 0, 0, 0][..],
            &[4, 3, 0][..],
        ] {
            assert!(parse_tcp_options(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn segment_parse_build_roundtrip() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let options = [2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5];
        let seg = build_tcp_segment(
            src,
            dst,
            1234,
            80,
            1000,
            2000,
            TcpFlags::SYN | TcpFlags::ACK,
            0xffff,
            &options,
            b"hello",
        )
        .unwrap();
        let parsed = parse_tcp_segment(&seg).unwrap();
        assert_eq!(parsed.source_port, 1234);
        assert_eq!(parsed.destination_port, 80);
        assert_eq!(parsed.seq, 1000);
        assert_eq!(parsed.ack, 2000);
        assert_eq!(parsed.flags, TcpFlags::SYN | TcpFlags::ACK);
        assert_eq!(parsed.window, 0xffff);
        assert_eq!(parsed.payload, b"hello");
        assert_eq!(parsed.options.mss, Some(1460));
        assert_eq!(parsed.header_len, 32);
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
            unreachable!()
        };
        assert!(crate::checksum::verify_transport_v4(s, d, 6, &seg));
    }

    #[test]
    fn malformed_segments_and_random_bytes() {
        assert_eq!(parse_tcp_segment(&[0u8; 19]), Err(PacketError::Truncated));
        let mut bad = vec![0u8; 20];
        bad[12] = 0x40; // data offset 4 words = 16 bytes < 20
        assert_eq!(parse_tcp_segment(&bad), Err(PacketError::Transport));
        let mut trunc = vec![0u8; 20];
        trunc[12] = 0x70; // 28 bytes > 20 available
        assert_eq!(parse_tcp_segment(&trunc), Err(PacketError::Truncated));
        let mut state = 0xdead_beef_1234_5678u64;
        for len in 0..128usize {
            for _ in 0..8 {
                let mut bytes = vec![0u8; len];
                for b in &mut bytes {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (state >> 33) as u8;
                }
                let _ = parse_tcp_segment(&bytes);
            }
        }
    }

    #[test]
    fn options_too_long_for_header() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let options = [1u8; 44];
        assert_eq!(
            build_tcp_segment(src, dst, 1, 2, 0, 0, TcpFlags::ACK, 0, &options, &[]),
            Err(PacketError::Option)
        );
        // Options not aligned to 4 bytes are rejected as well.
        assert_eq!(
            build_tcp_segment(src, dst, 1, 2, 0, 0, TcpFlags::ACK, 0, &[2, 4, 5], &[]),
            Err(PacketError::Option)
        );
    }
}
