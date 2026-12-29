//! XTLS Vision TLS ClientHello/ServerHello detector.

use super::TrafficState;

/// Go `TlsApplicationDataStart`: used by `ReshapeMultiBuffer` to split buffers.
pub const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
/// Go `TlsClientHandShakeStart` (third byte is not checked by Go).
pub const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
/// Go `TlsServerHandShakeStart`.
pub const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
/// Go `Tls13SupportedVersions`: `supported_versions` extension marking TLS 1.3.
pub const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
/// TLS handshake type `ClientHello` (Go `TlsHandshakeTypeClientHello`).
pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// TLS handshake type `ServerHello` (Go `TlsHandshakeTypeServerHello`).
pub const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;

/// Go `Tls13CipherSuiteDic`.
pub const TLS13_CIPHER_SUITES: [(u16, &str); 5] = [
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
];

/// Maximum TLS record body accepted by the streaming [`TlsFilter`] before it
/// treats the stream as malformed/non-TLS. TLS 1.3 ciphertext is at most
/// `2^14 + 256 = 16640` bytes. Go's packet filter has no allocation and thus
/// no cap; this bound only protects the reassembling filter's buffer.
pub const MAX_TLS_RECORD_LEN: usize = 16_640;

/// Returns the TLS 1.3 cipher suite name from Go's dictionary.
pub const fn tls13_cipher_suite_name(cipher: u16) -> Option<&'static str> {
    match cipher {
        0x1301 => Some("TLS_AES_128_GCM_SHA256"),
        0x1302 => Some("TLS_AES_256_GCM_SHA384"),
        0x1303 => Some("TLS_CHACHA20_POLY1305_SHA256"),
        0x1304 => Some("TLS_AES_128_CCM_SHA256"),
        0x1305 => Some("TLS_AES_128_CCM_8_SHA256"),
        _ => None,
    }
}

/// Reports whether Go's `XtlsFilterTls` enables XTLS direct copy for a cipher.
///
/// Go checks `v, ok := Tls13CipherSuiteDic[cipher]`; unknown ciphers and
/// `TLS_AES_128_CCM_8_SHA256` (`0x1305`) do not enable XTLS, while the other
/// four known TLS 1.3 suites (including `TLS_AES_128_CCM_SHA256`) do.
pub const fn cipher_enables_xtls(cipher: u16) -> bool {
    matches!(cipher, 0x1301..=0x1304)
}

/// Go-compatible packet-level `XtlsFilterTls`.
///
/// Each slice in `packets` is treated like one Go `buf.Buffer`:
///
/// * Every packet decrements `number_of_packet_to_filter` unconditionally
///   (matching Go's loop within a call; the caller normally gates calls on
///   `number_of_packet_to_filter > 0`, which this function also checks at
///   entry).
/// * `ClientHello` is detected when the packet has at least 6 bytes, starts
///   with `16 03` and byte 5 is `0x01`: it sets `is_tls` only.
/// * `ServerHello` is detected when the packet starts with `16 03 03` and
///   byte 5 is `0x02`: it sets `is_tls`, `is_tls12_or_above`, records
///   `remaining_server_hello = record_len + 5` and, when the packet and record
///   are at least 79 bytes, extracts the cipher suite at
///   `43 + session_id_len + 1` (bounds-checked; Go would slice out of range
///   for a malformed session ID length).
/// * While `remaining_server_hello > 0`, each packet's first
///   `min(remaining_server_hello, len)` bytes are searched for
///   `00 2b 00 02 03 04`. Go checks each packet independently, so a split
///   extension is missed by this packet-level mode. On match, XTLS is enabled
///   for cipher suites `0x1301..=0x1304` and filtering stops
///   (`number_of_packet_to_filter = 0`). If the record ends without the
///   marker, filtering also stops (TLS 1.2 or older).
/// * `remaining_server_hello` is reduced by the whole packet length, matching
///   Go even when a packet extends past the record.
///
/// Errors, non-TLS data and truncated packets leave the boolean flags false
/// and never panic.
pub fn xtls_filter_tls(state: &mut TrafficState, packets: &[&[u8]]) {
    if state.number_of_packet_to_filter <= 0 {
        return;
    }
    for packet in packets {
        state.number_of_packet_to_filter -= 1;
        if packet.len() >= 6 {
            let starts_server = packet.get(..3) == Some(TLS_SERVER_HANDSHAKE_START.as_slice());
            let starts_client = packet.get(..2) == Some(TLS_CLIENT_HANDSHAKE_START.as_slice());
            if starts_server && packet[5] == TLS_HANDSHAKE_SERVER_HELLO {
                let record_len = i32::from(u16::from_be_bytes([packet[3], packet[4]]));
                state.remaining_server_hello = record_len + 5;
                state.is_tls12_or_above = true;
                state.is_tls = true;
                if packet.len() >= 79 && state.remaining_server_hello >= 79 {
                    let session_id_len = usize::from(packet[43]);
                    let cipher_offset = 43 + session_id_len + 1;
                    if let Some(cipher) = packet.get(cipher_offset..cipher_offset + 2) {
                        state.cipher = u16::from_be_bytes([cipher[0], cipher[1]]);
                    }
                }
            } else if starts_client && packet[5] == TLS_HANDSHAKE_CLIENT_HELLO {
                state.is_tls = true;
            }
        }

        if state.remaining_server_hello > 0 {
            let end = (state.remaining_server_hello as usize).min(packet.len());
            let found = packet.get(..end).is_some_and(|bytes| {
                bytes
                    .windows(TLS13_SUPPORTED_VERSIONS.len())
                    .any(|window| window == TLS13_SUPPORTED_VERSIONS)
            });
            let packet_len = i32::try_from(packet.len()).unwrap_or(i32::MAX);
            state.remaining_server_hello = state.remaining_server_hello.saturating_sub(packet_len);
            if found {
                if cipher_enables_xtls(state.cipher) {
                    state.enable_xtls = true;
                }
                state.number_of_packet_to_filter = 0;
                return;
            } else if state.remaining_server_hello <= 0 {
                state.number_of_packet_to_filter = 0;
                return;
            }
        }
    }
}

/// Streaming TLS record filter with fragmentation reassembly.
///
/// This is an extension of Go's `XtlsFilterTls` for callers that receive
/// arbitrary chunks (for example, a TLS record layer that splits records):
///
/// * Complete `16 03 ...` handshake records are accumulated up to their
///   16-bit record length (capped at [`MAX_TLS_RECORD_LEN`]) before being
///   passed to [`xtls_filter_tls`] as one logical packet. A ServerHello split
///   across many calls is therefore parsed with its complete cipher suite and
///   TLS 1.3 extension; multiple records in one chunk are processed in order.
/// * Non-TLS chunks are classified as one Go-style packet per call (chunk).
/// * `number_of_packet_to_filter` is decremented once per classified record or
///   non-TLS chunk, not per byte fragment. Fragmentation therefore does not
///   consume the 8-packet budget.
/// * Calling [`TlsFilter::finish`] passes a short trailing partial record to
///   [`xtls_filter_tls`] once, mirroring Go's handling of a truncated final
///   buffer.
///
/// One `TlsFilter` should be kept per direction; both directions update the
/// shared [`TrafficState`] like Go's `VisionReader`/`VisionWriter` do.
#[derive(Clone, Debug, Default)]
pub struct TlsFilter {
    pending: Vec<u8>,
}

impl TlsFilter {
    /// Creates an empty filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of buffered partial-record bytes.
    pub fn buffered_len(&self) -> usize {
        self.pending.len()
    }

    /// Feeds one arbitrary chunk of bytes.
    pub fn feed(&mut self, state: &mut TrafficState, data: &[u8]) {
        if state.number_of_packet_to_filter <= 0 {
            self.pending.clear();
            return;
        }
        if data.is_empty() {
            return;
        }
        let mut pos = 0usize;
        while pos < data.len() && state.number_of_packet_to_filter > 0 {
            if self.pending.is_empty() {
                let rest = &data[pos..];
                if rest[0] != TLS_CLIENT_HANDSHAKE_START[0] {
                    xtls_filter_tls(state, &[rest]);
                    break;
                }
                if rest.len() == 1 {
                    self.pending.push(rest[0]);
                    break;
                }
                if rest[1] != TLS_CLIENT_HANDSHAKE_START[1] {
                    xtls_filter_tls(state, &[rest]);
                    break;
                }
            } else if self.pending.len() == 1
                && self.pending[0] == TLS_CLIENT_HANDSHAKE_START[0]
                && data[pos] != TLS_CLIENT_HANDSHAKE_START[1]
            {
                let mut combined = Vec::with_capacity(1 + data.len() - pos);
                combined.push(TLS_CLIENT_HANDSHAKE_START[0]);
                combined.extend_from_slice(&data[pos..]);
                xtls_filter_tls(state, &[&combined]);
                self.pending.clear();
                break;
            }

            if self.pending.len() < 5 {
                let need = 5 - self.pending.len();
                let take = need.min(data.len() - pos);
                self.pending.extend_from_slice(&data[pos..pos + take]);
                pos += take;
                if self.pending.len() < 5 {
                    break;
                }
                let body_len = usize::from(u16::from_be_bytes([self.pending[3], self.pending[4]]));
                if body_len > MAX_TLS_RECORD_LEN {
                    if self.pending.len() < 6 && pos < data.len() {
                        self.pending.push(data[pos]);
                    }
                    xtls_filter_tls(state, &[self.pending.as_slice()]);
                    self.pending.clear();
                    // The declared record is too large to reassemble. Stop
                    // analysing this chunk; later feeds resume independently.
                    return;
                }
            }

            let body_len = usize::from(u16::from_be_bytes([self.pending[3], self.pending[4]]));
            let total = 5 + body_len;
            if self.pending.len() < total {
                let need = total - self.pending.len();
                let take = need.min(data.len() - pos);
                self.pending.extend_from_slice(&data[pos..pos + take]);
                pos += take;
            }
            if self.pending.len() == total {
                xtls_filter_tls(state, &[self.pending.as_slice()]);
                self.pending.clear();
            } else {
                break;
            }
        }
        if state.number_of_packet_to_filter <= 0 {
            self.pending.clear();
        }
    }

    /// Flushes a trailing partial record at end of stream.
    pub fn finish(&mut self, state: &mut TrafficState) {
        if state.number_of_packet_to_filter > 0 && !self.pending.is_empty() {
            xtls_filter_tls(state, &[self.pending.as_slice()]);
        }
        self.pending.clear();
    }
}
