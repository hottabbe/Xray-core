//! First-flight gate for the authenticated private branch. Mirrors Go
//! `tools/route12d/dispatch.go` `responseGate`/`serverFlight` and `tls13.go`.
//!
//! No byte of the local TLS server flight is written to the client until the
//! inspected record/message sequence satisfies the route's policy.

use std::collections::HashSet;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::hello::{ClientHello, tunnel_share};

const RECORD_TYPE_CCS: u8 = 20;
const RECORD_TYPE_HANDSHAKE: u8 = 22;
const MAX_RECORD_PAYLOAD: usize = 16384;
const MAX_FLIGHT: usize = 128 << 10;

// RFC 8446 §4.1.3: HelloRetryRequest would need a second ClientHello.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug, thiserror::Error)]
pub enum GateError {
    #[error("route12d: {0}")]
    Invalid(String),
    #[error("route12d: local TLS flight exceeds limit")]
    FlightTooLarge,
    #[error("route12d: unexpected EOF from local TLS server")]
    UnexpectedEof,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

fn invalid(msg: impl Into<String>) -> GateError {
    GateError::Invalid(msg.into())
}

struct Reader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, off: 0 }
    }

    fn remaining(&self) -> usize {
        self.b.len() - self.off
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.remaining() {
            return None;
        }
        let v = &self.b[self.off..self.off + n];
        self.off += n;
        Some(v)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let v = self.take(2)?;
        Some(u16::from_be_bytes([v[0], v[1]]))
    }
}

/// Incremental TLS server-flight parser. `offset` advances only over complete
/// records; `pending` holds handshake fragments across record and TCP splits.
pub struct ServerFlight {
    tls13_full: bool,
    offset: usize,
    pending: Vec<u8>,
    saw_hello: bool,
    saw_ticket: bool,
}

impl ServerFlight {
    pub fn new(tls13_full: bool) -> Self {
        Self {
            tls13_full,
            offset: 0,
            pending: Vec::new(),
            saw_hello: false,
            saw_ticket: false,
        }
    }

    /// Inspect the accumulated `wire` prefix. Returns `Ok(true)` when the
    /// flight may be released to the client (ServerHello for full/TLS 1.3,
    /// ServerHello + NewSessionTicket + CCS for resume-only).
    pub fn inspect(
        &mut self,
        wire: &[u8],
        hello: Option<&ClientHello<'_>>,
        resume_only: bool,
    ) -> Result<bool, GateError> {
        let Some(hello) = hello else {
            return Err(invalid("missing ClientHello"));
        };
        loop {
            let data = &wire[self.offset..];
            if data.len() < 5 {
                return Ok(false);
            }
            let typ = data[0];
            if data[1] != 3 || !(1..=3).contains(&data[2]) {
                return Err(invalid("invalid local TLS record version"));
            }
            let n = usize::from(u16::from_be_bytes([data[3], data[4]]));
            if n == 0 || n > MAX_RECORD_PAYLOAD {
                return Err(invalid("invalid local TLS record length"));
            }
            if data.len() < 5 + n {
                return Ok(false);
            }
            let payload = &data[5..5 + n];
            self.offset += 5 + n;
            if typ == RECORD_TYPE_CCS {
                if !self.saw_hello || !self.pending.is_empty() || payload != [1] {
                    return Err(invalid("unexpected ChangeCipherSpec"));
                }
                return Ok(true);
            }
            if typ != RECORD_TYPE_HANDSHAKE {
                return Err(invalid(format!(
                    "unexpected local record type {typ} before handshake completion"
                )));
            }
            self.pending.extend_from_slice(payload);
            while self.pending.len() >= 4 {
                let msg_len = 4
                    + ((self.pending[1] as usize) << 16)
                    + ((self.pending[2] as usize) << 8)
                    + self.pending[3] as usize;
                if !(4..=1 << 20).contains(&msg_len) {
                    return Err(invalid("invalid local handshake message length"));
                }
                if self.pending.len() < msg_len {
                    break;
                }
                let msg: Vec<u8> = self.pending.drain(..msg_len).collect();
                if !self.saw_hello {
                    if msg[0] != 2 {
                        return Err(invalid("local server did not start with ServerHello"));
                    }
                    validate_server_hello(&msg, hello, resume_only, self.tls13_full)?;
                    if self.tls13_full && !self.pending.is_empty() {
                        return Err(invalid("unexpected plaintext after TLS 1.3 ServerHello"));
                    }
                    self.saw_hello = true;
                    if !resume_only {
                        return Ok(true);
                    }
                    continue;
                }
                if msg[0] != 4 {
                    return Err(invalid(format!(
                        "full handshake message {} rejected in resume-only mode",
                        msg[0]
                    )));
                }
                // RFC 5077 §3.3: lifetime hint (4), ticket length (2), ticket.
                if self.saw_ticket
                    || msg.len() < 10
                    || usize::from(u16::from_be_bytes([msg[8], msg[9]])) != msg.len() - 10
                {
                    return Err(invalid("malformed or duplicate NewSessionTicket"));
                }
                self.saw_ticket = true;
            }
        }
    }
}

fn invalid_tls13() -> GateError {
    invalid("invalid full TLS 1.3 negotiation")
}

fn validate_tls13_selection(r: &mut Reader<'_>, hello: &ClientHello<'_>) -> Result<(), GateError> {
    let comp = r.u8().ok_or_else(invalid_tls13)?;
    if comp != 0 || !hello.full_tls13_offer() {
        return Err(invalid_tls13());
    }
    let size = usize::from(r.u16().ok_or_else(invalid_tls13)?);
    if size != r.remaining() {
        return Err(invalid_tls13());
    }
    let mut version = false;
    let mut share = false;
    while r.remaining() > 0 {
        let kind = r.u16().ok_or_else(invalid_tls13)?;
        let n = usize::from(r.u16().ok_or_else(invalid_tls13)?);
        let data = r.take(n).ok_or_else(invalid_tls13)?;
        if kind == 43
            && !version
            && data.len() == 2
            && u16::from_be_bytes([data[0], data[1]]) == 0x0304
        {
            version = true;
        } else if kind == 51 && !share && tunnel_share(data) {
            share = true;
        } else {
            return Err(invalid_tls13());
        }
    }
    if !version || !share {
        return Err(invalid_tls13());
    }
    Ok(())
}

/// Validate the local ServerHello against the client's offer and the route
/// policy. Mirrors Go `validateServerHello`.
pub fn validate_server_hello(
    msg: &[u8],
    hello: &ClientHello<'_>,
    resume_only: bool,
    tls13_full: bool,
) -> Result<(), GateError> {
    if msg.len() < 4 || msg[0] != 2 {
        return Err(invalid("invalid ServerHello"));
    }
    let msg_len = 4 + ((msg[1] as usize) << 16) + ((msg[2] as usize) << 8) + msg[3] as usize;
    if msg_len != msg.len() {
        return Err(invalid("truncated ServerHello"));
    }
    let mut r = Reader::new(&msg[4..]);
    let version = r
        .u16()
        .ok_or_else(|| invalid("invalid ServerHello legacy_version"))?;
    if version != 0x0303 {
        return Err(invalid("invalid ServerHello legacy_version"));
    }
    let random = r
        .take(32)
        .ok_or_else(|| invalid("invalid ServerHello random or unexpected HelloRetryRequest"))?;
    if tls13_full && random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(invalid(
            "invalid ServerHello random or unexpected HelloRetryRequest",
        ));
    }
    let sid_len = r
        .u8()
        .ok_or_else(|| invalid("invalid ServerHello SessionID"))?;
    if sid_len > 32 {
        return Err(invalid("invalid ServerHello SessionID"));
    }
    let sid = r
        .take(usize::from(sid_len))
        .ok_or_else(|| invalid("invalid ServerHello SessionID"))?;
    if (resume_only || tls13_full) && (sid.len() != 32 || sid != hello.session_id) {
        return Err(invalid("ServerHello did not echo SessionID"));
    }
    let suite = r
        .u16()
        .ok_or_else(|| invalid("wrong cipher suite for local TLS version"))?;
    if tls13_full != (0x1301..=0x1305).contains(&suite) {
        return Err(invalid("wrong cipher suite for local TLS version"));
    }
    let offered = hello
        .cipher_suites
        .as_chunks::<2>()
        .0
        .iter()
        .any(|c| u16::from_be_bytes(*c) == suite);
    if !offered {
        return Err(invalid("local cipher suite not offered by client"));
    }
    if tls13_full {
        return validate_tls13_selection(&mut r, hello);
    }
    if !hello.ems
        || !hello.alpn.iter().any(|a| *a == b"h2")
        || (!hello.supported_versions.is_empty() && !hello.supported_versions.contains(&0x0303))
    {
        return Err(invalid("local TLS parameters not offered by client"));
    }
    let comp = r
        .u8()
        .ok_or_else(|| invalid("invalid ServerHello compression"))?;
    if comp != 0 {
        return Err(invalid("invalid ServerHello compression"));
    }
    let mut ems = false;
    let mut alpn_h2 = false;
    if r.remaining() > 0 {
        let ext_total = usize::from(
            r.u16()
                .ok_or_else(|| invalid("malformed ServerHello extensions"))?,
        );
        if ext_total != r.remaining() {
            return Err(invalid("malformed ServerHello extensions"));
        }
        let mut seen = HashSet::new();
        while r.remaining() > 0 {
            let ext_type = r
                .u16()
                .ok_or_else(|| invalid("malformed ServerHello extension"))?;
            if !seen.insert(ext_type) {
                return Err(invalid("malformed or duplicate ServerHello extension"));
            }
            let ext_len = usize::from(
                r.u16()
                    .ok_or_else(|| invalid("malformed ServerHello extension"))?,
            );
            let data = r
                .take(ext_len)
                .ok_or_else(|| invalid("malformed ServerHello extension"))?;
            match ext_type {
                43 => return Err(invalid("ServerHello contains TLS 1.3 supported_versions")),
                23 => {
                    if !data.is_empty() {
                        return Err(invalid("malformed extended_master_secret in ServerHello"));
                    }
                    ems = true;
                }
                16 => {
                    if data.len() < 3 {
                        return Err(invalid("malformed ALPN in ServerHello"));
                    }
                    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    if list_len != data.len() - 2
                        || list_len != 3
                        || data[2] != 2
                        || &data[3..] != b"h2"
                    {
                        return Err(invalid("local server did not select h2"));
                    }
                    alpn_h2 = true;
                }
                _ => {}
            }
        }
    }
    if !ems {
        return Err(invalid("local ServerHello lacks extended_master_secret"));
    }
    if !alpn_h2 {
        return Err(invalid("local ServerHello lacks h2 ALPN"));
    }
    Ok(())
}

/// Read the local server flight until `ServerFlight::inspect` accepts it,
/// then write all bytes (including read-ahead) to the client unchanged.
pub(crate) async fn forward_hello<R, W>(
    hello: &ClientHello<'_>,
    resume_only: bool,
    tls13_full: bool,
    upstream: &mut R,
    client: &mut W,
) -> Result<(), GateError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut parser = ServerFlight::new(tls13_full);
    let mut flight = Vec::with_capacity(4096);
    let mut buf = [0u8; 8192];
    loop {
        if flight.len() == MAX_FLIGHT {
            return Err(GateError::FlightTooLarge);
        }
        let max_read = (MAX_FLIGHT - flight.len()).min(buf.len());
        let n = upstream.read(&mut buf[..max_read]).await?;
        if n == 0 {
            return Err(GateError::UnexpectedEof);
        }
        flight.extend_from_slice(&buf[..n]);
        if parser.inspect(&flight, Some(hello), resume_only)? {
            client.write_all(&flight).await?;
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hello::{
        parse_client_hello,
        test_support::{record_of, test_hello},
    };

    fn server_hello_record(sid: &[u8], full: bool) -> Vec<u8> {
        let ext = |kind: u16, data: &[u8]| -> Vec<u8> {
            let mut out = kind.to_be_bytes().to_vec();
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
            out
        };
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x22; 32]);
        body.push(sid.len() as u8);
        body.extend_from_slice(sid);
        body.extend_from_slice(&0xc02fu16.to_be_bytes());
        body.push(0);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&ext(23, &[]));
        extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut msg = vec![2, 0, 0, 0];
        msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        let mut wire = record_of(22, &msg);
        if !full {
            wire.extend_from_slice(&record_of(20, &[1]));
        }
        wire
    }

    #[test]
    fn inspect_local_server_flight() {
        let hello_raw = test_hello("max.ru", &[3u8; 32], true, Some(b"ticket"));
        let hello = parse_client_hello(&hello_raw[5..]).unwrap();
        let full = server_hello_record(hello.session_id, true);
        let mut parser = ServerFlight::new(false);
        assert!(parser.inspect(&full, Some(&hello), false).unwrap());
        let mut parser = ServerFlight::new(false);
        let mut full_cert = full.clone();
        full_cert.extend_from_slice(&record_of(22, &[11, 0, 0, 3, 0, 0, 0]));
        assert!(parser.inspect(&full_cert, Some(&hello), true).is_err());
        let abbrev = server_hello_record(hello.session_id, false);
        let mut parser = ServerFlight::new(false);
        assert!(
            !parser
                .inspect(&abbrev[..abbrev.len() - 6], Some(&hello), true)
                .unwrap()
        );
        assert!(parser.inspect(&abbrev, Some(&hello), true).unwrap());
        let mut parser = ServerFlight::new(false);
        assert!(parser.inspect(&abbrev, Some(&hello), false).unwrap());
        assert!(
            ServerFlight::new(false)
                .inspect(&full, None, false)
                .is_err()
        );
    }

    #[test]
    fn fragmented_server_flight_and_ticket_framing() {
        let hello_raw = test_hello("entry.test", &[1u8; 32], true, Some(b"ticket"));
        let hello = parse_client_hello(&hello_raw[5..]).unwrap();
        let msg = &server_hello_record(hello.session_id, true)[5..];
        let mut wire = Vec::new();
        for b in msg {
            wire.extend_from_slice(&record_of(22, &[*b]));
        }
        wire.extend_from_slice(&record_of(22, &[4, 0]));
        wire.extend_from_slice(&record_of(22, &[0, 7, 0, 0, 0, 1, 0, 1, 1]));
        wire.extend_from_slice(&record_of(20, &[1]));
        let mut parser = ServerFlight::new(false);
        assert!(parser.inspect(&wire, Some(&hello), true).unwrap());
        // Invalid ticket length, duplicate ticket, and truncated ticket.
        let ticket = record_of(22, &[4, 0, 0, 7, 0, 0, 0, 1, 0, 1, 1]);
        let mut bad = ticket.clone();
        let last = bad.len() - 2;
        bad[last] = 2;
        let duplicate = [ticket.as_slice(), ticket.as_slice()].concat();
        let empty = record_of(22, &[4, 0, 0, 0]);
        for invalid_ticket in [bad, duplicate, empty] {
            let mut wire = server_hello_record(hello.session_id, true);
            wire.extend_from_slice(&invalid_ticket);
            wire.extend_from_slice(&record_of(20, &[1]));
            let mut parser = ServerFlight::new(false);
            assert!(parser.inspect(&wire, Some(&hello), true).is_err());
        }
    }

    #[test]
    fn invalid_server_negotiation() {
        let hello_raw = test_hello("entry.test", &[1u8; 32], true, Some(b"ticket"));
        let hello = parse_client_hello(&hello_raw[5..]).unwrap();
        let base = &server_hello_record(hello.session_id, true)[5..];
        let mut duplicate = base.to_vec();
        // Append duplicate EMS extension and fix lengths.
        let ext_total_off = 4 + 2 + 32 + 1 + 32 + 2 + 1;
        let ext_total =
            u16::from_be_bytes([duplicate[ext_total_off], duplicate[ext_total_off + 1]]);
        duplicate[ext_total_off..ext_total_off + 2].copy_from_slice(&(ext_total + 4).to_be_bytes());
        duplicate.extend_from_slice(&[0, 23, 0, 0]);
        let n = (duplicate.len() - 4) as u32;
        duplicate[1..4].copy_from_slice(&n.to_be_bytes()[1..]);
        let mut parser = ServerFlight::new(false);
        assert!(
            parser
                .inspect(&record_of(22, &duplicate), Some(&hello), false)
                .is_err()
        );
        let mut unoffered = base.to_vec();
        let suite_off = 4 + 2 + 32 + 1 + 32;
        unoffered[suite_off..suite_off + 2].copy_from_slice(&0xc030u16.to_be_bytes());
        let mut parser = ServerFlight::new(false);
        assert!(
            parser
                .inspect(&record_of(22, &unoffered), Some(&hello), false)
                .is_err()
        );
    }
}
