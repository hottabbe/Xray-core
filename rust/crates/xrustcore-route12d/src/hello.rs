//! Bounded TLS record reassembly and ClientHello parsing matching Go
//! `tools/route12d/clienthello.go`.

use std::collections::HashSet;

use tokio::io::{AsyncRead, AsyncReadExt};

const RECORD_TYPE_HANDSHAKE: u8 = 22;
const MAX_RECORD_PAYLOAD: usize = 16384;
pub(crate) const EXT_SERVER_NAME: u16 = 0;
pub(crate) const EXT_ALPN: u16 = 16;
pub(crate) const EXT_EMS: u16 = 23;
pub(crate) const EXT_TICKET: u16 = 35;
pub(crate) const EXT_PRE_SHARED_KEY: u16 = 41;
pub(crate) const EXT_EARLY_DATA: u16 = 42;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const EXT_KEY_SHARE: u16 = 51;

#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    #[error("route12d: invalid or unsupported ClientHello")]
    Invalid,
    #[error(
        "route12d: invalid or unsupported ClientHello: too many TLS records before ClientHello"
    )]
    TooManyRecords,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Read-only view of one ClientHello handshake message.
#[derive(Debug)]
pub struct ClientHello<'a> {
    /// Full handshake message (type/length header and body), no record header.
    pub raw: &'a [u8],
    pub session_id: &'a [u8],
    pub session_id_offset: usize,
    pub cipher_suites: &'a [u8],
    pub sni: Option<&'a str>,
    pub alpn: Vec<&'a [u8]>,
    /// `None` when extension 35 is absent; `Some(&[])` when present and empty.
    pub ticket: Option<&'a [u8]>,
    pub ems: bool,
    pub supported_versions: Vec<u16>,
    /// Opaque key_share extension payload until a TLS 1.3 route authenticates.
    pub key_share: Option<&'a [u8]>,
    pub has_psk: bool,
}

impl ClientHello<'_> {
    /// The dedicated `tls13-full` client sends exactly one X25519 key share,
    /// no ALPN, no ticket, no PSK/early data and only TLS 1.3.
    pub fn full_tls13_offer(&self) -> bool {
        self.supported_versions == [0x0304]
            && self.alpn.is_empty()
            && !self.has_psk
            && self.ticket.is_none()
            && self.key_share.is_some_and(|ks| {
                ks.len() == 38 && u16::from_be_bytes([ks[0], ks[1]]) == 36 && tunnel_share(&ks[2..])
            })
    }
}

pub(crate) fn tunnel_share(data: &[u8]) -> bool {
    data.len() == 36
        && u16::from_be_bytes([data[0], data[1]]) == 29
        && u16::from_be_bytes([data[2], data[3]]) == 32
}

/// Validate a configured route SNI exactly like Go `validRouteSNI`.
pub fn valid_route_sni(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 253
        || name.ends_with('.')
        || bytes
            .iter()
            .any(|b| matches!(*b, b' ' | b'\t' | b'\r' | b'\n' | 0 | b'/' | b':' | b'*'))
    {
        return false;
    }
    let mut all_numeric = true;
    for label in name.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return false;
        }
        for &c in lb {
            if !(c.is_ascii_alphanumeric() || c == b'-') {
                return false;
            }
            if !c.is_ascii_digit() {
                all_numeric = false;
            }
        }
    }
    // Go also rejects net.ParseIP(name); under the ASCII alphanumeric/dot
    // restriction above any IP literal is either numeric-only or contains a
    // colon, both already rejected.
    !all_numeric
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

    fn take(&mut self, n: usize) -> Result<&'a [u8], HelloError> {
        if n > self.remaining() {
            return Err(HelloError::Invalid);
        }
        let v = &self.b[self.off..self.off + n];
        self.off += n;
        Ok(v)
    }

    fn u8(&mut self) -> Result<u8, HelloError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, HelloError> {
        let v = self.take(2)?;
        Ok(u16::from_be_bytes([v[0], v[1]]))
    }
}

/// Parse one complete ClientHello handshake message (without TLS record
/// header). Validation and SNI rules mirror Go `parseClientHello`.
pub fn parse_client_hello(raw: &[u8]) -> Result<ClientHello<'_>, HelloError> {
    if raw.len() < 4 || raw[0] != 1 {
        return Err(HelloError::Invalid);
    }
    let msg_len = 4 + ((raw[1] as usize) << 16) + ((raw[2] as usize) << 8) + raw[3] as usize;
    if msg_len != raw.len() {
        return Err(HelloError::Invalid);
    }
    let mut r = Reader::new(&raw[4..]);
    let version = r.u16()?;
    if version != 0x0303 {
        return Err(HelloError::Invalid);
    }
    r.take(32)?;
    let sid_len = r.u8()?;
    if sid_len > 32 {
        return Err(HelloError::Invalid);
    }
    let sid_offset = 4 + 2 + 32 + 1;
    let session_id = r.take(usize::from(sid_len))?;
    let cipher_len = r.u16()?;
    if cipher_len == 0 || cipher_len % 2 != 0 {
        return Err(HelloError::Invalid);
    }
    let cipher_suites = r.take(usize::from(cipher_len))?;
    let comp_len = r.u8()?;
    if comp_len == 0 {
        return Err(HelloError::Invalid);
    }
    let comp = r.take(usize::from(comp_len))?;
    if !comp.contains(&0) {
        return Err(HelloError::Invalid);
    }
    let mut hello = ClientHello {
        raw,
        session_id,
        session_id_offset: sid_offset,
        cipher_suites,
        sni: None,
        alpn: Vec::new(),
        ticket: None,
        ems: false,
        supported_versions: Vec::new(),
        key_share: None,
        has_psk: false,
    };
    if r.remaining() == 0 {
        return Ok(hello);
    }
    let ext_total = usize::from(r.u16()?);
    if ext_total != r.remaining() {
        return Err(HelloError::Invalid);
    }
    let mut seen = HashSet::new();
    while r.remaining() > 0 {
        let ext_type = r.u16()?;
        let ext_len = usize::from(r.u16()?);
        let data = r.take(ext_len)?;
        if !seen.insert(ext_type) {
            return Err(HelloError::Invalid);
        }
        match ext_type {
            EXT_SERVER_NAME => {
                if data.len() < 2 {
                    return Err(HelloError::Invalid);
                }
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                if list_len != data.len() - 2 {
                    return Err(HelloError::Invalid);
                }
                let mut er = Reader::new(&data[2..]);
                let mut sni_count = 0usize;
                let mut sni = None;
                while er.remaining() > 0 {
                    let name_type = er.u8()?;
                    let name_len = usize::from(er.u16()?);
                    let name = er.take(name_len)?;
                    if name_type == 0 {
                        sni_count += 1;
                        let Some(name_str) = std::str::from_utf8(name).ok() else {
                            return Err(HelloError::Invalid);
                        };
                        if sni_count != 1 || !valid_route_sni(name_str) {
                            return Err(HelloError::Invalid);
                        }
                        sni = Some(name_str);
                    }
                }
                if sni_count != 1 {
                    return Err(HelloError::Invalid);
                }
                hello.sni = sni;
            }
            EXT_ALPN => {
                if data.len() < 2 {
                    return Err(HelloError::Invalid);
                }
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                if list_len != data.len() - 2 || list_len == 0 {
                    return Err(HelloError::Invalid);
                }
                let mut er = Reader::new(&data[2..]);
                while er.remaining() > 0 {
                    let n = usize::from(er.u8()?);
                    if n == 0 {
                        return Err(HelloError::Invalid);
                    }
                    hello.alpn.push(er.take(n)?);
                }
            }
            EXT_EMS => {
                if !data.is_empty() {
                    return Err(HelloError::Invalid);
                }
                hello.ems = true;
            }
            EXT_TICKET => {
                hello.ticket = Some(data);
            }
            EXT_PRE_SHARED_KEY | EXT_EARLY_DATA => {
                hello.has_psk = true;
            }
            EXT_KEY_SHARE => {
                hello.key_share = Some(data);
            }
            EXT_SUPPORTED_VERSIONS => {
                if data.len() < 3 {
                    return Err(HelloError::Invalid);
                }
                let list_len = usize::from(data[0]);
                if list_len != data.len() - 1 || list_len % 2 != 0 {
                    return Err(HelloError::Invalid);
                }
                for pair in data[1..].as_chunks::<2>().0 {
                    hello.supported_versions.push(u16::from_be_bytes(*pair));
                }
            }
            _ => {}
        }
    }
    Ok(hello)
}

/// Read complete TLS handshake records until the first ClientHello message is
/// complete. Returns all bytes read (exact record bytes, including trailing
/// bytes in the last record) and the handshake message itself.
pub async fn read_client_hello<R: AsyncRead + Unpin>(
    r: &mut R,
    max_records: usize,
    max_prefix: usize,
    max_message: usize,
) -> Result<(Vec<u8>, Vec<u8>), HelloError> {
    if max_records == 0 || max_prefix == 0 || max_message == 0 {
        return Err(HelloError::Invalid);
    }
    let mut prefix = Vec::new();
    let mut message = Vec::new();
    let mut header = [0u8; 5];
    for _ in 0..max_records {
        r.read_exact(&mut header).await?;
        if header[0] != RECORD_TYPE_HANDSHAKE || header[1] != 3 || !(1..=3).contains(&header[2]) {
            return Err(HelloError::Invalid);
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0
            || length > MAX_RECORD_PAYLOAD
            || prefix
                .len()
                .checked_add(5 + length)
                .is_none_or(|total| total > max_prefix)
        {
            return Err(HelloError::Invalid);
        }
        let start = prefix.len();
        prefix.extend_from_slice(&header);
        prefix.resize(start + 5 + length, 0);
        r.read_exact(&mut prefix[start + 5..]).await?;
        message.extend_from_slice(&prefix[start + 5..]);
        if message.len() < 4 {
            continue;
        }
        if message[0] != 1 {
            return Err(HelloError::Invalid);
        }
        let msg_len =
            4 + ((message[1] as usize) << 16) + ((message[2] as usize) << 8) + message[3] as usize;
        if msg_len > max_message || msg_len < 4 {
            return Err(HelloError::Invalid);
        }
        if message.len() >= msg_len {
            let raw = message[..msg_len].to_vec();
            return Ok((prefix, raw));
        }
    }
    Err(HelloError::TooManyRecords)
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) fn test_hello(
        sni: &str,
        sid: &[u8],
        include_tls13: bool,
        ticket: Option<&[u8]>,
    ) -> Vec<u8> {
        assert_eq!(sid.len(), 32);
        let ext = |kind: u16, data: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + data.len());
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
            out
        };
        let mut extensions = Vec::new();
        if !sni.is_empty() {
            let name = sni.as_bytes();
            let mut sni_data = Vec::with_capacity(5 + name.len());
            sni_data.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
            sni_data.push(0);
            sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(name);
            extensions.extend_from_slice(&ext(0, &sni_data));
        }
        extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
        extensions.extend_from_slice(&ext(23, &[]));
        if let Some(t) = ticket {
            extensions.extend_from_slice(&ext(35, t));
        }
        if include_tls13 {
            extensions.extend_from_slice(&ext(43, &[4, 0x03, 0x04, 0x03, 0x03]));
        } else {
            extensions.extend_from_slice(&ext(43, &[2, 0x03, 0x03]));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(sid);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0xc02fu16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut msg = vec![1, 0, 0, 0];
        let len = body.len() as u32;
        msg[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        record_of(22, &msg)
    }

    pub(crate) fn record_of(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(typ);
        out.extend_from_slice(&[3, 3]);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{record_of, test_hello};
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn parse_fragmented_and_trailing() {
        let raw_record = test_hello("max.ru", &[1u8; 32], true, Some(b"ticket"));
        let msg = &raw_record[5..];
        let mut all = record_of(22, &msg[..1]);
        all.extend_from_slice(&record_of(22, &msg[1..3]));
        all.extend_from_slice(&record_of(22, &msg[3..30]));
        let mut rest = msg[30..].to_vec();
        rest.extend_from_slice(&[9, 8, 7]);
        all.extend_from_slice(&record_of(22, &rest));

        // One byte at a time: models arbitrary TCP splitting.
        struct OneByte<'a> {
            src: &'a [u8],
        }
        impl AsyncRead for OneByte<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.src.is_empty() || buf.remaining() == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.src[..1]);
                self.src = &self.src[1..];
                std::task::Poll::Ready(Ok(()))
            }
        }
        let mut reader = OneByte { src: &all };
        let (prefix, raw) = read_client_hello(&mut reader, 16, 84 << 10, 65536)
            .await
            .unwrap();
        assert_eq!(prefix, all);
        assert_eq!(raw, msg);
        let hello = parse_client_hello(&raw).unwrap();
        assert_eq!(hello.sni, Some("max.ru"));
        assert_eq!(hello.session_id.len(), 32);
        assert_eq!(hello.ticket, Some(&b"ticket"[..]));
        assert!(hello.ems);
        assert_eq!(hello.supported_versions, [0x0304, 0x0303]);
        assert!(!hello.full_tls13_offer());
    }

    #[tokio::test]
    async fn reader_preserves_bytes_after_client_hello() {
        let hello = test_hello("site.test", &[2u8; 32], false, None);
        let mut stream_wire = hello.clone();
        stream_wire.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let mut cursor = std::io::Cursor::new(&stream_wire);
        let (prefix, raw) = read_client_hello(&mut cursor, 16, 84 << 10, 65536)
            .await
            .unwrap();
        assert_eq!(prefix, hello);
        assert_eq!(raw, &hello[5..]);
        assert_eq!(cursor.position() as usize, hello.len());
        let mut tail = Vec::new();
        cursor.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[tokio::test]
    async fn read_limits_and_malformed_records() {
        let hello = test_hello("site.test", &[3u8; 32], false, None);
        // Too many records.
        let msg = &hello[5..];
        let mut fragmented = Vec::new();
        for chunk in msg.chunks(10) {
            fragmented.extend_from_slice(&record_of(22, chunk));
        }
        let mut cursor = std::io::Cursor::new(&fragmented);
        assert!(
            read_client_hello(&mut cursor, 2, 84 << 10, 65536)
                .await
                .is_err()
        );
        // Prefix limit.
        let mut cursor = std::io::Cursor::new(&hello);
        assert!(
            read_client_hello(&mut cursor, 16, hello.len() - 1, 65536)
                .await
                .is_err()
        );
        // Message limit.
        let mut cursor = std::io::Cursor::new(&hello);
        assert!(
            read_client_hello(&mut cursor, 16, 84 << 10, msg.len() - 1)
                .await
                .is_err()
        );
        // Wrong record version/type/zero length.
        for bad in [
            vec![22, 3, 0, 0, 1, 0],
            vec![21, 3, 3, 0, 1, 0],
            vec![22, 3, 3, 0, 0],
            vec![22, 3, 4, 0, 1, 0],
            vec![22, 3, 3, 0x40, 1],
        ] {
            let mut cursor = std::io::Cursor::new(&bad);
            assert!(
                read_client_hello(&mut cursor, 16, 1 << 20, 1 << 20)
                    .await
                    .is_err()
            );
        }
        // Valid record but not a ClientHello message type.
        let mut cursor = std::io::Cursor::new(record_of(22, &[2, 0, 0, 0]));
        assert!(
            read_client_hello(&mut cursor, 16, 84 << 10, 65536)
                .await
                .is_err()
        );
        // Truncated record.
        let mut cursor = std::io::Cursor::new(&hello[..hello.len() - 1]);
        assert!(
            read_client_hello(&mut cursor, 16, 84 << 10, 65536)
                .await
                .is_err()
        );
    }

    #[test]
    fn parse_rejects_bad_hellos() {
        let base = test_hello("site.test", &[1u8; 32], true, None);
        let msg = &base[5..];
        assert!(parse_client_hello(msg).is_ok());
        // Truncated / length mismatch.
        assert!(parse_client_hello(&msg[..msg.len() - 1]).is_err());
        let mut bad = msg.to_vec();
        bad[0] = 2;
        assert!(parse_client_hello(&bad).is_err());
        let mut bad = msg.to_vec();
        bad[5] = 0x02;
        bad[6] = 0x00;
        assert!(parse_client_hello(&bad).is_err()); // legacy_version
        // Session ID > 32.
        let mut bad = msg.to_vec();
        bad[38] = 33;
        assert!(parse_client_hello(&bad).is_err());
        // Duplicate extension.
        let mut duplicate = msg.to_vec();
        let ext_len = duplicate.len() - 61;
        let first_ext = &duplicate[61..].to_vec();
        let _ = ext_len;
        duplicate.extend_from_slice(&first_ext[..4]);
        let total = (duplicate.len() - 61 - 2) as u16;
        // Update extension total and handshake length.
        duplicate[59..61].copy_from_slice(&total.to_be_bytes());
        let n = (duplicate.len() - 4) as u32;
        duplicate[1..4].copy_from_slice(&n.to_be_bytes()[1..]);
        assert!(parse_client_hello(&duplicate).is_err());
        // Invalid SNI.
        let bad_sni = test_hello("127.0.0.1", &[1u8; 32], true, None);
        assert!(parse_client_hello(&bad_sni[5..]).is_err());
        let bad_sni = test_hello("bad..test", &[1u8; 32], true, None);
        assert!(parse_client_hello(&bad_sni[5..]).is_err());
    }

    #[test]
    fn tls13_offer_rules() {
        fn tls13_offer(alpn: &[&[u8]], extra: &[u8]) -> Vec<u8> {
            let ext = |kind: u16, data: &[u8]| -> Vec<u8> {
                let mut out = kind.to_be_bytes().to_vec();
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
                out
            };
            let mut exts = Vec::new();
            let sni = b"entry.test";
            let mut sni_data = (3 + sni.len() as u16).to_be_bytes().to_vec();
            sni_data.push(0);
            sni_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(sni);
            exts.extend_from_slice(&ext(0, &sni_data));
            if !alpn.is_empty() {
                let mut list = Vec::new();
                for p in alpn {
                    list.push(p.len() as u8);
                    list.extend_from_slice(p);
                }
                let mut data = (list.len() as u16).to_be_bytes().to_vec();
                data.extend_from_slice(&list);
                exts.extend_from_slice(&ext(16, &data));
            }
            exts.extend_from_slice(&ext(43, &[2, 0x03, 0x04]));
            let mut share = vec![0, 36, 0, 29, 0, 32];
            share.extend_from_slice(&[9u8; 32]);
            exts.extend_from_slice(&ext(51, &share));
            exts.extend_from_slice(extra);
            let mut body = vec![3, 3];
            body.extend_from_slice(&[0x22; 32]);
            body.push(32);
            body.extend_from_slice(&[0u8; 32]);
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let mut msg = vec![1, 0, 0, 0];
            msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            msg.extend_from_slice(&body);
            record_of(22, &msg)
        }
        let ok = tls13_offer(&[], &[]);
        let h = parse_client_hello(&ok[5..]).unwrap();
        assert!(h.full_tls13_offer());
        let with_alpn = tls13_offer(&[b"h2"], &[]);
        assert!(
            !parse_client_hello(&with_alpn[5..])
                .unwrap()
                .full_tls13_offer()
        );
        // Ticket extension, even empty, is rejected.
        let with_ticket = tls13_offer(&[], &[0, 35, 0, 0]);
        assert!(
            !parse_client_hello(&with_ticket[5..])
                .unwrap()
                .full_tls13_offer()
        );
        // Early data / PSK extension rejected.
        let with_early = tls13_offer(&[], &[0, 42, 0, 0]);
        assert!(
            !parse_client_hello(&with_early[5..])
                .unwrap()
                .full_tls13_offer()
        );
        let with_psk = tls13_offer(&[], &[0, 41, 0, 2, 0, 0]);
        assert!(
            !parse_client_hello(&with_psk[5..])
                .unwrap()
                .full_tls13_offer()
        );
    }
}
