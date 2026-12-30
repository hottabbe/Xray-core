//! A bounded view of an initial ClientHello. Borrow the original handshake
//! for the transcript and REALITY AD; never decode and re-encode it for auth.

use crate::{Error, MAX_HELLO_LEN, P256, P384, Result, X25519, X25519_MLKEM768, keys::EK_LEN};

const TRUNCATED: Error = Error::Hello("truncated field");

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(TRUNCATED)?;
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| TRUNCATED)?,
        ))
    }

    fn vec8(&mut self) -> Result<&'a [u8]> {
        let n = self.take(1)?[0];
        self.take(usize::from(n))
    }

    fn vec16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Hello("unexpected trailing data"))
        }
    }
}

/// Total bytes (header included) advertised by a 4-byte ClientHello header
/// or a 5-byte handshake record header. No allocation or body required.
pub fn agent_len(header: &[u8]) -> Result<usize> {
    match header {
        [1, hi, mid, lo, ..] => {
            let n = u32::from_be_bytes([0, *hi, *mid, *lo]) as usize;
            if n > MAX_HELLO_LEN - 4 {
                return Err(Error::TooLarge);
            }
            if n < 41 {
                return Err(Error::Hello("short ClientHello"));
            }
            Ok(n + 4)
        }
        [22, 3, 1..=3, hi, lo, ..] => {
            let n = usize::from(u16::from_be_bytes([*hi, *lo]));
            if n > MAX_HELLO_LEN {
                return Err(Error::TooLarge);
            }
            if n < 4 {
                return Err(Error::Hello("short record"));
            }
            Ok(n + 5)
        }
        _ => Err(Error::Hello(
            "expected ClientHello or TLS handshake record header",
        )),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct KeyShare<'a> {
    pub group: u16,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct ClientHello<'a> {
    /// Full handshake with type/length, without any TLS record header.
    pub raw: &'a [u8],
    pub random: &'a [u8; 32],
    pub session_id: &'a [u8],
    pub cipher_suites: &'a [u8],
    pub server_name: Option<&'a str>,
    pub supported_versions: Vec<u16>,
    pub key_shares: Vec<KeyShare<'a>>,
    /// Wire order and original extension data, including unknown extensions.
    pub extensions: Vec<(u16, &'a [u8])>,
}

impl<'a> ClientHello<'a> {
    pub fn extension(&self, code: u16) -> Option<&'a [u8]> {
        self.extensions.iter().find(|e| e.0 == code).map(|e| e.1)
    }

    pub fn key_share(&self, group: u16) -> Option<&'a [u8]> {
        self.key_shares
            .iter()
            .find(|k| k.group == group)
            .map(|k| k.data)
    }
}

fn server_name(data: &[u8]) -> Result<&str> {
    let mut ext = Reader(data);
    let mut names = Reader(ext.vec16()?);
    ext.end()?;
    if names.take(1)? != [0] {
        return Err(Error::Hello("SNI type"));
    }
    let name = std::str::from_utf8(names.vec16()?).map_err(|_| Error::Hello("SNI encoding"))?;
    names.end()?;
    if name.is_empty() || crate::hello::sni(name).ok() != Some(name) {
        return Err(Error::Hello("invalid SNI"));
    }
    Ok(name)
}

fn key_shares(data: &[u8]) -> Result<Vec<KeyShare<'_>>> {
    let mut ext = Reader(data);
    let mut shares = Reader(ext.vec16()?);
    ext.end()?;
    let mut result = Vec::new();
    while !shares.0.is_empty() {
        let group = shares.u16()?;
        let data = shares.vec16()?;
        if result.len() >= 32 || result.iter().any(|k: &KeyShare<'_>| k.group == group) {
            return Err(Error::Hello("excess or duplicate key share"));
        }
        if data.is_empty()
            || (group == X25519 && data.len() != 32)
            || (group == X25519_MLKEM768 && data.len() != EK_LEN + 32)
            || (group == P256 && (data.len() != 65 || data[0] != 4))
            || (group == P384 && (data.len() != 97 || data[0] != 4))
        {
            return Err(Error::KeyShare);
        }
        result.push(KeyShare { group, data });
    }
    Ok(result)
}

fn versions(data: &[u8]) -> Result<Vec<u16>> {
    let mut ext = Reader(data);
    let list = ext.vec8()?;
    ext.end()?;
    if list.is_empty() || !list.len().is_multiple_of(2) {
        return Err(Error::Hello("supported_versions length"));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_be_bytes)
        .collect())
}

/// Accept exactly one complete initial handshake, bare or in one TLS record.
/// A stream driver must reassemble fragmented handshakes before calling this.
pub fn parse_client_hello(input: &[u8]) -> Result<ClientHello<'_>> {
    if input.len() > MAX_HELLO_LEN + 5 {
        return Err(Error::TooLarge);
    }
    if agent_len(input)? != input.len() {
        return Err(Error::Hello("framing length mismatch"));
    }
    let raw = if input[0] == 22 { &input[5..] } else { input };
    if raw.first() != Some(&1) || agent_len(raw)? != raw.len() {
        return Err(Error::Hello("expected exactly one ClientHello"));
    }
    let mut r = Reader(&raw[4..]);
    if r.u16()? != 0x0303 {
        return Err(Error::Hello("legacy_version"));
    }
    let random = r.take(32)?.try_into().map_err(|_| TRUNCATED)?;
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return Err(Error::Hello("session ID length"));
    }
    let cipher_suites = r.vec16()?;
    if cipher_suites.is_empty() || !cipher_suites.len().is_multiple_of(2) {
        return Err(Error::Hello("cipher suites length"));
    }
    if r.vec8()? != [0] {
        return Err(Error::Hello("compression methods"));
    }
    let mut hello = ClientHello {
        raw,
        random,
        session_id,
        cipher_suites,
        server_name: None,
        supported_versions: Vec::new(),
        key_shares: Vec::new(),
        extensions: Vec::new(),
    };
    if r.0.is_empty() {
        return Ok(hello);
    }
    let mut exts = Reader(r.vec16()?);
    r.end()?;
    while !exts.0.is_empty() {
        let code = exts.u16()?;
        let data = exts.vec16()?;
        if hello.extensions.len() >= 128 || hello.extension(code).is_some() {
            return Err(Error::Hello("excess or duplicate extension"));
        }
        match code {
            0 => hello.server_name = Some(server_name(data)?),
            43 => hello.supported_versions = versions(data)?,
            51 => hello.key_shares = key_shares(data)?,
            41 if !exts.0.is_empty() => return Err(Error::Hello("pre_shared_key must be last")),
            _ => {}
        }
        hello.extensions.push((code, data));
    }
    Ok(hello)
}
