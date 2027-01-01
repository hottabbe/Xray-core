//! Wire formats for the REALITY subset of TLS 1.3. All transcript inputs
//! include the uint8 type and uint24 length; none include record headers.

use xrustcore_utls::{ALPS, ALPS_NEW, ClientHello, Error as UtlsError, MAX_HELLO_LEN};

use crate::{CipherSuite, Error, Result, ServerOptions};

pub(crate) const SERVER_HELLO: u8 = 2;
pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const CERTIFICATE: u8 = 11;
pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const FINISHED: u8 = 20;
pub(crate) const KEY_UPDATE: u8 = 24;
pub(crate) const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
pub(crate) const COMPRESSED_CERTIFICATE: u8 = 25;
pub(crate) const HRR: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
pub(crate) const INVALID: Error = Error::Protocol("invalid TLS handshake encoding");

// Body limits, independent of the 16 KiB record limit. Match Go's
// maxHandshakeCertificateMsg and maxHandshake for the larger messages.
const MAX_CERTIFICATE: usize = 256 * 1024;
fn limit(kind: u8) -> usize {
    match kind {
        CERTIFICATE => MAX_CERTIFICATE,
        CERTIFICATE_REQUEST | CERTIFICATE_VERIFY | ENCRYPTED_EXTENSIONS => 64 * 1024,
        FINISHED => 48,
        _ => MAX_HELLO_LEN - 4,
    }
}

pub(crate) fn message(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > limit(kind) {
        return Err(INVALID);
    }
    let mut raw = vec![kind];
    put24(&mut raw, body)?;
    Ok(raw)
}

fn put24(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    if data.len() > MAX_CERTIFICATE {
        return Err(INVALID);
    }
    let [_, hi, mid, lo] = (data.len() as u32).to_be_bytes();
    out.extend([hi, mid, lo]);
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn put16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let n = u16::try_from(data.len()).map_err(|_| INVALID)?;
    out.extend(n.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn extension(out: &mut Vec<u8>, id: u16, data: &[u8]) -> Result<()> {
    out.extend(id.to_be_bytes());
    put16(out, data)
}

pub(crate) fn size(raw: &[u8]) -> Result<usize> {
    let [kind, hi, mid, lo, ..] = raw else {
        return Err(INVALID);
    };
    let n = u32::from_be_bytes([0, *hi, *mid, *lo]) as usize;
    if n > limit(*kind) {
        return Err(Error::Protocol("oversized TLS handshake message"));
    }
    Ok(n + 4)
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (field, rest) = self.0.split_at_checked(n).ok_or(INVALID)?;
        self.0 = rest;
        Ok(field)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        let [value] = self.take(1)? else {
            return Err(INVALID);
        };
        Ok(*value)
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| INVALID)?,
        ))
    }

    pub(crate) fn vec8(&mut self) -> Result<&'a [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    pub(crate) fn vec16(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    pub(crate) fn vec24(&mut self) -> Result<&'a [u8]> {
        let [hi, mid, lo] = self.take(3)? else {
            return Err(INVALID);
        };
        self.take(u32::from_be_bytes([0, *hi, *mid, *lo]) as usize)
    }

    pub(crate) fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(INVALID)
        }
    }

    pub(crate) fn extensions(&mut self) -> Result<Vec<(u16, &'a [u8])>> {
        let mut r = Reader(self.vec16()?);
        self.end()?;
        let mut exts = Vec::new();
        while !r.0.is_empty() {
            let id = r.u16()?;
            if exts.len() >= 16 || exts.iter().any(|&(code, _)| code == id) {
                return Err(Error::Protocol("excess or duplicate server extension"));
            }
            exts.push((id, r.vec16()?));
        }
        Ok(exts)
    }
}

pub(crate) fn vector(bytes: &[u8]) -> Result<&[u8]> {
    let mut r = Reader(bytes);
    let items = r.vec16()?;
    r.end()?;
    if items.is_empty() {
        return Err(INVALID);
    }
    Ok(items)
}

pub(crate) fn contains(bytes: &[u8], id: u16) -> bool {
    bytes.as_chunks::<2>().0.contains(&id.to_be_bytes())
}

/// Xray doesn't configure a client identity for these handshakes. Validate
/// the request before answering with an empty Certificate (RFC 8446 §4.4.2).
pub(crate) fn certificate_request(body: &[u8], tls13: bool) -> Result<()> {
    let mut r = Reader(body);
    let (schemes, authorities) = if tls13 {
        if !r.vec8()?.is_empty() {
            return Err(INVALID);
        }
        let mut schemes = None;
        let mut authorities = &[][..];
        for (code, data) in r.extensions()? {
            match code {
                13 => schemes = Some(vector(data)?),
                47 => authorities = vector(data)?,
                _ => {}
            }
        }
        (schemes.ok_or(INVALID)?, authorities)
    } else {
        if r.vec8()?.is_empty() {
            return Err(INVALID);
        }
        let schemes = r.vec16()?;
        let authorities = r.vec16()?;
        r.end()?;
        (schemes, authorities)
    };
    if schemes.is_empty() || !schemes.len().is_multiple_of(2) {
        return Err(INVALID);
    }
    let mut names = Reader(authorities);
    while !names.0.is_empty() {
        if names.vec16()?.is_empty() {
            return Err(INVALID);
        }
    }
    Ok(())
}

pub(crate) fn offered_groups<'a>(hello: &ClientHello<'a>) -> Result<&'a [u8]> {
    if hello.extension(51).is_none() {
        return Err(Error::Protocol("missing key_share"));
    }
    if hello.extension(41).is_some() && hello.extension(45).is_none() {
        return Err(Error::Protocol("missing psk_key_exchange_modes"));
    }
    if hello.extension(42).is_some() {
        return Err(Error::Protocol("early data is unsupported"));
    }
    let groups = vector(hello.extension(10).ok_or(INVALID)?)?;
    let signatures = vector(hello.extension(13).ok_or(INVALID)?)?;
    if !groups.len().is_multiple_of(2) || !signatures.len().is_multiple_of(2) {
        return Err(INVALID);
    }
    Ok(groups)
}

pub(crate) fn select(
    hello: &ClientHello<'_>,
    options: &ServerOptions,
) -> Result<(CipherSuite, u16)> {
    let groups = offered_groups(hello)?;
    select_group(hello, options, groups)
}

pub(crate) fn select_group(
    hello: &ClientHello<'_>,
    options: &ServerOptions,
    groups: &[u8],
) -> Result<(CipherSuite, u16)> {
    let suite = options
        .suites
        .iter()
        .copied()
        .find(|&suite| contains(hello.cipher_suites, suite as u16))
        .ok_or(Error::Protocol("no shared TLS 1.3 cipher suite"))?;
    let matching = options
        .groups
        .iter()
        .copied()
        .filter(|&group| contains(groups, group));
    // Go TLS 1.3 prioritizes PQ, then a first-flight share, then the
    // server's registry order. This can deliberately trigger a PQ retry.
    let group = matching
        .min_by_key(|&g| {
            (
                !rustls::NamedGroup::from(g).post_quantum_secure(),
                hello.key_share(g).is_none(),
            )
        })
        .ok_or(Error::Protocol("no shared TLS 1.3 group"))?;
    Ok((suite, group))
}

pub(crate) fn server_hello(
    hello: &ClientHello<'_>,
    suite: CipherSuite,
    group: u16,
    share: &[u8],
) -> Result<Vec<u8>> {
    server_hello_with_extension(hello, suite, group, share, None)
}

pub(crate) fn server_hello_with_extension(
    hello: &ClientHello<'_>,
    suite: CipherSuite,
    group: u16,
    share: &[u8],
    extra: Option<(u16, &[u8])>,
) -> Result<Vec<u8>> {
    let mut random = HRR;
    if !share.is_empty() {
        getrandom::fill(&mut random).map_err(|_| UtlsError::Entropy)?;
    }
    let mut body = vec![3, 3];
    body.extend(random);
    body.push(hello.session_id.len() as u8);
    body.extend_from_slice(hello.session_id);
    body.extend((suite as u16).to_be_bytes());
    body.push(0);
    let mut exts = Vec::new();
    extension(&mut exts, 43, &[3, 4])?;
    let mut key = group.to_be_bytes().to_vec();
    if !share.is_empty() {
        put16(&mut key, share)?;
    }
    extension(&mut exts, 51, &key)?;
    if let Some((id, data)) = extra {
        extension(&mut exts, id, data)?;
    }
    put16(&mut body, &exts)?;
    message(SERVER_HELLO, &body)
}

pub(crate) fn server_prefix<'a>(
    body: &'a [u8],
    offer: &ClientHello<'_>,
    retry: bool,
) -> Result<(CipherSuite, Reader<'a>)> {
    let mut r = Reader(body);
    if r.u16()? != 0x0303 {
        return Err(Error::Protocol("invalid ServerHello legacy_version"));
    }
    let random = r.take(32)?;
    if (random == HRR) != retry {
        return Err(Error::Protocol("unexpected HelloRetryRequest"));
    }
    if random.ends_with(b"DOWNGRD\x01") || random.ends_with(b"DOWNGRD\0") {
        return Err(Error::Protocol("TLS downgrade marker"));
    }
    if r.vec8()? != offer.session_id {
        return Err(Error::Protocol("wrong session ID echo"));
    }
    let id = r.u16()?;
    let suite = CipherSuite::ALL
        .into_iter()
        .find(|&s| s as u16 == id && contains(offer.cipher_suites, id))
        .ok_or(Error::Protocol("invalid server cipher suite"))?;
    if r.take(1)? != [0] {
        return Err(Error::Protocol("invalid server compression"));
    }
    Ok((suite, r))
}

pub(crate) fn parse_server_hello<'a>(
    body: &'a [u8],
    offer: &ClientHello<'_>,
) -> Result<(CipherSuite, u16, &'a [u8])> {
    let (suite, mut r) = server_prefix(body, offer, false)?;
    let mut share = None;
    let mut version = false;
    for (code, data) in r.extensions()? {
        match code {
            43 if data == [3, 4] => version = true,
            51 => {
                let mut key = Reader(data);
                let group = key.u16()?;
                if offer.key_share(group).is_none() {
                    return Err(Error::Protocol("unoffered key share"));
                }
                share = Some((suite, group, key.vec16()?));
                key.end()?;
            }
            _ => return Err(Error::Protocol("unsupported ServerHello extension")),
        }
    }
    if !version {
        return Err(Error::Protocol("missing TLS 1.3 supported_versions"));
    }
    share.ok_or(Error::Protocol("missing ServerHello key share"))
}

pub(crate) fn protocols(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader(vector(data)?);
    let mut names = Vec::new();
    while !r.0.is_empty() {
        let name = r.vec8()?;
        if name.is_empty() || names.len() >= 128 {
            return Err(INVALID);
        }
        names.push(name);
    }
    Ok(names)
}

pub(crate) fn select_alpn(
    hello: &ClientHello<'_>,
    options: &ServerOptions,
) -> Result<Option<Vec<u8>>> {
    let Some(data) = hello.extension(16) else {
        return Ok(None);
    };
    let offered = protocols(data)?;
    if options.alpn.is_empty() {
        return Ok(None);
    }
    options
        .alpn
        .iter()
        .find(|p| offered.contains(&p.as_slice()))
        .cloned()
        .map(Some)
        .ok_or(Error::Protocol("no common ALPN"))
}

pub(crate) fn encrypted_extensions(
    sni: bool,
    alpn: Option<&[u8]>,
    extra: Option<(u16, &[u8])>,
) -> Result<Vec<u8>> {
    let mut exts = Vec::new();
    if let Some(protocol) = alpn {
        let mut name = vec![u8::try_from(protocol.len()).map_err(|_| INVALID)?];
        name.extend_from_slice(protocol);
        let mut list = Vec::new();
        put16(&mut list, &name)?;
        extension(&mut exts, 16, &list)?;
    }
    if sni {
        extension(&mut exts, 0, &[])?;
    }
    if let Some((id, data)) = extra {
        extension(&mut exts, id, data)?;
    }
    let mut body = Vec::new();
    put16(&mut body, &exts)?;
    message(ENCRYPTED_EXTENSIONS, &body)
}

pub(crate) struct Extensions<'a> {
    pub alpn: Option<Vec<u8>>,
    pub alps: Option<(u16, &'a [u8])>,
}

pub(crate) fn parse_encrypted_extensions<'a>(
    body: &'a [u8],
    hello: &ClientHello<'_>,
) -> Result<Extensions<'a>> {
    let mut alpn = None;
    let mut alps = None;
    for (id, data) in Reader(body).extensions()? {
        let offered = hello
            .extension(id)
            .ok_or(Error::Protocol("unsolicited extension"))?;
        match id {
            0 if data.is_empty() => {}
            16 => {
                let selected = protocols(data)?;
                if selected.len() != 1 || !protocols(offered)?.contains(&selected[0]) {
                    return Err(Error::Protocol("invalid ALPN selection"));
                }
                alpn = Some(selected[0].to_vec());
            }
            ALPS | ALPS_NEW
                if alps.is_none() && protocols(offered)?.contains(&b"h2".as_slice()) =>
            {
                alps = Some((id, data));
            }
            // RFC 8446 §4.2.7: advisory supported_groups from the server.
            10 if vector(data)?.len().is_multiple_of(2) => {}
            // GREASE clients check syntax but never cache or use retry_configs.
            ENCRYPTED_CLIENT_HELLO if offered.first() == Some(&0) => {
                crate::ech::check_config_list(data)?;
            }
            _ => return Err(Error::Protocol("unsupported EncryptedExtensions field")),
        }
    }
    if alps.is_some() && alpn.as_deref() != Some(b"h2") {
        return Err(Error::Protocol("ALPS without matching ALPN"));
    }
    Ok(Extensions { alpn, alps })
}

pub(crate) fn certificate(der: &[u8]) -> Result<Vec<u8>> {
    certificate_chain([der])
}

pub(crate) fn certificate_chain<'a>(chain: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>> {
    server_certificate(chain, None)
}

pub(crate) fn server_certificate<'a>(
    chain: impl IntoIterator<Item = &'a [u8]>,
    staple: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut entry = Vec::new();
    for (index, der) in chain.into_iter().enumerate() {
        put24(&mut entry, der)?;
        if index == 0
            && let Some(response) = staple.filter(|s| !s.is_empty())
        {
            // RFC 8446 §4.4.2.1: CertificateStatus belongs to the leaf entry.
            let mut status = vec![1]; // ocsp
            put24(&mut status, response)?;
            let mut extensions = Vec::new();
            extension(&mut extensions, 5, &status)?;
            put16(&mut entry, &extensions)?;
        } else {
            entry.extend([0, 0]);
        }
        if entry.len() > MAX_CERTIFICATE - 4 {
            return Err(INVALID);
        }
    }
    let mut body = vec![0];
    put24(&mut body, &entry)?;
    message(CERTIFICATE, &body)
}

pub(crate) fn client_certificate(body: &[u8]) -> Result<Vec<&[u8]>> {
    let mut cert = Reader(body);
    if !cert.vec8()?.is_empty() {
        return Err(Error::Protocol("unsupported client certificate context"));
    }
    let mut entries = Reader(cert.vec24()?);
    cert.end()?;
    let mut chain = Vec::new();
    while !entries.0.is_empty() {
        let der = entries.vec24()?;
        let extensions = entries.vec16()?;
        if chain.len() >= 32 || der.is_empty() {
            return Err(INVALID);
        }
        if !extensions.is_empty() {
            return Err(Error::Protocol("unsolicited client certificate extension"));
        }
        chain.push(der);
    }
    Ok(chain)
}

pub(crate) fn leaf(body: &[u8]) -> Result<&[u8]> {
    let mut cert = Reader(body);
    if !cert.vec8()?.is_empty() {
        return Err(INVALID);
    }
    let mut entries = Reader(cert.vec24()?);
    cert.end()?;
    let der = entries.vec24()?;
    if der.is_empty() || !entries.vec16()?.is_empty() {
        return Err(INVALID);
    }
    entries.end()?;
    Ok(der)
}

// xtls/reality always selects Ed25519 for its authenticated leaf, including
// for browser profiles which don't list 0x0807 in signature_algorithms.
pub(crate) fn certificate_verify(sig: &[u8; 64]) -> Result<Vec<u8>> {
    let mut body = vec![8, 7];
    put16(&mut body, sig)?;
    message(CERTIFICATE_VERIFY, &body)
}

pub(crate) fn signature(body: &[u8]) -> Result<&[u8]> {
    match body {
        [8, 7, 0, 64, sig @ ..] if sig.len() == 64 => Ok(sig),
        _ => Err(Error::Protocol("invalid Ed25519 CertificateVerify")),
    }
}
