use rustls::{
    DigitallySignedStruct,
    crypto::hpke::{EncapsulatedSecret, HpkeOpener},
    internal::msgs::codec::Codec,
    pki_types::{CertificateDer, UnixTime},
    server::danger::ClientCertVerifier,
    sign::CertifiedKey,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_utls::{ClientHello, parse_client_hello, server_key_share};

use super::{ServerKeys, hpke};
use crate::{
    Error, Result, ServerOptions,
    crypto::Handshake,
    handshake::{Flight, finished, send, verify_finished},
    messages::{
        self, CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_VERIFY, ENCRYPTED_CLIENT_HELLO,
        FINISHED, INVALID, Reader, extension, message, put16, vector,
    },
    record, retry,
    stream::Stream,
};

const OUTER_EXTENSIONS: u16 = 0xfd00;

/// Only created by opening an authenticated ECH payload.
pub struct Inner {
    hello: Vec<u8>,
    ech: Ech,
}

enum Ech {
    Outer {
        opener: Box<dyn HpkeOpener>,
        kdf: u16,
        aead: u16,
        config_id: u8,
    },
    Inner,
}

pub struct Negotiated {
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// DER leaf certificate presented by an authenticated client, if any.
    pub peer_certificate: Option<Vec<u8>>,
}

pub type ServerStream<S> = Stream<S, Negotiated>;

struct ParsedEch<'a> {
    kind: u8,
    kdf: u16,
    aead: u16,
    config_id: u8,
    enc: &'a [u8],
    payload: &'a [u8],
}

fn parse_ech(data: &[u8]) -> Result<ParsedEch<'_>> {
    let mut r = Reader(data);
    let kind = r.take(1)?[0];
    if kind == 1 {
        r.end()?;
        return Ok(ParsedEch {
            kind,
            kdf: 0,
            aead: 0,
            config_id: 0,
            enc: &[],
            payload: &[],
        });
    }
    if kind != 0 {
        return Err(INVALID);
    }
    let kdf = r.u16()?;
    let aead = r.u16()?;
    let config_id = r.take(1)?[0];
    let enc = r.vec16()?;
    let payload = r.vec16()?;
    r.end()?;
    Ok(ParsedEch {
        kind,
        kdf,
        aead,
        config_id,
        enc,
        payload,
    })
}

fn outer_aad(outer: &ClientHello<'_>, payload: &[u8]) -> Result<Vec<u8>> {
    // ECH is a field in the outer ClientHello. Locate the exact byte range
    // by layout, even if the ciphertext occurs elsewhere too.
    let mut aad = outer.raw[4..].to_vec();
    let trailing: usize = outer
        .extensions
        .iter()
        .rev()
        .take_while(|(code, _)| *code != ENCRYPTED_CLIENT_HELLO)
        .map(|(_, v)| v.len() + 4)
        .sum();
    let end = aad.len().checked_sub(trailing).ok_or(INVALID)?;
    let start = end.checked_sub(payload.len()).ok_or(INVALID)?;
    aad.get_mut(start..end).ok_or(INVALID)?.fill(0);
    Ok(aad)
}

impl ServerKeys {
    /// None means ordinary TLS, GREASE or an unknown config. In that case
    /// the caller may pass the unmodified outer records to a TLS acceptor.
    pub fn open(&self, raw: &[u8]) -> Result<Option<Inner>> {
        let outer = parse_client_hello(raw)?;
        let Some(data) = outer.extension(ENCRYPTED_CLIENT_HELLO) else {
            return Ok(None);
        };
        let parsed = parse_ech(data)?;
        if parsed.kind == 1 {
            validate_inner(&outer)?;
            return Ok(Some(Inner {
                hello: outer.raw.to_vec(),
                ech: Ech::Inner,
            }));
        }
        if self.0.is_empty() {
            return Ok(None);
        }
        let Some(suite) = hpke::SUITES.iter().find(|suite| {
            let sym = suite.suite().sym;
            u16::from(sym.kdf_id) == parsed.kdf && u16::from(sym.aead_id) == parsed.aead
        }) else {
            return Err(Error::Protocol("unsupported ECH HPKE suite"));
        };
        let enc = EncapsulatedSecret(parsed.enc.to_vec());
        let aad = outer_aad(&outer, parsed.payload)?;
        for key in &self.0 {
            if key.id != parsed.config_id || !key.suites.contains(&suite.suite().sym) {
                continue;
            }
            let Ok(mut opener) = suite.setup_opener(&enc, &key.info, &key.secret) else {
                continue;
            };
            let Ok(encoded) = opener.open(&aad, parsed.payload) else {
                continue;
            };
            return Ok(Some(Inner {
                hello: reconstruct(&outer, &encoded)?,
                ech: Ech::Outer {
                    opener,
                    kdf: parsed.kdf,
                    aead: parsed.aead,
                    config_id: parsed.config_id,
                },
            }));
        }
        Ok(None)
    }
}

fn validate_inner(hello: &ClientHello<'_>) -> Result<()> {
    if hello.extension(ENCRYPTED_CLIENT_HELLO) != Some(&[1])
        || !hello.supported_versions.contains(&0x0304)
        || hello.supported_versions.iter().any(|&v| v < 0x0304)
        || hello.extension(42).is_some()
    {
        return Err(INVALID);
    }
    Ok(())
}

fn reconstruct(outer: &ClientHello<'_>, encoded: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader(encoded);
    let mut body = r.take(34)?.to_vec();
    if !r.vec8()?.is_empty() {
        return Err(INVALID);
    }
    body.push(outer.session_id.len() as u8);
    body.extend(outer.session_id);
    put16(&mut body, r.vec16()?)?;
    if r.vec8()? != [0] {
        return Err(INVALID);
    }
    body.extend([1, 0]);
    let mut fields = Reader(r.vec16()?);
    if r.0.iter().any(|&v| v != 0) {
        return Err(INVALID);
    }
    let mut exts = Vec::new();
    let mut compressed = false;
    while !fields.0.is_empty() {
        let code = fields.u16()?;
        let value = fields.vec16()?;
        if code != OUTER_EXTENSIONS {
            extension(&mut exts, code, value)?;
            continue;
        }
        if compressed {
            return Err(INVALID);
        }
        compressed = true;
        let mut refs = Reader(value);
        let mut ids = Reader(refs.vec8()?);
        refs.end()?;
        if ids.0.is_empty() {
            return Err(INVALID);
        }
        // References must occur in order, at most once, and never point
        // at encrypted_client_hello itself (RFC 9849 §5.1).
        let mut available = outer.extensions.iter();
        while !ids.0.is_empty() {
            let id = ids.u16()?;
            if matches!(id, ENCRYPTED_CLIENT_HELLO | OUTER_EXTENSIONS) {
                return Err(INVALID);
            }
            let (_, bytes) = available.find(|(code, _)| *code == id).ok_or(INVALID)?;
            extension(&mut exts, id, bytes)?;
        }
    }
    put16(&mut body, &exts)?;
    let raw = message(1, &body)?;
    let hello = parse_client_hello(&raw)?;
    validate_inner(&hello)?;
    Ok(raw)
}

fn illegal_client_hello_change(first: &ClientHello<'_>, second: &ClientHello<'_>) -> bool {
    // RFC 8446 §4.1.2 / Go crypto/tls illegalClientHelloChange. Only
    // key_share, cookie, early_data (rejected separately) and PSK binders
    // may change after HelloRetryRequest.
    if first.supported_versions != second.supported_versions
        || first.cipher_suites != second.cipher_suites
        || first.raw.get(4..6) != second.raw.get(4..6)
        || first.random != second.random
        || first.session_id != second.session_id
        || first.server_name != second.server_name
        || [5u16, 18]
            .into_iter()
            .any(|id| first.extension(id).is_some() != second.extension(id).is_some())
    {
        return true;
    }
    [10u16, 11, 13, 16, 35, 44, 45, 50, 0xff01]
        .into_iter()
        .any(|id| first.extension(id) != second.extension(id))
}

fn certificate_request(verifier: &dyn ClientCertVerifier) -> Result<Vec<u8>> {
    let schemes = verifier.supported_verify_schemes();
    if schemes.is_empty() {
        return Err(Error::Protocol("no client certificate signature schemes"));
    }
    let mut list = Vec::with_capacity(schemes.len() * 2);
    for scheme in schemes {
        list.extend_from_slice(&u16::from(scheme).to_be_bytes());
    }
    let mut sig_algs = Vec::new();
    put16(&mut sig_algs, &list)?;
    let mut exts = Vec::new();
    extension(&mut exts, 13, &sig_algs)?;
    let authorities = verifier.root_hint_subjects();
    if !authorities.is_empty() {
        let mut names = Vec::new();
        for name in authorities {
            put16(&mut names, name.as_ref())?;
        }
        let mut data = Vec::new();
        put16(&mut data, &names)?;
        extension(&mut exts, 47, &data)?;
    }
    let mut body = vec![0];
    put16(&mut body, &exts)?;
    message(CERTIFICATE_REQUEST, &body)
}

impl Inner {
    pub fn server_name(&self) -> Result<Option<&str>> {
        Ok(parse_client_hello(&self.hello)?.server_name)
    }

    /// Full TLS 1.3 on the reconstructed inner transcript, including
    /// HelloRetryRequest and optional client certificate authentication.
    /// Early data and PSK resumption are not supported; a PSK offer is
    /// ignored and a full handshake is performed.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        mut io: S,
        options: &ServerOptions,
        key: &CertifiedKey,
    ) -> Result<ServerStream<S>> {
        let Inner {
            hello: mut hello_raw,
            mut ech,
        } = self;
        let (suite, group, alpn) = {
            let hello = parse_client_hello(&hello_raw)?;
            let (suite, group) = messages::select(&hello, options)?;
            let alpn = messages::select_alpn(&hello, options)?;
            (suite, group, alpn)
        };
        let mut prefix = Vec::new();
        let mut retried = false;
        let need_retry = {
            let hello = parse_client_hello(&hello_raw)?;
            hello.key_share(group).is_none()
        };
        if need_retry {
            let hrr = {
                let hello = parse_client_hello(&hello_raw)?;
                let mut hrr =
                    messages::server_hello_with_ech(&hello, suite, group, &[], Some(&[0; 8]))?;
                Handshake::confirm_ech_hrr(suite, &hello, &mut hrr)?;
                prefix = retry::transcript_prefix(suite, &hello_raw, &hrr)?;
                hrr
            };
            let mut out = record::plain_handshake(&hrr)?;
            out.extend_from_slice(record::DUMMY_CCS);
            io.write_all(&out).await?;
            io.flush().await?;

            let second_outer = Flight::default().read(&mut io, None, 1).await?;
            let second_inner = match &mut ech {
                Ech::Outer {
                    opener,
                    kdf,
                    aead,
                    config_id,
                } => {
                    let outer = parse_client_hello(&second_outer)?;
                    let data = outer
                        .extension(ENCRYPTED_CLIENT_HELLO)
                        .ok_or(Error::Protocol(
                            "second ECH ClientHello is missing encrypted_client_hello",
                        ))?;
                    let parsed = parse_ech(data)?;
                    if parsed.kind != 0
                        || parsed.kdf != *kdf
                        || parsed.aead != *aead
                        || parsed.config_id != *config_id
                        || !parsed.enc.is_empty()
                    {
                        return Err(Error::Protocol("inconsistent second ECH ClientHello"));
                    }
                    let aad = outer_aad(&outer, parsed.payload)?;
                    let encoded = opener
                        .open(&aad, parsed.payload)
                        .map_err(|_| Error::Protocol("failed to decrypt second ECH ClientHello"))?;
                    reconstruct(&outer, &encoded)?
                }
                Ech::Inner => {
                    let ok = {
                        let outer = parse_client_hello(&second_outer)?;
                        outer.extension(ENCRYPTED_CLIENT_HELLO) == Some(&[1])
                    };
                    if !ok {
                        return Err(Error::Protocol(
                            "second ECH ClientHello changed extension type",
                        ));
                    }
                    second_outer
                }
            };
            {
                let first = parse_client_hello(&hello_raw)?;
                let second = parse_client_hello(&second_inner)?;
                if second.key_shares.len() != 1 || second.key_shares[0].group != group {
                    return Err(Error::Protocol(
                        "unexpected client key share after HelloRetryRequest",
                    ));
                }
                if second.extension(42).is_some() {
                    return Err(Error::Protocol("early data after HelloRetryRequest"));
                }
                if illegal_client_hello_change(&first, &second) {
                    return Err(Error::Protocol(
                        "client illegally modified second ClientHello",
                    ));
                }
            }
            hello_raw = second_inner;
            retried = true;
        }

        let hello = parse_client_hello(&hello_raw)?;
        let offered = hello.key_share(group).ok_or(if retried {
            Error::Protocol("missing key share after HelloRetryRequest")
        } else {
            Error::Protocol("ECH requires a first-flight key share")
        })?;
        let share = server_key_share(group, offered)?;
        let mut sh = messages::server_hello(&hello, suite, group, &share.data)?;
        if prefix.is_empty() {
            Handshake::confirm_ech(suite, &hello, &mut sh)?;
        } else {
            Handshake::confirm_ech_with_prefix(suite, &prefix, &hello, &mut sh)?;
        }
        let mut hs = Handshake::new_with_prefix(suite, &share.secret, &prefix, hello.raw, &sh)?;
        let mut out = record::plain_handshake(&sh)?;
        if !retried && !hello.session_id.is_empty() {
            out.extend_from_slice(record::DUMMY_CCS);
        }
        let ee =
            messages::encrypted_extensions(hello.server_name.is_some(), alpn.as_deref(), None)?;
        send(&mut hs, &mut out, &ee)?;
        let verifier = options
            .client_cert_verifier
            .as_deref()
            .filter(|v| v.offer_client_auth());
        if let Some(verifier) = verifier {
            let request = certificate_request(verifier)?;
            send(&mut hs, &mut out, &request)?;
        }
        let cert = messages::certificate_chain(key.cert.iter().map(AsRef::as_ref))?;
        send(&mut hs, &mut out, &cert)?;
        let schemes: Vec<_> = vector(hello.extension(13).ok_or(INVALID)?)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .filter(|id| matches!(id, 0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b))
            .map(rustls::SignatureScheme::from)
            .collect();
        let signer = key
            .key
            .choose_scheme(&schemes)
            .ok_or(Error::Protocol("no ECH signing algorithm"))?;
        let mut signed = vec![0x20; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(hs.hash().as_ref());
        let mut cv = u16::from(signer.scheme()).to_be_bytes().to_vec();
        put16(&mut cv, &signer.sign(&signed)?)?;
        send(&mut hs, &mut out, &message(CERTIFICATE_VERIFY, &cv)?)?;
        let fin = finished(&hs.server, &hs)?;
        send(&mut hs, &mut out, &fin)?;
        io.write_all(&out).await?;
        io.flush().await?;

        let (rx, tx) = hs.application()?;
        let mut flight = Flight::default();
        let mut peer_certificate = None;
        if let Some(verifier) = verifier {
            let cert = flight
                .read(&mut io, Some(&mut hs.client), CERTIFICATE)
                .await?;
            if cert.first() != Some(&CERTIFICATE) {
                return Err(Error::Protocol(
                    "compressed client certificate is unsupported",
                ));
            }
            let chain = messages::client_certificate(&cert[4..])?;
            hs.update(&cert);
            if chain.is_empty() {
                if verifier.client_auth_mandatory() {
                    return Err(Error::Protocol("client certificate required"));
                }
            } else {
                let leaf = CertificateDer::from(chain[0].clone());
                let intermediates: Vec<CertificateDer<'static>> = chain[1..]
                    .iter()
                    .cloned()
                    .map(CertificateDer::from)
                    .collect();
                verifier.verify_client_cert(&leaf, &intermediates, UnixTime::now())?;
                let cv = flight
                    .read(&mut io, Some(&mut hs.client), CERTIFICATE_VERIFY)
                    .await?;
                let dss = DigitallySignedStruct::read_bytes(&cv[4..])
                    .map_err(|_| Error::Protocol("invalid client CertificateVerify"))?;
                let mut signed = vec![0x20; 64];
                signed.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
                signed.extend_from_slice(hs.hash().as_ref());
                verifier.verify_tls13_signature(&signed, &leaf, &dss)?;
                hs.update(&cv);
                peer_certificate = Some(chain[0].clone());
            }
        }
        let fin = flight.read(&mut io, Some(&mut hs.client), FINISHED).await?;
        verify_finished(&hs.client, &hs, &fin)?;
        Ok(Stream::new(
            io,
            Negotiated {
                server_name: hello.server_name.map(str::to_owned),
                alpn,
                peer_certificate,
            },
            tx,
            rx,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector(value: &[u8]) -> Vec<u8> {
        let mut out = (value.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(value);
        out
    }

    fn extension_list(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(id, data) in exts {
            extension(&mut out, id, data).unwrap();
        }
        out
    }

    fn outer(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0x11; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01]);
        body.extend([1, 0]);
        let list = extension_list(exts);
        put16(&mut body, &list).unwrap();
        message(1, &body).unwrap()
    }

    fn inner(exts: &[(u16, &[u8])], padding: &[u8]) -> Vec<u8> {
        let mut out = vec![3, 3];
        out.extend([0x22; 32]);
        out.push(0);
        out.extend([0, 2, 0x13, 0x01]);
        out.extend([1, 0]);
        let list = extension_list(exts);
        put16(&mut out, &list).unwrap();
        out.extend_from_slice(padding);
        out
    }

    fn sni(name: &str) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend(vector(name.as_bytes()));
        vector(&entry)
    }

    fn valid_outer() -> Vec<u8> {
        outer(&[
            (5, &[0]),
            (10, &[0, 2, 0, 23]),
            (ENCRYPTED_CLIENT_HELLO, &[0]),
        ])
    }

    fn inner_exts<'a>(
        refs: &'a [u8],
        ech: &'a [u8],
        versions: &'a [u8],
        extra: Option<(u16, &'a [u8])>,
    ) -> Vec<(u16, &'a [u8])> {
        let mut exts = vec![
            (43, versions),
            (OUTER_EXTENSIONS, refs),
            (ENCRYPTED_CLIENT_HELLO, ech),
        ];
        if let Some(extra) = extra {
            exts.insert(0, extra);
        }
        exts
    }

    #[test]
    fn reconstructs_outer_extensions_in_order_and_rejects_bad_forms() {
        let outer_raw = valid_outer();
        let parsed_outer = parse_client_hello(&outer_raw).unwrap();
        let versions = [2, 3, 4];
        let sni_data = sni("inner.test");
        let refs = [4, 0, 5, 0, 10];
        let encoded = inner(
            &inner_exts(&refs, &[1], &versions, Some((0, &sni_data))),
            &[0, 0, 0],
        );
        let raw = reconstruct(&parsed_outer, &encoded).unwrap();
        let hello = parse_client_hello(&raw).unwrap();
        assert_eq!(hello.server_name, Some("inner.test"));
        assert_eq!(hello.extension(ENCRYPTED_CLIENT_HELLO), Some(&[1][..]));
        assert_eq!(hello.extension(5), Some(&[0][..]));
        assert_eq!(hello.extension(10), Some(&[0, 2, 0, 23][..]));
        assert!(hello.extension(OUTER_EXTENSIONS).is_none());

        // RFC 9849 Appendix A / Go crypto/tls edge cases.
        for bad in [
            &[4u8, 0, 5, 0, 5][..], // duplicate reference
            &[2, 0xfe, 0x0d][..],   // references encrypted_client_hello
            &[2, 0xfd, 0x00][..],   // references ech_outer_extensions
            &[1, 0][..],            // odd-length reference list
            &[0][..],               // empty reference list
            &[2, 0, 6][..],         // references an absent outer extension
        ] {
            let encoded = inner(&inner_exts(bad, &[1], &versions, None), &[]);
            assert!(reconstruct(&parsed_outer, &encoded).is_err());
        }
        let repeated = [
            (43u16, &versions[..]),
            (OUTER_EXTENSIONS, &[2, 0, 5][..]),
            (OUTER_EXTENSIONS, &[2, 0, 10][..]),
            (ENCRYPTED_CLIENT_HELLO, &[1][..]),
        ];
        assert!(reconstruct(&parsed_outer, &inner(&repeated, &[])).is_err());
    }

    #[test]
    fn reconstruct_rejects_invalid_inner_ech_and_versions() {
        let outer_raw = valid_outer();
        let parsed_outer = parse_client_hello(&outer_raw).unwrap();
        let versions = [2, 3, 4];
        let refs = [2, 0, 5];
        let good = inner(&inner_exts(&refs, &[1], &versions, None), &[]);
        reconstruct(&parsed_outer, &good).unwrap();
        for ech in [[0u8], [2u8]] {
            let encoded = inner(&inner_exts(&refs, &ech, &versions, None), &[]);
            assert!(reconstruct(&parsed_outer, &encoded).is_err());
        }
        for bad_versions in [
            vec![2, 3, 3],       // TLS 1.2 only
            vec![4, 3, 4, 3, 3], // TLS 1.3 and TLS 1.2
            vec![0],             // empty
        ] {
            let encoded = inner(&inner_exts(&refs, &[1], &bad_versions, None), &[]);
            assert!(reconstruct(&parsed_outer, &encoded).is_err());
        }
        let encoded = inner(&inner_exts(&refs, &[1], &versions, None), &[0, 1]);
        assert!(reconstruct(&parsed_outer, &encoded).is_err());
        let mut encoded = inner(&inner_exts(&refs, &[1], &versions, None), &[0, 0]);
        // Non-empty inner legacy_session_id.
        encoded.splice(34..35, [1, 0]);
        assert!(reconstruct(&parsed_outer, &encoded).is_err());
    }
}
