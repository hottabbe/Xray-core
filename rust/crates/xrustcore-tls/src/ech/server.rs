use rustls::{SignatureScheme, crypto::hpke::EncapsulatedSecret, sign::CertifiedKey};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_utls::{ClientHello, parse_client_hello, server_key_share};

use super::{ServerKeys, hpke};
use crate::{
    Error, Result, ServerOptions,
    crypto::Handshake,
    handshake::{Flight, finished, send, verify_finished},
    messages::{self, INVALID, Reader, extension, message, put16, vector},
    record,
    stream::Stream,
};

const ECH: u16 = 0xfe0d;
const OUTER_EXTENSIONS: u16 = 0xfd00;

/// Only created by opening an authenticated ECH payload.
pub struct Inner(Vec<u8>);

pub struct Negotiated {
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
}

pub type ServerStream<S> = Stream<S, Negotiated>;

impl ServerKeys {
    /// None means ordinary TLS, GREASE or an unknown config. In that case
    /// the caller may pass the unmodified outer records to a TLS acceptor.
    pub fn open(&self, raw: &[u8]) -> Result<Option<Inner>> {
        let outer = parse_client_hello(raw)?;
        let Some(data) = outer.extension(ECH) else {
            return Ok(None);
        };
        let mut r = Reader(data);
        if r.take(1)? != [0] {
            return Err(INVALID);
        }
        let kdf = r.u16()?;
        let aead = r.u16()?;
        let id = r.take(1)?[0];
        let enc = EncapsulatedSecret(r.vec16()?.to_vec());
        let payload = r.vec16()?;
        r.end()?;
        let Some(suite) = hpke::SUITES.iter().find(|suite| {
            let sym = suite.suite().sym;
            u16::from(sym.kdf_id) == kdf && u16::from(sym.aead_id) == aead
        }) else {
            return Ok(None);
        };
        // ECH is the final field in its extension. Locate the exact byte
        // range by layout, even if the ciphertext occurs elsewhere too.
        let mut aad = outer.raw[4..].to_vec();
        let trailing: usize = outer
            .extensions
            .iter()
            .rev()
            .take_while(|(code, _)| *code != ECH)
            .map(|(_, v)| v.len() + 4)
            .sum();
        let end = aad.len() - trailing;
        aad[end - payload.len()..end].fill(0);
        for key in &self.0 {
            if key.id == id
                && key.suites.contains(&suite.suite().sym)
                && let Ok(encoded) = suite.open(&enc, &key.info, &aad, payload, &key.secret)
            {
                return Ok(Some(reconstruct(&outer, &encoded)?));
            }
        }
        Ok(None)
    }
}

fn reconstruct(outer: &ClientHello<'_>, encoded: &[u8]) -> Result<Inner> {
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
            if matches!(id, ECH | OUTER_EXTENSIONS) {
                return Err(INVALID);
            }
            let (_, bytes) = available.find(|(code, _)| *code == id).ok_or(INVALID)?;
            extension(&mut exts, id, bytes)?;
        }
    }
    put16(&mut body, &exts)?;
    let raw = message(1, &body)?;
    let hello = parse_client_hello(&raw)?;
    if hello.extension(ECH) != Some(&[1])
        || !hello.supported_versions.contains(&0x0304)
        || hello.supported_versions.iter().any(|&v| v < 0x0304)
        || hello.extension(42).is_some()
    {
        return Err(INVALID);
    }
    Ok(Inner(raw))
}

impl Inner {
    pub fn server_name(&self) -> Result<Option<&str>> {
        Ok(parse_client_hello(&self.0)?.server_name)
    }

    /// Full TLS 1.3 on the reconstructed inner transcript. No early data,
    /// replayed PSK, retry or client certificate request.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        mut io: S,
        options: &ServerOptions,
        key: &CertifiedKey,
    ) -> Result<ServerStream<S>> {
        let hello = parse_client_hello(&self.0)?;
        let (suite, group) = messages::select(&hello, options)?;
        let alpn = messages::select_alpn(&hello, options)?;
        let offered = hello
            .key_share(group)
            .ok_or(Error::Protocol("ECH requires a first-flight key share"))?;
        let share = server_key_share(group, offered)?;
        let mut sh = messages::server_hello(&hello, suite, group, &share.data)?;
        Handshake::confirm_ech(suite, &hello, &mut sh)?;
        let mut hs = Handshake::new(suite, &share.secret, hello.raw, &sh)?;
        let mut out = record::plain_handshake(&sh)?;
        if !hello.session_id.is_empty() {
            out.extend_from_slice(record::DUMMY_CCS);
        }
        let ee =
            messages::encrypted_extensions(hello.server_name.is_some(), alpn.as_deref(), None)?;
        send(&mut hs, &mut out, &ee)?;
        let cert = messages::certificate_chain(key.cert.iter().map(AsRef::as_ref))?;
        send(&mut hs, &mut out, &cert)?;
        let schemes: Vec<_> = vector(hello.extension(13).ok_or(INVALID)?)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .filter(|id| matches!(id, 0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b))
            .map(SignatureScheme::from)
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
        send(
            &mut hs,
            &mut out,
            &message(messages::CERTIFICATE_VERIFY, &cv)?,
        )?;
        let fin = finished(&hs.server, &hs)?;
        send(&mut hs, &mut out, &fin)?;
        io.write_all(&out).await?;
        io.flush().await?;
        let (rx, tx) = hs.application()?;
        let fin = Flight::default()
            .read(&mut io, Some(&mut hs.client), messages::FINISHED)
            .await?;
        verify_finished(&hs.client, &hs, &fin)?;
        Ok(Stream::new(
            io,
            Negotiated {
                server_name: hello.server_name.map(str::to_owned),
                alpn,
            },
            tx,
            rx,
        ))
    }
}
