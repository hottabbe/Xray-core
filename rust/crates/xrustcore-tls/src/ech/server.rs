use rustls::{
    AlertDescription as Alert, DigitallySignedStruct, SignatureScheme,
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
    CipherSuite, Error, Result, ServerOptions,
    crypto::{Handshake, Traffic},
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
    ech: Opened,
}

struct Opened {
    opener: Box<dyn HpkeOpener>,
    kdf: u16,
    aead: u16,
    config_id: u8,
}

/// TLS 1.3 over either an authenticated inner or the original public
/// outer transcript. Only the former gets ECH acceptance confirmations.
pub struct SharedHandshake<'a> {
    hello: Vec<u8>,
    mode: Mode<'a>,
}

enum Mode<'a> {
    Accepted(Opened),
    Rejected(&'a [u8]),
}

impl From<Inner> for SharedHandshake<'_> {
    fn from(inner: Inner) -> Self {
        Self {
            hello: inner.hello,
            mode: Mode::Accepted(inner.ech),
        }
    }
}

#[derive(Debug)]
struct Failure(Alert, Error);
type Checked<T> = std::result::Result<T, Failure>;

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self(Alert::DecodeError, error)
    }
}

impl Failure {
    fn protocol(alert: Alert, reason: &'static str) -> Self {
        Self(alert, Error::Protocol(reason))
    }

    fn illegal(error: impl Into<Error>) -> Self {
        Self(Alert::IllegalParameter, error.into())
    }

    fn unexpected(error: Error) -> Self {
        Self(Alert::UnexpectedMessage, error)
    }
}

// Preserve the original diagnostic even if the peer has already closed.
async fn report<T>(
    io: &mut (impl AsyncWrite + Unpin),
    tx: Option<&mut Traffic>,
    result: Checked<T>,
) -> Result<T> {
    let Failure(alert, error) = match result {
        Ok(value) => return Ok(value),
        Err(failure) => failure,
    };
    if !matches!(error, Error::Io(_) | Error::Alert(_)) {
        let payload = [2, u8::from(alert)];
        let mut wire = Vec::new();
        if let Some(tx) = tx {
            if record::seal(tx, record::ALERT, &payload, &mut wire).is_err() {
                return Err(error);
            }
        } else {
            wire.extend([record::ALERT, 3, 3, 0, 2]);
            wire.extend(payload);
        }
        let _ = io.write_all(&wire).await;
        let _ = io.flush().await;
    }
    Err(error)
}

pub struct Negotiated {
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// DER leaf certificate presented by an authenticated client, if any.
    pub peer_certificate: Option<Vec<u8>>,
}

pub type ServerStream<S> = Stream<S, Negotiated>;

struct ParsedEch<'a> {
    kdf: u16,
    aead: u16,
    config_id: u8,
    enc: &'a [u8],
    payload: &'a [u8],
}

fn parse_ech(data: &[u8]) -> Checked<ParsedEch<'_>> {
    let mut r = Reader(data);
    // RFC 9849 §7: a shared listener must never accept a plaintext inner.
    if r.take(1)? != [0] {
        return Err(Failure::protocol(
            Alert::IllegalParameter,
            "expected outer ECH extension",
        ));
    }
    let kdf = r.u16()?;
    let aead = r.u16()?;
    let config_id = r.u8()?;
    let enc = r.vec16()?;
    let payload = r.vec16()?;
    r.end()?;
    if payload.is_empty() {
        return Err(INVALID.into());
    }
    Ok(ParsedEch {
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
    let mut aad = outer.raw.get(4..).ok_or(INVALID)?.to_vec();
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
    /// Only successful HPKE opens produce an Inner. Shared listeners should
    /// use `prepare` to also send alerts and authenticated retry_configs.
    pub fn open(&self, raw: &[u8]) -> Result<Option<Inner>> {
        let outer = parse_client_hello(raw)?;
        let Some(data) = outer.extension(ENCRYPTED_CLIENT_HELLO) else {
            return Ok(None);
        };
        self.open_outer(&outer, data).map_err(|e| e.1)
    }

    /// None delegates the unmodified records to the standard acceptor.
    /// rustls 0.23 cannot add retry_configs to server EncryptedExtensions.
    pub async fn prepare<'a>(
        &'a self,
        io: &mut (impl AsyncWrite + Unpin),
        raw: &[u8],
        tls13: bool,
    ) -> Result<Option<SharedHandshake<'a>>> {
        let result = self.classify(raw, tls13);
        report(io, None, result).await
    }

    fn classify(&self, raw: &[u8], tls13: bool) -> Checked<Option<SharedHandshake<'_>>> {
        let outer = parse_client_hello(raw).map_err(Error::from)?;
        let Some(data) = outer.extension(ENCRYPTED_CLIENT_HELLO) else {
            return Ok(None);
        };
        if let Some(inner) = self.open_outer(&outer, data)? {
            if !tls13 {
                return Err(Failure::protocol(
                    Alert::ProtocolVersion,
                    "ECH requires TLS 1.3",
                ));
            }
            return Ok(Some(inner.into()));
        }
        // Only the standard acceptor supports discarding 0-RTT records.
        if !tls13
            || !outer.supported_versions.contains(&0x0304)
            || self.keys.is_empty()
            || outer.extension(42).is_some()
        {
            return Ok(None);
        }
        Ok(Some(SharedHandshake {
            hello: outer.raw.to_vec(),
            mode: Mode::Rejected(&self.retry_configs),
        }))
    }

    fn open_outer(&self, outer: &ClientHello<'_>, data: &[u8]) -> Checked<Option<Inner>> {
        let parsed = parse_ech(data)?;
        let Some(suite) = hpke::SUITES.iter().find(|suite| {
            let sym = suite.suite().sym;
            u16::from(sym.kdf_id) == parsed.kdf && u16::from(sym.aead_id) == parsed.aead
        }) else {
            return Ok(None);
        };
        let enc = EncapsulatedSecret(parsed.enc.to_vec());
        let aad = outer_aad(outer, parsed.payload)?;
        for key in &self.keys {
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
                hello: reconstruct(outer, &encoded).map_err(Failure::illegal)?,
                ech: Opened {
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

// We do not resume PSKs. Still bind the offered identities and hash lengths
// across HRR, ignoring only the recomputed ages and binder bytes.
fn psks<'a>(hello: &ClientHello<'a>) -> Result<Vec<(&'a [u8], usize)>> {
    let Some(data) = hello.extension(41) else {
        return Ok(Vec::new());
    };
    let mut offer = Reader(data);
    let mut ids = Reader(offer.vec16()?);
    let mut binders = Reader(offer.vec16()?);
    offer.end()?;
    let mut result = Vec::new();
    while !ids.0.is_empty() {
        let id = ids.vec16()?;
        ids.take(4)?;
        let binder = binders.vec8()?;
        if id.is_empty() || binder.len() < 32 {
            return Err(INVALID);
        }
        result.push((id, binder.len()));
    }
    binders.end()?;
    if result.is_empty() {
        return Err(INVALID);
    }
    Ok(result)
}

fn check_retry(
    first: &ClientHello<'_>,
    second: &ClientHello<'_>,
    suite: CipherSuite,
    group: u16,
) -> Checked<()> {
    if !matches!(second.key_shares.as_slice(), [share] if share.group == group) {
        return Err(Failure::protocol(
            Alert::IllegalParameter,
            "unexpected client key share after HelloRetryRequest",
        ));
    }
    // Both hellos have fixed legacy_version and compression. We never
    // request a cookie or accept early data. Compare every other extension,
    // including unknown ones, in wire order (RFC 8446 §4.1.2).
    let unchanged = |(id, _): &&(u16, &[u8])| !matches!(id, 21 | 41 | 51);
    let changed = Failure::protocol(
        Alert::IllegalParameter,
        "client illegally modified second ClientHello",
    );
    if first.cipher_suites != second.cipher_suites
        || first.random != second.random
        || first.session_id != second.session_id
        || first
            .extensions
            .iter()
            .filter(unchanged)
            .ne(second.extensions.iter().filter(unchanged))
        || second
            .extension(21)
            .is_some_and(|p| p.iter().any(|&v| v != 0))
    {
        return Err(changed);
    }
    let offers = psks(second)?;
    let mut remaining = offers.as_slice();
    for offer in psks(first)? {
        if let Some((next, rest)) = remaining.split_first()
            && *next == offer
        {
            remaining = rest;
        } else if offer.1 == suite.hash().output_len() {
            // Only identities incompatible with the selected hash can go.
            return Err(changed);
        }
    }
    if !remaining.is_empty() {
        return Err(changed);
    }
    Ok(())
}

impl Opened {
    fn second(&mut self, raw: &[u8]) -> Checked<Vec<u8>> {
        // The second outer may omit or change extensions (RFC 9849 §6.1.5).
        let outer = parse_client_hello(raw).map_err(Error::from)?;
        let data = outer.extension(ENCRYPTED_CLIENT_HELLO).ok_or_else(|| {
            Failure::protocol(
                Alert::MissingExtension,
                "second ECH ClientHello is missing encrypted_client_hello",
            )
        })?;
        let parsed = parse_ech(data)?;
        if parsed.kdf != self.kdf
            || parsed.aead != self.aead
            || parsed.config_id != self.config_id
            || !parsed.enc.is_empty()
        {
            return Err(Failure::protocol(
                Alert::IllegalParameter,
                "inconsistent second ECH ClientHello",
            ));
        }
        let aad = outer_aad(&outer, parsed.payload)?;
        let encoded = self.opener.open(&aad, parsed.payload).map_err(|_| {
            Failure::protocol(
                Alert::DecryptError,
                "failed to decrypt second ECH ClientHello",
            )
        })?;
        reconstruct(&outer, &encoded).map_err(Failure::illegal)
    }
}

fn tls13_scheme(scheme: &SignatureScheme) -> bool {
    matches!(
        u16::from(*scheme),
        0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b
    )
}

fn certificate_request(
    verifier: &dyn ClientCertVerifier,
    schemes: &[SignatureScheme],
) -> Result<Vec<u8>> {
    if !schemes.iter().any(tls13_scheme) {
        return Err(Error::Protocol("no client certificate signature schemes"));
    }
    let mut list = Vec::with_capacity(schemes.len() * 2);
    for scheme in schemes {
        list.extend_from_slice(&u16::from(*scheme).to_be_bytes());
    }
    let mut sig_algs = Vec::new();
    put16(&mut sig_algs, &list)?;
    let mut exts = Vec::new();
    extension(&mut exts, 13, &sig_algs)?;
    let authorities = verifier.root_hint_subjects();
    // The entire extensions vector must fit, including the CA extension
    // and its own vector lengths. Hints are optional; omit them rather
    // than truncate a name or fail authentication for a large trust store.
    let names_len = authorities.iter().try_fold(0usize, |n, name| {
        n.checked_add(2)?.checked_add(name.as_ref().len())
    });
    if !authorities.is_empty()
        && names_len.is_some_and(|n| n <= 65535usize.saturating_sub(3 + exts.len() + 6))
    {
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
        io: S,
        options: &ServerOptions,
        key: &CertifiedKey,
    ) -> Result<ServerStream<S>> {
        SharedHandshake::from(self)
            .accept(io, options, Some(key))
            .await
    }
}

impl SharedHandshake<'_> {
    /// Name from the effective transcript, never from an unopened payload.
    pub fn server_name(&self) -> Result<Option<&str>> {
        Ok(parse_client_hello(&self.hello)?.server_name)
    }

    async fn retry<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        suite: CipherSuite,
        group: u16,
    ) -> Checked<Vec<u8>> {
        let first = parse_client_hello(&self.hello).map_err(Error::from)?;
        if first.key_share(group).is_some() {
            return Ok(Vec::new());
        }
        let hrr = match self.mode {
            Mode::Accepted(_) => {
                let mut hrr =
                    messages::server_hello_with_ech(&first, suite, group, &[], Some(&[0; 8]))?;
                Handshake::confirm_ech_hrr(suite, &first, &mut hrr)?;
                hrr
            }
            Mode::Rejected(_) => messages::server_hello(&first, suite, group, &[])?,
        };
        let prefix = retry::transcript_prefix(suite, &self.hello, &hrr)?;
        let mut out = record::plain_handshake(&hrr)?;
        out.extend_from_slice(record::DUMMY_CCS);
        io.write_all(&out).await.map_err(Error::from)?;
        io.flush().await.map_err(Error::from)?;
        let raw = Flight::default()
            .read(io, None, 1)
            .await
            .map_err(Failure::unexpected)?;
        let effective = match &mut self.mode {
            Mode::Accepted(ech) => ech.second(&raw)?,
            Mode::Rejected(_) => raw, // Never attempt another open after rejection.
        };
        let second = parse_client_hello(&effective).map_err(Error::from)?;
        check_retry(&first, &second, suite, group)?;
        self.hello = effective;
        Ok(prefix)
    }

    /// Pass the identity selected for `server_name`, or None to reject an
    /// unrecognized SNI with a fatal alert.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        mut self,
        mut io: S,
        options: &ServerOptions,
        key: Option<&CertifiedKey>,
    ) -> Result<ServerStream<S>> {
        let Some(key) = key else {
            return report(
                &mut io,
                None,
                Err(Failure::protocol(
                    Alert::UnrecognisedName,
                    "no certificate for ECH server name",
                )),
            )
            .await;
        };
        let first = parse_client_hello(&self.hello)?;
        let selection = messages::select(&first, options).map_err(|err| {
            let missing = [10, 13, 51].iter().any(|&id| first.extension(id).is_none())
                || (first.extension(41).is_some() && first.extension(45).is_none());
            Failure(
                if missing {
                    Alert::MissingExtension
                } else {
                    Alert::HandshakeFailure
                },
                err,
            )
        });
        let (suite, group) = report(&mut io, None, selection).await?;
        let alpn = messages::select_alpn(&first, options)
            .map_err(|e| Failure(Alert::NoApplicationProtocol, e));
        let alpn = report(&mut io, None, alpn).await?;
        let prefix = self.retry(&mut io, suite, group).await;
        let prefix = report(&mut io, None, prefix).await?;
        let hello = parse_client_hello(&self.hello)?;
        let offered = hello.key_share(group).ok_or(INVALID)?;
        let share = report(
            &mut io,
            None,
            server_key_share(group, offered).map_err(Failure::illegal),
        )
        .await?;
        let mut sh = messages::server_hello(&hello, suite, group, &share.data)?;
        let extra = match self.mode {
            Mode::Accepted(_) => {
                if prefix.is_empty() {
                    Handshake::confirm_ech(suite, &hello, &mut sh)?;
                } else {
                    Handshake::confirm_ech_with_prefix(suite, &prefix, &hello, &mut sh)?;
                }
                None
            }
            Mode::Rejected(configs) => Some((ENCRYPTED_CLIENT_HELLO, configs)),
        };
        let mut hs = Handshake::new_with_prefix(suite, &share.secret, &prefix, hello.raw, &sh)?;
        let mut out = record::plain_handshake(&sh)?;
        if prefix.is_empty() && !hello.session_id.is_empty() {
            out.extend_from_slice(record::DUMMY_CCS);
        }
        let ee =
            messages::encrypted_extensions(hello.server_name.is_some(), alpn.as_deref(), extra)?;
        send(&mut hs, &mut out, &ee)?;
        let verifier = options
            .client_cert_verifier
            .as_deref()
            .filter(|v| v.offer_client_auth());
        let mut requested = Vec::new();
        if let Some(verifier) = verifier {
            requested = verifier.supported_verify_schemes();
            let request = certificate_request(verifier, &requested)?;
            send(&mut hs, &mut out, &request)?;
        }
        let staple = match hello.extension(5) {
            Some(request) => {
                let mut status = Reader(request);
                let kind = status.take(1)?;
                status.vec16()?;
                status.vec16()?;
                status.end()?;
                key.ocsp.as_deref().filter(|_| kind == [1])
            }
            None => None,
        };
        let cert = messages::server_certificate(key.cert.iter().map(AsRef::as_ref), staple)?;
        send(&mut hs, &mut out, &cert)?;
        let schemes: Vec<_> = vector(hello.extension(13).ok_or(INVALID)?)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .map(rustls::SignatureScheme::from)
            .filter(tls13_scheme)
            .collect();
        let signer = key
            .key
            .choose_scheme(&schemes)
            .ok_or_else(|| Failure::protocol(Alert::HandshakeFailure, "no ECH signing algorithm"));
        let signer = report(&mut io, None, signer).await?;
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

        // After our Finished, alerts use server application traffic keys,
        // while the peer's flight is still under client handshake keys.
        let (rx, mut tx) = hs.application()?;
        let result = client_flight(&mut io, &mut hs, verifier, &requested).await;
        let peer_certificate = report(&mut io, Some(&mut tx), result).await?;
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

fn client_signature(body: &[u8], requested: &[SignatureScheme]) -> Checked<DigitallySignedStruct> {
    let dss = DigitallySignedStruct::read_bytes(body)
        .map_err(|_| Failure::protocol(Alert::DecodeError, "invalid client CertificateVerify"))?;
    if !tls13_scheme(&dss.scheme) || !requested.contains(&dss.scheme) {
        return Err(Failure::protocol(
            Alert::IllegalParameter,
            "invalid client CertificateVerify scheme",
        ));
    }
    Ok(dss)
}

async fn client_flight(
    io: &mut (impl AsyncRead + Unpin),
    hs: &mut Handshake,
    verifier: Option<&dyn ClientCertVerifier>,
    requested: &[SignatureScheme],
) -> Checked<Option<Vec<u8>>> {
    let mut flight = Flight::default();
    let mut peer_certificate = None;
    if let Some(verifier) = verifier {
        let cert = flight
            .read(io, Some(&mut hs.client), CERTIFICATE)
            .await
            .map_err(Failure::unexpected)?;
        let [CERTIFICATE, _, _, _, body @ ..] = cert.as_slice() else {
            return Err(Failure::protocol(
                Alert::UnexpectedMessage,
                "compressed client certificate is unsupported",
            ));
        };
        let chain = messages::client_certificate(body)?;
        hs.update(&cert);
        if let Some((&leaf, rest)) = chain.split_first() {
            let der = CertificateDer::from(leaf);
            let intermediates: Vec<_> = rest.iter().copied().map(CertificateDer::from).collect();
            verifier
                .verify_client_cert(&der, &intermediates, UnixTime::now())
                .map_err(|err| {
                    let alert = match &err {
                        rustls::Error::InvalidCertificate(reason) => reason.clone().into(),
                        _ => Alert::BadCertificate,
                    };
                    Failure(alert, err.into())
                })?;
            let cv = flight
                .read(io, Some(&mut hs.client), CERTIFICATE_VERIFY)
                .await
                .map_err(Failure::unexpected)?;
            let dss = client_signature(cv.get(4..).ok_or(INVALID)?, requested)?;
            let mut signed = vec![0x20; 64];
            signed.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
            signed.extend_from_slice(hs.hash().as_ref());
            verifier
                .verify_tls13_signature(&signed, &der, &dss)
                .map_err(|err| Failure(Alert::DecryptError, err.into()))?;
            hs.update(&cv);
            peer_certificate = Some(leaf.to_vec());
        } else if verifier.client_auth_mandatory() {
            return Err(Failure::protocol(
                Alert::CertificateRequired,
                "client certificate required",
            ));
        }
    }
    let fin = flight
        .read(io, Some(&mut hs.client), FINISHED)
        .await
        .map_err(Failure::unexpected)?;
    verify_finished(&hs.client, hs, &fin).map_err(|e| Failure(Alert::DecryptError, e))?;
    Ok(peer_certificate)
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

    #[test]
    fn shared_listener_rejects_plaintext_inner_and_malformed_offers() {
        let keys = ServerKeys {
            keys: vec![],
            retry_configs: vec![],
        };
        let raw = outer(&[(43, &[2, 3, 4]), (ENCRYPTED_CLIENT_HELLO, &[1])]);
        assert!(matches!(
            keys.open(&raw),
            Err(Error::Protocol("expected outer ECH extension"))
        ));
        assert!(matches!(
            keys.classify(&raw, true),
            Err(Failure(Alert::IllegalParameter, _))
        ));
        for data in [&[][..], &[0, 0, 1], &[0, 0, 1, 0, 1, 42, 0, 0, 0, 0]] {
            let raw = outer(&[(ENCRYPTED_CLIENT_HELLO, data)]);
            assert!(matches!(
                keys.classify(&raw, true),
                Err(Failure(Alert::DecodeError, _))
            ));
        }
    }

    #[test]
    fn requires_key_share_and_psk_modes_but_allows_empty_shares() {
        let options = ServerOptions::default();
        let mut exts = vec![(10, &[0, 2, 0, 29][..]), (13, &[0, 2, 4, 3])];
        let select = |exts: &[(u16, &[u8])]| {
            messages::select(&parse_client_hello(&outer(exts)).unwrap(), &options)
        };
        assert!(matches!(
            select(&exts),
            Err(Error::Protocol("missing key_share"))
        ));
        exts.push((51, &[0, 0]));
        assert_eq!(select(&exts).unwrap().1, crate::X25519);
        exts.push((41, &[0]));
        assert!(matches!(
            select(&exts),
            Err(Error::Protocol("missing psk_key_exchange_modes"))
        ));
    }

    #[test]
    fn retry_binds_every_extension_and_psk_identity() {
        let share = vector(&[&[0, 29, 0, 32][..], &[5; 32]].concat());
        let offer = |ids: &[(u8, u8)], value| {
            let mut names = Vec::new();
            let mut binders = Vec::new();
            for &(id, len) in ids {
                names.extend([0, 1, id, 0, 0, 0, value]);
                binders.push(len);
                binders.extend(vec![value; usize::from(len)]);
            }
            [vector(&names), vector(&binders)].concat()
        };
        let original = offer(&[(1, 48), (2, 32)], 1);
        let updated = offer(&[(2, 32)], 2);
        let first = outer(&[
            (51, &[0, 0]),
            (47, &[0, 3, 0, 1, 4]),
            (27, &[2, 0, 2]),
            (0xabcd, &[9]),
            (45, &[1, 1]),
            (41, &original),
        ]);
        let first = parse_client_hello(&first).unwrap();
        let valid = vec![
            (51, &share[..]),
            (47, &[0, 3, 0, 1, 4]),
            (27, &[2, 0, 2]),
            (0xabcd, &[9]),
            (21, &[0, 0]),
            (45, &[1, 1]),
            (41, &updated),
        ];
        let check = |exts: &[(u16, &[u8])]| {
            let raw = outer(exts);
            check_retry(
                &first,
                &parse_client_hello(&raw).unwrap(),
                CipherSuite::Aes128GcmSha256,
                crate::X25519,
            )
        };
        check(&valid).unwrap();
        for index in [1, 2, 3, 5, 6] {
            let mut exts = valid.clone();
            exts.remove(index);
            assert!(check(&exts).is_err());
            let mut exts = valid.clone();
            exts[index].1 = &[1];
            assert!(check(&exts).is_err());
        }
        let replacement = offer(&[(3, 32)], 2);
        let mut exts = valid.clone();
        exts[6].1 = &replacement;
        assert!(check(&exts).is_err());
        for extra in [(44, &[0, 1, 2][..]), (42, &[]), (0x1234, &[])] {
            let mut exts = valid.clone();
            exts.insert(1, extra);
            assert!(check(&exts).is_err());
        }
    }

    #[test]
    fn client_verify_requires_a_requested_tls13_scheme() {
        let requested = [SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::ED25519];
        for scheme in [0x0401u16, 0x0403, 0x0807] {
            let data = [&scheme.to_be_bytes()[..], &[0, 1, 3]].concat();
            assert_eq!(
                client_signature(&data, &requested).is_ok(),
                scheme == 0x0807
            );
        }
    }

    #[tokio::test]
    async fn second_outer_metadata_and_decryption_alerts() {
        let suite = hpke::SUITES[0];
        let (pk, sk) = suite.generate_key_pair().unwrap();
        let (enc, mut sealer) = suite.setup_sealer(b"test", &pk).unwrap();
        let mut ech = Opened {
            opener: suite.setup_opener(&enc, b"test", &sk).unwrap(),
            kdf: 1,
            aead: 1,
            config_id: 42,
        };
        let first = sealer.seal(&[], b"first").unwrap();
        ech.opener.open(&[], &first).unwrap();
        let encoded = inner(&[(43, &[2, 3, 4]), (ENCRYPTED_CLIENT_HELLO, &[1])], &[]);
        let mut data = vec![0, 0, 1, 0, 1, 42, 0, 0];
        data.extend(vector(&vec![0; encoded.len() + 16]));
        let packet = |v: &[u8]| outer(&[(ENCRYPTED_CLIENT_HELLO, v)]);
        let mut raw = packet(&data);
        let payload = sealer.seal(&raw[4..], &encoded).unwrap();
        let start = raw.len() - payload.len();
        raw[start..].copy_from_slice(&payload);
        let mut cases = vec![(outer(&[]), 109), (packet(&[0]), 50), (packet(&[1]), 47)];
        for index in [2, 4, 5] {
            let mut wrong = data.clone();
            wrong[index] ^= 1;
            cases.push((packet(&wrong), 47));
        }
        let mut nonempty = data.clone();
        nonempty.splice(6..8, [0, 1, 5]);
        cases.push((packet(&nonempty), 47));
        for (bad, expected) in cases {
            let mut wire = Vec::new();
            report(&mut wire, None, ech.second(&bad)).await.unwrap_err();
            assert_eq!(wire, [21, 3, 3, 0, 2, 2, expected]);
        }
        ech.second(&raw).unwrap();
        // A replay cannot be opened with the advanced context.
        let mut wire = Vec::new();
        report(&mut wire, None, ech.second(&raw)).await.unwrap_err();
        assert_eq!(wire, [21, 3, 3, 0, 2, 2, 51]);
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
