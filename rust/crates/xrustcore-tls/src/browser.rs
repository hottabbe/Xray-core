//! PKIX client for uTLS browser and dedicated tunnel offers. The caller
//! owns the final ClientHello, including its SessionID, and the per-profile
//! ticket budget. Neither reading from the network nor signing reconstructs
//! the offer. This API deliberately has no insecure verification mode.

mod tls12;

use std::{future::poll_fn, sync::Arc};

use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    internal::msgs::codec::Codec,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_utls::{ClientHello, ClientKeys, parse_client_hello};

use crate::{
    Error, Result,
    crypto::{Exporter, Traffic},
    handshake::{client_reply, verify_finished},
    messages::{
        self, CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_VERIFY, ENCRYPTED_EXTENSIONS, FINISHED,
        INVALID, Reader, SERVER_HELLO, contains,
    },
    record::{self, CCS, HANDSHAKE, Incoming},
    stream::Stream,
};

pub use tls12::Session;

pub(crate) fn is_tls12_server_hello(body: &[u8], offer: &ClientHello<'_>) -> bool {
    offer.supported_versions.contains(&0x0303) && tls12::Server::parse(body, offer).is_ok()
}

pub type ClientStream<S> = Stream<S, Verified>;

/// Read a bounded initial ClientHello, preserving both the exact handshake
/// and the original records to pass on to a TLS acceptor.
pub async fn read_client_hello<S: AsyncRead + Unpin>(io: &mut S) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut wire = Vec::new();
    let raw = crate::fallback::receive(io, &mut wire).await?;
    Ok((raw, wire))
}

pub struct Verified {
    pub cipher_suite: u16,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub resumed: bool,
    pub extended_master_secret: bool,
    /// Opaque peer ALPS payload, separate from HTTP/2 SETTINGS. As with
    /// uTLS, `Some([])` means that the extension was negotiated.
    pub application_settings: Option<Vec<u8>>,
    pub hello_retry: bool,
    pub certificate_compression: Option<u16>,
    chain: Chain,
    exporter: Option<Exporter>,
}

impl Verified {
    /// Called at server Finished, before client ALPS changes the transcript.
    pub(crate) fn tls13(
        hs: &crate::crypto::Handshake,
        hello: &ClientHello<'_>,
        extensions: messages::Extensions<'_>,
        cert: &[u8],
        chain: Chain,
        retried: bool,
    ) -> Result<Self> {
        Ok(Self {
            cipher_suite: hs.suite() as u16,
            server_name: hello.server_name.map(str::to_owned),
            alpn: extensions.alpn,
            application_settings: extensions.alps.map(|(_, data)| data.to_vec()),
            hello_retry: retried,
            certificate_compression: (cert[0] == messages::COMPRESSED_CERTIFICATE)
                .then(|| u16::from_be_bytes([cert[4], cert[5]])),
            resumed: false,
            extended_master_secret: false,
            chain,
            exporter: Some(hs.exporter()?),
        })
    }

    pub fn leaf_der(&self) -> &[u8] {
        &self.chain[0]
    }

    pub fn is_tls13(&self) -> bool {
        self.exporter.is_some()
    }

    /// TLS 1.3 exporter with an explicit context (RFC 8446 §7.5).
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
        self.exporter
            .as_ref()
            .ok_or(Error::Protocol("TLS 1.3 required"))?
            .export(label, context, out)
    }
}

pub(crate) type Chain = Arc<[CertificateDer<'static>]>;

pub struct Client {
    name: ServerName<'static>,
    alternatives: Vec<ServerName<'static>>,
    verifier: Arc<WebPkiServerVerifier>,
}

impl Client {
    /// The verification name can differ from the clear SNI. Create a
    /// separate verifier for each trust policy and destination.
    pub fn new(name: ServerName<'static>, verifier: Arc<WebPkiServerVerifier>) -> Self {
        Self {
            name,
            alternatives: Vec::new(),
            verifier,
        }
    }

    /// Xray's explicit verification names are independent of the wire SNI.
    /// Every candidate still requires full PKIX and handshake verification.
    pub fn with_alternative_names(mut self, names: Vec<ServerName<'static>>) -> Self {
        self.alternatives = names;
        self
    }

    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
        raw: &[u8],
        keys: Option<ClientKeys>,
        session: Option<&Session>,
    ) -> Result<(ClientStream<S>, Option<Session>)> {
        let hello = parse_client_hello(raw)?;
        if hello.session_id.len() != 32
            || hello.extension(41).is_some()
            || hello.extension(35).unwrap_or_default() != session.map_or(&[][..], Session::ticket)
            || session.is_some_and(|s| !s.usable(self, &hello))
        {
            return Err(Error::Protocol("incompatible TLS session or offer"));
        }
        io.write_all(&xrustcore_utls::record(hello.raw)?).await?;
        io.flush().await?;
        let (flight, sh, tls13) = Flight::start(&mut io, &hello).await?;
        if tls13 {
            let keys = keys.ok_or(Error::Protocol("missing TLS 1.3 key share"))?;
            Ok((self.tls13(io, hello, keys, sh, flight).await?, None))
        } else {
            self.tls12(io, hello, session, &sh, flight, true).await
        }
    }

    fn verify_chain(&self, chain: &[CertificateDer<'_>]) -> Result<()> {
        let (leaf, intermediates) = chain.split_first().ok_or(INVALID)?;
        let name = if self.alternatives.is_empty() {
            &self.name
        } else {
            // Select a matching candidate before building the chain once.
            let parsed = rustls::server::ParsedCertificate::try_from(leaf)?;
            std::iter::once(&self.name)
                .chain(&self.alternatives)
                .find(|name| rustls::client::verify_server_name(&parsed, name).is_ok())
                .unwrap_or(&self.name)
        };
        self.verifier
            .verify_server_cert(leaf, intermediates, name, &[], UnixTime::now())?;
        Ok(())
    }

    pub(crate) fn certificates(
        &self,
        body: &[u8],
        hello: &ClientHello<'_>,
        tls13: bool,
    ) -> Result<Chain> {
        let mut r = Reader(body);
        if tls13 && !r.vec8()?.is_empty() {
            return Err(INVALID);
        }
        let mut entries = Reader(r.vec24()?);
        r.end()?;
        let mut chain = Vec::new();
        while !entries.0.is_empty() {
            let der = entries.vec24()?;
            if chain.len() >= 32 || der.is_empty() {
                return Err(INVALID);
            }
            chain.push(CertificateDer::from(der.to_vec()));
            if tls13 {
                let before = entries.0;
                let len = entries.vec16()?.len() + 2;
                for (id, _) in Reader(&before[..len]).extensions()? {
                    if !matches!(id, 5 | 18 | 0xca34) || hello.extension(id).is_none() {
                        return Err(Error::Protocol("unsolicited certificate extension"));
                    }
                }
            }
        }
        self.verify_chain(&chain)?;
        Ok(chain.into())
    }

    fn verify_signature(
        &self,
        hello: &ClientHello<'_>,
        leaf: &CertificateDer<'_>,
        data: &[u8],
        signed: &[u8],
        tls12_schemes: Option<&[SignatureScheme]>,
    ) -> Result<()> {
        // rustls exposes the signed struct's wire codec but no constructor.
        let sig = DigitallySignedStruct::read_bytes(signed).map_err(|_| INVALID)?;
        let offered = Reader(hello.extension(13).ok_or(INVALID)?).vec16()?;
        if !contains(offered, sig.scheme.into()) {
            return Err(Error::Protocol("unoffered signature algorithm"));
        }
        if let Some(schemes) = tls12_schemes {
            if !schemes.contains(&sig.scheme) {
                return Err(Error::Protocol("signature incompatible with TLS 1.2 suite"));
            }
            self.verifier.verify_tls12_signature(data, leaf, &sig)?;
        } else {
            self.verifier.verify_tls13_signature(data, leaf, &sig)?;
        }
        Ok(())
    }

    pub(crate) fn verify_tls13(
        &self,
        hello: &ClientHello<'_>,
        chain: &Chain,
        hash: &[u8],
        cv: &[u8],
    ) -> Result<()> {
        let mut signed = vec![0x20; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(hash);
        self.verify_signature(hello, &chain[0], &signed, cv, None)
    }

    async fn tls13<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
        hello: ClientHello<'_>,
        keys: ClientKeys,
        sh: Vec<u8>,
        mut flight: Flight,
    ) -> Result<ClientStream<S>> {
        let crate::retry::Established { mut hs, second, .. } =
            crate::retry::client(&mut io, &hello, keys, sh).await?;
        let retried = second.is_some();
        flight.compat_ccs = true;
        let ee = flight
            .read(&mut io, Some(&mut hs.server), ENCRYPTED_EXTENSIONS)
            .await?;
        let extensions = messages::parse_encrypted_extensions(&ee[4..], &hello)?;
        hs.update(&ee);
        let mut cert = flight
            .read(&mut io, Some(&mut hs.server), CERTIFICATE_REQUEST)
            .await?;
        let requested = cert[0] == CERTIFICATE_REQUEST;
        if requested {
            messages::certificate_request(&cert[4..], true)?;
            hs.update(&cert);
            cert = flight
                .read(&mut io, Some(&mut hs.server), CERTIFICATE)
                .await?;
        }
        let body = crate::compression::body(&hello, &cert)?;
        let chain = self.certificates(&body, &hello, true)?;
        hs.update(&cert);
        let cv = flight
            .read(&mut io, Some(&mut hs.server), CERTIFICATE_VERIFY)
            .await?;
        self.verify_tls13(&hello, &chain, hs.hash().as_ref(), &cv[4..])?;
        hs.update(&cv);
        let fin = flight.read(&mut io, Some(&mut hs.server), FINISHED).await?;
        flight.boundary()?;
        verify_finished(&hs.server, &hs, &fin)?;
        hs.update(&fin);
        let alps = extensions.alps.map(|(id, _)| id);
        let verified = Verified::tls13(&hs, &hello, extensions, &cert, chain, retried)?;
        let (tx, rx) = hs.application()?;
        let reply = client_reply(&mut hs, retried, alps, requested)?;
        io.write_all(&reply).await?;
        io.flush().await?;
        let mut stream = Stream::new(io, verified, tx, rx);
        // RFC 8446 §4.2.9: no NewSessionTicket without psk_key_exchange_modes.
        stream.accept_tickets = hello.extension(45).is_some();
        Ok(stream)
    }
}

/// Chrome 155 offers psk_key_exchange_modes but no pre_shared_key.
/// Parse authenticated NewSessionTicket messages without changing the
/// preset on subsequent connections. Dedicated offers have no PSK mode.
pub(crate) fn check_ticket13(body: &[u8]) -> Result<()> {
    let mut r = Reader(body);
    r.take(8)?;
    r.vec8()?;
    if r.vec16()?.is_empty() {
        return Err(INVALID);
    }
    for (id, data) in r.extensions()? {
        if id == 42 && data.len() != 4 {
            return Err(INVALID);
        }
    }
    Ok(())
}

/// TLS 1.2 allows ServerHello and the certificate to share a record. In
/// both versions we enforce an empty deframer at each change of keys.
#[derive(Default)]
pub(crate) struct Flight {
    record: Incoming,
    buffered: Vec<u8>,
    compat_ccs: bool,
}

impl Flight {
    pub(crate) async fn start<S: AsyncRead + Unpin>(
        io: &mut S,
        hello: &ClientHello<'_>,
    ) -> Result<(Self, Vec<u8>, bool)> {
        let mut flight = Self::default();
        let sh = flight.read(io, None, SERVER_HELLO).await?;
        let mut r = Reader(&sh[4..]);
        r.take(34)?;
        r.vec8()?;
        let tls13 = matches!(r.u16()?, 0x1301..=0x1303);
        if !hello
            .supported_versions
            .contains(&if tls13 { 0x0304 } else { 0x0303 })
        {
            return Err(INVALID);
        }
        if tls13 {
            flight.boundary()?;
        }
        Ok((flight, sh, tls13))
    }

    fn boundary(&self) -> Result<()> {
        Reader(&self.buffered).end()
    }

    async fn read<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        mut rx: Option<&mut Traffic>,
        expected: u8,
    ) -> Result<Vec<u8>> {
        loop {
            if self.buffered.first().is_some_and(|&kind| {
                kind != expected
                    && !(expected == CERTIFICATE_REQUEST
                        && if rx.is_some() {
                            matches!(kind, CERTIFICATE | messages::COMPRESSED_CERTIFICATE)
                        } else {
                            kind == 14 // TLS 1.2 ServerHelloDone
                        })
                    && !(expected == CERTIFICATE
                        && rx.is_some()
                        && kind == messages::COMPRESSED_CERTIFICATE)
            }) {
                return Err(Error::Protocol("unexpected TLS handshake message"));
            }
            if let [_, hi, mid, lo, ..] = self.buffered.as_slice() {
                if *hi != 0 {
                    return Err(Error::Protocol("oversized TLS handshake message"));
                }
                let n = 4 + usize::from(u16::from_be_bytes([*mid, *lo]));
                if self.buffered.len() >= n {
                    return Ok(self.buffered.drain(..n).collect());
                }
            }
            let kind = poll_fn(|cx| {
                self.record
                    .poll_record(io, cx, rx.as_deref_mut(), self.compat_ccs)
            })
            .await?;
            self.compat_ccs = false;
            match kind {
                CCS => continue,
                HANDSHAKE => self.buffered.extend_from_slice(&self.record.payload),
                _ => return Err(Error::Protocol("unexpected handshake record")),
            }
        }
    }
}
