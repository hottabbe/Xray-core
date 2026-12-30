use ring::hmac;
use std::{
    future::poll_fn,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_utls::{
    ClientHelloParams, parse_client_hello, reality::Authenticated, server_key_share,
};

use crate::{
    Accepted, Error, Negotiated, Peer, RealityClientConfig, RealityServer, RealityStream, Result,
    crypto::{Handshake, Traffic},
    fallback,
    messages::{
        self, CERTIFICATE, CERTIFICATE_VERIFY, ENCRYPTED_EXTENSIONS, FINISHED, SERVER_HELLO,
    },
    record::{self, CCS, DUMMY_CCS, HANDSHAKE, Incoming},
};

#[cfg(test)]
mod tests;

fn now() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Protocol("invalid system time"))
}

/// Assemble across records and retain coalesced messages for the next step.
/// A change of keys must coincide with the end of a record (RFC 8446 §5.1).
#[derive(Default)]
pub(crate) struct Flight {
    record: Incoming,
    buffered: Vec<u8>,
    ccs: usize,
}

impl Flight {
    pub(crate) async fn read<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        mut rx: Option<&mut Traffic>,
        expected: u8,
    ) -> Result<Vec<u8>> {
        loop {
            if self.buffered.first().is_some_and(|&kind| {
                kind != expected
                    && !(expected == CERTIFICATE && kind == messages::COMPRESSED_CERTIFICATE)
            }) {
                return Err(Error::Protocol("unexpected TLS handshake message"));
            }
            if self.buffered.len() >= 4 {
                let n = messages::size(&self.buffered)?;
                if self.buffered.len() >= n {
                    if matches!(expected, 1 | SERVER_HELLO | FINISHED) && self.buffered.len() != n {
                        return Err(Error::Protocol("handshake data across key boundary"));
                    }
                    return Ok(self.buffered.drain(..n).collect());
                }
            }
            let kind =
                poll_fn(|cx| self.record.poll_record(io, cx, rx.as_deref_mut(), true)).await?;
            match kind {
                CCS if self.ccs < 16 => self.ccs += 1,
                HANDSHAKE => self.buffered.extend_from_slice(&self.record.payload),
                _ => return Err(Error::Protocol("unexpected record during handshake")),
            }
        }
    }
}

pub(crate) fn finished(traffic: &Traffic, hs: &Handshake) -> Result<Vec<u8>> {
    let tag = hmac::sign(&traffic.finished_key()?, hs.hash().as_ref());
    messages::message(FINISHED, tag.as_ref())
}

pub(crate) fn verify_finished(traffic: &Traffic, hs: &Handshake, raw: &[u8]) -> Result<()> {
    hmac::verify(&traffic.finished_key()?, hs.hash().as_ref(), &raw[4..])
        .map_err(|_| Error::Protocol("invalid Finished"))
}

/// uTLS responds to negotiated ALPS with a client EncryptedExtensions
/// before Finished. Chimera does not configure local h2 application data.
pub(crate) fn client_reply(
    hs: &mut Handshake,
    retried: bool,
    alps: Option<u16>,
) -> Result<Vec<u8>> {
    let mut reply = if retried {
        Vec::new()
    } else {
        DUMMY_CCS.to_vec()
    };
    if let Some(id) = alps {
        let ee = messages::encrypted_extensions(false, None, Some((id, &[])))?;
        hs.update(&ee);
        record::seal(&mut hs.client, HANDSHAKE, &ee, &mut reply)?;
    }
    let client_fin = finished(&hs.client, hs)?;
    record::seal(&mut hs.client, HANDSHAKE, &client_fin, &mut reply)?;
    Ok(reply)
}

pub(crate) async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    config: &RealityClientConfig,
    params: ClientHelloParams<'_>,
) -> Result<RealityStream<S>> {
    let seconds =
        u32::try_from(now()?.as_secs()).map_err(|_| Error::Protocol("REALITY time overflow"))?;
    let sealed = config.seal(params, seconds)?;
    let hello = parse_client_hello(&sealed.raw)?;
    io.write_all(&xrustcore_utls::record(hello.raw)?).await?;
    io.flush().await?;

    let mut flight = Flight::default();
    let sh = flight.read(&mut io, None, SERVER_HELLO).await?;
    let crate::retry::Established {
        mut hs,
        suite,
        group,
        sh,
        retried,
    } = crate::retry::client(&mut io, &hello, sealed.keys, sh).await?;
    let ee = flight
        .read(&mut io, Some(&mut hs.server), ENCRYPTED_EXTENSIONS)
        .await?;
    let extensions = messages::parse_encrypted_extensions(&ee[4..], &hello)?;
    hs.update(&ee);

    let cert = flight
        .read(&mut io, Some(&mut hs.server), CERTIFICATE)
        .await?;
    let leaf = config.verify_certificate(
        &sealed.auth_key,
        hello.raw,
        &sh,
        messages::leaf(&crate::compression::body(&hello, &cert)?)?,
    )?;
    hs.update(&cert);
    let cv = flight
        .read(&mut io, Some(&mut hs.server), CERTIFICATE_VERIFY)
        .await?;
    leaf.verify_certificate_verify(hs.hash().as_ref(), messages::signature(&cv[4..])?)?;
    hs.update(&cv);
    let fin = flight.read(&mut io, Some(&mut hs.server), FINISHED).await?;
    verify_finished(&hs.server, &hs, &fin)?;
    hs.update(&fin);

    let (tx, rx) = hs.application()?;
    let reply = client_reply(&mut hs, retried, extensions.alps.map(|(id, _)| id))?;
    io.write_all(&reply).await?;
    io.flush().await?;
    let negotiated = Negotiated {
        suite,
        group,
        alpn: extensions.alpn,
        server_name: hello.server_name.map(str::to_owned),
        peer: Peer::Server {
            ed25519: *leaf.public_key(),
            mldsa65_verified: config.mldsa65_verify.is_some(),
        },
    };
    if config.show {
        tracing::debug!(?suite, group, "REALITY server verified");
    }
    Ok(RealityStream::new(io, negotiated, tx, rx))
}

pub(crate) async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    server: &RealityServer,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<Accepted<S>> {
    let mut wire = Vec::new();
    let raw = fallback::receive(&mut io, &mut wire).await;
    let auth = match raw {
        Ok(ref bytes) => server.config.open(bytes, now()?),
        Err(Error::Reality(reason)) => Err(reason),
        Err(e) => return Err(e),
    };
    let auth = match auth {
        Ok(auth) => auth,
        Err(reason) => {
            if server.config.show {
                tracing::debug!(%reason, "REALITY forwarding to Dest");
            }
            let relay = fallback::connect(io, &server.config, addresses, wire).await?;
            return Ok(Accepted::Fallback { relay, reason });
        }
    };
    // From here on TLS errors are terminal: the server has committed to
    // REALITY and must never replay authenticated traffic to Dest.
    drop(wire);
    let (suite, group) = messages::select(&auth.hello, &server.options)?;
    let retry = if auth.hello.key_share(group).is_none() {
        Some(crate::retry::server(&mut io, &auth.hello, suite, group).await?)
    } else {
        None
    };
    let alpn = messages::select_alpn(&auth.hello, &server.options)?;
    let mut alps = None;
    if let Some(settings) = server.application_settings.as_deref()
        && alpn.as_deref() == Some(b"h2")
    {
        for id in [xrustcore_utls::ALPS_NEW, xrustcore_utls::ALPS] {
            if let Some(data) = auth.hello.extension(id)
                && messages::protocols(data)?.contains(&b"h2".as_slice())
            {
                alps = Some((id, settings));
                break;
            }
        }
    }
    let (mut hs, flight, negotiated) =
        server_flight(server, auth, suite, group, retry, alpn, alps)?;
    io.write_all(&flight).await?;
    io.flush().await?;
    let (rx, tx) = hs.application()?;
    let mut flight = Flight::default();
    if let Some((id, _)) = alps {
        let ee = flight
            .read(&mut io, Some(&mut hs.client), ENCRYPTED_EXTENSIONS)
            .await?;
        if ee != messages::encrypted_extensions(false, None, Some((id, &[])))? {
            return Err(Error::Protocol("invalid client ALPS"));
        }
        hs.update(&ee);
    }
    let fin = flight.read(&mut io, Some(&mut hs.client), FINISHED).await?;
    verify_finished(&hs.client, &hs, &fin)?;
    if server.config.show {
        tracing::debug!(suite = ?negotiated.suite, group = negotiated.group, "REALITY client verified");
    }
    Ok(Accepted::Session(RealityStream::new(
        io, negotiated, tx, rx,
    )))
}

fn server_flight(
    server: &RealityServer,
    auth: Authenticated<'_>,
    suite: crate::CipherSuite,
    group: u16,
    retry: Option<(Vec<u8>, Vec<u8>)>,
    alpn: Option<Vec<u8>>,
    alps: Option<(u16, &[u8])>,
) -> Result<(Handshake, Vec<u8>, Negotiated)> {
    let hello = &auth.hello;
    let (prefix, offered) = match &retry {
        Some((prefix, key)) => (prefix.as_slice(), key.as_slice()),
        None => (hello.raw, hello.key_share(group).ok_or(messages::INVALID)?),
    };
    let share = server_key_share(group, offered)?;
    let sh = messages::server_hello(hello, suite, group, &share.data)?;
    let mut hs = Handshake::new(suite, &share.secret, prefix, &sh)?;
    let mut out = record::plain_handshake(&sh)?;
    if retry.is_none() {
        out.extend_from_slice(DUMMY_CCS);
    }

    let der = server
        .identity
        .certificate(&auth.auth_key, hello.raw, &sh)?;
    let ee = messages::encrypted_extensions(hello.server_name.is_some(), alpn.as_deref(), alps)?;
    send(&mut hs, &mut out, &ee)?;
    let mut cert = messages::certificate(&der)?;
    if server.compress_certificates {
        cert = crate::compression::certificate(hello, cert)?;
    }
    send(&mut hs, &mut out, &cert)?;
    let sig = server
        .identity
        .sign_certificate_verify(hs.hash().as_ref())?;
    send(&mut hs, &mut out, &messages::certificate_verify(&sig)?)?;
    let fin = finished(&hs.server, &hs)?;
    send(&mut hs, &mut out, &fin)?;

    let negotiated = Negotiated {
        suite,
        group,
        alpn,
        server_name: hello.server_name.map(str::to_owned),
        peer: Peer::Client {
            version: auth.version,
            unix_seconds: auth.unix_seconds,
            short_id: auth.short_id,
        },
    };
    Ok((hs, out, negotiated))
}

fn send(hs: &mut Handshake, out: &mut Vec<u8>, message: &[u8]) -> Result<()> {
    hs.update(message);
    record::seal(&mut hs.server, HANDSHAKE, message, out)
}
