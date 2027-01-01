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
    Accepted, Connected, Error, Negotiated, Peer, RealityClientConfig, RealityServer,
    RealityStream, Result, browser,
    crypto::{Handshake, Traffic},
    fallback,
    messages::{
        self, CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_VERIFY, ENCRYPTED_EXTENSIONS, FINISHED,
        SERVER_HELLO,
    },
    record::{self, CCS, DUMMY_CCS, HANDSHAKE, Incoming},
    target::{self, Layout},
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
                    && !(expected == CERTIFICATE_REQUEST
                        && matches!(kind, CERTIFICATE | messages::COMPRESSED_CERTIFICATE))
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
                CCS if self.buffered.is_empty() && self.ccs < 16 => self.ccs += 1,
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
    requested: bool,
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
    if requested {
        let cert = messages::message(CERTIFICATE, &[0; 4])?;
        hs.update(&cert);
        record::seal(&mut hs.client, HANDSHAKE, &cert, &mut reply)?;
    }
    let client_fin = finished(&hs.client, hs)?;
    record::seal(&mut hs.client, HANDSHAKE, &client_fin, &mut reply)?;
    Ok(reply)
}

pub(crate) async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    config: &RealityClientConfig,
    params: ClientHelloParams<'_>,
    redirect: Option<&browser::Client>,
) -> Result<Connected<S>> {
    let seconds =
        u32::try_from(now()?.as_secs()).map_err(|_| Error::Protocol("REALITY time overflow"))?;
    let sealed = config.seal(params, seconds)?;
    let hello = parse_client_hello(&sealed.raw)?;
    io.write_all(&xrustcore_utls::record(hello.raw)?).await?;
    io.flush().await?;

    let (first, sh, tls13) = browser::Flight::start(&mut io, &hello).await?;
    if !tls13 {
        let pkix = redirect.ok_or(Error::Protocol("REALITY requires TLS 1.3"))?;
        let (stream, _) = pkix.tls12(io, hello, None, &sh, first, false).await?;
        return Ok(Connected::Redirect(stream));
    }
    let mut flight = Flight::default();
    let crate::retry::Established {
        mut hs,
        suite,
        group,
        proof_sh,
        second,
    } = crate::retry::client(&mut io, &hello, sealed.keys, sh).await?;
    let retried = second.is_some();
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
    let proof = messages::leaf(&body).and_then(|der| {
        Ok(config.verify_certificate(
            &sealed.auth_key,
            second.as_deref().unwrap_or(hello.raw),
            &proof_sh,
            der,
        )?)
    });
    // Choose the identity before CertificateVerify. A failed signature or
    // Finished is terminal regardless of the identity selected.
    enum Identity<'a> {
        Reality(xrustcore_utls::reality::VerifiedLeaf),
        Site(&'a browser::Client, browser::Chain),
    }
    let identity = match (proof, redirect) {
        (Ok(leaf), _) => Identity::Reality(leaf),
        (Err(_), Some(pkix)) => Identity::Site(pkix, pkix.certificates(&body, &hello, true)?),
        (Err(error), None) => return Err(error),
    };
    hs.update(&cert);
    let cv = flight
        .read(&mut io, Some(&mut hs.server), CERTIFICATE_VERIFY)
        .await?;
    match &identity {
        Identity::Reality(leaf) => {
            leaf.verify_certificate_verify(hs.hash().as_ref(), messages::signature(&cv[4..])?)?
        }
        Identity::Site(pkix, chain) => {
            pkix.verify_tls13(&hello, chain, hs.hash().as_ref(), &cv[4..])?
        }
    }
    hs.update(&cv);
    let fin = flight.read(&mut io, Some(&mut hs.server), FINISHED).await?;
    verify_finished(&hs.server, &hs, &fin)?;
    hs.update(&fin);

    let (tx, rx) = hs.application()?;
    let alps = extensions.alps.map(|(id, _)| id);
    let leaf = match identity {
        Identity::Reality(leaf) => leaf,
        Identity::Site(_, chain) => {
            let verified =
                browser::Verified::tls13(&hs, &hello, extensions, &cert, chain, retried)?;
            io.write_all(&client_reply(&mut hs, retried, alps, requested)?)
                .await?;
            io.flush().await?;
            let mut stream = browser::ClientStream::new(io, verified, tx, rx);
            stream.accept_tickets = hello.extension(45).is_some();
            return Ok(Connected::Redirect(stream));
        }
    };
    io.write_all(&client_reply(&mut hs, retried, alps, requested)?)
        .await?;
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
    Ok(Connected::Session(RealityStream::new(
        io, negotiated, tx, rx,
    )))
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
    // A valid retry, alert or TLS 1.2 response gives the Target ownership
    // of the handshake. Never switch to relay after selecting a mirror.
    let target = if server.local_handshake {
        None
    } else {
        match target::mirror(&server.config, addresses, &wire, &auth.hello).await? {
            target::Response::Mirror(flight) => Some(flight),
            target::Response::Relay(dest, saved) => {
                let relay =
                    fallback::connected(io, &server.config, dest, fallback::Prefix::Target(saved));
                return Ok(Accepted::Fallback {
                    relay,
                    reason: xrustcore_utls::Error::Hello("Target did not select a REALITY share"),
                });
            }
        }
    };
    drop(wire);
    let (suite, group, retry) = if let Some(t) = &target {
        (t.suite, t.group, None)
    } else {
        let (suite, group) = messages::select(&auth.hello, &server.options)?;
        let retry = if auth.hello.key_share(group).is_none() {
            Some(crate::retry::server(&mut io, &auth.hello, suite, group).await?)
        } else {
            None
        };
        (suite, group, retry)
    };
    let alpn = messages::select_alpn(&auth.hello, &server.options)?;
    let records = server.record_lengths(&auth.hello)?;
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
    let negotiated = Negotiated {
        suite,
        group,
        alpn,
        server_name: auth.hello.server_name.map(str::to_owned),
        peer: Peer::Client {
            version: auth.version,
            unix_seconds: auth.unix_seconds,
            short_id: auth.short_id,
        },
    };
    let ticket = target.as_ref().and_then(|t| t.ticket);
    let (mut hs, mut flight) = server_flight(server, auth, &negotiated, retry, target, alps)?;
    let (rx, mut tx) = hs.application()?;
    if let Some(length) = ticket {
        // The hidden ticket is application epoch sequence zero. Reuse this
        // same traffic state for the later probe records and the stream.
        record::empty(&mut tx, length, &mut flight)?;
    }
    io.write_all(&flight).await?;
    io.flush().await?;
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
    if !records.is_empty() {
        let mut out = Vec::new();
        for &length in records {
            record::empty(&mut tx, length, &mut out)?;
        }
        io.write_all(&out).await?;
        io.flush().await?;
    }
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
    negotiated: &Negotiated,
    retry: Option<crate::retry::Retried>,
    target: Option<target::Flight>,
    alps: Option<(u16, &[u8])>,
) -> Result<(Handshake, Vec<u8>)> {
    let hello = &auth.hello;
    let (suite, group) = (negotiated.suite, negotiated.group);
    let (prefix, offered, proof_hello) = match &retry {
        Some(r) => (r.prefix.as_slice(), r.key.as_slice(), r.second.as_slice()),
        None => (
            hello.raw,
            hello.key_share(group).ok_or(messages::INVALID)?,
            hello.raw,
        ),
    };
    let share = server_key_share(group, offered)?;
    let layout = target.as_ref().map(|t| t.layout);
    let sh = match target {
        Some(t) => t.rewrite(&share.data)?,
        None => messages::server_hello(hello, suite, group, &share.data)?,
    };
    let mut hs = Handshake::new(suite, &share.secret, prefix, &sh)?;
    let mut out = record::plain_handshake(&sh)?;
    if retry.is_none() {
        out.extend_from_slice(DUMMY_CCS);
    }

    let proof_sh = retry.as_ref().map_or(sh.as_slice(), |r| r.hrr.as_slice());
    let der = server
        .identity
        .certificate(&auth.auth_key, proof_hello, proof_sh)?;
    let ee = messages::encrypted_extensions(
        hello.server_name.is_some(),
        negotiated.alpn.as_deref(),
        alps,
    )?;
    hs.update(&ee);
    let mut cert = messages::certificate(&der)?;
    if server.compress_certificates {
        cert = crate::compression::certificate(hello, cert)?;
    }
    hs.update(&cert);
    let sig = server
        .identity
        .sign_certificate_verify(hs.hash().as_ref())?;
    let cv = messages::certificate_verify(&sig)?;
    hs.update(&cv);
    let fin = finished(&hs.server, &hs)?;
    hs.update(&fin);

    let messages = [ee, cert, cv, fin];
    match layout {
        Some(Layout::Combined(n)) => {
            record::padded(&mut hs.server, HANDSHAKE, &messages.concat(), n, &mut out)?;
        }
        Some(Layout::Separate(lengths)) => {
            for (msg, n) in messages.iter().zip(lengths) {
                record::padded(&mut hs.server, HANDSHAKE, msg, n, &mut out)?;
            }
        }
        None => {
            for msg in messages {
                record::seal(&mut hs.server, HANDSHAKE, &msg, &mut out)?;
            }
        }
    }
    Ok((hs, out))
}

pub(crate) fn send(hs: &mut Handshake, out: &mut Vec<u8>, message: &[u8]) -> Result<()> {
    hs.update(message);
    for fragment in message.chunks(record::MAX_PLAIN) {
        record::seal(&mut hs.server, HANDSHAKE, fragment, out)?;
    }
    Ok(())
}
