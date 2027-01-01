//! RFC 5246 ECDHE/AEAD, RFC 7627 EMS and RFC 5077 abbreviated handshakes.
//! The server and client Finished order reverses on resumption. A ticket
//! sent before CCS is part of the transcript, never published before both
//! Finished messages and the caller's policy checks.

use std::{
    sync::Weak,
    time::{Duration, Instant},
};

use ring::aead;
use rustls::{
    SupportedCipherSuite, Tls12CipherSuite,
    crypto::{self, hash::Context},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::*;

type Master = Zeroizing<[u8; 48]>;
type Suite = &'static Tls12CipherSuite;

/// Opaque in-memory session. Recheck the chain, SNI, verifier and
/// verification name on every abbreviated handshake.
pub struct Session {
    verifier: Weak<WebPkiServerVerifier>,
    name: ServerName<'static>,
    alternatives: Vec<ServerName<'static>>,
    sni: Option<String>,
    chain: Chain,
    suite: Suite,
    master: Master,
    ticket: Zeroizing<Vec<u8>>,
    issued: Instant,
    lifetime: Duration,
}

impl Session {
    pub fn ticket(&self) -> &[u8] {
        &self.ticket
    }

    pub fn expired(&self) -> bool {
        self.issued.elapsed() >= self.lifetime
    }

    pub(super) fn usable(&self, client: &Client, hello: &ClientHello<'_>) -> bool {
        !self.expired()
            && self.verifier.ptr_eq(&Arc::downgrade(&client.verifier))
            && self.name == client.name
            && self.alternatives == client.alternatives
            && self.sni.as_deref() == hello.server_name
            && contains(hello.cipher_suites, self.suite.common.suite.into())
    }
}

pub(super) struct Server {
    random: [u8; 32],
    suite: Suite,
    alpn: Option<Vec<u8>>,
    resumed: bool,
    ticket: bool,
    status: bool,
    ems: bool,
}

impl Server {
    pub(super) fn parse(body: &[u8], hello: &ClientHello<'_>) -> Result<Self> {
        let mut r = Reader(body);
        if r.u16()? != 0x0303 {
            return Err(INVALID);
        }
        let random: [u8; 32] = r.take(32)?.try_into().map_err(|_| INVALID)?;
        if random == messages::HRR
            || (hello.supported_versions.contains(&0x0304)
                && (random.ends_with(b"DOWNGRD\x01") || random.ends_with(b"DOWNGRD\0")))
        {
            return Err(Error::Protocol("invalid TLS downgrade"));
        }
        let sid = r.vec8()?;
        let id = r.u16()?;
        if sid.len() > 32 || !contains(hello.cipher_suites, id) || r.take(1)? != [0] {
            return Err(INVALID);
        }
        let suite = crypto::ring::ALL_CIPHER_SUITES
            .iter()
            .find_map(|s| match s {
                SupportedCipherSuite::Tls12(s) if u16::from(s.common.suite) == id => Some(*s),
                _ => None,
            })
            .ok_or(Error::Protocol("unsupported TLS 1.2 cipher suite"))?;
        let mut server = Self {
            random,
            suite,
            alpn: None,
            resumed: sid == hello.session_id,
            ticket: false,
            status: false,
            ems: false,
        };
        for (code, data) in r.extensions()? {
            let offer = hello
                .extension(code)
                .ok_or(Error::Protocol("unsolicited TLS 1.2 extension"))?;
            match code {
                0 if data.is_empty() => {}
                5 if data.is_empty() => server.status = true,
                11 => {
                    let mut points = Reader(data);
                    if !points.vec8()?.contains(&0) {
                        return Err(INVALID);
                    }
                    points.end()?;
                }
                16 => {
                    let selected = messages::protocols(data)?;
                    if selected.len() != 1 || !messages::protocols(offer)?.contains(&selected[0]) {
                        return Err(Error::Protocol("invalid ALPN selection"));
                    }
                    server.alpn = Some(selected[0].to_vec());
                }
                18 if !data.is_empty() => {}
                23 if data.is_empty() => server.ems = true,
                35 if data.is_empty() => server.ticket = true,
                0xff01 if data == [0] => {}
                _ => return Err(Error::Protocol("unsupported TLS 1.2 extension")),
            }
        }
        if server.resumed && (!server.ems || server.status) {
            return Err(Error::Protocol("invalid resumed TLS parameters"));
        }
        Ok(server)
    }

    fn keys(&self, client_random: &[u8; 32], master: &Master) -> Result<(Traffic, Traffic)> {
        let cipher = match u16::from(self.suite.common.suite) {
            0xc02b | 0xc02f => &aead::AES_128_GCM,
            0xc02c | 0xc030 => &aead::AES_256_GCM,
            0xcca8 | 0xcca9 => &aead::CHACHA20_POLY1305,
            _ => return Err(INVALID),
        };
        let k = cipher.key_len();
        let iv = if cipher == &aead::CHACHA20_POLY1305 {
            12
        } else {
            4
        };
        let mut block = Zeroizing::new([0; 88]);
        let seed = [self.random, *client_random].concat();
        self.suite.prf_provider.for_secret(
            &mut block[..2 * (k + iv)],
            master.as_ref(),
            b"key expansion",
            &seed,
        );
        Ok((
            Traffic::tls12(cipher, &block[..k], &block[2 * k..2 * k + iv])?,
            Traffic::tls12(cipher, &block[k..2 * k], &block[2 * k + iv..2 * (k + iv)])?,
        ))
    }
}

struct Transcript {
    suite: Suite,
    hash: Box<dyn Context>,
}

impl Transcript {
    fn finished(&self, master: &Master, label: &[u8]) -> Result<Vec<u8>> {
        let mut verify = [0; 12];
        self.suite.prf_provider.for_secret(
            &mut verify,
            master.as_ref(),
            label,
            self.hash.fork_finish().as_ref(),
        );
        messages::message(FINISHED, &verify)
    }

    async fn send<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        tx: &mut Traffic,
        master: &Master,
        mut out: Vec<u8>,
    ) -> Result<()> {
        out.extend_from_slice(record::DUMMY_CCS);
        let fin = self.finished(master, b"client finished")?;
        self.hash.update(&fin);
        record::seal(tx, HANDSHAKE, &fin, &mut out)?;
        io.write_all(&out).await?;
        io.flush().await?;
        Ok(())
    }

    async fn receive<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        rx: &mut Traffic,
        master: &Master,
        flight: &mut Flight,
    ) -> Result<()> {
        flight.boundary()?;
        if poll_fn(|cx| flight.record.poll_record(io, cx, None, true)).await? != CCS {
            return Err(Error::Protocol("expected TLS 1.2 ChangeCipherSpec"));
        }
        let fin = flight.read(io, Some(rx), FINISHED).await?;
        flight.boundary()?;
        let expected = self.finished(master, b"server finished")?;
        if !bool::from(expected.ct_eq(&fin)) {
            return Err(Error::Protocol("invalid TLS 1.2 Finished"));
        }
        self.hash.update(&fin);
        Ok(())
    }
}

impl Client {
    pub(crate) async fn tls12<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
        hello: ClientHello<'_>,
        session: Option<&Session>,
        sh: &[u8],
        mut flight: Flight,
        require_h2: bool,
    ) -> Result<(ClientStream<S>, Option<Session>)> {
        let server = Server::parse(&sh[4..], &hello)?;
        // A REALITY redirect may be a public site with no negotiated ALPN.
        // The TLS 1.2 browser carrier still requires h2 before proceeding.
        if require_h2 && server.alpn.as_deref() != Some(b"h2") {
            return Err(Error::Protocol("expected h2 in TLS 1.2 ServerHello"));
        }
        let suite = server.suite;
        let mut hs = Transcript {
            suite,
            hash: suite.common.hash_provider.start(),
        };
        hs.hash.update(hello.raw);
        hs.hash.update(sh);
        let (chain, master, key_exchange) = if server.resumed {
            let state = session
                .filter(|s| s.suite.common.suite == suite.common.suite)
                .ok_or(Error::Protocol("invalid ticket resumption"))?;
            self.verify_chain(&state.chain)?;
            (state.chain.clone(), state.master.clone(), Vec::new())
        } else {
            let cert = flight.read(&mut io, None, CERTIFICATE).await?;
            let chain = self.certificates(&cert[4..], &hello, false)?;
            hs.hash.update(&cert);
            if server.status {
                let status = flight.read(&mut io, None, 22).await?;
                let mut ocsp = Reader(&status[4..]);
                if ocsp.take(1)? != [1] || ocsp.vec24()?.is_empty() {
                    return Err(INVALID);
                }
                ocsp.end()?;
                hs.hash.update(&status);
            }
            let ske = flight.read(&mut io, None, 12).await?;
            let mut r = Reader(&ske[4..]);
            if r.take(1)? != [3] {
                return Err(INVALID);
            }
            let group = r.u16()?;
            let groups = Reader(hello.extension(10).ok_or(INVALID)?).vec16()?;
            if !contains(groups, group) {
                return Err(Error::Protocol("unoffered ECDHE group"));
            }
            let peer = r.vec8()?;
            let mut signed = [*hello.random, server.random].concat();
            signed.extend_from_slice(&ske[4..ske.len() - r.0.len()]);
            self.verify_signature(&hello, &chain[0], &signed, r.0, Some(suite.sign))?;
            hs.hash.update(&ske);
            let mut done = flight.read(&mut io, None, CERTIFICATE_REQUEST).await?;
            let requested = done[0] == CERTIFICATE_REQUEST;
            if requested {
                messages::certificate_request(&done[4..], false)?;
                hs.hash.update(&done);
                done = flight.read(&mut io, None, 14).await?;
            }
            if done.len() != 4 {
                return Err(INVALID);
            }
            flight.boundary()?;
            hs.hash.update(&done);
            let kx = crypto::ring::ALL_KX_GROUPS
                .iter()
                .find(|g| u16::from(g.name()) == group)
                .ok_or(Error::Protocol("unsupported ECDHE group"))?
                .start()?;
            let mut key = vec![u8::try_from(kx.pub_key().len()).map_err(|_| INVALID)?];
            key.extend_from_slice(kx.pub_key());
            let cke = messages::message(16, &key)?;
            let mut reply = Vec::new();
            if requested {
                let cert = messages::message(CERTIFICATE, &[0; 3])?;
                hs.hash.update(&cert);
                reply.extend(record::plain_handshake(&cert)?);
            }
            reply.extend(record::plain_handshake(&cke)?);
            hs.hash.update(&cke);
            let mut master = Zeroizing::new([0; 48]);
            if server.ems {
                suite.prf_provider.for_key_exchange(
                    &mut master,
                    kx,
                    peer,
                    b"extended master secret",
                    hs.hash.fork_finish().as_ref(),
                )?;
            } else {
                suite.prf_provider.for_key_exchange(
                    &mut master,
                    kx,
                    peer,
                    b"master secret",
                    &signed[..64],
                )?;
            }
            (chain, master, reply)
        };

        let (mut tx, mut rx) = server.keys(hello.random, &master)?;
        if !server.resumed {
            hs.send(&mut io, &mut tx, &master, key_exchange).await?;
        }
        let mut next = None;
        if server.ticket {
            let msg = flight.read(&mut io, None, 4).await?;
            hs.hash.update(&msg);
            let mut r = Reader(&msg[4..]);
            let hint = u32::from_be_bytes(r.take(4)?.try_into().map_err(|_| INVALID)?);
            let ticket = r.vec16()?;
            r.end()?;
            if server.ems && !ticket.is_empty() && ticket.len() <= 14 << 10 {
                let lifetime = match hint {
                    0 => 604800,
                    n => n.min(604800),
                };
                next = Some(Session {
                    verifier: Arc::downgrade(&self.verifier),
                    name: self.name.clone(),
                    alternatives: self.alternatives.clone(),
                    sni: hello.server_name.map(str::to_owned),
                    chain: chain.clone(),
                    suite,
                    master: master.clone(),
                    ticket: Zeroizing::new(ticket.to_vec()),
                    issued: Instant::now(),
                    lifetime: Duration::from_secs(lifetime.into()),
                });
            }
        }
        hs.receive(&mut io, &mut rx, &master, &mut flight).await?;
        if server.resumed {
            hs.send(&mut io, &mut tx, &master, Vec::new()).await?;
        }
        let verified = Verified {
            cipher_suite: suite.common.suite.into(),
            server_name: hello.server_name.map(str::to_owned),
            alpn: server.alpn,
            resumed: server.resumed,
            extended_master_secret: server.ems,
            hello_retry: false,
            application_settings: None,
            certificate_compression: None,
            chain,
            exporter: None,
        };
        Ok((Stream::new(io, verified, tx, rx), next))
    }
}
