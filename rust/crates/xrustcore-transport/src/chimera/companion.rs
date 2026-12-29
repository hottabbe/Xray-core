//! The 46/32 byte counts include TLS 1.3 framing. The transport writes
//! plaintext messages of 24 and 10 bytes to an authenticated TLS socket.

use std::{io, sync::Arc, time::Duration};

use rustls::{HandshakeKind, ProtocolVersion};
use subtle::ConstantTimeEq;
use tokio::sync::OwnedSemaphorePermit;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tokio_rustls::{LazyConfigAcceptor, TlsStream};
use xrustcore_session::CancellationToken;
use xrustcore_util::fill_random;
use zeroize::Zeroizing;

use super::{
    ChimeraConfig,
    traffic::{Companion, Control},
};
use crate::{BoxStream, TransportError};

pub const HEADER: &str = "chimera-companion";
pub const GREETING: &[u8; 10] = b"Chimera/1\n";
pub const INTERVAL: Duration = Duration::from_secs(29);
pub const TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const HEADER_TIMEOUT: Duration = Duration::from_secs(4);
const LABEL: &[u8] = b"EXPORTER-Hray-Chimera-Companion-v1";

pub async fn expect_greeting(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut greeting = [0; GREETING.len()];
    timeout(HEADER_TIMEOUT, reader.read_exact(&mut greeting)).await??;
    if &greeting != GREETING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected TLS tunnel greeting",
        ));
    }
    Ok(())
}

fn proof(
    token: &str,
    round: u64,
    challenge: &[u8],
    export: impl FnOnce(&[u8], &[u8]) -> io::Result<[u8; 26]>,
) -> io::Result<Zeroizing<[u8; 26]>> {
    if token.is_empty() || token.len() > 512 || round == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut context = Zeroizing::new(Vec::with_capacity(16 + token.len()));
    context.extend(round.to_be_bytes());
    context.extend(challenge);
    context.extend(token.as_bytes());
    export(LABEL, &context).map(Zeroizing::new)
}

pub struct Receipt([u8; 10]);

impl Receipt {
    pub fn verify(self, bytes: &[u8]) -> io::Result<()> {
        if bool::from(self.0.ct_eq(bytes)) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid companion receipt",
            ))
        }
    }
}

pub fn challenge(
    token: &str,
    round: u64,
    nonce: [u8; 7],
    export: impl FnOnce(&[u8], &[u8]) -> io::Result<[u8; 26]>,
) -> io::Result<([u8; 24], Receipt)> {
    let mut request = [1; 24];
    request[1..8].copy_from_slice(&nonce);
    let material = proof(token, round, &request[..8], export)?;
    request[8..].copy_from_slice(&material[..16]);
    let mut receipt = [0; 10];
    receipt.copy_from_slice(&material[16..]);
    Ok((request, Receipt(receipt)))
}

pub fn answer(
    token: &str,
    round: u64,
    request: &[u8],
    export: impl FnOnce(&[u8], &[u8]) -> io::Result<[u8; 26]>,
) -> io::Result<[u8; 10]> {
    if request.len() != 24 || request[0] != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let material = proof(token, round, &request[..8], export)?;
    if !bool::from(material[..16].ct_eq(&request[8..])) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut receipt = [0; 10];
    receipt.copy_from_slice(&material[16..]);
    Ok(receipt)
}

async fn write_message(io: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    io.write_all(message).await?;
    io.flush().await
}

/// One client round after certificate verification and the greeting.
pub async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut tokio_rustls::client::TlsStream<S>,
    token: &str,
    round: u64,
) -> io::Result<()> {
    let state = io.get_ref().1;
    if state.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || state.alpn_protocol().is_some()
        || state.handshake_kind() == Some(HandshakeKind::Resumed)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    exchange_on(io, token, round, |io, label, context| {
        io.get_ref()
            .1
            .export_keying_material([0; 26], label, Some(context))
            .map_err(io::Error::other)
    })
    .await
}

pub(super) async fn exchange_on<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    token: &str,
    round: u64,
    export: impl FnOnce(&S, &[u8], &[u8]) -> io::Result<[u8; 26]>,
) -> io::Result<()> {
    let mut random = [0; 7];
    fill_random(&mut random)?;
    let (request, expected) = challenge(token, round, random, |label, context| {
        export(io, label, context)
    })?;
    timeout(TIMEOUT, async {
        write_message(io, &request).await?;
        let mut receipt = [0; 10];
        io.read_exact(&mut receipt).await?;
        expected.verify(&receipt)
    })
    .await?
}

impl Companion {
    /// `dial` opens an independent, verified socket. An exchange failure
    /// discards only that socket and never downgrades the negotiated mode.
    pub async fn run<S, D: Future<Output = io::Result<S>>>(
        mut self,
        dial: impl Fn(Control) -> D,
        mut exchange: impl AsyncFnMut(&mut S, u64) -> io::Result<()>,
    ) {
        let mode = self.mode;
        tokio::select! {
            biased;
            () = self.cancelled() => (),
            () = async {
                loop {
                    if let Ok(Ok(mut socket)) = timeout(TIMEOUT, dial(mode)).await {
                        let mut ticks = interval(INTERVAL);
                        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
                        for round in 1..=u64::MAX {
                            ticks.tick().await;
                            if !matches!(timeout(TIMEOUT, exchange(&mut socket, round)).await, Ok(Ok(()))) { break; }
                        }
                    }
                    sleep(INTERVAL).await;
                }
            } => (),
        }
    }
}

type Secured = BufReader<TlsStream<BoxStream>>;

async fn serve_round(io: &mut Secured, token: &str, round: u64) -> io::Result<()> {
    let mut request = [0; 24];
    timeout(INTERVAL * 2, io.read_exact(&mut request)).await??;
    let reply = answer(token, round, &request, |label, context| {
        let TlsStream::Server(stream) = io.get_ref() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        stream
            .get_ref()
            .1
            .export_keying_material([0; 26], label, Some(context))
            .map_err(io::Error::other)
    })?;
    timeout(TIMEOUT, write_message(io, &reply)).await?
}

/// Inspect offered ALPN (not just negotiated ALPN) before ServerHello.
/// Only the first successful control round occupies an accept slot.
pub(super) async fn accept_tunnel(
    socket: BoxStream,
    tls: Arc<rustls::ServerConfig>,
    cfg: Arc<ChimeraConfig>,
    cancel: CancellationToken,
    permit: OwnedSemaphorePermit,
) -> Result<Option<(Secured, OwnedSemaphorePermit)>, TransportError> {
    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket)
        .await
        .map_err(TransportError::TlsHandshake)?;
    let hello = start.client_hello();
    if !hello
        .server_name()
        .is_some_and(|s| s.eq_ignore_ascii_case(&cfg.host))
        || hello.alpn().is_some()
    {
        return Err(TransportError::Chimera("unexpected tunnel SNI or ALPN"));
    }
    let secured = start
        .into_stream(tls)
        .await
        .map_err(TransportError::TlsHandshake)?;
    let mut io = BufReader::with_capacity(24, TlsStream::Server(secured));
    write_message(&mut io, GREETING).await?;
    if io.fill_buf().await?.first() == Some(&1) {
        serve_round(&mut io, &cfg.token, 1).await?;
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                () = cancel.cancelled() => (),
                () = async {
                    for round in 2..=u64::MAX {
                        if serve_round(&mut io, &cfg.token, round).await.is_err() { break; }
                    }
                } => (),
            }
        });
        Ok(None)
    } else {
        // Keep the buffered prefix intact for the HTTP/2 parser.
        Ok(Some((io, permit)))
    }
}
