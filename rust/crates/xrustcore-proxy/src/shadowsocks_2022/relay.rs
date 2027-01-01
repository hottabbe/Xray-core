//! Shadowsocks 2022 (SIP022) inbound relay handlers.
//!
//! Implements Go `proxy/shadowsocks_2022/inbound_relay.go` forwarding
//! semantics without runtime/dispatcher integration:
//!
//! - **TCP**: read the client salt + outer EIH block, decrypt the EIH with the
//!   relay identity PSK, resolve the next-hop destination by the 16-byte PSK
//!   hash, strip the outer EIH and forward `salt || remaining handshake` to the
//!   next hop in one write (before relaying the raw bidirectional stream).
//!   The relay never decrypts the fixed/variable request header or payload;
//!   timestamp and salt replay validation happen at the next hop server (or
//!   the next relay, for multi-hop chains).
//! - **UDP**: decrypt the outer 16-byte packet header and EIH under the relay
//!   PSK, resolve the next-hop destination, re-encrypt the header under the
//!   destination key, drop the original outer header (keeping the body
//!   untouched), and relay raw datagrams/responses for each client session ID.
//!
//! Only AES methods are supported (as in Go) because EIH processing uses the
//! method's AES block cipher.
//!
//! Listener ownership and per-connection tasks stay with the caller, or use
//! [`serve_shadowsocks_2022_relay`] / [`serve_shadowsocks_2022_relay_udp`].
//! Dropping a handler future closes its sockets and cancels any in-flight
//! dial/copy; the serve loops abort their spawned tasks when dropped.

use std::{
    collections::HashMap,
    future::{Future, pending},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    task::{AbortHandle, Id, JoinSet},
    time::{Instant, timeout},
};
use xrustcore_net::{Destination, Network};
use xrustcore_transport::finalmask::PacketIo;

use super::config::{Shadowsocks2022RelayConfig, Shadowsocks2022RelayDestination};
use super::kdf::{aes_decrypt_block, aes_encrypt_block, decrypt_eih, decrypt_udp_eih};
use super::{
    AEAD_TAG_SIZE, AES_BLOCK_SIZE, MAX_UDP_PACKET_SIZE, REQUEST_HEADER_FIXED_CHUNK_LENGTH,
    Shadowsocks2022Error,
};
use crate::{
    Connector, ProxyError,
    relay::copy_with_policy,
    timed,
    udp::{PacketSocket, UdpConnector},
};

/// Maximum bytes buffered from the client during the relay TCP handshake.
///
/// Go reads the initial request with one `buf.ReadFrom` call (at most one
/// buffer) and forwards it in one write; the relay only needs the salt, the
/// outer EIH and enough following bytes to satisfy the next hop's single-read
/// handshake expectation. Reading up to 8 KiB preserves early data that
/// arrived with the first write while keeping memory bounded.
const INITIAL_READ_BUFFER_SIZE: usize = 8192;

/// Fixed ciphertext length of the SIP022 TCP request fixed header chunk
/// (type + timestamp + variable-header length + AEAD tag).
const FIXED_CIPHER_LEN: usize = REQUEST_HEADER_FIXED_CHUNK_LENGTH + AEAD_TAG_SIZE;

/// Maximum concurrent UDP relay sessions per server loop.
pub const MAX_RELAY_UDP_SESSIONS: usize = 4096;

const RELAY_UDP_FLOW_QUEUE: usize = 16;
const RELAY_UDP_REPLY_QUEUE: usize = 256;

struct RelayTcpHandshake {
    destination: Shadowsocks2022RelayDestination,
    forwarded: Vec<u8>,
}

async fn read_until<S>(
    stream: &mut S,
    buffer: &mut [u8],
    filled: &mut usize,
    target: usize,
) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    while *filled < target {
        let read = stream.read(&mut buffer[*filled..]).await?;
        if read == 0 {
            return Err(Shadowsocks2022Error::PacketTooShort.into());
        }
        *filled += read;
    }
    Ok(())
}

async fn read_relay_handshake<S>(
    stream: &mut S,
    config: &Shadowsocks2022RelayConfig,
) -> Result<RelayTcpHandshake, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let method = config.method();
    let salt_len = method.key_salt_length();
    // salt || outer EIH || fixed header ciphertext. A valid request always
    // contains the fixed header after the EIH chain, so waiting for it never
    // blocks on a complete valid handshake and guarantees the forwarded first
    // write carries at least `salt || fixed_ciphertext` for the next hop.
    let minimum_forward = salt_len + AES_BLOCK_SIZE + FIXED_CIPHER_LEN;
    let mut buffer = vec![0u8; INITIAL_READ_BUFFER_SIZE.max(minimum_forward)];
    let mut filled = 0usize;

    read_until(stream, &mut buffer, &mut filled, salt_len + AES_BLOCK_SIZE).await?;
    let salt = &buffer[..salt_len];
    let eih = &buffer[salt_len..salt_len + AES_BLOCK_SIZE];
    let hash = decrypt_eih(method, config.relay_psk(), salt, eih)?;
    let destination = config
        .find_destination(&hash)
        .ok_or(Shadowsocks2022Error::InvalidRequest)?
        .clone();

    read_until(stream, &mut buffer, &mut filled, minimum_forward).await?;

    // Unwrap the outer EIH block: `salt || EIH || rest` -> `salt || rest`.
    let mut forwarded = Vec::with_capacity(filled.saturating_sub(AES_BLOCK_SIZE));
    forwarded.extend_from_slice(&buffer[..salt_len]);
    forwarded.extend_from_slice(&buffer[salt_len + AES_BLOCK_SIZE..filled]);

    Ok(RelayTcpHandshake {
        destination,
        forwarded,
    })
}

/// Handles one TCP connection on a Shadowsocks 2022 relay inbound.
///
/// The client must send a standard SIP022 request whose PSK list starts with
/// this relay's identity PSK; the outer EIH hash selects the next-hop
/// destination. After stripping the outer EIH, the remaining encrypted
/// handshake/stream is forwarded to the next hop (which may be another relay
/// or a final single/multi-user server) and copied bidirectionally with TCP
/// half-close. Unknown EIH hashes, wrong relay PSKs, truncated handshakes and
/// timeouts close the connection without dialing or answering.
pub async fn handle_shadowsocks_2022_relay<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &Shadowsocks2022RelayConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let handshake = timed(
        config.handshake_timeout,
        "Shadowsocks 2022 relay handshake",
        read_relay_handshake(&mut stream, config),
    )
    .await?;

    let level = handshake.destination.level;
    let mut destination = handshake.destination.destination().clone();
    destination.network = Network::Tcp;
    let mut target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect(destination),
    )
    .await?;

    // Forward the unwrapped salt + remaining handshake in one write so a
    // downstream Go server/relay sees its single-read handshake expectation.
    timed(
        config.handshake_timeout,
        "Shadowsocks 2022 relay request",
        async {
            target.write_all(&handshake.forwarded).await?;
            target.flush().await?;
            Ok::<(), ProxyError>(())
        },
    )
    .await?;

    copy_with_policy(
        stream,
        target,
        connector.relay_policy(level),
        config.relay_timeout,
    )
    .await
}

/// Accepts TCP connections on `listener` and serves each with
/// [`handle_shadowsocks_2022_relay`].
///
/// Per-connection errors are dropped (the connection is closed). Dropping the
/// returned future aborts all spawned connection tasks.
pub async fn serve_shadowsocks_2022_relay<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022RelayConfig>,
) -> Result<(), ProxyError>
where
    C: Connector + ?Sized + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(ProxyError::Io)?;
                let connector = Arc::clone(&connector);
                let config = Arc::clone(&config);
                tasks.spawn(async move {
                    let _ = handle_shadowsocks_2022_relay(stream, connector, &config).await;
                });
            }
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {
                // Per-connection errors are reported by closing the stream.
            }
        }
    }
}

/// Result of rewriting one Shadowsocks 2022 relay UDP packet.
#[derive(Debug)]
pub struct RewrittenRelayUdpPacket<'a> {
    /// Client session ID extracted from the decrypted outer packet header.
    pub session_id: u64,
    /// Destination entry selected by the decrypted EIH hash.
    pub destination: &'a Shadowsocks2022RelayDestination,
}

/// Rewrites one AES Shadowsocks 2022 relay UDP packet for its next hop.
///
/// Implements the Go `RelayInbound.processUDP` transformation:
///
/// - decrypt the first 16-byte packet header with the relay PSK;
/// - decrypt the 16-byte EIH with the relay PSK and XOR it with the decrypted
///   header to obtain the next-hop PSK hash;
/// - re-encrypt the plaintext header with the destination key;
/// - replace the EIH slot with that header and drop the original first header
///   (`header || EIH || rest` -> `dest_header || rest`), leaving the encrypted
///   body untouched.
///
/// Returns `Ok(None)` (and leaves `output` unchanged) when the packet is
/// shorter than 32 bytes or the EIH hash matches no configured destination,
/// matching Go's silent packet drop. `output` is also unchanged on errors.
pub fn rewrite_shadowsocks_2022_relay_udp_packet<'a>(
    config: &'a Shadowsocks2022RelayConfig,
    packet: &[u8],
    output: &mut Vec<u8>,
) -> Result<Option<RewrittenRelayUdpPacket<'a>>, Shadowsocks2022Error> {
    if packet.len() < 2 * AES_BLOCK_SIZE {
        return Ok(None);
    }
    let method = config.method();
    let relay_psk = config.relay_psk();
    let mut raw_header: [u8; AES_BLOCK_SIZE] = packet[..AES_BLOCK_SIZE]
        .try_into()
        .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
    aes_decrypt_block(relay_psk, &mut raw_header)?;
    let hash = decrypt_udp_eih(
        method,
        relay_psk,
        &raw_header,
        &packet[AES_BLOCK_SIZE..2 * AES_BLOCK_SIZE],
    )?;
    let Some(destination) = config.find_destination(&hash) else {
        return Ok(None);
    };
    let session_id = u64::from_be_bytes(
        raw_header[..8]
            .try_into()
            .map_err(|_| Shadowsocks2022Error::PacketTooShort)?,
    );
    let mut next_header = raw_header;
    aes_encrypt_block(destination.psk(), &mut next_header)?;

    let mut forwarded = Vec::with_capacity(packet.len() - AES_BLOCK_SIZE);
    forwarded.extend_from_slice(&next_header);
    forwarded.extend_from_slice(&packet[2 * AES_BLOCK_SIZE..]);
    output.extend_from_slice(&forwarded);
    Ok(Some(RewrittenRelayUdpPacket {
        session_id,
        destination,
    }))
}

struct RelayUdpSession {
    client_addr: SocketAddr,
    destination_hash: [u8; AES_BLOCK_SIZE],
    last_active: Instant,
    idle_timeout: Duration,
    sender: mpsc::Sender<Vec<u8>>,
    worker: AbortHandle,
}

impl Drop for RelayUdpSession {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct RelayUdpReply {
    session_id: u64,
    worker: Id,
    payload: Vec<u8>,
}

fn cleanup_interval(timeout: Duration) -> Duration {
    (timeout / 4).clamp(Duration::from_millis(10), Duration::from_secs(1))
}

fn cleanup_expired_sessions(sessions: &mut HashMap<u64, RelayUdpSession>, now: Instant) {
    sessions.retain(|_, session| {
        !session.sender.is_closed()
            && now.saturating_duration_since(session.last_active) < session.idle_timeout
    });
}

fn next_cleanup(
    sessions: &HashMap<u64, RelayUdpSession>,
    fallback: Duration,
    now: Instant,
) -> Duration {
    sessions
        .values()
        .map(|session| {
            session
                .idle_timeout
                .saturating_sub(now.saturating_duration_since(session.last_active))
        })
        .min()
        .unwrap_or(fallback)
        .clamp(Duration::from_millis(10), Duration::from_secs(1))
}

#[allow(clippy::too_many_arguments)]
async fn run_relay_udp_flow<C>(
    connector: Arc<C>,
    session_id: u64,
    source: SocketAddr,
    target: Destination,
    email: Option<String>,
    level: u32,
    mut packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<RelayUdpReply>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) where
    C: UdpConnector + ?Sized + 'static,
{
    let Some(first) = packets.recv().await else {
        return;
    };
    let session = match timeout(
        connect_timeout,
        connector.connect_udp_as_user(source, target, &first, email.as_deref(), level),
    )
    .await
    {
        Ok(Ok(Some(session))) => session,
        _ => return,
    };
    if !matches!(
        timeout(idle_timeout, session.send(&first)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
    let worker = tokio::task::id();
    loop {
        tokio::select! {
            packet = packets.recv() => {
                let Some(payload) = packet else {
                    return;
                };
                if !matches!(timeout(idle_timeout, session.send(&payload)).await, Ok(Ok(()))) {
                    return;
                }
            }
            received = session.recv_from(&mut buffer) => {
                let Ok((size, _source)) = received else {
                    return;
                };
                if size > MAX_UDP_PACKET_SIZE {
                    continue;
                }
                let reply = RelayUdpReply {
                    session_id,
                    worker,
                    payload: buffer[..size].to_vec(),
                };
                if replies.send(reply).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Serves Shadowsocks 2022 UDP relay on `socket`.
///
/// Each client datagram is matched to a configured next hop through its
/// decrypted EIH, rewritten for that hop with
/// [`rewrite_shadowsocks_2022_relay_udp_packet`], and forwarded through
/// `connector` using one flow per client session ID (raw server responses are
/// returned unchanged to the most recent client source address). Malformed
/// packets, unknown hashes, oversized datagrams and duplicate/mismatched
/// session destinations are dropped. Sessions and flows are bounded by
/// [`MAX_RELAY_UDP_SESSIONS`] and expire after `config.relay_timeout` of
/// inactivity; dropping the future aborts all flow tasks.
pub async fn serve_shadowsocks_2022_relay_udp<C>(
    socket: UdpSocket,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022RelayConfig>,
) -> Result<(), ProxyError>
where
    C: UdpConnector + ?Sized + 'static,
{
    serve_relay_udp(PacketSocket::Plain(socket), connector, config, pending()).await
}

/// Serves relay UDP on a runtime packet listener, including UDP FinalMask.
/// On shutdown, releases the listener and joins cancelled next-hop flows.
pub async fn serve_shadowsocks_2022_relay_udp_with_packet_io<C: UdpConnector + ?Sized + 'static>(
    socket: PacketIo,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022RelayConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    serve_relay_udp(PacketSocket::Masked(socket), connector, config, shutdown).await
}

async fn serve_relay_udp<C: UdpConnector + ?Sized + 'static>(
    socket: PacketSocket,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022RelayConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    let timeout = config.relay_timeout;
    let connect_timeout = config.handshake_timeout;
    let cleanup = cleanup_interval(timeout);
    let (replies_tx, mut replies_rx) = mpsc::channel::<RelayUdpReply>(RELAY_UDP_REPLY_QUEUE);
    let mut sessions: HashMap<u64, RelayUdpSession> = HashMap::new();
    let mut workers: JoinSet<()> = JoinSet::new();
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];

    tokio::pin!(shutdown);
    let wake = tokio::time::sleep(cleanup);
    tokio::pin!(wake);
    let result = loop {
        let delay = next_cleanup(&sessions, cleanup, Instant::now());
        wake.as_mut().reset(Instant::now() + delay);
        tokio::select! {
            () = &mut shutdown => break Ok(()),
            received = socket.recv_from(&mut buffer) => {
                let (size, client) = match received {
                    Ok(packet) => packet,
                    Err(error) => break Err(error.into()),
                };
                if size > MAX_UDP_PACKET_SIZE {
                    continue;
                }
                let mut forwarded = Vec::new();
                let Ok(Some(rewritten)) = rewrite_shadowsocks_2022_relay_udp_packet(
                    &config,
                    &buffer[..size],
                    &mut forwarded,
                ) else {
                    continue;
                };
                let session_id = rewritten.session_id;
                let destination = rewritten.destination.destination().clone();
                let destination_hash = *rewritten.destination.psk_hash();
                let email = rewritten.destination.email.clone();
                let level = rewritten.destination.level;
                let instant_now = Instant::now();

                if sessions.get(&session_id).is_some_and(|session| {
                    session.sender.is_closed()
                        || instant_now.saturating_duration_since(session.last_active)
                            >= session.idle_timeout
                }) {
                    sessions.remove(&session_id);
                }
                if let Some(session) = sessions.get_mut(&session_id) {
                    if session.destination_hash != destination_hash {
                        continue;
                    }
                    session.client_addr = client;
                    session.last_active = instant_now;
                    let _ = session.sender.try_send(forwarded);
                    continue;
                }

                if sessions.len() >= MAX_RELAY_UDP_SESSIONS {
                    cleanup_expired_sessions(&mut sessions, instant_now);
                }
                if workers.len() >= MAX_RELAY_UDP_SESSIONS || sessions.len() >= MAX_RELAY_UDP_SESSIONS {
                    continue;
                }
                let idle_timeout = connector.user_connection_idle(level).unwrap_or(timeout);
                let (sender, receiver) = mpsc::channel(RELAY_UDP_FLOW_QUEUE);
                if sender.try_send(forwarded).is_err() {
                    continue;
                }
                let mut target = destination;
                target.network = Network::Udp;
                let worker_connector = Arc::clone(&connector);
                let reply_tx = replies_tx.clone();
                let worker = workers.spawn(async move {
                    run_relay_udp_flow(
                        worker_connector,
                        session_id,
                        client,
                        target,
                        email,
                        level,
                        receiver,
                        reply_tx,
                        connect_timeout,
                        timeout,
                    )
                    .await;
                });
                sessions.insert(
                    session_id,
                    RelayUdpSession {
                        client_addr: client,
                        destination_hash,
                        last_active: instant_now,
                        idle_timeout,
                        sender,
                        worker,
                    },
                );
            }
            Some(reply) = replies_rx.recv() => {
                let Some(session) = sessions.get_mut(&reply.session_id) else {
                    continue;
                };
                if session.worker.id() != reply.worker {
                    continue;
                }
                session.last_active = Instant::now();
                tokio::select! {
                    () = &mut shutdown => break Ok(()),
                    _ = socket.send_to(&reply.payload, session.client_addr) => {}
                }
            }
            Some(_joined) = workers.join_next(), if !workers.is_empty() => {
                // Dead workers are pruned lazily on the next packet/tick.
            }
            _ = &mut wake => {
                cleanup_expired_sessions(&mut sessions, Instant::now());
            }
        }
    };
    drop(socket);
    workers.shutdown().await;
    result
}
