//! Asynchronous Shadowsocks 2022 (SIP022) UDP server loop and client helper.
//!
//! The server loop keeps bounded per-client-session state keyed by the
//! 8-byte SIP022 client session ID:
//!
//! - single-user or multi-user identity PSK (EIH) decoding with the existing
//!   sync packet codecs, ±30 second timestamp validation and a per-session
//!   [`SlidingWindow`] packet-ID replay filter;
//! - per-target datagram flows through [`UdpConnector`] and per-session server
//!   session ID / packet-ID counters for encrypted replies;
//! - NAT migration (the latest valid client socket address receives replies),
//!   idle session expiry and bounded session/target/flow maps.
//!
//! The client wrapper owns a connected UDP socket, keeps a random client
//! session ID and incrementing packet IDs, applies SIP022 DNS padding rules,
//! and validates server responses, server-session transitions and replay
//! windows like Go `ClientUDPSession`.

use std::{
    collections::HashMap,
    future::{Future, pending},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, timeout},
};
use xrustcore_net::{Destination, Network, dial_udp};
use xrustcore_transport::finalmask::PacketIo;

use super::config::{Shadowsocks2022ClientConfig, Shadowsocks2022ServerConfig};
use super::kdf::aes_decrypt_block;
use super::packet::{
    DecodedUdpPacket, decode_client_udp_packet, decode_client_udp_packet_multi,
    decode_server_udp_packet, encode_client_udp_packet, encode_server_udp_packet,
};
use super::replay::SlidingWindow;
use super::{
    AES_BLOCK_SIZE, CipherMethod, HEADER_TYPE_CLIENT, MAX_PADDING_LENGTH, MAX_UDP_PACKET_SIZE,
    PACKET_NONCE_SIZE, Shadowsocks2022Error,
};
use crate::{
    ProxyError,
    udp::{PacketSocket, UdpConnector},
};

/// Maximum concurrent UDP sessions in one server loop.
pub const MAX_UDP_SESSIONS: usize = 4096;
/// Maximum concurrent target flows per client session.
pub const MAX_UDP_TARGETS_PER_SESSION: usize = 64;
/// Maximum concurrent target flow tasks across all sessions in one loop.
pub const MAX_UDP_FLOWS_TOTAL: usize = 4096;

const FLOW_QUEUE: usize = 16;
const REPLY_QUEUE: usize = 256;
const SERVER_SESSION_GRACE_SECONDS: i64 = 60;

fn cleanup_interval(timeout: Duration) -> Duration {
    (timeout / 4).clamp(Duration::from_millis(10), Duration::from_secs(1))
}

fn current_timestamp_secs() -> Result<u64, ProxyError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| ProxyError::Io(io::Error::other(error)))
}

fn current_timestamp_i64() -> Result<i64, ProxyError> {
    let seconds = current_timestamp_secs()?;
    i64::try_from(seconds).map_err(|_| ProxyError::InvalidMessage("system time out of range"))
}

fn random_nonzero_u64() -> Result<u64, ProxyError> {
    let mut bytes = [0u8; 8];
    for _ in 0..8 {
        getrandom::fill(&mut bytes).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
        let value = u64::from_be_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
    Err(ProxyError::InvalidMessage(
        "failed to generate a non-zero session ID",
    ))
}

fn udp_network(mut destination: Destination) -> Destination {
    destination.network = Network::Udp;
    destination
}

struct SessionState {
    client_addr: SocketAddr,
    user: UdpUser,
    window: SlidingWindow,
    last_active: Instant,
    idle_timeout: Duration,
    server_session_id: u64,
    next_server_packet_id: u64,
    flows: HashMap<Destination, FlowHandle>,
}

#[derive(Clone)]
struct UdpUser {
    psk: Vec<u8>,
    email: Option<String>,
    level: u32,
    lifecycle: Option<crate::account::AccountLifecycle>,
}

impl UdpUser {
    fn is_revoked(&self) -> bool {
        self.lifecycle
            .as_ref()
            .is_some_and(|account| account.is_revoked())
    }
}

struct FlowHandle {
    sender: mpsc::Sender<Vec<u8>>,
}

struct FlowReply {
    session_id: u64,
    lifecycle: Option<crate::account::AccountLifecycle>,
    source: Destination,
    payload: Vec<u8>,
}

fn cleanup_expired_sessions(sessions: &mut HashMap<u64, SessionState>, now: Instant) {
    sessions.retain(|_, session| {
        now.saturating_duration_since(session.last_active) < session.idle_timeout
    });
}

fn next_cleanup(
    sessions: &HashMap<u64, SessionState>,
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

fn accept_client_packet(
    sessions: &mut HashMap<u64, SessionState>,
    session_id: u64,
    packet_id: u64,
    source: SocketAddr,
    user: UdpUser,
    now: Instant,
    idle_timeout: Duration,
) -> Result<(), ProxyError> {
    if let Some(session) = sessions.get(&session_id) {
        if session.user.psk != user.psk {
            return Err(ProxyError::Authentication);
        }
        if now.saturating_duration_since(session.last_active) >= session.idle_timeout {
            sessions.remove(&session_id);
        }
    }
    if let Some(session) = sessions.get_mut(&session_id) {
        if !session.window.check_and_add(packet_id) {
            return Err(Shadowsocks2022Error::PacketIdNotUnique.into());
        }
        if session.user.is_revoked() {
            // Authenticate against the live config again, retaining the replay
            // window so re-adding the same key cannot replay old packets.
            session.user = user;
            session.flows.clear();
            session.server_session_id = 0;
            session.next_server_packet_id = 0;
        }
        session.client_addr = source;
        session.last_active = now;
        session.idle_timeout = idle_timeout;
        return Ok(());
    }

    if sessions.len() >= MAX_UDP_SESSIONS {
        cleanup_expired_sessions(sessions, now);
        if sessions.len() >= MAX_UDP_SESSIONS {
            return Err(ProxyError::InvalidMessage(
                "Shadowsocks 2022 UDP session limit reached",
            ));
        }
    }

    let mut window = SlidingWindow::new();
    if !window.check_and_add(packet_id) {
        return Err(Shadowsocks2022Error::PacketIdNotUnique.into());
    }
    sessions.insert(
        session_id,
        SessionState {
            client_addr: source,
            user,
            window,
            last_active: now,
            idle_timeout,
            server_session_id: 0,
            next_server_packet_id: 0,
            flows: HashMap::new(),
        },
    );
    Ok(())
}

fn decode_client_datagram(
    config: &Shadowsocks2022ServerConfig,
    sessions: &HashMap<u64, SessionState>,
    packet: &[u8],
    now: i64,
) -> Result<(DecodedUdpPacket, UdpUser), ProxyError> {
    let method = config.method();
    if let Some(psk) = config.single_psk() {
        let decoded = decode_client_udp_packet(method, psk, packet, now)?;
        return Ok((
            decoded,
            UdpUser {
                psk: psk.to_vec(),
                email: config.email().map(str::to_owned),
                level: config.level(),
                lifecycle: None,
            },
        ));
    }
    let Some(master) = config.master_psk() else {
        return Err(Shadowsocks2022Error::InvalidRequest.into());
    };

    let existing = if !method.is_chacha() && packet.len() >= AES_BLOCK_SIZE {
        let mut raw: [u8; AES_BLOCK_SIZE] = packet
            .get(..AES_BLOCK_SIZE)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Shadowsocks2022Error::PacketTooShort)?;
        aes_decrypt_block(master, &mut raw)?;
        let mut session_bytes = [0u8; 8];
        session_bytes.copy_from_slice(&raw[..8]);
        let session_id = u64::from_be_bytes(session_bytes);
        sessions
            .get(&session_id)
            .filter(|session| !session.user.is_revoked())
            .map(|session| session.user.clone())
    } else {
        None
    };

    if let Some(user) = existing {
        let decoded = decode_client_udp_packet_multi(method, master, packet, now, |_hash| {
            Some(user.psk.clone())
        })?;
        return Ok((decoded, user));
    }

    let mut found_user = None;
    let decoded = decode_client_udp_packet_multi(method, master, packet, now, |hash| {
        let user = config.find_user(hash)?;
        let psk = user.psk().to_vec();
        found_user = Some(UdpUser {
            psk: psk.clone(),
            email: user.email.clone(),
            level: user.level,
            lifecycle: Some(user.lifecycle.clone()),
        });
        Some(psk)
    })?;
    let Some(user) = found_user else {
        return Err(Shadowsocks2022Error::UserNotFound.into());
    };
    Ok((decoded, user))
}

fn ensure_server_session_id(session: &mut SessionState) -> Result<u64, ProxyError> {
    if session.server_session_id != 0 {
        return Ok(session.server_session_id);
    }
    let id = random_nonzero_u64()?;
    session.server_session_id = id;
    Ok(id)
}

/// Serves Shadowsocks 2022 UDP on `socket`.
///
/// Each valid client datagram is decrypted for the configured single-user PSK
/// or multi-user master PSK + EIH identity, checked against its per-session
/// timestamp/replay window, and forwarded through `connector` to the SOCKS
/// destination. Replies are encrypted with the session's server session ID
/// and incrementing server packet ID and sent to the most recent client socket
/// address. Idle sessions expire after `config.relay_timeout` without
/// traffic; active session/target/flow counts are bounded. Malformed packets,
/// bad timestamps, unknown users and replayed packet IDs are dropped without
/// affecting other sessions. Dropping the future aborts all flow tasks.
pub async fn serve_shadowsocks_2022_udp<C>(
    socket: UdpSocket,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022ServerConfig>,
) -> Result<(), ProxyError>
where
    C: UdpConnector + ?Sized + 'static,
{
    serve_udp(
        PacketSocket::Plain(socket),
        connector,
        move || config.clone(),
        pending(),
    )
    .await
}

/// Serves Shadowsocks 2022 UDP on a runtime packet listener (including FinalMask).
/// When `shutdown` resolves, drops the socket and joins aborted flow tasks.
pub async fn serve_shadowsocks_2022_udp_with_packet_io<C: UdpConnector + ?Sized + 'static>(
    socket: PacketIo,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022ServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    serve_shadowsocks_2022_udp_live(socket, connector, move || config.clone(), shutdown).await
}

/// Read the live user configuration when authenticating new UDP sessions.
pub async fn serve_shadowsocks_2022_udp_live<C: UdpConnector + ?Sized + 'static>(
    socket: PacketIo,
    connector: Arc<C>,
    config: impl Fn() -> Arc<Shadowsocks2022ServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    serve_udp(PacketSocket::Masked(socket), connector, config, shutdown).await
}

async fn serve_udp<C: UdpConnector + ?Sized + 'static>(
    socket: PacketSocket,
    connector: Arc<C>,
    config: impl Fn() -> Arc<Shadowsocks2022ServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    let initial = config();
    let method = initial.method();
    let timeout = initial.relay_timeout;
    let connect_timeout = initial.handshake_timeout;
    drop(initial);
    let cleanup = cleanup_interval(timeout);
    let (replies_tx, mut replies_rx) = mpsc::channel::<FlowReply>(REPLY_QUEUE);
    let mut sessions: HashMap<u64, SessionState> = HashMap::new();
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
                connector.inbound_datagram(true, size);
                if size > MAX_UDP_PACKET_SIZE {
                    continue;
                }
                let Ok(now) = current_timestamp_i64() else {
                    continue;
                };
                let packet = &buffer[..size];
                let Ok((decoded, user)) =
                    decode_client_datagram(&config(), &sessions, packet, now)
                else {
                    continue;
                };
                if decoded.header_type != HEADER_TYPE_CLIENT {
                    continue;
                }
                let session_id = decoded.session_id;
                let instant_now = Instant::now();
                let idle_timeout = connector
                    .user_connection_idle(user.level)
                    .unwrap_or(timeout);
                if accept_client_packet(
                    &mut sessions,
                    session_id,
                    decoded.packet_id,
                    client,
                    user,
                    instant_now,
                    idle_timeout,
                )
                .is_err()
                {
                    continue;
                }
                let target = decoded.destination;
                let payload = decoded.payload;
                let Some(session) = sessions.get_mut(&session_id) else {
                    continue;
                };

                if let Some(handle) = session.flows.get(&target)
                    && !handle.sender.is_closed()
                {
                    let _ = handle.sender.try_send(payload);
                    continue;
                }
                session.flows.remove(&target);
                if session.flows.len() >= MAX_UDP_TARGETS_PER_SESSION
                    || workers.len() >= MAX_UDP_FLOWS_TOTAL
                {
                    continue;
                }
                let (sender, receiver) = mpsc::channel(FLOW_QUEUE);
                if sender.try_send(payload).is_err() {
                    continue;
                }
                let worker_connector = Arc::clone(&connector);
                let reply_tx = replies_tx.clone();
                let flow_target = target.clone();
                let source = session.client_addr;
                let user = session.user.clone();
                workers.spawn(async move {
                    let lifecycle = user.lifecycle.clone();
                    let flow = run_flow(
                        worker_connector,
                        session_id,
                        source,
                        flow_target,
                        user,
                        receiver,
                        reply_tx,
                        connect_timeout,
                        timeout,
                    );
                    if let Some(lifecycle) = lifecycle {
                        lifecycle.until_revoked(flow).await;
                    } else {
                        flow.await;
                    }
                });
                session.flows.insert(target, FlowHandle { sender });
            }
            Some(reply) = replies_rx.recv() => {
                let mut outgoing = None;
                if let Some(session) = sessions.get_mut(&reply.session_id)
                    && session.user.lifecycle == reply.lifecycle
                    && !session.user.is_revoked()
                {
                    session.last_active = Instant::now();
                    if let Ok(timestamp) = current_timestamp_secs()
                        && let Ok(server_session_id) = ensure_server_session_id(session)
                        && let Some(next_packet_id) =
                            session.next_server_packet_id.checked_add(1)
                    {
                        let packet_id = session.next_server_packet_id;
                        let mut nonce = [0u8; PACKET_NONCE_SIZE];
                        let chacha_nonce = if method.is_chacha() {
                            getrandom::fill(&mut nonce).ok().map(|()| nonce)
                        } else {
                            None
                        };
                        if !method.is_chacha() || chacha_nonce.is_some() {
                            let mut wire = Vec::new();
                            if encode_server_udp_packet(
                                method,
                                &session.user.psk,
                                server_session_id,
                                packet_id,
                                reply.session_id,
                                timestamp,
                                &[],
                                &reply.source,
                                &reply.payload,
                                chacha_nonce.as_ref(),
                                &mut wire,
                            )
                            .is_ok()
                            {
                                session.next_server_packet_id = next_packet_id;
                                outgoing = Some((wire, session.client_addr));
                            }
                        }
                    }
                }
                if let Some((wire, client_addr)) = outgoing {
                    let send = socket.send_to(&wire, client_addr);
                    tokio::select! {
                        () = &mut shutdown => break Ok(()),
                        result = async {
                            match &reply.lifecycle {
                                Some(account) => account.until_revoked(send).await,
                                None => Some(send.await),
                            }
                        } => {
                            if let Some(Ok(size)) = result { connector.inbound_datagram(false, size); }
                        }
                    }
                }
            }
            Some(_joined) = workers.join_next(), if !workers.is_empty() => {
                for session in sessions.values_mut() {
                    session.flows.retain(|_, handle| !handle.sender.is_closed());
                }
            }
            _ = &mut wake => {
                cleanup_expired_sessions(&mut sessions, Instant::now());
                for session in sessions.values_mut() {
                    session.flows.retain(|_, handle| !handle.sender.is_closed());
                }
            }
        }
    };
    drop(socket);
    workers.shutdown().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_flow<C>(
    connector: Arc<C>,
    session_id: u64,
    source: SocketAddr,
    target: Destination,
    user: UdpUser,
    mut packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<FlowReply>,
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
        connector.connect_udp_as_user(source, target, &first, user.email.as_deref(), user.level),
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
                let Ok((size, source)) = received else {
                    return;
                };
                let Some(payload) = buffer.get(..size) else {
                    continue;
                };
                let reply = FlowReply {
                    session_id,
                    lifecycle: user.lifecycle.clone(),
                    source,
                    payload: payload.to_vec(),
                };
                if replies.send(reply).await.is_err() {
                    return;
                }
            }
        }
    }
}

struct ServerSessionState {
    session_id: u64,
    window: SlidingWindow,
    last_seen: i64,
}

#[derive(Default)]
struct ServerSessions {
    current: Option<ServerSessionState>,
    old: Option<ServerSessionState>,
}

impl ServerSessions {
    /// Matches Go `findServerSession` + `transitionServerSession` + `commit`:
    /// current server session is accepted, old session is accepted until its
    /// 60-second grace expires, and a different server session is rejected
    /// while a recorded old session is still within that grace period.
    fn accept(
        &mut self,
        session_id: u64,
        packet_id: u64,
        now: i64,
    ) -> Result<(), Shadowsocks2022Error> {
        let matches_current = self
            .current
            .as_ref()
            .is_some_and(|state| state.session_id == session_id);
        if !matches_current && let Some(old) = &self.old {
            if old.session_id == session_id {
                if now.saturating_sub(old.last_seen) > SERVER_SESSION_GRACE_SECONDS {
                    return Err(Shadowsocks2022Error::ServerSessionExpired);
                }
            } else if now.saturating_sub(old.last_seen) < SERVER_SESSION_GRACE_SECONDS {
                return Err(Shadowsocks2022Error::ServerSessionTooNew);
            }
        }
        let matches_old = self
            .old
            .as_ref()
            .is_some_and(|state| state.session_id == session_id);
        if !matches_current && !matches_old {
            let new_state = ServerSessionState {
                session_id,
                window: SlidingWindow::new(),
                last_seen: now,
            };
            if let Some(current) = self.current.take() {
                self.old = Some(current);
            }
            self.current = Some(new_state);
        }
        let state = if self
            .current
            .as_ref()
            .is_some_and(|state| state.session_id == session_id)
        {
            self.current.as_mut()
        } else {
            self.old.as_mut()
        };
        let state = state.ok_or(Shadowsocks2022Error::InvalidRequest)?;
        if !state.window.check_and_add(packet_id) {
            return Err(Shadowsocks2022Error::PacketIdNotUnique);
        }
        state.last_seen = now;
        Ok(())
    }
}

/// Client side of Shadowsocks 2022 UDP over a connected socket.
///
/// The client owns one random client session ID and increments packet IDs for
/// every request. Received server datagrams are decrypted with the final PSK,
/// checked for timestamp ±30 seconds, echoed client session ID, server session
/// transitions and per-server-session replay windows.
pub struct Shadowsocks2022UdpClient {
    socket: PacketSocket,
    config: Shadowsocks2022ClientConfig,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    server_sessions: Mutex<ServerSessions>,
}

impl Shadowsocks2022UdpClient {
    /// Wraps an already connected UDP socket and client configuration,
    /// generating a random client session ID.
    pub fn new(socket: UdpSocket, config: Shadowsocks2022ClientConfig) -> Result<Self, ProxyError> {
        Self::with_socket(PacketSocket::Plain(socket), config)
    }

    /// Wraps a connected runtime packet socket and generates a client session ID.
    pub fn with_packet_io(
        socket: PacketIo,
        config: Shadowsocks2022ClientConfig,
    ) -> Result<Self, ProxyError> {
        Self::with_socket(PacketSocket::Masked(socket), config)
    }

    fn with_socket(
        socket: PacketSocket,
        config: Shadowsocks2022ClientConfig,
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            socket,
            config,
            client_session_id: random_nonzero_u64()?,
            next_packet_id: AtomicU64::new(0),
            server_sessions: Mutex::new(ServerSessions::default()),
        })
    }

    /// Wraps a connected UDP socket using a method and key/PSK list string.
    pub fn from_key(
        socket: UdpSocket,
        method: CipherMethod,
        key: &str,
    ) -> Result<Self, ProxyError> {
        let config = Shadowsocks2022ClientConfig::from_key(method, key)?;
        Self::new(socket, config)
    }

    /// Wraps a connected UDP socket using a method and raw final PSK.
    pub fn from_psk(
        socket: UdpSocket,
        method: CipherMethod,
        psk: Vec<u8>,
    ) -> Result<Self, ProxyError> {
        let config = Shadowsocks2022ClientConfig::from_psk(method, psk)?;
        Self::new(socket, config)
    }

    /// Returns the configured client parameters.
    pub fn config(&self) -> &Shadowsocks2022ClientConfig {
        &self.config
    }

    /// Returns the random 8-byte client session ID as a `u64`.
    pub fn client_session_id(&self) -> u64 {
        self.client_session_id
    }

    /// Returns the local socket address bound by the underlying UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Encodes one client UDP packet for `target` + `payload`, assigning the
    /// next packet ID. Applies SIP022 DNS padding for destination port 53.
    pub fn encode_packet(
        &self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<Vec<u8>, ProxyError> {
        if target.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "Shadowsocks 2022 UDP target requires UDP network",
            ));
        }
        let packet_id = loop {
            let current = self.next_packet_id.load(Ordering::Relaxed);
            let Some(next) = current.checked_add(1) else {
                return Err(ProxyError::InvalidMessage(
                    "Shadowsocks 2022 UDP packet ID exhausted",
                ));
            };
            if self
                .next_packet_id
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break current;
            }
        };
        let timestamp = current_timestamp_secs()?;
        let padding = if target.port.get() == 53 && payload.len() < MAX_PADDING_LENGTH {
            let range = MAX_PADDING_LENGTH - payload.len();
            let random =
                getrandom::u32().map_err(|error| ProxyError::Io(io::Error::other(error)))?;
            let len = (random as usize % range) + 1;
            vec![0u8; len]
        } else {
            Vec::new()
        };
        let mut nonce = [0u8; PACKET_NONCE_SIZE];
        let chacha_nonce = if self.config.method().is_chacha() {
            getrandom::fill(&mut nonce).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
            Some(nonce)
        } else {
            None
        };
        let mut wire = Vec::new();
        encode_client_udp_packet(
            self.config.method(),
            self.config.psk_list(),
            self.client_session_id,
            packet_id,
            timestamp,
            &padding,
            target,
            payload,
            chacha_nonce.as_ref(),
            &mut wire,
        )?;
        Ok(wire)
    }

    /// Decodes and authenticates one server response datagram, updating the
    /// server session/replay state on success.
    pub fn decode_packet(&self, wire: &[u8]) -> Result<DecodedUdpPacket, ProxyError> {
        if wire.len() > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge.into());
        }
        let now = current_timestamp_i64()?;
        let psk = self
            .config
            .final_psk()
            .ok_or(Shadowsocks2022Error::EmptyPskList)?;
        let decoded =
            decode_server_udp_packet(self.config.method(), psk, wire, self.client_session_id, now)?;
        let mut sessions = self
            .server_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.accept(decoded.session_id, decoded.packet_id, now)?;
        Ok(decoded)
    }

    /// Encodes and sends one datagram to `target` through the Shadowsocks 2022
    /// server.
    pub async fn send_packet(
        &self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), ProxyError> {
        let wire = self.encode_packet(target, payload)?;
        let sent = self.socket.send(&wire).await?;
        if sent != wire.len() {
            return Err(ProxyError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram send",
            )));
        }
        Ok(())
    }

    /// Alias for [`Self::send_packet`].
    pub async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.send_packet(target, payload).await
    }

    /// Receives, verifies and decrypts one response datagram into `buffer`.
    ///
    /// Returns the payload length and the source address embedded by the
    /// server. Invalid/tampered/replayed responses and payloads larger than
    /// `buffer` are reported as errors; the datagram is consumed.
    pub async fn recv_packet(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let mut wire = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
        let (size, _) = self.socket.recv_from(&mut wire).await?;
        if size > MAX_UDP_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PacketTooLarge.into());
        }
        let decoded = self.decode_packet(&wire[..size])?;
        let Some(destination) = buffer.get_mut(..decoded.payload.len()) else {
            return Err(ProxyError::InvalidMessage(
                "Shadowsocks 2022 UDP response exceeds receive buffer",
            ));
        };
        destination.copy_from_slice(&decoded.payload);
        Ok((decoded.payload.len(), decoded.destination))
    }

    /// Alias for [`Self::recv_packet`].
    pub async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.recv_packet(buffer).await
    }

    /// Receives and decrypts one response datagram into a fresh [`Vec`].
    pub async fn recv_packet_vec(&self) -> Result<(Vec<u8>, Destination), ProxyError> {
        let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE];
        let (size, source) = self.recv_packet(&mut buffer).await?;
        buffer.truncate(size);
        Ok((buffer, source))
    }
}

/// Wraps a caller-provided connected UDP socket using a method and key list.
pub fn connect_shadowsocks_udp_2022_with_socket(
    socket: UdpSocket,
    method: CipherMethod,
    key: &str,
) -> Result<Shadowsocks2022UdpClient, ProxyError> {
    Shadowsocks2022UdpClient::from_key(socket, method, key)
}

/// Dials a connected UDP socket to `server` and returns a Shadowsocks 2022
/// UDP client. The destination's network is treated as UDP.
pub async fn connect_shadowsocks_udp_2022(
    method: CipherMethod,
    key: &str,
    server: Destination,
) -> Result<Shadowsocks2022UdpClient, ProxyError> {
    let config = Shadowsocks2022ClientConfig::from_key(method, key)?;
    let socket = dial_udp(&udp_network(server)).await?;
    Shadowsocks2022UdpClient::new(socket, config)
}

/// Dials the optional `config.server` endpoint as UDP and returns a
/// Shadowsocks 2022 UDP client.
pub async fn connect_shadowsocks_udp_2022_with_config(
    config: &Shadowsocks2022ClientConfig,
) -> Result<Shadowsocks2022UdpClient, ProxyError> {
    let server = config.server.clone().ok_or(ProxyError::InvalidMessage(
        "Shadowsocks 2022 UDP client config is missing a server endpoint",
    ))?;
    let socket = dial_udp(&udp_network(server)).await?;
    Shadowsocks2022UdpClient::new(socket, config.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_sessions_transition_replay_and_expiry() {
        let mut sessions = ServerSessions::default();
        assert!(sessions.accept(1, 0, 100).is_ok());
        assert_eq!(
            sessions.accept(1, 0, 100),
            Err(Shadowsocks2022Error::PacketIdNotUnique)
        );
        assert!(sessions.accept(1, 1, 100).is_ok());
        // Transitioning to a second server session is allowed once.
        assert!(sessions.accept(2, 0, 101).is_ok());
        // A third server session is rejected while the old one is fresh.
        assert_eq!(
            sessions.accept(3, 0, 102),
            Err(Shadowsocks2022Error::ServerSessionTooNew)
        );
        // The old session still works within the 60-second grace window.
        assert!(sessions.accept(1, 2, 103).is_ok());
        // After more than 60 seconds without traffic it expires.
        assert_eq!(
            sessions.accept(1, 3, 164),
            Err(Shadowsocks2022Error::ServerSessionExpired)
        );
        // An expired old session permits transitioning to a new session.
        assert!(sessions.accept(3, 0, 164).is_ok());
        assert!(sessions.accept(3, 1, 200).is_ok());
        assert_eq!(
            sessions.accept(2, 5, 200),
            Err(Shadowsocks2022Error::ServerSessionExpired)
        );
    }
}
