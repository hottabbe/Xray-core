//! Asynchronous legacy Shadowsocks AEAD UDP server loop and client helper.
//!
//! The server loop decodes each datagram independently with
//! [`decode_udp_packet`] against the configured users (single-port
//! multi-user), relays payloads through [`UdpConnector`] per client/target flow
//! and encodes each reply source address + payload with a fresh random salt
//! using the authenticated user's method and master key.
//!
//! [`ShadowsocksUdpClient`] wraps a connected [`UdpSocket`] and implements the
//! client side: it encrypts each request datagram with a fresh salt and parses
//! decrypted response source address + payload. Legacy Shadowsocks has no UDP
//! replay filter or session identifier, matching Go's `proxy/shadowsocks`.

use std::{
    collections::HashMap,
    future::{Future, pending},
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use xrustcore_net::{AddressCodec, Destination, Network, dial_udp};
use xrustcore_transport::finalmask::PacketIo;

use super::config::{ShadowsocksClientConfig, ShadowsocksServerConfig, ShadowsocksUser};
use super::packet::{DecodedUdpPacket, decode_udp_packet, encode_udp_packet};
use super::{ShadowsocksError, TAG_LEN};
use crate::{
    ProxyError,
    udp::{PacketSocket, UdpConnector},
};

/// Maximum legacy Shadowsocks UDP datagram size (Go `buf.Size`).
pub const MAX_UDP_PACKET_SIZE: usize = 8192;
/// Maximum concurrent client/target flows in one server loop.
pub const MAX_UDP_FLOWS: usize = 4096;
/// Maximum concurrent flows for a single client socket address.
pub const MAX_UDP_FLOWS_PER_CLIENT: usize = 64;

const FLOW_QUEUE: usize = 16;
const REPLY_QUEUE: usize = 256;

/// Decodes a legacy Shadowsocks UDP request by trying each configured user in
/// order, returning the first user whose method/key authenticates the packet.
///
/// Mirrors Go `Validator.Get` for `RequestCommandUDP`: each user's method and
/// derived key are tried against the packet's salt and zero-nonce AEAD tag.
/// Returns [`ShadowsocksError::Authentication`] when no configured user
/// authenticates the datagram.
pub fn decode_shadowsocks_udp_request(
    users: &[ShadowsocksUser],
    packet: &[u8],
) -> Result<(usize, DecodedUdpPacket), ShadowsocksError> {
    if packet.len() > MAX_UDP_PACKET_SIZE {
        return Err(ShadowsocksError::PacketTooLarge {
            length: packet.len(),
            max: MAX_UDP_PACKET_SIZE,
        });
    }
    for (index, user) in users.iter().enumerate() {
        if let Ok(decoded) = decode_udp_packet(user.method, user.master_key(), packet) {
            return Ok((index, decoded));
        }
    }
    Err(ShadowsocksError::Authentication)
}

/// Encodes a legacy Shadowsocks UDP response for `user` with a fresh random
/// salt and the response source address + payload.
pub fn encode_shadowsocks_udp_response(
    user: &ShadowsocksUser,
    source: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>, ProxyError> {
    let total = udp_packet_len(user.method.iv_len(), source, payload)?;
    check_udp_packet_size(total)?;
    let salt = random_salt(user.method.iv_len())?;
    let mut wire = Vec::with_capacity(total);
    encode_udp_packet(
        user.method,
        user.master_key(),
        &salt,
        source,
        payload,
        &mut wire,
    )?;
    Ok(wire)
}

fn check_udp_packet_size(length: usize) -> Result<(), ShadowsocksError> {
    if length > MAX_UDP_PACKET_SIZE {
        return Err(ShadowsocksError::PacketTooLarge {
            length,
            max: MAX_UDP_PACKET_SIZE,
        });
    }
    Ok(())
}

fn udp_packet_len(
    salt_len: usize,
    destination: &Destination,
    payload: &[u8],
) -> Result<usize, ProxyError> {
    let mut address = Vec::with_capacity(32);
    AddressCodec::Socks
        .encode(&destination.address, destination.port, &mut address)
        .map_err(ShadowsocksError::from)?;
    salt_len
        .checked_add(address.len())
        .and_then(|value| value.checked_add(payload.len()))
        .and_then(|value| value.checked_add(TAG_LEN))
        .ok_or(ShadowsocksError::PacketTooLarge {
            length: usize::MAX,
            max: MAX_UDP_PACKET_SIZE,
        })
        .map_err(Into::into)
}

fn random_salt(length: usize) -> Result<Vec<u8>, ProxyError> {
    let mut salt = vec![0u8; length];
    getrandom::fill(&mut salt).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
    Ok(salt)
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    client: SocketAddr,
    user: ShadowsocksUser,
    target: Destination,
}

struct FlowHandle {
    sender: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

struct FlowReply {
    key: FlowKey,
    source: Destination,
    payload: Vec<u8>,
}

/// Serves legacy Shadowsocks AEAD UDP on `socket`.
///
/// Each incoming datagram authenticates against `config.users`, is forwarded
/// to its SOCKS destination through `connector`, and replies from the target
/// are encoded with the authenticated user's key and a fresh random salt and
/// sent back to the client socket address. Flows are per
/// `(client address, user, target)` and expire after `config.relay_timeout`
/// without traffic; `config.handshake_timeout` bounds dialing and connector
/// writes. Invalid/garbage/duplicate-unknown packets are dropped silently.
/// Dropping the returned future aborts all flow tasks and closes the socket.
pub async fn serve_shadowsocks_udp<C>(
    socket: UdpSocket,
    connector: Arc<C>,
    config: Arc<ShadowsocksServerConfig>,
) -> Result<(), ProxyError>
where
    C: UdpConnector + ?Sized + 'static,
{
    if config.users.is_empty() {
        return Err(ProxyError::Authentication);
    }
    serve_udp(
        PacketSocket::Plain(socket),
        connector,
        move || config.clone(),
        pending(),
    )
    .await
}

/// Serves Shadowsocks UDP on a runtime packet listener (including FinalMask).
/// When `shutdown` resolves, drops the socket and joins aborted flow tasks.
pub async fn serve_shadowsocks_udp_with_packet_io<C: UdpConnector + ?Sized + 'static>(
    socket: PacketIo,
    connector: Arc<C>,
    config: Arc<ShadowsocksServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    if config.users.is_empty() {
        return Err(ProxyError::Authentication);
    }
    serve_shadowsocks_udp_live(socket, connector, move || config.clone(), shutdown).await
}

/// Read the live user configuration for each new datagram.
pub async fn serve_shadowsocks_udp_live<C: UdpConnector + ?Sized + 'static>(
    socket: PacketIo,
    connector: Arc<C>,
    config: impl Fn() -> Arc<ShadowsocksServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    serve_udp(PacketSocket::Masked(socket), connector, config, shutdown).await
}

async fn serve_udp<C: UdpConnector + ?Sized + 'static>(
    socket: PacketSocket,
    connector: Arc<C>,
    config: impl Fn() -> Arc<ShadowsocksServerConfig>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    let timeout = config().relay_timeout;
    let cleanup = cleanup_interval(timeout);
    let mut ticker = interval(cleanup);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (replies_tx, mut replies_rx) = mpsc::channel::<FlowReply>(REPLY_QUEUE);
    let mut flows: HashMap<FlowKey, FlowHandle> = HashMap::new();
    let mut clients: HashMap<SocketAddr, usize> = HashMap::new();
    let mut workers: JoinSet<()> = JoinSet::new();
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];

    tokio::pin!(shutdown);
    let result = loop {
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
                let packet = &buffer[..size];
                let config = config();
                let decoded = decode_shadowsocks_udp_request(&config.users, packet).ok()
                    .map(|(index, decoded)| (config.users[index].clone(), decoded));
                let configured_user = decoded.is_some();
                let decoded = decoded.or_else(|| {
                    if !clients.contains_key(&client) {
                        return None;
                    }
                    // Removed credentials remain valid only for matching live flows.
                    flows.iter().filter(|(key, handle)| key.client == client && !handle.sender.is_closed())
                        .find_map(|(key, _)| {
                            let (_, decoded) = decode_shadowsocks_udp_request(std::slice::from_ref(&key.user), packet).ok()?;
                            (decoded.destination == key.target).then(|| (key.user.clone(), decoded))
                        })
                });
                let Some((user, decoded)) = decoded else {
                    continue;
                };
                let target = decoded.destination;
                let payload = decoded.payload;
                let key = FlowKey {
                    client,
                    user,
                    target,
                };
                if let Some(handle) = flows.get_mut(&key)
                    && !handle.sender.is_closed()
                {
                    handle.last_active = Instant::now();
                    let _ = handle.sender.try_send(payload);
                    continue;
                }
                if !configured_user {
                    continue;
                }
                remove_flow(&key, &mut flows, &mut clients);
                let client_flows = clients.get(&client).copied().unwrap_or(0);
                if flows.len() >= MAX_UDP_FLOWS
                    || client_flows >= MAX_UDP_FLOWS_PER_CLIENT
                    || workers.len() >= MAX_UDP_FLOWS
                {
                    continue;
                }
                let (sender, receiver) = mpsc::channel(FLOW_QUEUE);
                if sender.try_send(payload).is_err() {
                    continue;
                }
                let connector = Arc::clone(&connector);
                let flow_key = key.clone();
                let reply_tx = replies_tx.clone();
                let connect_timeout = config.handshake_timeout;
                workers.spawn(async move {
                    run_flow(
                        connector,
                        flow_key,
                        receiver,
                        reply_tx,
                        connect_timeout,
                        timeout,
                    )
                    .await;
                });
                flows.insert(
                    key,
                    FlowHandle {
                        sender,
                        last_active: Instant::now(),
                    },
                );
                *clients.entry(client).or_insert(0) += 1;
            }
            Some(reply) = replies_rx.recv() => {
                if let Some(handle) = flows.get_mut(&reply.key) {
                    handle.last_active = Instant::now();
                } else {
                    continue;
                }
                if let Ok(wire) =
                    encode_shadowsocks_udp_response(&reply.key.user, &reply.source, &reply.payload)
                {
                    tokio::select! {
                        () = &mut shutdown => break Ok(()),
                        result = socket.send_to(&wire, reply.key.client) => {
                            if let Ok(size) = result { connector.inbound_datagram(false, size); }
                        }
                    }
                }
            }
            Some(_joined) = workers.join_next(), if !workers.is_empty() => {
                flows.retain(|_, handle| !handle.sender.is_closed());
                recompute_client_counts(&mut clients, &flows);
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                flows.retain(|_, handle| {
                    !handle.sender.is_closed() && now.duration_since(handle.last_active) < timeout
                });
                recompute_client_counts(&mut clients, &flows);
            }
        }
    };
    drop(socket);
    workers.shutdown().await;
    result
}

fn cleanup_interval(timeout: Duration) -> Duration {
    (timeout / 4).clamp(Duration::from_millis(10), Duration::from_secs(1))
}

fn remove_flow(
    key: &FlowKey,
    flows: &mut HashMap<FlowKey, FlowHandle>,
    clients: &mut HashMap<SocketAddr, usize>,
) {
    if flows.remove(key).is_some() {
        let remove = if let Some(count) = clients.get_mut(&key.client) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            clients.remove(&key.client);
        }
    }
}

fn recompute_client_counts(
    clients: &mut HashMap<SocketAddr, usize>,
    flows: &HashMap<FlowKey, FlowHandle>,
) {
    clients.clear();
    for key in flows.keys() {
        *clients.entry(key.client).or_insert(0) += 1;
    }
}

async fn run_flow<C>(
    connector: Arc<C>,
    key: FlowKey,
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
        connector.connect_udp_as_user(
            key.client,
            key.target.clone(),
            &first,
            key.user.email.as_deref(),
            key.user.level,
        ),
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
                    key: key.clone(),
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

/// Client side of legacy Shadowsocks AEAD UDP over a connected socket.
///
/// Each [`send_packet`](Self::send_packet) encrypts one datagram with a fresh
/// random salt for the requested SOCKS destination; each
/// [`recv_packet`](Self::recv_packet) verifies/decrypts one response datagram
/// and returns its payload and embedded source address. The socket must be
/// connected to the Shadowsocks server (use [`connect_shadowsocks_udp`] to
/// dial one).
pub struct ShadowsocksUdpClient {
    socket: PacketSocket,
    config: ShadowsocksClientConfig,
}

impl ShadowsocksUdpClient {
    /// Wraps an already connected UDP socket and client configuration.
    pub fn new(socket: UdpSocket, config: ShadowsocksClientConfig) -> Self {
        Self {
            socket: PacketSocket::Plain(socket),
            config,
        }
    }

    /// Wraps a connected runtime packet socket.
    pub fn with_packet_io(socket: PacketIo, config: ShadowsocksClientConfig) -> Self {
        Self {
            socket: PacketSocket::Masked(socket),
            config,
        }
    }

    /// Wraps an already connected UDP socket using a password-derived key.
    pub fn from_password(
        socket: UdpSocket,
        method: super::LegacyMethod,
        password: impl AsRef<[u8]>,
    ) -> Self {
        Self::new(
            socket,
            ShadowsocksClientConfig::from_password(method, password),
        )
    }

    /// Returns the configured client parameters.
    pub fn config(&self) -> &ShadowsocksClientConfig {
        &self.config
    }

    /// Returns the local socket address bound by the underlying UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Encodes one request datagram for `target` + `payload` using a fresh
    /// random salt. Rejects non-UDP targets and datagrams above
    /// [`MAX_UDP_PACKET_SIZE`].
    pub fn encode_packet(
        &self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<Vec<u8>, ProxyError> {
        if target.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "Shadowsocks UDP target requires UDP network",
            ));
        }
        let total = udp_packet_len(self.config.method().iv_len(), target, payload)?;
        check_udp_packet_size(total)?;
        let salt = random_salt(self.config.method().iv_len())?;
        let mut wire = Vec::with_capacity(total);
        encode_udp_packet(
            self.config.method(),
            self.config.master_key(),
            &salt,
            target,
            payload,
            &mut wire,
        )?;
        Ok(wire)
    }

    /// Decodes one response datagram, verifying its AEAD tag and address.
    pub fn decode_packet(&self, wire: &[u8]) -> Result<DecodedUdpPacket, ProxyError> {
        if wire.len() > MAX_UDP_PACKET_SIZE {
            return Err(ShadowsocksError::PacketTooLarge {
                length: wire.len(),
                max: MAX_UDP_PACKET_SIZE,
            }
            .into());
        }
        Ok(decode_udp_packet(
            self.config.method(),
            self.config.master_key(),
            wire,
        )?)
    }

    /// Encodes and sends one datagram to `target` through the Shadowsocks server.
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
    /// server. Malformed responses, wrong keys/tags and payloads larger than
    /// `buffer` are reported as errors; the datagram is consumed.
    pub async fn recv_packet(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let mut wire = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
        let (size, _) = self.socket.recv_from(&mut wire).await?;
        if size > MAX_UDP_PACKET_SIZE {
            return Err(ShadowsocksError::PacketTooLarge {
                length: size,
                max: MAX_UDP_PACKET_SIZE,
            }
            .into());
        }
        let decoded = self.decode_packet(&wire[..size])?;
        let Some(destination) = buffer.get_mut(..decoded.payload.len()) else {
            return Err(ProxyError::InvalidMessage(
                "Shadowsocks UDP response exceeds receive buffer",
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

fn udp_network(mut destination: Destination) -> Destination {
    destination.network = Network::Udp;
    destination
}

/// Wraps a caller-provided connected UDP socket using a password-derived key.
pub fn connect_shadowsocks_udp_with_socket(
    socket: UdpSocket,
    method: super::LegacyMethod,
    password: impl AsRef<[u8]>,
) -> ShadowsocksUdpClient {
    ShadowsocksUdpClient::from_password(socket, method, password)
}

/// Dials a connected UDP socket to `server` and returns a legacy Shadowsocks
/// UDP client. The destination's network is treated as UDP.
pub async fn connect_shadowsocks_udp(
    method: super::LegacyMethod,
    password: &str,
    server: Destination,
) -> Result<ShadowsocksUdpClient, ProxyError> {
    let config = ShadowsocksClientConfig::from_password(method, password.as_bytes());
    let server = udp_network(server);
    let socket = dial_udp(&server).await?;
    Ok(ShadowsocksUdpClient::new(socket, config))
}

/// Dials the optional `config.server` endpoint as UDP and returns a legacy
/// Shadowsocks UDP client.
pub async fn connect_shadowsocks_udp_with_config(
    config: &ShadowsocksClientConfig,
) -> Result<ShadowsocksUdpClient, ProxyError> {
    let server = config.server.clone().ok_or(ProxyError::InvalidMessage(
        "Shadowsocks UDP client config is missing a server endpoint",
    ))?;
    let socket = dial_udp(&udp_network(server)).await?;
    Ok(ShadowsocksUdpClient::new(socket, config.clone()))
}
