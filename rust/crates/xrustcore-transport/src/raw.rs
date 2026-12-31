//! RAW TCP and Unix streams, and packet-oriented RAW UDP sockets.

use std::{sync::Arc, time::Duration};

use tokio::{
    net::TcpListener,
    sync::Mutex,
    task::{JoinHandle, JoinSet},
};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination, DialOptions, ListenOptions, Network};
use xrustcore_proto::{
    Name,
    xray::transport::internet::{SocketConfig, headers::noop::ConnectionConfig},
};
use xrustcore_session::CancellationToken;
use xrustcore_tls::{Accepted, Fallback, RealityClientConfig, RealityServer};

use crate::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamDialer, StreamListener, TransportError, TransportSettings,
    finalmask::{PacketIo, TcpChain},
    stream::with_budget,
    tls::{self, reality},
    unified_protocol_name,
};

// Do not let a silent ClientHello or HTTP request block the next accept, or create an
// unbounded queue of work while the caller is busy with other connections.
const MAX_HANDSHAKES: usize = 32;
// Transparent relays can outlive the handshake deadline. They must neither
// occupy all handshake slots nor create an unbounded pool of background tasks.
const MAX_FALLBACKS: usize = 128;

/// Built-in RAW transport. Dial cancellation applies until a stream is returned.
/// A listener's socket closes on drop or cancellation; accepted streams remain
/// owned by the caller. Filesystem Unix socket nodes are caller-owned, as in
/// `xrustcore_net::listen_unix`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawTransport;

/// RAW UDP is packet-oriented; it does not use a `BoxStream` or start TLS.
pub async fn dial_udp(ctx: DialContext) -> Result<PacketIo, TransportError> {
    with_budget(&ctx.cancel, ctx.timeout, async {
        validate_udp(&ctx.stream_config)?;
        ctx.stream_config
            .finalmask
            .udp_chain()?
            .dial(&ctx, ctx.destination.clone())
            .await
    })
    .await
}

/// Bind an unconnected UDP socket. The caller owns the returned socket;
/// cancellation applies until bind completes.
pub async fn listen_udp(ctx: ListenContext) -> Result<PacketIo, TransportError> {
    tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => Err(TransportError::Cancelled),
        result = async {
            validate_udp(&ctx.stream_config)?;
            let masks = ctx.stream_config.finalmask.udp_chain()?;
            masks.validate_server()?;
            let options = socket_options(ctx.stream_config.sockopt.as_ref(),true)?;
            masks.listen(&options, &ctx.bind).await
        } => result,
    }
}

fn validate_udp(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    validate_security(config)?;
    if config.security_type != SecurityType::None {
        return Err(TransportError::UnsupportedSecurity(config.security_type));
    }
    validate_raw(config)?;
    config.finalmask.tcp_chain()?;
    Ok(())
}

#[async_trait]
impl StreamDialer for RawTransport {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            validate_base(&ctx.stream_config)?;
            validate_raw(&ctx.stream_config)?;
            Client::prepare(&ctx)
                .await?
                .dial(&ctx, ctx.stream_config.sockopt.as_ref())
                .await
        })
        .await
    }
}

/// Prepare security before opening a socket. All TCP carriers use the same
/// order: FinalMask, security, then the transport-specific handshake.
pub(crate) enum Client {
    Plain,
    Tls(tls::Client),
    Reality(Box<RealityClientConfig>),
}

impl Client {
    pub(crate) async fn prepare(ctx: &DialContext) -> Result<Self, TransportError> {
        Ok(match ctx.stream_config.security_type {
            SecurityType::None => Self::Plain,
            SecurityType::Tls => Self::Tls(tls::Client::prepare(ctx).await?),
            SecurityType::Reality => Self::Reality(Box::new(reality::client(ctx)?)),
            other => return Err(TransportError::UnsupportedSecurity(other)),
        })
    }

    pub(crate) async fn dial(
        self,
        ctx: &DialContext,
        sockopt: Option<&SocketConfig>,
    ) -> Result<BoxStream, TransportError> {
        let stream = dial_raw(ctx, sockopt).await?;
        let protocol = unified_protocol_name(&ctx.stream_config.protocol_name);
        let upgrade = matches!(protocol, "websocket" | "httpupgrade");
        match self {
            Self::Plain => Ok(stream),
            Self::Tls(client) if upgrade => client.connect_alpn(stream, b"http/1.1").await,
            Self::Tls(client) if protocol == "grpc" => client.connect_alpn(stream, b"h2").await,
            Self::Tls(client) => client.connect(stream).await,
            Self::Reality(config) => {
                reality::connect(
                    stream,
                    &config,
                    upgrade,
                    ctx.stream_config.tls.vision_direct,
                    &ctx.cancel,
                )
                .await
            }
        }
    }
}

pub(crate) async fn dial_raw(
    ctx: &DialContext,
    sockopt: Option<&SocketConfig>,
) -> Result<BoxStream, TransportError> {
    dial_tuned(ctx, sockopt, |_| {}).await
}

/// Apply carrier-specific socket options while TCP is still concrete,
/// before passing ownership to the ordinary FinalMask chain.
pub(crate) async fn dial_tuned(
    ctx: &DialContext,
    sockopt: Option<&SocketConfig>,
    tune: impl FnOnce(&tokio::net::TcpStream),
) -> Result<BoxStream, TransportError> {
    if let Some(tag) = ctx
        .dialer_proxy
        .as_deref()
        .filter(|tag| !tag.is_empty())
        .or_else(|| ctx.stream_config.dialer_proxy())
    {
        return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
    }
    let dest = &ctx.destination;
    socket_options(sockopt, dest.network == Network::Tcp)?;
    let masks = ctx.stream_config.finalmask.tcp_chain()?;

    let resolved;
    let dest = match ctx.resolved_addr {
        Some(ip)
            if matches!(
                (dest.network, &dest.address),
                (Network::Tcp, Address::Domain(_))
            ) =>
        {
            resolved = Destination::new(Network::Tcp, Address::from(ip), dest.port)?;
            &resolved
        }
        Some(_) => {
            return Err(TransportError::InvalidConfig(
                "resolved_addr requires a TCP domain destination",
            ));
        }
        None => dest,
    };

    let stream: BoxStream = match dest.network {
        Network::Tcp => {
            let options = DialOptions {
                connect_timeout: ctx.timeout,
                address_family: ctx.address_family,
                domain_strategy: ctx.resolve_strategy,
                ..DialOptions::default()
            };
            let tcp = options.dial_tcp(dest).await?;
            tune(&tcp);
            Box::new(tcp)
        }
        #[cfg(unix)]
        Network::Unix => {
            let path = unix_path(dest)?;
            let timeout = ctx.timeout.min(DialOptions::default().connect_timeout);
            let stream = tokio::time::timeout(timeout, xrustcore_net::dial_unix(path))
                .await
                .map_err(|_| TransportError::TimedOut(timeout))?
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::TimedOut {
                        TransportError::TimedOut(timeout)
                    } else {
                        error.into()
                    }
                })?;
            Box::new(stream)
        }
        other => return Err(TransportError::UnsupportedNetwork(other)),
    };
    masks.wrap_client(stream, ctx.proxy_source).await
}

#[async_trait]
impl StreamListener for RawTransport {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        listen(ctx, None).await
    }
}

/// Runs after optional TLS or REALITY, within the same accept slot and deadline.
#[async_trait]
pub(crate) trait Acceptor: Send + Sync {
    /// Multiplexers take ownership of the socket and deliver logical streams
    /// through their own listener. One-to-one upgrades return the new stream.
    async fn accept(&self, stream: BoxStream) -> Result<Option<BoxStream>, TransportError>;
}

pub(crate) async fn listen(
    ctx: ListenContext,
    upgrade: Option<Arc<dyn Acceptor>>,
) -> Result<Box<dyn Listener>, TransportError> {
    let (socket, masks, server) = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return Err(TransportError::Cancelled),
        result = async {
            validate_base(&ctx.stream_config)?;
            if upgrade.is_none() {
                validate_raw(&ctx.stream_config)?;
            }
            let masks = ctx.stream_config.finalmask.tcp_chain()?;
            let server = match ctx.stream_config.security_type {
                SecurityType::None => None,
                SecurityType::Tls => Some(Server::Tls(tls::Server::prepare(&ctx).await?)),
                SecurityType::Reality => Some(Server::Reality(reality::server(&ctx).await?, ctx.stream_config.tls.vision_direct)),
                other => return Err(TransportError::UnsupportedSecurity(other)),
            };
            Ok::<_, TransportError>((bind_raw(&ctx).await?, masks, server))
        } => result?,
    };
    Ok(Box::new(RawListener::new(
        socket, masks, server, upgrade, ctx,
    )?))
}

async fn bind_raw(ctx: &ListenContext) -> Result<BoundSocket, TransportError> {
    let options = socket_options(
        ctx.stream_config.sockopt.as_ref(),
        ctx.bind.network == Network::Tcp,
    )?;
    match ctx.bind.network {
        Network::Tcp => Ok(BoundSocket::Tcp(options.listen_tcp(&ctx.bind).await?)),
        #[cfg(unix)]
        Network::Unix => Ok(BoundSocket::Unix(xrustcore_net::listen_unix(unix_path(
            &ctx.bind,
        )?)?)),
        other => Err(TransportError::UnsupportedNetwork(other)),
    }
}

#[cfg(unix)]
fn unix_path(dest: &Destination) -> Result<&str, TransportError> {
    match &dest.address {
        Address::Unix(path) if dest.port.get() == 0 => Ok(path),
        _ => Err(TransportError::InvalidConfig(
            "Unix sockets require a Unix address and port zero",
        )),
    }
}

pub(crate) fn validate_base(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    validate_tcp_security(config)?;
    if !config.finalmask.udp.is_empty() {
        config.finalmask.udp_chain()?;
    }
    Ok(())
}

pub(crate) fn validate_tcp_security(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    if config.security_type == SecurityType::Reality {
        return reality::validate_transport(config);
    }
    validate_security(config)
}

pub(crate) fn validate_security(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    if !matches!(config.security_type, SecurityType::None | SecurityType::Tls) {
        return Err(TransportError::UnsupportedSecurity(config.security_type));
    }
    if config.security_type == SecurityType::None && config.security_settings.is_some() {
        return Err(TransportError::InvalidConfig(
            "security settings are present without a security type",
        ));
    }
    Ok(())
}

fn validate_raw(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    match &config.transport_settings {
        Some(TransportSettings::Raw(raw)) => {
            if raw.accept_proxy_protocol {
                return Err(TransportError::UnsupportedSetting("acceptProxyProtocol"));
            }
            if let Some(header) = &raw.header_settings {
                if header.r#type != ConnectionConfig::full_name() {
                    return Err(TransportError::UnsupportedSetting("raw header"));
                }
                header.unpack::<ConnectionConfig>()?;
            }
        }
        Some(TransportSettings::Typed(_)) => {
            return Err(TransportError::InvalidConfig(
                "expected parsed RAW settings",
            ));
        }
        None => {}
    }
    Ok(())
}

pub(crate) fn socket_options(
    sockopt: Option<&SocketConfig>,
    allow_v6only: bool,
) -> Result<ListenOptions, TransportError> {
    let mut options = ListenOptions::default();
    if let Some(sockopt) = sockopt {
        options.ipv6_only = allow_v6only && sockopt.v6only;
        let supported = SocketConfig {
            v6only: options.ipv6_only,
            dialer_proxy: sockopt.dialer_proxy.clone(),
            ..SocketConfig::default()
        };
        if sockopt != &supported {
            return Err(TransportError::UnsupportedSetting("sockopt"));
        }
    }
    Ok(options)
}

enum BoundSocket {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

impl BoundSocket {
    fn local_addr(&self) -> std::io::Result<StreamAddr> {
        match self {
            Self::Tcp(socket) => socket.local_addr().map(StreamAddr::Ip),
            #[cfg(unix)]
            Self::Unix(socket) => socket.local_addr().map(StreamAddr::Unix),
        }
    }

    async fn accept(&self) -> Result<BoxStream, TransportError> {
        match self {
            Self::Tcp(socket) => Ok(Box::new(socket.accept().await?.0)),
            #[cfg(unix)]
            Self::Unix(socket) => Ok(Box::new(socket.accept().await?.0)),
        }
    }
}

#[derive(Clone)]
enum Server {
    Tls(tls::Server),
    Reality(Arc<RealityServer>, bool),
}

enum Handshake {
    Stream(BoxStream),
    Relay(Fallback<BoxStream>),
}

async fn handshake(
    stream: BoxStream,
    masks: TcpChain,
    server: Option<Server>,
    upgrade: Option<Arc<dyn Acceptor>>,
) -> Result<Option<Handshake>, TransportError> {
    let Some(stream) = masks.wrap_server(stream).await? else {
        return Ok(None);
    };
    let stream = match server {
        Some(Server::Tls(server)) => server.accept(stream).await?,
        Some(Server::Reality(server, vision_direct)) => {
            match reality::accept(&server, stream).await? {
                Accepted::Session(stream) => {
                    Box::new(stream.with_vision_direct(vision_direct)) as BoxStream
                }
                Accepted::Fallback { relay, .. } => return Ok(Some(Handshake::Relay(relay))),
            }
        }
        None => stream,
    };
    let stream = match upgrade {
        Some(upgrade) => upgrade.accept(stream).await?,
        None => Some(stream),
    };
    Ok(stream.map(Handshake::Stream))
}

struct AcceptState {
    socket: BoundSocket,
    handshakes: JoinSet<Result<Option<Handshake>, TransportError>>,
    relays: JoinSet<xrustcore_tls::Result<()>>,
}

struct RawListener {
    socket: Arc<Mutex<Option<AcceptState>>>,
    address: StreamAddr,
    masks: TcpChain,
    server: Option<Server>,
    upgrade: Option<Arc<dyn Acceptor>>,
    handshake_timeout: Duration,
    cancel: CancellationToken,
    close_on_cancel: JoinHandle<()>,
}

impl RawListener {
    fn new(
        socket: BoundSocket,
        masks: TcpChain,
        server: Option<Server>,
        upgrade: Option<Arc<dyn Acceptor>>,
        ctx: ListenContext,
    ) -> Result<Self, TransportError> {
        let address = socket.local_addr()?;
        // One listener-scoped job, cancelled with the accept set on close.
        // A Target timeout is never a failed inbound handshake.
        let mut handshakes = JoinSet::new();
        if let Some(Server::Reality(server, _)) = &server {
            let server = server.clone();
            handshakes.spawn(async move {
                reality::detect(server).await;
                Ok(None)
            });
        }
        let socket = Arc::new(Mutex::new(Some(AcceptState {
            socket,
            handshakes,
            relays: JoinSet::new(),
        })));
        let weak_socket = Arc::downgrade(&socket);
        let cancel = ctx.cancel;
        let token = cancel.clone();
        // Close idle listeners and any pending handshakes even outside accept().
        let close_on_cancel = tokio::spawn(async move {
            token.cancelled().await;
            if let Some(socket) = weak_socket.upgrade() {
                socket.lock().await.take();
            }
        });
        Ok(Self {
            socket,
            address,
            masks,
            server,
            upgrade,
            handshake_timeout: ctx.handshake_timeout,
            cancel,
            close_on_cancel,
        })
    }
}

impl Drop for RawListener {
    fn drop(&mut self) {
        self.close_on_cancel.abort();
        if let Ok(mut socket) = self.socket.try_lock() {
            socket.take();
        }
    }
}

#[async_trait]
impl Listener for RawListener {
    fn local_addr(&self) -> &StreamAddr {
        &self.address
    }

    async fn accept(&mut self) -> Result<BoxStream, TransportError> {
        let mut socket = self.socket.lock().await;
        let state = socket.as_mut().ok_or(TransportError::Cancelled)?;
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => {
                    socket.take();
                    return Err(TransportError::Cancelled);
                }
                Some(result) = state.relays.join_next(), if !state.relays.is_empty() => {
                    // A disconnect on either relay leg belongs to that peer only.
                    let _ = result?;
                }
                Some(result) = state.handshakes.join_next(), if !state.handshakes.is_empty() => {
                    match result?? {
                        Some(Handshake::Stream(stream)) => return Ok(stream),
                        Some(Handshake::Relay(relay)) if state.relays.len() < MAX_FALLBACKS => {
                            state.relays.spawn(relay.relay());
                        }
                        _ => continue,
                    }
                }
                stream = state.socket.accept(), if state.handshakes.len() < MAX_HANDSHAKES => {
                    if self.masks.is_empty() && self.server.is_none() && self.upgrade.is_none() {
                        return stream;
                    }
                    let masks = self.masks.clone();
                    let server = self.server.clone();
                    let upgrade = self.upgrade.clone();
                    let stream = stream?;
                    let cancel = self.cancel.clone();
                    let timeout = self.handshake_timeout;
                    state.handshakes.spawn(async move {
                        with_budget(&cancel, timeout, handshake(stream, masks, server, upgrade)).await
                    });
                }
            }
        }
    }

    async fn close(self: Box<Self>) {
        self.socket.lock().await.take();
    }
}
