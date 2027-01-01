//! RAW TCP and Unix streams, and packet-oriented RAW UDP sockets.

use std::{io, pin::Pin, sync::Arc, task::Context, task::Poll, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::Mutex,
    task::{JoinHandle, JoinSet},
};
use xrustcore_core::async_trait;
use xrustcore_net::{
    Address, CustomSockopt, Destination, DialOptions, ListenOptions, Network, SocketOptions,
    TcpKeepAliveConfig, TproxyMode, tcp_original_destination,
};
use xrustcore_proto::{
    Name,
    xray::transport::internet::{
        SocketConfig, headers::noop::ConnectionConfig, socket_config::TProxyMode as ProtoTproxy,
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_tls::{Accepted, Fallback, RealityClientConfig, RealityServer};

use crate::{
    AsyncStream, BoxStream, DialContext, HysteriaDatagram, HysteriaIdentity, ListenContext,
    Listener, MemoryStreamConfig, SecurityType, StreamAddr, StreamDialer, StreamListener,
    TransportError, TransportSettings,
    finalmask::{PacketIo, TcpChain},
    stream::with_budget,
    tls::{self, TlsInfo, reality},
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
            let security_stage = match ctx.stream_config.security_type {
                SecurityType::Tls => Some("tls"),
                SecurityType::Reality => Some("reality"),
                _ => None,
            };
            if let Some(stage) = security_stage {
                ctx.emit_diagnostic(stage, "start", "phase=prepare");
            }
            let client = match Client::prepare(&ctx).await {
                Ok(client) => client,
                Err(error) => {
                    if let Some(stage) = security_stage {
                        ctx.emit_diagnostic(
                            stage,
                            "failed",
                            &format!("phase=prepare error={error}"),
                        );
                    }
                    return Err(error);
                }
            };
            client.dial(&ctx, ctx.stream_config.sockopt.as_ref()).await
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
            Self::Tls(client) if upgrade => {
                observe_stage(ctx, "tls", "phase=handshake carrier=upgrade", async {
                    client.connect_alpn(stream, b"http/1.1").await
                })
                .await
            }
            Self::Tls(client) if protocol == "grpc" => {
                observe_stage(ctx, "tls", "phase=handshake carrier=grpc", async {
                    client.connect_alpn(stream, b"h2").await
                })
                .await
            }
            Self::Tls(client) => {
                observe_stage(ctx, "tls", "phase=handshake", async {
                    client.connect(stream).await
                })
                .await
            }
            Self::Reality(config) => {
                observe_stage(ctx, "reality", "phase=handshake", async {
                    reality::connect(
                        stream,
                        &config,
                        upgrade,
                        ctx.stream_config.tls.vision_direct,
                        &ctx.cancel,
                    )
                    .await
                })
                .await
            }
        }
    }
}

async fn observe_stage<T>(
    ctx: &DialContext,
    stage: &str,
    start_detail: &str,
    future: impl std::future::Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    ctx.emit_diagnostic(stage, "start", start_detail);
    match future.await {
        Ok(value) => {
            ctx.emit_diagnostic(stage, "ok", "");
            Ok(value)
        }
        Err(error) => {
            ctx.emit_diagnostic(stage, "failed", &format!("error={error}"));
            Err(error)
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
    let proxy_tag = ctx.proxy_tag().map(str::to_owned);
    if let Some(tag) = &proxy_tag
        && ctx.proxy_dialer.is_none()
    {
        return Err(TransportError::UnsupportedDialerProxy(tag.clone()));
    }
    let dial_socket = match dial_socket_options(sockopt) {
        Ok(socket) => socket,
        Err(error) => {
            ctx.emit_diagnostic("options", "failed", &format!("error={error}"));
            return Err(error);
        }
    };
    let masks = match ctx.stream_config.finalmask.tcp_chain() {
        Ok(masks) => masks,
        Err(error) => {
            ctx.emit_diagnostic("finalmask", "failed", &format!("error={error}"));
            return Err(error);
        }
    };
    let dest = match ctx.socket_target(&ctx.destination).await {
        Ok(dest) => dest,
        Err(error) => {
            ctx.emit_diagnostic("resolve", "failed", &format!("error={error}"));
            return Err(error);
        }
    };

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
        None => &dest,
    };

    let stream: BoxStream = match dest.network {
        Network::Tcp => {
            if let Some(tag) = &proxy_tag {
                match &ctx.proxy_dialer {
                    Some(proxy) => {
                        observe_stage(ctx, "tcp", "dialer_proxy=true", async {
                            proxy
                                .dial_proxy(tag, dest.clone(), ctx.cancel.clone())
                                .await
                        })
                        .await?
                    }
                    None => return Err(TransportError::UnsupportedDialerProxy(tag.clone())),
                }
            } else {
                let options = DialOptions {
                    connect_timeout: ctx.timeout,
                    address_family: ctx.address_family,
                    domain_strategy: ctx.resolve_strategy,
                    source_ip: ctx.source_ip,
                    socket: dial_socket,
                    diagnostics: ctx.diagnostics.clone(),
                    ..DialOptions::default()
                };
                ctx.emit_diagnostic("tcp", "start", "transport=tcp");
                let tcp = if let Some(race) = ctx.tcp_race()
                    && !ctx.tcp_candidates.is_empty()
                {
                    options
                        .dial_tcp_candidates(dest, &ctx.tcp_candidates, race)
                        .await
                } else {
                    options.dial_tcp(dest).await
                };
                let tcp = match tcp {
                    Ok(tcp) => {
                        ctx.emit_diagnostic("tcp", "ok", "transport=tcp");
                        tcp
                    }
                    Err(error) => {
                        ctx.emit_diagnostic(
                            "tcp",
                            "failed",
                            &format!("transport=tcp error={error}"),
                        );
                        return Err(error.into());
                    }
                };
                tune(&tcp);
                Box::new(tcp)
            }
        }
        #[cfg(unix)]
        Network::Unix => {
            if let Some(tag) = &proxy_tag {
                return Err(TransportError::UnsupportedDialerProxy(tag.clone()));
            }
            if ctx
                .source_ip
                .is_some_and(|ip| ip != std::net::Ipv4Addr::UNSPECIFIED)
            {
                return Err(TransportError::InvalidConfig(
                    "an IP source cannot bind a Unix-domain socket",
                ));
            }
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
    let fragment_limit = if masks.is_empty() {
        None
    } else {
        ctx.fragment_record_limit
            .or_else(|| crate::chimera::route12_fragment_record_limit(&ctx.stream_config))
    };
    observe_stage(
        ctx,
        "finalmask",
        "",
        masks.wrap_client_with_fragment_limit(stream, ctx.proxy_source, fragment_limit),
    )
    .await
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
    let (socket, options, masks, server) = tokio::select! {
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
            let (socket, options) = bind_raw(&ctx).await?;
            Ok::<_, TransportError>((socket, options, masks, server))
        } => result?,
    };
    let accept_proxy_protocol =
        options.accept_proxy_protocol || raw_accepts_proxy_protocol(&ctx.stream_config);
    let original_destination = if options.socket.receive_original_destination {
        options.socket.tproxy
    } else {
        TproxyMode::Off
    };
    Ok(Box::new(RawListener::new(
        socket,
        masks,
        server,
        upgrade,
        ctx,
        original_destination,
        accept_proxy_protocol,
    )?))
}

fn raw_accepts_proxy_protocol(config: &MemoryStreamConfig) -> bool {
    matches!(
        &config.transport_settings,
        Some(TransportSettings::Raw(raw)) if raw.accept_proxy_protocol
    )
}

async fn bind_raw(ctx: &ListenContext) -> Result<(BoundSocket, ListenOptions), TransportError> {
    let options = socket_options(
        ctx.stream_config.sockopt.as_ref(),
        ctx.bind.network == Network::Tcp,
    )?;
    let socket = match ctx.bind.network {
        Network::Tcp => {
            let socket = &options.socket;
            let listener = if socket.tcp_keepalive_idle == 0 && socket.tcp_keepalive_interval == 0 {
                options
                    .listen_tcp_with_keepalive(&ctx.bind, TcpKeepAliveConfig::Disabled)
                    .await?
            } else {
                options.listen_tcp(&ctx.bind).await?
            };
            BoundSocket::Tcp(listener)
        }
        #[cfg(unix)]
        Network::Unix => BoundSocket::Unix(xrustcore_net::listen_unix(unix_path(&ctx.bind)?)?),
        other => return Err(TransportError::UnsupportedNetwork(other)),
    };
    Ok((socket, options))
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
        options.socket = socket_config_values(sockopt);
        options.accept_proxy_protocol = sockopt.accept_proxy_protocol;
    }
    Ok(options)
}

/// Public listener-option conversion for runtime UDP listeners.
pub fn listen_options(
    sockopt: Option<&SocketConfig>,
    allow_v6only: bool,
) -> Result<ListenOptions, TransportError> {
    socket_options(sockopt, allow_v6only)
}

pub fn dial_socket_options(
    sockopt: Option<&SocketConfig>,
) -> Result<SocketOptions, TransportError> {
    Ok(sockopt.map(socket_config_values).unwrap_or_default())
}

fn socket_config_values(sockopt: &SocketConfig) -> SocketOptions {
    SocketOptions {
        mark: sockopt.mark as u32,
        interface: (!sockopt.interface.is_empty()).then(|| sockopt.interface.clone()),
        tproxy: match ProtoTproxy::try_from(sockopt.tproxy) {
            Ok(ProtoTproxy::TProxy) => TproxyMode::Tproxy,
            Ok(ProtoTproxy::Redirect) => TproxyMode::Redirect,
            _ => TproxyMode::Off,
        },
        receive_original_destination: sockopt.receive_original_dest_address,
        tcp_fast_open: sockopt.tfo,
        tcp_keepalive_idle: sockopt.tcp_keep_alive_idle,
        tcp_keepalive_interval: sockopt.tcp_keep_alive_interval,
        tcp_congestion: (!sockopt.tcp_congestion.is_empty())
            .then(|| sockopt.tcp_congestion.clone()),
        tcp_window_clamp: sockopt.tcp_window_clamp,
        tcp_user_timeout: sockopt.tcp_user_timeout,
        tcp_max_seg: sockopt.tcp_max_seg,
        tcp_mptcp: sockopt.tcp_mptcp,
        custom_sockopt: sockopt
            .custom_sockopt
            .iter()
            .map(|custom| CustomSockopt {
                system: custom.system.clone(),
                network: custom.network.clone(),
                level: custom.level.clone(),
                opt: custom.opt.clone(),
                value: custom.value.clone(),
                kind: custom.r#type.clone(),
            })
            .collect(),
    }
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

    async fn accept(
        &self,
        tproxy: TproxyMode,
    ) -> Result<(BoxStream, Option<Destination>), TransportError> {
        match self {
            Self::Tcp(socket) => {
                let (stream, _) = socket.accept().await?;
                // Match Go net TCPConn defaults for every accepted stream.
                let _ = stream.set_nodelay(true);
                let original = tcp_original_destination(&stream, tproxy);
                Ok((Box::new(stream), original))
            }
            #[cfg(unix)]
            Self::Unix(socket) => Ok((Box::new(socket.accept().await?.0), None)),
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
    accept_proxy_protocol: bool,
    original: Option<Destination>,
) -> Result<Option<Handshake>, TransportError> {
    let stream = if accept_proxy_protocol {
        crate::finalmask::proxy::read(stream).await?
    } else {
        stream
    };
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
    // Multiplexers consume the physical stream and enqueue logical streams
    // themselves. Make the accepted socket's destination available before
    // they snapshot connection metadata (Go XHTTP ConnContext).
    let stream = wrap_original_destination(stream, original);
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
    original_destination_mode: TproxyMode,
    accept_proxy_protocol: bool,
}

impl RawListener {
    fn new(
        socket: BoundSocket,
        masks: TcpChain,
        server: Option<Server>,
        upgrade: Option<Arc<dyn Acceptor>>,
        ctx: ListenContext,
        original_destination_mode: TproxyMode,
        accept_proxy_protocol: bool,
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
            original_destination_mode,
            accept_proxy_protocol,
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
                accepted = state.socket.accept(self.original_destination_mode), if state.handshakes.len() < MAX_HANDSHAKES => {
                    let (stream, original) = accepted?;
                    if self.masks.is_empty()
                        && self.server.is_none()
                        && self.upgrade.is_none()
                        && !self.accept_proxy_protocol
                    {
                        return Ok(wrap_original_destination(stream, original));
                    }
                    let masks = self.masks.clone();
                    let server = self.server.clone();
                    let upgrade = self.upgrade.clone();
                    let accept_proxy_protocol = self.accept_proxy_protocol;
                    let cancel = self.cancel.clone();
                    let timeout = self.handshake_timeout;
                    state.handshakes.spawn(async move {
                        with_budget(
                            &cancel,
                            timeout,
                            handshake(
                                stream,
                                masks,
                                server,
                                upgrade,
                                accept_proxy_protocol,
                                original,
                            ),
                        )
                        .await
                    });
                }
            }
        }
    }

    async fn close(self: Box<Self>) {
        self.socket.lock().await.take();
    }
}

struct OriginalDestinationStream {
    inner: BoxStream,
    original: Option<Destination>,
}

fn wrap_original_destination(stream: BoxStream, original: Option<Destination>) -> BoxStream {
    match original {
        Some(original) => Box::new(OriginalDestinationStream {
            inner: stream,
            original: Some(original),
        }),
        None => stream,
    }
}

impl AsyncStream for OriginalDestinationStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.local_addr()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.inner.hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.inner.hysteria_identity()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.inner.tls_info()
    }

    fn original_destination(&self) -> Option<Destination> {
        self.original.clone()
    }
}

impl AsyncRead for OriginalDestinationStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for OriginalDestinationStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
