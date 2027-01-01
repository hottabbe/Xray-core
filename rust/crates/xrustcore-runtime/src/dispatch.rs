use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Mutex, Notify, OnceCell, watch},
    time::{Instant, timeout},
};
use xrustcore_apps::{
    log::{AccessRecord, AccessStatus, Level},
    observatory::ObservationStore,
};
use xrustcore_core::{CancellationToken, async_trait};
use xrustcore_dns::{DnsClient, DomainStrategy as Query, FakeDnsHolder};
use xrustcore_mux::{BoxStream as MuxBoxStream, FrameEndpoints, MuxOptions};
use xrustcore_net::{Address, Destination, DialOptions, Network, Port};
use xrustcore_proto::{
    Name, TypedMessage,
    xray::{
        app::router::config::DomainStrategy as RoutingStrategy,
        transport::internet::{
            DomainStrategy, finalmask::proxyprotocol, splithttp::XmuxConfig, websocket,
        },
    },
};
use xrustcore_proxy::{
    AsyncStream, BoxStream, Connector, PolicyTimeoutStream, PolicyTimeouts, ProxyError,
    connector::TunnelReply,
    http::{
        Headers, HttpProxyClientConfig,
        client_h2::{Browser, Http2ProxyConnection},
        connect_http_proxy,
    },
    hysteria::{HysteriaClientConfig, connect_hysteria, connect_hysteria_udp},
    masque::{MasqueClientTunnel, MasqueError, MasqueXmuxPool, XmuxLease, XmuxSelection},
    shadowsocks::{
        ShadowsocksClientConfig, ShadowsocksError, ShadowsocksUdpClient,
        connect_shadowsocks_with_config,
    },
    shadowsocks_2022::{
        Shadowsocks2022ClientConfig, Shadowsocks2022Error, Shadowsocks2022UdpClient,
        connect_shadowsocks_2022_with_config,
    },
    socks::{
        Socks5ClientConfig, connect_socks5, connect_socks5_udp_with_dialer,
        connect_socks5_udp_with_packet,
    },
    trojan::{TrojanClientConfig, connect_trojan, connect_trojan_udp},
    udp::{UdpConnector, UdpSession},
    vless::{
        VlessClientConfig,
        client::{connect_vless_outbound, connect_vless_udp_optimistic},
        connect_vless,
        encryption::{Client, EncryptionError},
        mux::connect_vless_mux_optimistic,
        reverse::{INTERNAL_DOMAIN, ReverseUdpSocket},
        vision::Flow,
        xudp::connect_vless_xudp,
    },
    vmess::{
        OptimisticVmessMuxClient, VmessClientConfig, VmessStream, connect_vmess_optimistic,
        mux::connect_vmess_mux_optimistic_with_response_timeout,
        udp::connect_vmess_udp_optimistic_with_response_timeout,
    },
};
use xrustcore_router::{HealthSnapshot, OutboundHealth, RouteContext, RouteResult, Router};
use xrustcore_session::{Content, Inbound, Outbound as SessionOutbound};
use xrustcore_transport::{
    DialContext, DialerProxy, MemoryStreamConfig, ProxyDatagram, SecurityType, StreamAddr,
    TransportError, TransportRegistry, TransportSettings, finalmask::PacketIo,
};
use xrustcore_util::browser::{HeaderVariant, try_default_headers};

use crate::{
    RuntimeError,
    dns::is_upstream_query,
    dns_outbound::DnsOutbound,
    fakedns::UnmappedFakeUdp,
    freedom::{Firewall, FirewallRule, FragmentConfig, NoiseSpec, NoiseState, wrap_fragment},
    hray::{FlowLog, PreconnectPool, WARM_TIMEOUT, WarmPool, retry_transport},
    log::RuntimeLogger,
    mux_pool::Multiplex,
    reverse::{ReversePortal, ReverseWorker},
    routing::RoutingState,
    sender::{Sender, Via, address_ip, dynamic_strategy, source_ip},
    sniff::{Sniffed, Sniffing, inspect_tcp, sniff_udp},
    stats::{Traffic, UserSession, UserStats},
    tagged::TaggedIo,
    vless_udp::{DroppedUdp443, TunnelUdp, XTLS_UDP443_REJECTED},
};

const MAX_LOOPBACK_HOPS: usize = 64;

fn force_ip(strategy: DomainStrategy) -> bool {
    use DomainStrategy::*;
    matches!(
        strategy,
        ForceIp | ForceIp4 | ForceIp6 | ForceIp46 | ForceIp64
    )
}

fn pick_ip(ips: &[IpAddr]) -> io::Result<IpAddr> {
    let index = xrustcore_util::random_between(0, ips.len() as i64)?;
    ips.get(index as usize)
        .copied()
        .ok_or_else(|| io::Error::other("empty DNS response"))
}

type UdpConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Box<dyn UdpSession>>, ProxyError>> + Send + 'a>>;

// A tagged carrier has no inbound source or first packet. A loopback
// handler can still route it, deferring sniffing until the first send.
#[derive(Default)]
struct UdpRoute<'a> {
    source: Option<SocketAddr>,
    payload: Option<&'a [u8]>,
    hop: usize,
}

pub(crate) enum OutboundHandler {
    Freedom {
        address: Option<Address>,
        port: Port,
        strategy: DomainStrategy,
        stream: Arc<MemoryStreamConfig>,
        firewall: Arc<Firewall>,
        fragment: Option<Arc<FragmentConfig>>,
        noises: Arc<[NoiseSpec]>,
        policy: PolicyTimeouts,
    },
    ReversePortal(Arc<ReversePortal>),
    Vless(Box<VlessOutbound>),
    VlessReverse(Box<VlessOutbound>),
    Vmess(Box<VmessOutbound>),
    Trojan(Box<TrojanOutbound>),
    Hysteria(Box<HysteriaOutbound>),
    WireGuard(Box<crate::wireguard::Client>),
    Masque(Box<MasqueOutbound>),
    Shadowsocks(Box<ShadowsocksOutbound>),
    Proxy(Box<ProxyOutbound>),
    Dns(Arc<DnsOutbound>),
    Loopback {
        inbound_tag: String,
        sniffing: Arc<Sniffing>,
    },
    Blackhole,
    Management(tokio::sync::mpsc::Sender<TaggedIo>),
    Metrics(tokio::sync::mpsc::Sender<TaggedIo>),
}

pub(crate) enum ProxyClient {
    Socks(Socks5ClientConfig),
    Http(Box<HttpOutbound>),
}

pub(crate) struct ProxyOutbound {
    pub(crate) client: ProxyClient,
    pub(crate) server: Destination,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) policy: PolicyTimeouts,
}

impl ProxyOutbound {
    async fn dial(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await
    }

    async fn connect(
        &self,
        connector: &RoutedConnector,
        target: Destination,
        first_payload: &[u8],
    ) -> Result<(BoxStream, usize), ProxyError> {
        match &self.client {
            ProxyClient::Socks(client) => Ok((
                connect_socks5(self.dial(connector).await?, client, target).await?,
                0,
            )),
            ProxyClient::Http(http) => {
                tokio::select! {
                    biased;
                    () = http.closed.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    () = connector.cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    result = http.connect(self, connector, target, first_payload) => result,
                }
            }
        }
    }

    pub(crate) fn close(&self) {
        if let ProxyClient::Http(http) = &self.client {
            http.closed.cancel();
        }
    }
}

pub(crate) struct HttpOutbound {
    client: HttpProxyClientConfig,
    browser: Browser,
    cached: Mutex<Option<Arc<ProxyOutboundStream<Http2ProxyConnection>>>>,
    closed: CancellationToken,
}

impl Drop for HttpOutbound {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl HttpOutbound {
    pub(crate) fn new(client: HttpProxyClientConfig, browser: Browser) -> Self {
        Self {
            client,
            browser,
            cached: Mutex::new(None),
            closed: CancellationToken::new(),
        }
    }

    async fn connect(
        &self,
        outbound: &ProxyOutbound,
        connector: &RoutedConnector,
        target: Destination,
        first_payload: &[u8],
    ) -> Result<(BoxStream, usize), ProxyError> {
        if target.network != Network::Tcp {
            return Err(ProxyError::Unsupported("HTTP proxy non-TCP destination"));
        }
        let mut client = self.client.clone();
        let source = connector.inbound.source.as_ref();
        let filled = http_template::expand_http_headers(&client.headers, source, &target)?;
        client.headers = Headers::new();
        for header in filled.entries() {
            // Go fills every entry before applying the case-insensitive
            // Header.Set replacements to the outbound request.
            client
                .headers
                .set(header.name.clone(), header.value.clone());
        }
        if !client.headers.contains("user-agent") {
            client
                .headers
                .set("User-Agent", self.browser.user_agent_alias());
        }
        try_default_headers(&mut client.headers, HeaderVariant::Nav);

        let raw_tls = outbound.stream.protocol_name == "raw"
            && outbound.stream.security_type == SecurityType::Tls;
        if !raw_tls {
            return Self::connect_http1(outbound.dial(connector).await?, client, target).await;
        }

        // Coalesce cold TLS dials, but never hold the cache lock while waiting
        // for a CONNECT response on a shared carrier.
        let mut retry = true;
        loop {
            let (carrier, request, reused) = {
                let mut cached = self.cached.lock().await;
                if let Some(carrier) = cached.as_ref().filter(|c| c.inner.accepts_requests()) {
                    (carrier.clone(), carrier.inner.request(), true)
                } else {
                    let stream = outbound.dial(connector).await?;
                    match stream.tls_info().and_then(|tls| tls.alpn) {
                        None | Some(b"http/1.1") => {
                            drop(cached);
                            return Self::connect_http1(stream, client, target).await;
                        }
                        Some(b"h2") => {}
                        Some(_) => {
                            return Err(ProxyError::Unsupported("HTTP proxy negotiated ALPN"));
                        }
                    }
                    let peer = stream.peer_addr().ok().flatten();
                    let local = stream.local_addr().ok().flatten();
                    let inner = Http2ProxyConnection::handshake(
                        stream,
                        self.browser,
                        client.timeout,
                        self.closed.clone().cancelled_owned(),
                    )
                    .await?;
                    let carrier = Arc::new(ProxyOutboundStream { inner, peer, local });
                    let request = carrier.inner.request();
                    *cached = Some(carrier.clone());
                    (carrier, request, false)
                }
            };
            match request.connect(&client, &target, first_payload).await {
                Ok(inner) => {
                    return Ok((
                        Box::new(ProxyOutboundStream {
                            inner,
                            peer: carrier.peer.clone(),
                            local: carrier.local.clone(),
                        }),
                        first_payload.len(),
                    ));
                }
                // A cached socket can close between the readiness check and
                // the stream open. Retry once without replaying payload.
                Err(ProxyError::Http2(error))
                    if retry
                        && reused
                        && first_payload.is_empty()
                        && (error.is_io() || error.is_go_away()) =>
                {
                    retry = false;
                    let mut cached = self.cached.lock().await;
                    if cached.as_ref().is_some_and(|c| Arc::ptr_eq(c, &carrier)) {
                        *cached = None;
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn connect_http1(
        stream: BoxStream,
        mut client: HttpProxyClientConfig,
        target: Destination,
    ) -> Result<(BoxStream, usize), ProxyError> {
        let mut headers = Headers::new();
        for header in client.headers.entries() {
            let value = header.value.replace(['\r', '\n'], " ");
            headers.append(header.name.clone(), value.trim_matches([' ', '\t']));
        }
        client.headers = headers;
        match client.headers.get("user-agent") {
            None => client.headers.set("User-Agent", "Go-http-client/1.1"),
            Some("") => client.headers.remove("User-Agent"),
            Some(_) => {}
        }
        let peer = stream.peer_addr().ok().flatten();
        let local = stream.local_addr().ok().flatten();
        Ok((
            Box::new(ProxyOutboundStream {
                inner: connect_http_proxy(stream, &client, target).await?,
                peer,
                local,
            }),
            0,
        ))
    }
}

mod http_template;

pub(crate) struct TrojanOutbound {
    pub(crate) server: Destination,
    pub(crate) client: TrojanClientConfig,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) policy: PolicyTimeouts,
}

pub(crate) struct HysteriaOutbound {
    pub(crate) server: Destination,
    pub(crate) client: HysteriaClientConfig,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
}

impl HysteriaOutbound {
    async fn dial(
        &self,
        connector: &RoutedConnector,
        datagram: bool,
    ) -> Result<BoxStream, ProxyError> {
        let dispatcher = &connector.dispatcher;
        let mut ctx = connector.dial_context(self.server.clone(), self.stream.clone())?;
        dispatcher
            .resolve_transport_endpoint(&mut ctx, self.strategy)
            .await?;
        ctx.hysteria_datagram = datagram;
        connector.dial_transport(ctx, self.strategy).await
    }
}

/// Client-side MASQUE outbound: an XMUX pool of CONNECT-IP tunnels with
/// userspace stacks. Each flow leases one tunnel (`Running` in Go), reusing or
/// creating tunnels according to `settings.masqueSettings.xmux`.
pub(crate) struct MasqueOutbound {
    pub(crate) server: Destination,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) remote_dns: Vec<IpAddr>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) establish_timeout: Duration,
    pub(crate) reject_udp_443: bool,
    pub(crate) cancel: CancellationToken,
    pool: MasqueXmuxPool,
    acquire_lock: tokio::sync::Mutex<()>,
    last_error: StdMutex<Option<(String, std::time::Instant)>>,
}

type MasqueLease = XmuxLease<MasqueClientTunnel>;

const MASQUE_ESTABLISH_ATTEMPTS: u32 = 5;
const MASQUE_ESTABLISH_DELAY_MS: u64 = 100;
const MASQUE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const MASQUE_DIAL_ATTEMPTS: u32 = 3;

fn masque_cancelled() -> ProxyError {
    io::Error::new(io::ErrorKind::Interrupted, "MASQUE cancelled").into()
}

struct MasquePooledStream {
    inner: BoxStream,
    _lease: MasqueLease,
}

impl AsyncRead for MasquePooledStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MasquePooledStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for MasquePooledStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.local_addr()
    }
}

struct MasquePooledUdp {
    inner: Box<dyn UdpSession>,
    _lease: MasqueLease,
}

#[async_trait]
impl UdpSession for MasquePooledUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.inner.rejection()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.inner.send(payload).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        self.inner.recv(buffer).await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.inner.recv_from(buffer).await
    }
}

impl MasqueOutbound {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        server: Destination,
        strategy: DomainStrategy,
        stream: Arc<MemoryStreamConfig>,
        remote_dns: Vec<IpAddr>,
        handshake_timeout: Duration,
        xmux: Option<XmuxConfig>,
        reject_udp_443: bool,
    ) -> Self {
        Self {
            server,
            strategy,
            stream,
            remote_dns,
            handshake_timeout,
            establish_timeout: Duration::from_secs(10),
            reject_udp_443,
            cancel: CancellationToken::new(),
            pool: MasqueXmuxPool::new(xmux.as_ref()),
            acquire_lock: tokio::sync::Mutex::new(()),
            last_error: StdMutex::new(None),
        }
    }

    fn recent_last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .filter(|(_, at)| at.elapsed() < MASQUE_RETRY_INTERVAL)
            .map(|(message, _)| message.clone())
    }

    fn store_last_error(&self, message: Option<String>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            message.map(|message| (message, std::time::Instant::now()));
    }

    async fn sleep_cancel(&self, connector: &RoutedConnector, delay: Duration) -> bool {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => false,
            () = connector.cancel.cancelled() => false,
            () = tokio::time::sleep(delay) => true,
        }
    }

    /// Go `proxy/masque.Client.getTunnel`: serialize selection/creation, honor
    /// the 1s `lastErr` cooldown, create per XMUX, and fall back to an existing
    /// healthy tunnel when a fresh creation fails.
    async fn acquire_tunnel(&self, connector: &RoutedConnector) -> Result<MasqueLease, ProxyError> {
        let _guard = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(masque_cancelled()),
            () = connector.cancel.cancelled() => return Err(masque_cancelled()),
            guard = self.acquire_lock.lock() => guard,
        };
        if self.cancel.is_cancelled() || connector.cancel.is_cancelled() {
            return Err(masque_cancelled());
        }
        if let Some(message) = self.recent_last_error() {
            return match self.pool.select_existing() {
                XmuxSelection::Lease(lease) => Ok(lease),
                XmuxSelection::Closed => Err(masque_cancelled()),
                _ => Err(MasqueError::Protocol(message).into()),
            };
        }
        match self.pool.select_new_or_existing() {
            XmuxSelection::Lease(lease) => Ok(lease),
            XmuxSelection::Closed => Err(masque_cancelled()),
            XmuxSelection::Empty => {
                Err(MasqueError::Protocol("no MASQUE tunnel available".into()).into())
            }
            XmuxSelection::Create => {
                let result =
                    timeout(self.establish_timeout, self.establish_tunnel(connector)).await;
                let result = match result {
                    Ok(result) => result,
                    Err(_) => Err(ProxyError::Timeout("MASQUE establish")),
                };
                match result {
                    Ok(tunnel) => {
                        if self.cancel.is_cancelled() || connector.cancel.is_cancelled() {
                            tunnel.close().await;
                            return Err(masque_cancelled());
                        }
                        let Some(lease) = self.pool.insert(tunnel.clone()) else {
                            tunnel.close().await;
                            return Err(masque_cancelled());
                        };
                        self.store_last_error(None);
                        if connector.logger.info_enabled() {
                            let _ = connector.logger.log(
                                Level::Info,
                                format_args!(
                                    "MASQUE: tunnel established from [{}]",
                                    tunnel
                                        .local_addrs()
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join(" ")
                                ),
                            );
                        }
                        if self.reject_udp_443 {
                            let _ = connector.logger.log(Level::Debug, "hray.icmp.reject443");
                        }
                        Ok(lease)
                    }
                    Err(error) => {
                        if self.cancel.is_cancelled() || connector.cancel.is_cancelled() {
                            return Err(masque_cancelled());
                        }
                        let message = error.to_string();
                        self.store_last_error(Some(message));
                        match self.pool.select_existing() {
                            XmuxSelection::Lease(lease) => Ok(lease),
                            XmuxSelection::Closed => Err(masque_cancelled()),
                            _ => Err(error),
                        }
                    }
                }
            }
        }
    }

    async fn establish_tunnel(
        &self,
        connector: &RoutedConnector,
    ) -> Result<Arc<MasqueClientTunnel>, ProxyError> {
        let source_ip = connector.source_ip(&self.stream)?;
        let mut last_error: Option<ProxyError> = None;
        for attempt in 0..MASQUE_ESTABLISH_ATTEMPTS {
            if self.cancel.is_cancelled() || connector.cancel.is_cancelled() {
                return Err(masque_cancelled());
            }
            let mut ctx = DialContext::new(
                self.server.clone(),
                self.stream.clone(),
                self.cancel.clone(),
            );
            ctx.source_ip = source_ip;
            ctx.timeout = self.establish_timeout;
            ctx.diagnostics = connector
                .logger
                .debug_enabled()
                .then(|| crate::dial_debug::current_or_new(&connector.logger).diagnostics());
            if let Err(error) = connector
                .dispatcher
                .resolve_socket_endpoint(&mut ctx, self.strategy)
                .await
            {
                last_error = Some(error.into());
                let delay = Duration::from_millis(u64::from(attempt) * MASQUE_ESTABLISH_DELAY_MS);
                if !self.sleep_cancel(connector, delay).await {
                    return Err(masque_cancelled());
                }
                continue;
            }
            connector.attach_proxy(&mut ctx);
            let connect = MasqueClientTunnel::connect_with_reject(
                &ctx,
                &self.remote_dns,
                self.reject_udp_443,
            );
            let result = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(masque_cancelled()),
                () = connector.cancel.cancelled() => return Err(masque_cancelled()),
                result = connect => result,
            };
            match result {
                Ok(tunnel) => return Ok(Arc::new(tunnel)),
                Err(error) => last_error = Some(error.into()),
            }
            let delay: Duration =
                Duration::from_millis(u64::from(attempt) * MASQUE_ESTABLISH_DELAY_MS);
            if !self.sleep_cancel(connector, delay).await {
                return Err(masque_cancelled());
            }
        }
        Err(last_error
            .unwrap_or_else(|| MasqueError::Protocol("tunnel establishment failed".into()).into()))
    }

    async fn resolve_destination(
        &self,
        tunnel: &MasqueClientTunnel,
        target: &Destination,
    ) -> Result<Vec<SocketAddr>, ProxyError> {
        let port = target.port.get();
        if port == 0 {
            return Err(ProxyError::InvalidMessage("MASQUE target port is zero"));
        }
        match &target.address {
            Address::Ipv4(ip) => Ok(vec![SocketAddr::new(IpAddr::V4(*ip), port)]),
            Address::Ipv6(ip) => Ok(vec![SocketAddr::new(IpAddr::V6(*ip), port)]),
            Address::Unix(_) => Err(ProxyError::Unsupported("MASQUE Unix target")),
            Address::Domain(host) => {
                let addrs = tunnel.resolve_host(host).await?;
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for addr in addrs {
                    match addr {
                        IpAddr::V4(_) => v4.push(SocketAddr::new(addr, port)),
                        IpAddr::V6(_) => v6.push(SocketAddr::new(addr, port)),
                    }
                }
                let ordered = match self.strategy {
                    DomainStrategy::ForceIp4 | DomainStrategy::UseIp4 => v4,
                    DomainStrategy::ForceIp6 | DomainStrategy::UseIp6 => v6,
                    DomainStrategy::ForceIp46 | DomainStrategy::UseIp46 => {
                        v4.extend(v6);
                        v4
                    }
                    DomainStrategy::ForceIp64 | DomainStrategy::UseIp64 => {
                        v6.extend(v4);
                        v6
                    }
                    DomainStrategy::AsIs | DomainStrategy::ForceIp | DomainStrategy::UseIp => {
                        let mut all = v6;
                        all.extend(v4);
                        all
                    }
                };
                if ordered.is_empty() {
                    return Err(MasqueError::Protocol(format!("no address for {host}")).into());
                }
                Ok(ordered)
            }
        }
    }

    pub(crate) async fn connect_tcp(
        &self,
        connector: &RoutedConnector,
        target: Destination,
    ) -> Result<BoxStream, ProxyError> {
        for attempt in 0..MASQUE_DIAL_ATTEMPTS {
            let lease = self.acquire_tunnel(connector).await?;
            let tunnel = lease.tunnel();
            let targets = match self.resolve_destination(&tunnel, &target).await {
                Ok(targets) => targets,
                Err(error) => {
                    if !tunnel.is_alive() && attempt + 1 < MASQUE_DIAL_ATTEMPTS {
                        drop(lease);
                        continue;
                    }
                    return Err(error);
                }
            };
            let mut last_error = None;
            let mut tunnel_died = false;
            for addr in targets {
                let dial = timeout(self.handshake_timeout, tunnel.dial_tcp(addr));
                match dial.await {
                    Ok(Ok(stream)) => {
                        return Ok(Box::new(MasquePooledStream {
                            inner: stream,
                            _lease: lease,
                        }));
                    }
                    Ok(Err(error)) => {
                        last_error = Some(error);
                        if !tunnel.is_alive() {
                            tunnel_died = true;
                            break;
                        }
                    }
                    Err(_) => {
                        last_error = Some(ProxyError::Timeout("MASQUE TCP dial"));
                        if !tunnel.is_alive() {
                            tunnel_died = true;
                            break;
                        }
                    }
                }
            }
            if tunnel_died && attempt + 1 < MASQUE_DIAL_ATTEMPTS {
                drop(lease);
                continue;
            }
            return Err(last_error.unwrap_or_else(|| {
                MasqueError::Protocol("no MASQUE target address".into()).into()
            }));
        }
        Err(MasqueError::Protocol("MASQUE TCP dial failed".into()).into())
    }

    pub(crate) async fn connect_udp(
        &self,
        connector: &RoutedConnector,
        target: Destination,
    ) -> Result<Box<dyn UdpSession>, ProxyError> {
        for attempt in 0..MASQUE_DIAL_ATTEMPTS {
            let lease = self.acquire_tunnel(connector).await?;
            let tunnel = lease.tunnel();
            let targets = match self.resolve_destination(&tunnel, &target).await {
                Ok(targets) => targets,
                Err(error) => {
                    if !tunnel.is_alive() && attempt + 1 < MASQUE_DIAL_ATTEMPTS {
                        drop(lease);
                        continue;
                    }
                    return Err(error);
                }
            };
            let mut last_error = None;
            let mut tunnel_died = false;
            for addr in targets {
                match tunnel.dial_udp(addr).await {
                    Ok(session) => {
                        return Ok(Box::new(MasquePooledUdp {
                            inner: session,
                            _lease: lease,
                        }));
                    }
                    Err(error) => {
                        last_error = Some(error);
                        if !tunnel.is_alive() {
                            tunnel_died = true;
                            break;
                        }
                    }
                }
            }
            if tunnel_died && attempt + 1 < MASQUE_DIAL_ATTEMPTS {
                drop(lease);
                continue;
            }
            return Err(last_error.unwrap_or_else(|| {
                MasqueError::Protocol("no MASQUE target address".into()).into()
            }));
        }
        Err(MasqueError::Protocol("MASQUE UDP dial failed".into()).into())
    }

    pub(crate) async fn shutdown(&self) {
        self.cancel.cancel();
        self.pool.close_all().await;
    }
}

pub(crate) struct VmessOutbound {
    pub(crate) server: Destination,
    pub(crate) client: VmessClientConfig,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) response_start_timeout: Duration,
    pub(crate) policy: PolicyTimeouts,
    pub(crate) mux: Option<Multiplex<VmessStream<MuxBoxStream>>>,
}

impl VmessOutbound {
    async fn dial(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        let stream = connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await?;
        Ok(Box::new(PolicyTimeoutStream::new(stream, self.policy)))
    }

    async fn dial_mux(
        &self,
        connector: &RoutedConnector,
        options: MuxOptions,
    ) -> Result<OptimisticVmessMuxClient, ProxyError> {
        connect_vmess_mux_optimistic_with_response_timeout(
            self.dial(connector).await?,
            &self.client,
            options,
            Some(self.response_start_timeout),
        )
        .await
    }

    async fn connect_udp(
        &self,
        connector: &RoutedConnector,
        target: Destination,
        global_id: [u8; 8],
        traffic: Traffic,
    ) -> Result<TunnelUdp, ProxyError> {
        if let Some(pool) = self
            .mux
            .as_ref()
            .map(|mux| mux.udp_pool(&target))
            .transpose()?
            .flatten()
        {
            let socket = pool
                .open_udp(target.clone(), global_id, &connector.cancel, |options| {
                    self.dial_mux(connector, options)
                })
                .await?;
            return Ok(TunnelUdp::mux(socket, target, traffic));
        }

        if matches!(target.port.get(), 53 | 443) {
            let stream = connect_vmess_udp_optimistic_with_response_timeout(
                self.dial(connector).await?,
                &self.client,
                target.clone(),
                Some(self.response_start_timeout),
            )
            .await?;
            return Ok(TunnelUdp::vmess(stream, target, traffic));
        }

        // As in Go, an unpooled UDP request to other ports uses a dedicated
        // VMess Mux carrier with one XUDP session.
        let options = MuxOptions {
            max_streams: 1,
            ..MuxOptions::client_default().with_cancel(connector.cancel.clone())
        };
        let carrier = self.dial_mux(connector, options).await?;
        let socket = carrier
            .open_single_udp_session_with_global_id(target.clone(), global_id)
            .await?;
        Ok(TunnelUdp::single_xudp(socket, carrier, target, traffic))
    }
}

pub(crate) enum ShadowsocksClient {
    Legacy(ShadowsocksClientConfig),
    Modern(Shadowsocks2022ClientConfig),
}

pub(crate) struct ShadowsocksOutbound {
    pub(crate) server: Destination,
    pub(crate) client: ShadowsocksClient,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) policy: PolicyTimeouts,
}

impl ShadowsocksOutbound {
    async fn connect(
        &self,
        connector: &RoutedConnector,
        target: Destination,
    ) -> Result<BoxStream, ProxyError> {
        let stream = connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await?;
        let peer = stream.peer_addr().ok().flatten();
        let local = stream.local_addr().ok().flatten();
        let stream: BoxStream = Box::new(PolicyTimeoutStream::new(stream, self.policy));
        // The proxy helpers validate the server response lazily on the
        // first read, allowing the caller to send client-first payload.
        match &self.client {
            ShadowsocksClient::Legacy(client) => Ok(Box::new(ProxyOutboundStream {
                inner: connect_shadowsocks_with_config(stream, client, target).await?,
                peer,
                local,
            })),
            ShadowsocksClient::Modern(client) => Ok(Box::new(ProxyOutboundStream {
                inner: connect_shadowsocks_2022_with_config(stream, client, target).await?,
                peer,
                local,
            })),
        }
    }

    async fn connect_udp(
        &self,
        connector: &RoutedConnector,
        target: Destination,
        traffic: Traffic,
    ) -> Result<ShadowsocksUdp, ProxyError> {
        // Go dials the server through UDP FinalMask, bypassing the configured
        // stream transport and security even when TCP uses TLS or WebSocket.
        let server = Destination {
            network: Network::Udp,
            ..self.server.clone()
        };
        let socket = connector
            .connect_packet(self.stream.clone(), server, self.strategy)
            .await?;
        let client = match &self.client {
            ShadowsocksClient::Legacy(client) => ShadowsocksPacketClient::Legacy(
                ShadowsocksUdpClient::with_packet_io(socket, client.clone()),
            ),
            ShadowsocksClient::Modern(client) => ShadowsocksPacketClient::Modern(
                Shadowsocks2022UdpClient::with_packet_io(socket, client.clone())?,
            ),
        };
        Ok(ShadowsocksUdp {
            client,
            target,
            traffic,
        })
    }
}

enum ShadowsocksPacketClient {
    Legacy(ShadowsocksUdpClient),
    Modern(Shadowsocks2022UdpClient),
}

struct ShadowsocksUdp {
    client: ShadowsocksPacketClient,
    target: Destination,
    traffic: Traffic,
}

#[async_trait]
impl UdpSession for ShadowsocksUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        let result = match &self.client {
            ShadowsocksPacketClient::Legacy(client) => client.send_to(&self.target, payload).await,
            ShadowsocksPacketClient::Modern(client) => client.send_to(&self.target, payload).await,
        };
        match result {
            Ok(()) => self.traffic.written(payload.len()),
            Err(
                ProxyError::Shadowsocks(ShadowsocksError::PacketTooLarge { .. })
                | ProxyError::Shadowsocks2022(Shadowsocks2022Error::PacketTooLarge),
            ) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.recv_from(buffer).await?;
        let ip = match source.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "Shadowsocks UDP reply source is not an IP",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, source.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        loop {
            let result = match &self.client {
                ShadowsocksPacketClient::Legacy(client) => client.recv_from(buffer).await,
                ShadowsocksPacketClient::Modern(client) => client.recv_from(buffer).await,
            };
            match result {
                Ok((size, source)) => {
                    self.traffic.read(size);
                    return Ok((size, source));
                }
                // Bad datagrams consume one packet, not the routed session.
                Err(
                    ProxyError::Shadowsocks(_)
                    | ProxyError::Shadowsocks2022(_)
                    | ProxyError::InvalidMessage(_),
                ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Exposes the carrier addresses after the proxy helper takes ownership of it.
struct ProxyOutboundStream<S> {
    inner: S,
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ProxyOutboundStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProxyOutboundStream<S> {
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
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for ProxyOutboundStream<S> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }
}

pub(crate) struct VlessOutbound {
    pub(crate) server: Destination,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) client: VlessClientConfig,
    pub(crate) flow: Flow,
    pub(crate) response_start_timeout: Duration,
    pub(crate) policy: PolicyTimeouts,
    pub(crate) encryption: Option<Arc<Client>>,
    pub(crate) mux: Option<Multiplex<MuxBoxStream>>,
    pub(crate) reverse: Option<Box<ReverseWorker>>,
    pub(crate) warm: Option<WarmPool>,
    pub(crate) preconnect: Option<PreconnectPool>,
    pub(crate) via: Option<Via>,
}

impl VlessOutbound {
    fn lazy_for(&self, connector: &RoutedConnector, target: &Destination) -> bool {
        target.network == Network::Tcp
            && connector.inbound.name != "vless-reverse"
            && self.reverse.is_none()
            && self.mux.as_ref().is_none_or(|mux| mux.tcp.is_none())
    }

    async fn encrypt(
        &self,
        logger: &RuntimeLogger,
        stream: BoxStream,
    ) -> Result<(BoxStream, bool), ProxyError> {
        if let Some(encryption) = &self.encryption {
            crate::dial_debug::emit(logger, "vless", "start", "stage=encryption");
            let encrypted =
                match timeout(self.client.handshake_timeout, encryption.handshake(stream)).await {
                    Ok(Ok(encrypted)) => encrypted,
                    Ok(Err(error)) => {
                        let error: ProxyError = io::Error::from(error).into();
                        crate::dial_debug::emit(
                            logger,
                            "vless",
                            "failed",
                            &format!("stage=encryption error={error}"),
                        );
                        return Err(error);
                    }
                    Err(_) => {
                        crate::dial_debug::emit(
                            logger,
                            "vless",
                            "timeout",
                            &format!(
                                "stage=encryption timeout_ms={}",
                                self.client.handshake_timeout.as_millis()
                            ),
                        );
                        return Err(ProxyError::Timeout("VLESS encryption handshake"));
                    }
                };
            crate::dial_debug::emit(logger, "vless", "ok", "stage=encryption");
            let resumed = encrypted.is_resumed();
            Ok((Box::new(encrypted), resumed))
        } else {
            Ok((stream, false))
        }
    }

    async fn dial_transport(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        if let Some(pool) = &self.preconnect {
            return pool
                .take(
                    &connector.cancel,
                    connector.logger.clone(),
                    self.background_dial(&connector.dispatcher, &connector.logger, None),
                )
                .await;
        }
        connector
            .dial_vless_transport(&self.stream, &self.server, self.strategy)
            .await
    }

    fn background_dial(
        &self,
        dispatcher: &Arc<Dispatcher>,
        logger: &Arc<RuntimeLogger>,
        budget: Option<Duration>,
    ) -> impl Fn() -> futures_util::future::BoxFuture<'static, Result<BoxStream, ProxyError>>
    + Send
    + Sync
    + 'static
    + use<> {
        let dispatcher = Arc::downgrade(dispatcher);
        let logger = logger.clone();
        let server = self.server.clone();
        let mut stream = self.stream.clone();
        if let Some(TransportSettings::Typed(settings)) = &stream.transport_settings
            && settings.r#type == websocket::Config::full_name()
            && let Ok(mut settings) = settings.unpack::<websocket::Config>()
            && settings.ed > 0
        {
            // Preconnect the transport instead of handing out a deferred WS dial.
            settings.ed = 0;
            Arc::make_mut(&mut stream).transport_settings =
                Some(TransportSettings::Typed(TypedMessage::pack(&settings)));
        }
        let strategy = self.strategy;
        let via = self.via.clone().filter(|_| stream.dialer_proxy().is_none());
        let scope = DialScope::capture();
        move || {
            let dispatcher = dispatcher.upgrade();
            let logger = logger.clone();
            let via = via.clone();
            let mut ctx =
                DialContext::new(server.clone(), stream.clone(), CancellationToken::new());
            if logger.debug_enabled() {
                let trace = crate::dial_debug::current_or_new(&logger);
                ctx.diagnostics = Some(trace.diagnostics());
            }
            Box::pin(scope.clone().run(async move {
                let dispatcher =
                    dispatcher.ok_or_else(|| io::Error::from(io::ErrorKind::Interrupted))?;
                ctx.timeout = budget.unwrap_or(dispatcher.dial_timeout);
                if let Some(via) = via {
                    let gateway = via.gateway(&Inbound::default())?;
                    ctx.source_ip = source_ip(gateway.as_ref())?;
                }
                dispatcher
                    .resolve_transport_endpoint(&mut ctx, strategy)
                    .await?;
                let cancel = ctx.cancel.clone().drop_guard();
                let stream = dispatcher
                    .open_transport(ctx, strategy, &logger, None)
                    .await?;
                cancel.disarm();
                Ok(stream)
            }))
        }
    }

    async fn dial(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        self.dial_observed(connector, None).await
    }

    async fn dial_observed(
        &self,
        connector: &RoutedConnector,
        flow: Option<&mut FlowLog>,
    ) -> Result<BoxStream, ProxyError> {
        let stream = self.dial_transport(connector).await?;
        if let Some(flow) = flow {
            flow.observe_transport(stream.as_ref());
        }
        let stream = self.encrypt(&connector.logger, stream).await?.0;
        Ok(Box::new(PolicyTimeoutStream::new(stream, self.policy)))
    }

    async fn connect_tcp(
        &self,
        connector: &RoutedConnector,
        target: Destination,
        payload: Option<&mut TcpPayload<'_>>,
        flow: &mut FlowLog,
    ) -> Result<BoxStream, ProxyError> {
        let lazy = self.lazy_for(connector, &target);
        let mut payload = payload.filter(|_| lazy);
        if let Some(payload) = &mut payload {
            let budget = Duration::from_millis(100).saturating_sub(payload.started.elapsed());
            match payload.read_first(budget).await {
                Ok(true) => {
                    let _ = connector.logger.log(Level::Debug, "hray.lazy.hit");
                }
                Ok(false) => {}
                Err(error) => {
                    let _ = connector.logger.log(Level::Debug, "hray.lazy.skip");
                    return Err(error.into());
                }
            }
        }
        let warmed = self
            .warm
            .as_ref()
            .filter(|_| lazy)
            .and_then(|pool| pool.take(&connector.logger));
        let transport = match warmed {
            Some(stream) => stream,
            None => self.dial_transport(connector).await?,
        };
        flow.observe_transport(transport.as_ref());
        let (stream, resumed) = self.encrypt(&connector.logger, transport).await?;
        let mut stream: BoxStream = Box::new(PolicyTimeoutStream::new(stream, self.policy));
        let has_payload = match &mut payload {
            Some(payload) => payload.read_first(Duration::from_millis(500)).await?,
            None => false,
        };
        if resumed && !self.flow.is_vision() {
            // Validate the 0-RTT ticket before sending any application bytes.
            crate::dial_debug::emit(
                &connector.logger,
                "vless",
                "start",
                "stage=resume_validation",
            );
            stream = match connect_vless(stream, &self.client, target.clone()).await {
                Err(error) => {
                    crate::dial_debug::emit(
                        &connector.logger,
                        "vless",
                        "failed",
                        &format!("stage=resume_validation error={error}"),
                    );
                    let retry_plain = matches!(
                        &error,
                        ProxyError::Io(io_error)
                            if matches!(
                                io_error
                                    .get_ref()
                                    .and_then(|e| e.downcast_ref::<EncryptionError>()),
                                Some(EncryptionError::NewHandshake)
                            )
                    );
                    if retry_plain {
                        self.dial_observed(connector, Some(flow)).await?
                    } else {
                        return Err(error);
                    }
                }
                Ok(stream) => {
                    crate::dial_debug::emit(
                        &connector.logger,
                        "vless",
                        "ok",
                        "stage=resume_validation",
                    );
                    return Ok(stream);
                }
            };
        }
        let response_timeout = if self.flow.is_vision() {
            self.response_start_timeout
        } else {
            self.client.handshake_timeout
        };
        crate::dial_debug::emit(
            &connector.logger,
            "vless",
            "start",
            &format!(
                "stage=handshake vision={} response_timeout_ms={}",
                self.flow.is_vision(),
                response_timeout.as_millis()
            ),
        );
        let result =
            connect_vless_outbound(stream, &self.client, target, response_timeout, !has_payload)
                .await;
        match &result {
            Ok(_) => crate::dial_debug::emit(&connector.logger, "vless", "ok", "stage=handshake"),
            Err(error) => crate::dial_debug::emit(
                &connector.logger,
                "vless",
                "failed",
                &format!("stage=handshake error={error}"),
            ),
        }
        result
    }
}

struct TcpPayload<'a> {
    reader: &'a mut (dyn AsyncRead + Unpin + Send),
    prefix: &'a mut Vec<u8>,
    started: Instant,
}

impl TcpPayload<'_> {
    async fn read_first(&mut self, budget: Duration) -> io::Result<bool> {
        if !self.prefix.is_empty() {
            return Ok(true);
        }
        let mut buffer = [0; 8192];
        match timeout(budget, self.reader.read(&mut buffer)).await {
            Err(_) => Ok(false),
            Ok(Ok(0)) => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(Ok(size)) => {
                self.prefix.extend_from_slice(&buffer[..size]);
                Ok(true)
            }
            Ok(Err(error)) => Err(error),
        }
    }
}

pub(crate) struct Outbound {
    pub(crate) tag: String,
    pub(crate) handler: OutboundHandler,
    pub(crate) traffic: Traffic,
    pub(crate) sender: Sender,
}

impl Outbound {
    pub(crate) fn start_reverse(
        &self,
        dispatcher: &Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        cancel: &CancellationToken,
    ) {
        if let OutboundHandler::VlessReverse(vless) = &self.handler
            && let Some(worker) = &vless.reverse
        {
            worker.start(
                dispatcher.clone(),
                logger,
                vless.stream.clone(),
                vless.strategy,
                cancel.child_token(),
                vless.via.clone(),
            );
        }
    }

    pub(crate) async fn stop_reverse(&self) -> Result<(), ProxyError> {
        if let OutboundHandler::VlessReverse(vless) = &self.handler
            && let Some(worker) = &vless.reverse
        {
            worker.shutdown().await?;
        }
        Ok(())
    }

    pub(crate) fn start_warm(&self, dispatcher: &Arc<Dispatcher>, logger: Arc<RuntimeLogger>) {
        let OutboundHandler::Vless(vless) = &self.handler else {
            return;
        };
        let Some(pool) = &vless.warm else { return };
        let dial = DIALER_PROXY_CHAIN.sync_scope(vec![self.tag.clone()], || {
            vless.background_dial(dispatcher, &logger, Some(WARM_TIMEOUT))
        });
        pool.start(logger, dial);
    }

    pub(crate) fn close_preconnects(&self) {
        if let OutboundHandler::Vless(vless) = &self.handler {
            if let Some(pool) = &vless.warm {
                pool.close();
            }
            if let Some(pool) = &vless.preconnect {
                pool.close();
            }
        }
    }

    pub(crate) async fn stop_preconnects(&self) {
        if let OutboundHandler::Vless(vless) = &self.handler {
            if let Some(pool) = &vless.warm {
                pool.shutdown().await;
            }
            if let Some(pool) = &vless.preconnect {
                pool.shutdown().await;
            }
        }
    }
}

tokio::task_local! {
    // Scoped to the handler future, including the first (routed) outbound.
    // Check before entering a handler that may already hold a pool lock.
    static DIALER_PROXY_CHAIN: Vec<String>;
}

// Tokio task locals do not cross spawn boundaries. A deferred dial needs
// both guards, including when a DNS upstream itself uses a tagged transport.
#[derive(Clone)]
pub(crate) struct DialScope {
    chain: Vec<String>,
    upstream: bool,
    trace: Option<crate::dial_debug::DialTrace>,
}

impl DialScope {
    pub(crate) fn capture() -> Self {
        Self {
            chain: DIALER_PROXY_CHAIN
                .try_with(Clone::clone)
                .unwrap_or_default(),
            upstream: is_upstream_query(),
            trace: crate::dial_debug::current(),
        }
    }

    pub(crate) async fn run<F: Future>(self, future: F) -> F::Output {
        if self.upstream {
            let dial =
                crate::dns::UPSTREAM_QUERY.scope((), DIALER_PROXY_CHAIN.scope(self.chain, future));
            if let Some(trace) = self.trace {
                crate::dial_debug::scope_trace(trace, dial).await
            } else {
                dial.await
            }
        } else {
            let dial = DIALER_PROXY_CHAIN.scope(self.chain, future);
            if let Some(trace) = self.trace {
                crate::dial_debug::scope_trace(trace, dial).await
            } else {
                dial.await
            }
        }
    }
}

struct DispatcherDialerProxy {
    dispatcher: std::sync::Weak<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    inbound: Inbound,
    scope: DialScope,
}

impl DispatcherDialerProxy {
    // Each redirect enters another full transport/handler stack. Poll it
    // on a fresh task so even the maximum chain fits a Tokio worker stack.
    // Dropping the JoinSet aborts an unfinished dial on timeout/cancellation.
    async fn redirect<T: Send + 'static>(
        &self,
        dial: impl Future<Output = Result<T, ProxyError>> + Send + 'static,
    ) -> Result<T, TransportError> {
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(self.scope.clone().run(dial));
        Ok(tasks
            .join_next()
            .await
            .expect("one redirect task")?
            .map_err(io::Error::other)?)
    }

    fn handler(
        &self,
        tag: &str,
        cancel: Option<CancellationToken>,
    ) -> Result<(RoutedConnector, Arc<Outbound>), TransportError> {
        if self.scope.chain.iter().any(|active| active == tag) {
            return Err(TransportError::Io(io::Error::other(format!(
                "dialerProxy cycle detected at outbound {tag:?}"
            ))));
        }
        if self.scope.chain.len() >= 16 {
            return Err(TransportError::InvalidConfig("dialerProxy chain too deep"));
        }
        let dispatcher = self
            .dispatcher
            .upgrade()
            .ok_or_else(|| io::Error::other("there is no outbound manager for dialerProxy"))?;
        let table = dispatcher.routing.snapshot();
        let outbound = table.tagged(tag).cloned().ok_or_else(|| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("there is no outbound handler for dialerProxy {tag:?}"),
            ))
        })?;
        let cancel = cancel.unwrap_or_else(|| dispatcher.cancel.child_token());
        let connector = RoutedConnector {
            dispatcher,
            sniffing: Arc::new(Sniffing::default()),
            inbound: self.inbound.clone(),
            outbound: SessionOutbound::default(),
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: Traffic::disabled(),
            logger: self.logger.clone(),
            cancel,
        };
        Ok((connector, outbound))
    }
}

#[async_trait]
impl DialerProxy for DispatcherDialerProxy {
    async fn lookup_socket_ips(
        &self,
        target: &Destination,
        strategy: DomainStrategy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<Vec<IpAddr>> {
        let dispatcher = self
            .dispatcher
            .upgrade()
            .ok_or_else(|| io::Error::other("DNS client not initialized"))?;
        self.scope
            .clone()
            .run(dispatcher.lookup_endpoint_ips(target, strategy, source_ip))
            .await
    }

    async fn dial_proxy_h2c(
        &self,
        tag: &str,
        destination: Destination,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        let host = destination.address.clone();
        self.dial_proxy_h2c_target(tag, destination, &host, cancel)
            .await
    }

    async fn dial_proxy_h2c_target(
        &self,
        tag: &str,
        destination: Destination,
        server_name: &Address,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        let (mut connector, outbound) = self.handler(tag, Some(cancel))?;
        connector.inbound.mitm = crate::dns::h2c_mitm(server_name);
        self.redirect(async move { connector.connect_tagged(destination, &outbound).await })
            .await
    }

    async fn dial_proxy(
        &self,
        tag: &str,
        destination: Destination,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        let (connector, outbound) = self.handler(tag, Some(cancel))?;
        self.redirect(async move { connector.connect_tagged(destination, &outbound).await })
            .await
    }

    async fn dial_proxy_udp(
        &self,
        tag: &str,
        destination: Destination,
        _cancel: CancellationToken,
    ) -> Result<Box<dyn ProxyDatagram>, TransportError> {
        // The calling dial budget bounds establishment. Like Go's
        // WithoutCancel, a pooled QUIC carrier outlives its first caller.
        let (connector, outbound) = self.handler(tag, None)?;
        let stop = connector.cancel.clone();
        let session = self
            .redirect(async move {
                let session = SessionOutbound {
                    original_target: Some(destination.clone()),
                    ..SessionOutbound::default()
                };
                connector
                    .connect_udp_selected(
                        connector.inbound.clone(),
                        destination.clone(),
                        destination,
                        &outbound,
                        session,
                        UdpRoute::default(),
                    )
                    .await
            })
            .await?;
        Ok(Box::new(RedirectedUdp { session, stop }))
    }
}

struct RedirectedUdp {
    session: Option<Box<dyn UdpSession>>,
    stop: CancellationToken,
}

#[async_trait]
impl ProxyDatagram for RedirectedUdp {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if let Some(session) = &self.session {
            session.send(packet).await.map_err(io::Error::other)?;
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stop
            .run_until_cancelled(async {
                match &self.session {
                    Some(session) => session
                        .recv_from(buffer)
                        .await
                        .map(|p| p.0)
                        .map_err(io::Error::other),
                    None => std::future::pending().await, // blackhole
                }
            })
            .await
            .unwrap_or_else(|| Err(io::ErrorKind::Interrupted.into()))
    }
}

impl Outbound {
    pub(crate) async fn dispatch<F: Future>(&self, future: F) -> F::Output {
        let mut chain = DIALER_PROXY_CHAIN
            .try_with(Clone::clone)
            .unwrap_or_default();
        chain.push(self.tag.clone());
        DIALER_PROXY_CHAIN.scope(chain, future).await
    }
}

pub(crate) struct Dispatcher {
    pub(crate) routing: Arc<RoutingState>,
    pub(crate) user_stats: UserStats,
    pub(crate) dns: Arc<DnsClient>,
    pub(crate) fake_dns: Option<Arc<FakeDnsHolder>>,
    dial_timeout: Duration,
    fast_dial: bool,
    observations: Option<Arc<ObservationStore>>,
    pub(crate) transports: TransportRegistry,
    pub(crate) cancel: CancellationToken,
    pub(crate) xudp: Arc<xrustcore_mux::XudpManager>,
    pub(crate) xudp_base_key: [u8; 32],
}

impl Dispatcher {
    pub(crate) fn new(
        routing: Arc<RoutingState>,
        dns: Arc<DnsClient>,
        fake_dns: Option<Arc<FakeDnsHolder>>,
        env: &xrustcore_util::PlatformEnv,
        observations: Option<Arc<ObservationStore>>,
        user_stats: UserStats,
        xudp_base_key: [u8; 32],
    ) -> Self {
        let cancel = CancellationToken::new();
        let xudp = Arc::new(xrustcore_mux::XudpManager::from_options(
            &xrustcore_mux::MuxOptions::server_default(),
        ));
        Self {
            routing,
            user_stats,
            dns,
            fake_dns,
            dial_timeout: xrustcore_net::default_dial_timeout_with_env(env),
            fast_dial: xrustcore_net::hray_fast_dial(env),
            observations,
            transports: TransportRegistry::with_owner(cancel.clone()),
            cancel,
            xudp,
            xudp_base_key,
        }
    }

    pub(crate) async fn match_route<'a>(
        &self,
        (router, strategy): &'a (Router, RoutingStrategy),
        context: RouteContext<'_>,
    ) -> RouteResult<'a> {
        let health = || self.health();
        if is_upstream_query() {
            return router.match_route_with_health_provider(&context, health);
        }
        match (strategy, context.domain()) {
            (RoutingStrategy::IpOnDemand, Some(domain)) => {
                router
                    .match_route_on_demand_with_health(
                        context,
                        || async { self.dns.resolve_ip(domain).await.ok() },
                        health,
                    )
                    .await
            }
            (RoutingStrategy::IpIfNonMatch, Some(domain)) => {
                let first = router.match_route_with_health_provider(&context, health);
                if first.rule_index.is_some() {
                    first
                } else {
                    router
                        .match_route_on_demand_with_health(
                            context,
                            || async { self.dns.resolve_ip(domain).await.ok() },
                            health,
                        )
                        .await
                }
            }
            _ => router.match_route_with_health_provider(&context, health),
        }
    }

    pub(crate) fn health(&self) -> Option<HealthSnapshot> {
        self.observations.as_ref().map(|store| {
            store
                .snapshot(Instant::now().into_std())
                .statuses
                .into_iter()
                .map(|status| {
                    let health = OutboundHealth {
                        alive: status.alive,
                        rtt: status.delay,
                        deviation: status.burst.map(|stats| stats.deviation),
                        failures: status.burst.map_or(0, |stats| stats.fail),
                        samples: status.burst.map_or(0, |stats| stats.all),
                    };
                    (status.outbound_tag, health)
                })
                .collect()
        })
    }

    pub(crate) fn start_scripts(&self) -> Result<(), RuntimeError> {
        self.dns
            .start_script()
            .map_err(|error| RuntimeError::Config(error.to_string()))?;
        self.routing.start_script().map_err(RuntimeError::Config)?;
        Ok(())
    }

    pub(crate) fn close_scripts(&self) {
        let table = self.routing.snapshot();
        self.dns.cancel_script();
        if let Some(script) = &table.script {
            script.cancel();
            script.close();
        }
        self.dns.close_script();
    }

    async fn select(
        &self,
        mut context: RouteContext<'_>,
        user_level: u32,
        logger: &Arc<RuntimeLogger>,
    ) -> Option<Arc<Outbound>> {
        context.user_level = (user_level & 0xffff) as u16;
        let table = self.routing.snapshot();
        let outbound = if let Some(script) = table.script.as_ref() {
            // Like Go's PickRoute, a script bypasses static rules and their webhooks.
            let input = crate::routing::script_input(&context);
            let router = table.compiled.as_ref().map(|(router, _)| router);
            let health = self.health();
            match script.pick_route(input, router, health.as_ref()).await {
                Ok(Some(route)) => {
                    let _ = logger.log(
                        Level::Debug,
                        format_args!(
                            "routing script: outboundTag={:?} ruleTag={:?}",
                            route.outbound_tag, route.rule_tag
                        ),
                    );
                    table.tagged(&route.outbound_tag)
                }
                Ok(None) => table.default.as_ref(),
                Err(error) => {
                    let _ = logger.log(Level::Warning, format_args!("routing script: {error}"));
                    table.default.as_ref()
                }
            }
        } else if let Some(router) = &table.compiled {
            let route = self.match_route(router, context).await;
            if route.used_default {
                table.default.as_ref()
            } else {
                if let Some(index) = route.rule_index {
                    table.fire_webhook(index, &context, route.outbound_tag, user_level, logger);
                }
                table.tagged(route.outbound_tag)
            }
        } else {
            table.default.as_ref()
        }?;
        Some(outbound.clone())
    }

    async fn lookup_endpoint_ips(
        &self,
        target: &Destination,
        strategy: DomainStrategy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<Vec<IpAddr>> {
        if is_upstream_query() {
            // Dial the domain via the system resolver, even for ForceIP
            // strategies. Re-entering the DNS application would deadlock.
            return Ok(Vec::new());
        }
        if strategy == DomainStrategy::AsIs {
            return Ok(Vec::new());
        }
        if let Address::Domain(name) = &target.address {
            match self.lookup_for_ip(name, strategy, source_ip).await {
                Ok(ips) => return Ok(ips),
                Err(error) if force_ip(strategy) => return Err(error),
                Err(_) => {} // UseIP strategies fall back to the system dialer.
            }
        }
        Ok(Vec::new())
    }

    /// Xray LookupForIP: query the preferred family, then the fallback only
    /// without a source constraint. A bound source may use either allowed
    /// family but never asks for addresses of a different family.
    async fn lookup_for_ip(
        &self,
        name: &str,
        strategy: DomainStrategy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<Vec<IpAddr>> {
        use DomainStrategy::*;
        let (mut preferred, mut fallback) = match strategy {
            AsIs => return Err(io::Error::other("no DNS strategy")),
            UseIp | ForceIp => (Query::UseIP, None),
            UseIp4 | ForceIp4 => (Query::UseIPv4, None),
            UseIp6 | ForceIp6 => (Query::UseIPv6, None),
            UseIp46 | ForceIp46 => (Query::UseIPv4, Some(Query::UseIPv6)),
            UseIp64 | ForceIp64 => (Query::UseIPv6, Some(Query::UseIPv4)),
        };
        if let Some(ip) = source_ip {
            let family = if ip.is_ipv4() {
                Query::UseIPv4
            } else {
                Query::UseIPv6
            };
            if preferred != Query::UseIP && preferred != family && fallback != Some(family) {
                return Err(io::Error::other(
                    "DNS strategy excludes the outbound source family",
                ));
            }
            preferred = family;
            fallback = None;
        }
        let mut result = self.dns.resolve_ip_restricted(name, preferred).await;
        if !matches!(&result, Ok(ips) if !ips.is_empty())
            && let Some(fallback) = fallback
        {
            result = self.dns.resolve_ip_restricted(name, fallback).await;
        }
        match result {
            Ok(ips) if !ips.is_empty() => Ok(ips),
            Ok(_) => Err(io::Error::other("empty DNS response")),
            Err(error) => Err(io::Error::other(error)),
        }
    }

    /// Resolve every address for a Freedom firewall check. `AsIs` uses the
    /// system resolver as Go does; non-force errors are ignored because the
    /// transport dialer may still resolve the name.
    async fn resolve_ips(
        &self,
        target: &Destination,
        strategy: DomainStrategy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<Vec<IpAddr>> {
        if is_upstream_query() {
            return Ok(Vec::new());
        }
        let Address::Domain(name) = &target.address else {
            return Ok(Vec::new());
        };
        if strategy == DomainStrategy::AsIs {
            return Ok(xrustcore_net::system_lookup(name, target.port.get())
                .await
                .map(|addresses| {
                    addresses
                        .into_iter()
                        .map(|address| address.ip().to_canonical())
                        .collect()
                })
                .unwrap_or_default());
        }
        match self.lookup_for_ip(name, strategy, source_ip).await {
            Ok(ips) => Ok(ips),
            Err(error) if force_ip(strategy) => Err(error),
            Err(_) => Ok(Vec::new()),
        }
    }

    async fn resolve_transport_endpoint(
        &self,
        ctx: &mut DialContext,
        strategy: DomainStrategy,
    ) -> io::Result<()> {
        if ctx.stream_config.protocol_name == "xhttp"
            || self
                .transports
                .browser_dialer_applies(&ctx.stream_config)
                .await
        {
            return Ok(());
        }
        self.resolve_socket_endpoint(ctx, strategy).await
    }

    pub(crate) async fn resolve_socket_endpoint(
        &self,
        ctx: &mut DialContext,
        strategy: DomainStrategy,
    ) -> io::Result<()> {
        ctx.prepare_socket_endpoint()
            .await
            .map_err(io::Error::other)?;
        let source = ctx
            .source_ip
            .filter(|_| ctx.stream_config.dialer_proxy().is_none());
        let ips = self
            .lookup_endpoint_ips(ctx.socket_endpoint(), strategy, source)
            .await?;
        ctx.set_socket_ips(ips);
        Ok(())
    }

    fn attach_proxy(
        self: &Arc<Self>,
        ctx: &mut DialContext,
        logger: &Arc<RuntimeLogger>,
        inbound: Option<&Inbound>,
    ) {
        // Downloads, deferred dials and reconnects may have their own
        // sockopt and may execute in another task. Capture the ancestry,
        // but do not keep the dispatcher alive through a cached transport.
        ctx.proxy_dialer = Some(Arc::new(DispatcherDialerProxy {
            dispatcher: Arc::downgrade(self),
            logger: logger.clone(),
            // The redirected outbound has a fresh gateway, but may derive
            // its own gateway from the original inbound endpoints.
            inbound: Inbound {
                name: "dialerProxy".into(),
                source: inbound.and_then(|inbound| inbound.source.clone()),
                local: inbound.and_then(|inbound| inbound.local.clone()),
                mitm: inbound.map(|i| i.mitm.clone()).unwrap_or_default(),
                ..Inbound::default()
            },
            scope: DialScope::capture(),
        }));
    }

    async fn open_transport(
        self: &Arc<Self>,
        mut ctx: DialContext,
        strategy: DomainStrategy,
        logger: &Arc<RuntimeLogger>,
        inbound: Option<&Inbound>,
    ) -> io::Result<BoxStream> {
        self.attach_proxy(&mut ctx, logger, inbound);
        let detail = ctx.diagnostics.is_some().then(|| {
            let protocol =
                xrustcore_transport::unified_protocol_name(&ctx.stream_config.protocol_name);
            let security = ctx.stream_config.security_type;
            format!("protocol={protocol} security={security}")
        });
        if let Some(detail) = &detail {
            ctx.emit_diagnostic("transport", "start", detail);
        }
        let diagnostics = ctx.diagnostics.clone();
        let result = if ctx.stream_config.protocol_name == "xhttp" {
            let dispatcher = self.clone();
            self.transports
                .dial_with_xhttp_endpoint_resolver(
                    ctx,
                    Some(strategy),
                    move |dest, strategy, source_ip| {
                        let dispatcher = dispatcher.clone();
                        async move {
                            dispatcher
                                .lookup_endpoint_ips(&dest, strategy, source_ip)
                                .await
                        }
                    },
                )
                .await
        } else {
            self.transports.dial(ctx).await
        };
        match result {
            Ok(stream) => {
                if let (Some(diagnostics), Some(detail)) = (&diagnostics, detail) {
                    diagnostics.emit("transport", "ok", &detail);
                }
                Ok(stream)
            }
            Err(error) => {
                if let Some(diagnostics) = &diagnostics {
                    diagnostics.emit("transport", "failed", &format!("error={error}"));
                }
                Err(io::Error::other(error))
            }
        }
    }

    /// Select the named outbound directly for libXray forced-outbound probes.
    pub(crate) async fn connect_tagged_by_name(
        self: &Arc<Self>,
        tag: &str,
        target: Destination,
        logger: Arc<RuntimeLogger>,
        cancel: CancellationToken,
    ) -> Result<BoxStream, ProxyError> {
        let table = self.routing.snapshot();
        let outbound = table.tagged(tag).cloned().ok_or_else(|| {
            ProxyError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown outbound tag {tag:?}"),
            ))
        })?;
        let connector = RoutedConnector {
            outbound: Default::default(),
            dispatcher: self.clone(),
            sniffing: Arc::new(Sniffing::default()),
            inbound: Inbound {
                name: "libxray".into(),
                ..Inbound::default()
            },
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: Traffic::disabled(),
            logger,
            cancel,
        };
        // Keep the full loopback/transport future out of the public
        // dial_tcp_outbound future's layout in downstream crates.
        let dial: futures_util::future::BoxFuture<'_, _> =
            Box::pin(connector.connect_tagged(target, &outbound));
        dial.await
    }

    pub(crate) fn close_reverse_portals(&self) {
        for outbound in &self.routing.snapshot().outbounds {
            if let OutboundHandler::ReversePortal(portal) = &outbound.handler {
                portal.close();
            }
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.cancel.cancel();
        self.close_scripts();
        self.routing.close().await;
        self.xudp.close();
        for outbound in &self.routing.snapshot().outbounds {
            match &outbound.handler {
                OutboundHandler::Vless(vless) | OutboundHandler::VlessReverse(vless) => {
                    let _ = outbound.stop_reverse().await;
                    outbound.stop_preconnects().await;
                    if let Some(mux) = &vless.mux {
                        mux.shutdown().await;
                    }
                }
                OutboundHandler::Vmess(vmess) => {
                    if let Some(mux) = &vmess.mux {
                        mux.shutdown().await;
                    }
                }
                OutboundHandler::WireGuard(client) => client.shutdown().await,
                OutboundHandler::Masque(masque) => masque.shutdown().await,
                OutboundHandler::Proxy(proxy) => proxy.close(),
                _ => {}
            }
        }
        self.dns.close_connections().await;
        if let Some(holder) = &self.fake_dns {
            for pool in holder.pools() {
                pool.clear();
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct RoutedConnector {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) sniffing: Arc<Sniffing>,
    pub(crate) inbound: Inbound,
    /// Active outbound hop, retained across loopback redispatch.
    pub(crate) outbound: SessionOutbound,
    /// Original destination captured by a TPROXY/REDIRECT listener.
    pub(crate) original_destination: Option<Destination>,
    pub(crate) user: Arc<OnceLock<UserSession>>,
    pub(crate) inbound_traffic: Traffic,
    pub(crate) logger: Arc<RuntimeLogger>,
    pub(crate) cancel: CancellationToken,
}

impl RoutedConnector {
    pub(crate) fn attach_proxy(&self, ctx: &mut DialContext) {
        self.dispatcher
            .attach_proxy(ctx, &self.logger, Some(&self.inbound));
    }

    pub(crate) fn source_ip(&self, stream: &MemoryStreamConfig) -> io::Result<Option<IpAddr>> {
        if stream.dialer_proxy().is_some() {
            return Ok(None);
        }
        source_ip(self.outbound.gateway.as_ref())
    }

    fn dial_context(
        &self,
        destination: Destination,
        stream: Arc<MemoryStreamConfig>,
    ) -> io::Result<DialContext> {
        let source_ip = self.source_ip(&stream)?;
        let mut ctx = DialContext::new(destination, stream, self.cancel.clone());
        ctx.source_ip = source_ip;
        ctx.mitm = self.inbound.mitm.clone();
        ctx.diagnostics = self
            .logger
            .debug_enabled()
            .then(|| crate::dial_debug::current_or_new(&self.logger).diagnostics());
        Ok(ctx)
    }

    pub(crate) async fn dial_vless_transport(
        &self,
        stream: &Arc<MemoryStreamConfig>,
        server: &Destination,
        strategy: DomainStrategy,
    ) -> Result<BoxStream, ProxyError> {
        retry_transport(
            self.dispatcher.fast_dial,
            &self.logger,
            &self.cancel,
            || async {
                self.connect_stream(stream.clone(), server.clone(), strategy)
                    .await
            },
        )
        .await
    }

    /// Keep the logical destination for SNI/Host and the original source for PROXY.
    pub(crate) async fn connect_stream(
        &self,
        stream: Arc<MemoryStreamConfig>,
        destination: Destination,
        strategy: DomainStrategy,
    ) -> Result<BoxStream, ProxyError> {
        let mut ctx = self.dial_context(destination, stream)?;
        // XHTTP's independent download can use the inherited gateway even
        // when the upload has its own proxy tag.
        if ctx.stream_config.protocol_name == "xhttp" && ctx.stream_config.dialer_proxy().is_some()
        {
            ctx.source_ip = source_ip(self.outbound.gateway.as_ref())?;
        }
        ctx.emit_diagnostic("resolve", "start", "kind=transport_endpoint");
        if let Err(error) = self
            .dispatcher
            .resolve_transport_endpoint(&mut ctx, strategy)
            .await
        {
            ctx.emit_diagnostic("resolve", "failed", &format!("error={error}"));
            return Err(error.into());
        }
        ctx.emit_diagnostic("resolve", "ok", "kind=transport_endpoint");
        // XHTTP can have a PROXY mask only on its nested download endpoint.
        // The transport removes the source from unmasked pool keys.
        if ctx.stream_config.protocol_name == "xhttp"
            || ctx
                .stream_config
                .finalmask
                .tcp
                .iter()
                .any(|mask| mask.r#type == proxyprotocol::Config::full_name())
        {
            ctx.proxy_source = self.inbound.source.as_ref().and_then(|source| {
                let ip = match source.address {
                    Address::Ipv4(ip) => ip.into(),
                    Address::Ipv6(ip) => ip.into(),
                    _ => return None,
                };
                Some(SocketAddr::new(ip, source.port.get()))
            });
        }
        self.dial_transport(ctx, strategy).await
    }

    async fn dial_transport(
        &self,
        mut ctx: DialContext,
        strategy: DomainStrategy,
    ) -> Result<BoxStream, ProxyError> {
        ctx.timeout = self.dispatcher.dial_timeout;
        Ok(self
            .dispatcher
            .open_transport(ctx, strategy, &self.logger, Some(&self.inbound))
            .await?)
    }

    // UDP uses the packet dialer under FinalMask, independently of
    // the stream carrier configured for TCP.
    pub(crate) async fn connect_packet(
        &self,
        stream: Arc<MemoryStreamConfig>,
        target: Destination,
        strategy: DomainStrategy,
    ) -> Result<PacketIo, ProxyError> {
        let mut ctx = self.dial_context(target, stream.clone())?;
        ctx.timeout = self.dispatcher.dial_timeout;
        ctx.emit_diagnostic("resolve", "start", "kind=udp_endpoint");
        if let Err(error) = self
            .dispatcher
            .resolve_socket_endpoint(&mut ctx, strategy)
            .await
        {
            ctx.emit_diagnostic("resolve", "failed", &format!("error={error}"));
            return Err(error.into());
        }
        ctx.emit_diagnostic("resolve", "ok", "kind=udp_endpoint");
        self.attach_proxy(&mut ctx);
        let chain = match stream.finalmask.udp_chain() {
            Ok(chain) => chain,
            Err(error) => {
                ctx.emit_diagnostic("finalmask", "failed", &format!("error={error}"));
                return Err(io::Error::other(error).into());
            }
        };
        ctx.emit_diagnostic("finalmask", "start", "kind=udp");
        match chain.dial(&ctx, ctx.destination.clone()).await {
            Ok(packet) => {
                ctx.emit_diagnostic("finalmask", "ok", "kind=udp");
                Ok(packet)
            }
            Err(error) => {
                ctx.emit_diagnostic("finalmask", "failed", &format!("error={error}"));
                Err(io::Error::other(error).into())
            }
        }
    }
}

#[async_trait]
impl Connector for RoutedConnector {
    fn relay_policy(&self, level: u32) -> Option<PolicyTimeouts> {
        Some(crate::config::policy_timeouts(
            self.dispatcher.user_stats.policy.as_ref(),
            level,
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn vision_splice_started(&self) {
        let _ = self.logger.log(Level::Debug, "CopyRawConn splice");
    }

    fn authenticated(&self, email: Option<&str>, level: u32, route: Option<u16>) {
        self.user.get_or_init(|| {
            self.dispatcher
                .user_stats
                .session(email, level, route, self.inbound.source.as_ref())
        });
    }

    fn authenticated_request(&self, email: Option<&str>, level: u32) -> Option<Box<dyn Connector>> {
        let mut connector = self.clone();
        connector.user = Arc::default();
        connector.authenticated(email, level, None);
        Some(Box::new(connector))
    }

    async fn connect(&self, target: Destination) -> Result<BoxStream, ProxyError> {
        let sniffed = self.sniff_fake_dns(&target);
        self.connect_routed(target, sniffed, "").await
    }

    fn inspects_payload(&self) -> bool {
        self.sniffing.inspects_payload()
    }

    async fn connect_with_payload(
        &self,
        target: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.connect_payload(target, uplink, prefix, None).await
    }

    async fn connect_tunnel(
        &self,
        target: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
        reply: TunnelReply<'_>,
    ) -> Result<BoxStream, ProxyError> {
        self.connect_payload(target, uplink, prefix, Some(reply))
            .await
    }

    async fn connect_http_request(
        &self,
        target: Destination,
        attributes: HashMap<String, String>,
    ) -> Result<BoxStream, ProxyError> {
        let mut content = Content {
            protocol: "http/1.1".into(),
            ..Content::default()
        };
        for (key, value) in attributes {
            content.attributes.insert(key, value);
        }
        self.connect_routed_with_payload(target, None, content, None, None, 0)
            .await
    }
}

impl RoutedConnector {
    async fn connect_payload(
        &self,
        target: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
        mut reply: Option<TunnelReply<'_>>,
    ) -> Result<BoxStream, ProxyError> {
        let mut sniffed = self.sniff_fake_dns(&target);
        let started = Instant::now();
        if self.inspects_payload() {
            if let Some(reply) = reply.take() {
                reply.await?;
            }
            if sniffed.is_none() {
                sniffed = inspect_tcp(uplink, prefix).await;
            }
        }
        self.connect_routed_with_payload(
            target,
            sniffed,
            Content::default(),
            Some(TcpPayload {
                reader: uplink,
                prefix,
                started,
            }),
            reply,
            0,
        )
        .await
    }

    fn sniff_fake_dns(&self, target: &Destination) -> Option<Sniffed> {
        if !self.sniffing.request.enabled {
            return None;
        }
        let (holder, ip) = self.fake_dns_target(target)?;
        Some(Sniffed {
            protocol: "fakedns",
            domain: Some(holder.lookup_domain(ip)?),
        })
    }

    fn fake_dns_target(&self, target: &Destination) -> Option<(&FakeDnsHolder, IpAddr)> {
        let holder = self.dispatcher.fake_dns.as_deref()?;
        let ip = match target.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => return None,
        };
        Some((holder, ip))
    }

    fn route_targets(
        &self,
        original: &Destination,
        sniffed: Option<Sniffed>,
        protocol: &str,
    ) -> (Destination, SessionOutbound, Content) {
        let mut session = SessionOutbound {
            original_target: Some(original.clone()),
            gateway: self.outbound.gateway.clone(),
            route_target: self.outbound.route_target.clone(),
            ..SessionOutbound::default()
        };
        let mut target = original.clone();
        let fake_target = sniffed.is_some()
            && self
                .fake_dns_target(original)
                .is_some_and(|(holder, ip)| holder.is_fake_ip(ip));
        if let Some(address) = sniffed.as_ref().and_then(|result| {
            self.sniffing
                .override_address(result, original, fake_target)
        }) {
            let detected = Destination {
                address,
                ..original.clone()
            };
            if fake_target {
                let _ = self.logger.log(
                    Level::Info,
                    format_args!("FakeDNS restored {original} to {detected}"),
                );
            }
            // A synthetic IP cannot be dialed after the name has been restored.
            if self.sniffing.request.route_only && !fake_target {
                session.route_target = Some(detected);
            } else {
                target = detected;
            }
        }
        let content = Content {
            protocol: protocol.to_owned(),
            sniffed_protocol: sniffed.map(|result| {
                if fake_target && result.protocol != "fakedns" {
                    "fakedns+others".to_owned()
                } else {
                    result.protocol.to_owned()
                }
            }),
            sniffing_request: self.sniffing.request.clone(),
            skip_dns_resolve: is_upstream_query(),
            ..Content::default()
        };
        (target, session, content)
    }

    async fn prepare_outbound(
        &mut self,
        outbound: &Outbound,
        mut session: SessionOutbound,
        mut target: Destination,
        skip_dns_resolve: bool,
    ) -> Result<Destination, ProxyError> {
        let strategy = outbound.sender.target_strategy;
        if strategy != DomainStrategy::AsIs
            && let Address::Domain(name) = &target.address
        {
            if skip_dns_resolve {
                let _ = self.logger.log(Level::Info, format_args!(
                    "bypassing targetStrategy {strategy:?} for {target}; preserving target domain"
                ));
            } else {
                let effective = match &session.original_target {
                    Some(original) if target.network == Network::Udp => {
                        dynamic_strategy(strategy, &original.address)
                    }
                    _ => strategy,
                };
                let lookup = self.dispatcher.lookup_for_ip(name, effective, None);
                let result = tokio::select! {
                    biased;
                    () = self.cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    result = lookup => result,
                };
                match result {
                    Ok(ips) => {
                        let address = Address::from(pick_ip(&ips)?);
                        let _ = self.logger.log(
                            Level::Info,
                            format_args!("target: {name} resolved to: {address}"),
                        );
                        target.address = address;
                    }
                    Err(error) => {
                        let reason = format!("failed to resolve ip for target {name}: {error}");
                        let _ = self.logger.log(Level::Info, &reason);
                        if force_ip(strategy) {
                            return Err(io::Error::other(reason).into());
                        }
                    }
                }
            }
        }
        if session.gateway.is_none()
            && !outbound.sender.dialer_proxy
            && let Some(via) = &outbound.sender.via
        {
            session.gateway = via.gateway(&self.inbound)?;
        }
        session.tag.clone_from(&outbound.tag);
        session.target = Some(target.clone());
        self.outbound = session;
        Ok(target)
    }

    pub(crate) async fn connect_routed(
        &self,
        original: Destination,
        sniffed: Option<Sniffed>,
        protocol: &str,
    ) -> Result<BoxStream, ProxyError> {
        let content = Content {
            protocol: protocol.to_owned(),
            ..Content::default()
        };
        self.connect_routed_with_payload(original, sniffed, content, None, None, 0)
            .await
    }

    async fn select_outbound(
        &self,
        context: RouteContext<'_>,
    ) -> Result<Arc<Outbound>, ProxyError> {
        let outbound = self
            .dispatcher
            .select(context, self.level(), &self.logger)
            .await
            .ok_or_else(|| io::Error::other("no outbound selected"))?;
        // A tagged loopback re-enters routing rather than handler(). Check
        // before waiting on a pool lock held by the original carrier dial.
        if self.inbound.name == "dialerProxy"
            && DIALER_PROXY_CHAIN
                .try_with(|chain| chain.contains(&outbound.tag))
                .unwrap_or(false)
        {
            return Err(io::Error::other(format!(
                "dialerProxy cycle detected at outbound {:?}",
                outbound.tag
            ))
            .into());
        }
        Ok(outbound)
    }

    async fn connect_routed_with_payload(
        &self,
        mut original: Destination,
        mut sniffed: Option<Sniffed>,
        mut request_content: Content,
        mut payload: Option<TcpPayload<'_>>,
        mut reply: Option<TunnelReply<'_>>,
        initial_hop: usize,
    ) -> Result<BoxStream, ProxyError> {
        let mut connector = self.clone();
        for hop in initial_hop..=MAX_LOOPBACK_HOPS {
            let (target, mut session, mut content) =
                connector.route_targets(&original, sniffed.take(), &request_content.protocol);
            content.attributes = std::mem::take(&mut request_content.attributes);
            if hop > 0 {
                session.name = "loopback".to_owned();
            }
            let inbound = connector.routed_inbound();
            let context = RouteContext {
                inbound: Some(&inbound),
                user: connector.email(),
                outbound: Some(&session),
                content: Some(&content),
                authenticated: connector.user.get().is_some(),
                ..RouteContext::default()
            }
            .with_target(&target);
            let outbound = connector.select_outbound(context).await?;
            let target = connector
                .prepare_outbound(&outbound, session, target, content.skip_dns_resolve)
                .await?;
            if let OutboundHandler::Loopback {
                inbound_tag,
                sniffing,
            } = &outbound.handler
            {
                connector.log(&original, &outbound, AccessStatus::Accepted, None);
                if hop == MAX_LOOPBACK_HOPS {
                    return Err(io::Error::other("loopback routing loop detected").into());
                }
                let inbound_tag = inbound_tag.clone();
                let sniffing = sniffing.clone();
                original = target;
                connector.inbound.tag = inbound_tag;
                connector.sniffing = sniffing.clone();
                request_content.protocol.clear();
                sniffed = None;
                if sniffing.request.enabled {
                    sniffed = connector.sniff_fake_dns(&original);
                    if sniffed.is_none() && sniffing.inspects_payload() {
                        if let Some(reply) = reply.take() {
                            reply.await?;
                        }
                        if let Some(payload) = payload.as_mut() {
                            let reader = &mut *payload.reader;
                            let prefix = &mut *payload.prefix;
                            sniffed = inspect_tcp(reader, prefix).await;
                        }
                    }
                }
                continue;
            }
            let early = matches!(&outbound.handler, OutboundHandler::Vless(vless)
                if vless.lazy_for(&connector, &target));
            if early && let Some(reply) = reply.take() {
                reply.await?;
            }
            let stream = outbound
                .dispatch(connector.connect_outbound(
                    &original,
                    target,
                    &outbound,
                    payload.as_mut(),
                ))
                .await?;
            let mut stream = match connector.user.get() {
                Some(user) => user.traffic.wrap(stream),
                None => stream,
            };
            if early && let Some(payload) = payload.filter(|p| !p.prefix.is_empty()) {
                stream.write_all(payload.prefix).await?;
                stream.flush().await?;
                payload.prefix.clear();
            }
            return Ok(stream);
        }
        Err(io::Error::other("loopback routing loop detected").into())
    }

    /// Select the tagged handler directly. Loopback can then re-dispatch.
    pub(crate) async fn connect_tagged(
        &self,
        target: Destination,
        outbound: &Outbound,
    ) -> Result<BoxStream, ProxyError> {
        let mut connector = self.clone();
        let session = SessionOutbound {
            original_target: Some(target.clone()),
            ..SessionOutbound::default()
        };
        let original = target.clone();
        let target = connector
            .prepare_outbound(outbound, session, target, is_upstream_query())
            .await?;
        if let OutboundHandler::Loopback {
            inbound_tag,
            sniffing,
        } = &outbound.handler
        {
            connector.inbound.tag = inbound_tag.clone();
            connector.sniffing = sniffing.clone();
            let sniffed = if sniffing.request.enabled {
                connector.sniff_fake_dns(&target)
            } else {
                None
            };
            return outbound
                .dispatch(connector.connect_routed_with_payload(
                    target,
                    sniffed,
                    Content::default(),
                    None,
                    None,
                    1,
                ))
                .await;
        }
        outbound
            .dispatch(connector.connect_outbound(&original, target, outbound, None))
            .await
    }

    async fn connect_outbound(
        &self,
        original: &Destination,
        mut target: Destination,
        outbound: &Outbound,
        payload: Option<&mut TcpPayload<'_>>,
    ) -> Result<BoxStream, ProxyError> {
        let result = match &outbound.handler {
            OutboundHandler::Management(send) | OutboundHandler::Metrics(send) => {
                let stream = TaggedIo::connect(send, &outbound.tag)?;
                self.log(original, outbound, AccessStatus::Accepted, None);
                Box::new(stream)
            }
            OutboundHandler::Blackhole => {
                self.log(
                    original,
                    outbound,
                    AccessStatus::Rejected,
                    Some("blackhole"),
                );
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by blackhole outbound",
                )
                .into());
            }
            OutboundHandler::Loopback { .. } => {
                return Err(ProxyError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "loopback outbound cannot be dialed directly",
                )));
            }
            OutboundHandler::Freedom {
                address,
                port,
                strategy,
                stream,
                firewall,
                fragment,
                noises: _,
                policy,
            } => {
                if self.inbound.name == "vless-reverse" && firewall.is_unconfigured() {
                    let reason = "Freedom requires an explicit firewall allow for VLESS reverse";
                    self.log(original, outbound, AccessStatus::Rejected, Some(reason));
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason).into());
                }
                // Go Freedom TCP uses the configured transport to dial the target itself.
                self.log(original, outbound, AccessStatus::Accepted, None);
                if let Some(rule) = firewall.unconditional_block() {
                    return Ok(outbound
                        .traffic
                        .wrap(rule.blocked_stream(&self.logger, &target)));
                }
                if let Some(address) = address {
                    target.address = address.clone();
                }
                if port.get() != 0 {
                    target.port = *port;
                }
                let default_rule = firewall.default_rule(&self.inbound.name);
                let firewall_active = firewall.active(default_rule);
                let domain_target = matches!(target.address, Address::Domain(_));
                if firewall_active {
                    match &target.address {
                        Address::Domain(_) => {
                            for ip in self
                                .dispatcher
                                .resolve_ips(&target, *strategy, self.source_ip(stream)?)
                                .await?
                            {
                                let address = Address::from(ip);
                                if let Some(rule) = firewall.match_rule(
                                    target.network,
                                    &address,
                                    target.port,
                                    default_rule,
                                ) && rule.is_block()
                                {
                                    let blocked = Destination {
                                        network: target.network,
                                        address,
                                        port: target.port,
                                    };
                                    return Ok(outbound
                                        .traffic
                                        .wrap(rule.blocked_stream(&self.logger, &blocked)));
                                }
                            }
                        }
                        Address::Ipv4(_) | Address::Ipv6(_) | Address::Unix(_) => {
                            if let Some(rule) = firewall.match_rule(
                                target.network,
                                &target.address,
                                target.port,
                                default_rule,
                            ) && rule.is_block()
                            {
                                return Ok(outbound
                                    .traffic
                                    .wrap(rule.blocked_stream(&self.logger, &target)));
                            }
                        }
                    }
                }
                let stream = self
                    .connect_stream(stream.clone(), target.clone(), *strategy)
                    .await?;
                if firewall_active
                    && domain_target
                    && let Ok(Some(StreamAddr::Ip(remote))) = stream.peer_addr()
                {
                    let address = Address::from(remote.ip().to_canonical());
                    let port = Port::new(remote.port());
                    if let Some(rule) =
                        firewall.match_rule(target.network, &address, port, default_rule)
                        && rule.is_block()
                    {
                        drop(stream);
                        let blocked = Destination {
                            network: target.network,
                            address,
                            port,
                        };
                        return Ok(outbound
                            .traffic
                            .wrap(rule.blocked_stream(&self.logger, &blocked)));
                    }
                }
                let stream = match fragment {
                    Some(fragment) => wrap_fragment(stream, fragment.clone())?,
                    None => stream,
                };
                Box::new(PolicyTimeoutStream::new(stream, *policy)) as BoxStream
            }
            OutboundHandler::ReversePortal(portal) => {
                if matches!(&target.address, Address::Domain(domain) if domain == INTERNAL_DOMAIN) {
                    return Err(ProxyError::Unsupported("VLESS reverse control destination"));
                }
                let endpoints = self.inbound.source.as_ref().map(|source| FrameEndpoints {
                    source: Some(source.clone()),
                    local: self.inbound.local.clone(),
                });
                match portal.open_stream(&outbound.tag, target, endpoints).await {
                    Ok(inner) => {
                        self.log(original, outbound, AccessStatus::Accepted, None);
                        Box::new(ProxyOutboundStream {
                            inner,
                            peer: None,
                            local: None,
                        })
                    }
                    Err(error) => {
                        self.log(
                            original,
                            outbound,
                            AccessStatus::Rejected,
                            Some(&error.to_string()),
                        );
                        return Err(error);
                    }
                }
            }
            OutboundHandler::Dns(dns) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                dns.tcp(self.clone(), target)
            }
            OutboundHandler::Vless(vless) | OutboundHandler::VlessReverse(vless) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                let mut flow =
                    FlowLog::new(self.logger.clone(), target.clone(), vless.server.clone());
                let stream = if let Some(pool) = vless.mux.as_ref().and_then(|mux| mux.tcp.as_ref())
                {
                    pool.open_tcp(target, &self.cancel, |options| async {
                        connect_vless_mux_optimistic(
                            vless.dial(self).await?,
                            &vless.client,
                            options,
                        )
                        .await
                    })
                    .await?
                } else {
                    vless.connect_tcp(self, target, payload, &mut flow).await?
                };
                return Ok(outbound.traffic.wrap_flow(stream, Some(flow)));
            }
            OutboundHandler::Trojan(trojan) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                let stream = self
                    .connect_stream(
                        trojan.stream.clone(),
                        trojan.server.clone(),
                        trojan.strategy,
                    )
                    .await?;
                let stream: BoxStream = Box::new(PolicyTimeoutStream::new(stream, trojan.policy));
                connect_trojan(stream, &trojan.client, target).await?
            }
            OutboundHandler::Hysteria(hysteria) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                connect_hysteria(hysteria.dial(self, false).await?, &hysteria.client, target)
                    .await?
            }
            OutboundHandler::WireGuard(client) => {
                let stream = client.tcp(self, target, &outbound.traffic).await?;
                self.log(original, outbound, AccessStatus::Accepted, None);
                return Ok(Box::new(ProxyOutboundStream {
                    peer: Some(StreamAddr::Ip(stream.remote_addr())),
                    local: Some(StreamAddr::Ip(stream.local_addr())),
                    inner: xrustcore_buf::IdleTimeout::new(stream, client.idle()),
                }));
            }
            OutboundHandler::Masque(masque) => match masque.connect_tcp(self, target).await {
                Ok(stream) => {
                    self.log(original, outbound, AccessStatus::Accepted, None);
                    stream
                }
                Err(error) => {
                    self.log(
                        original,
                        outbound,
                        AccessStatus::Rejected,
                        Some(&error.to_string()),
                    );
                    return Err(error);
                }
            },
            OutboundHandler::Vmess(vmess) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                if let Some(pool) = vmess.mux.as_ref().and_then(|mux| mux.tcp.as_ref()) {
                    let stream = pool
                        .open_tcp(target, &self.cancel, |options| {
                            vmess.dial_mux(self, options)
                        })
                        .await?;
                    return Ok(outbound.traffic.wrap(stream));
                }
                let stream = vmess.dial(self).await?;
                let peer = stream.peer_addr().ok().flatten();
                let local = stream.local_addr().ok().flatten();
                Box::new(ProxyOutboundStream {
                    inner: connect_vmess_optimistic(
                        stream,
                        &vmess.client,
                        target,
                        vmess.response_start_timeout,
                    )
                    .await?,
                    peer,
                    local,
                })
            }
            OutboundHandler::Shadowsocks(shadowsocks) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                shadowsocks.connect(self, target).await?
            }
            OutboundHandler::Proxy(proxy) => {
                // Forward data already read by sniffing or the inbound head
                // parser. Waiting for new data here could delay server-first
                // protocols and SOCKS clients still awaiting their reply.
                let first_payload = payload.as_ref().map_or(&[][..], |p| p.prefix.as_slice());
                match proxy.connect(self, target, first_payload).await {
                    Ok((stream, sent)) => {
                        if let Some(payload) = payload.filter(|_| sent != 0) {
                            outbound.traffic.written(sent);
                            if let Some(user) = self.user.get() {
                                user.traffic.written(sent);
                            }
                            payload.prefix.clear();
                        }
                        self.log(original, outbound, AccessStatus::Accepted, None);
                        stream
                    }
                    Err(error) => {
                        self.log(
                            original,
                            outbound,
                            AccessStatus::Rejected,
                            Some(&error.to_string()),
                        );
                        return Err(error);
                    }
                }
            }
        };
        Ok(outbound.traffic.wrap(result))
    }
}

impl RoutedConnector {
    fn email(&self) -> Option<&str> {
        self.user.get().and_then(|user| user.email.as_deref())
    }

    fn level(&self) -> u32 {
        self.user.get().map_or(0, |user| user.level)
    }

    fn routed_inbound(&self) -> Inbound {
        let mut inbound = self.inbound.clone();
        if let Some(route) = self.user.get().and_then(|user| user.route) {
            inbound.vless_route = Some(Port::new(route));
        }
        inbound
    }

    fn log(
        &self,
        target: &Destination,
        outbound: &Outbound,
        status: AccessStatus,
        reason: Option<&str>,
    ) {
        self.log_from(&self.inbound, target, outbound, status, reason);
    }

    fn log_from(
        &self,
        inbound: &Inbound,
        target: &Destination,
        outbound: &Outbound,
        status: AccessStatus,
        reason: Option<&str>,
    ) {
        if !self.logger.access_enabled() {
            return;
        }
        let from = inbound
            .source
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let _ = self.logger.access(&AccessRecord {
            from: &from,
            to: &target.to_string(),
            status,
            reason,
            detour: Some(&format!("{} -> {}", inbound.tag, outbound.tag)),
            email: self.email(),
        });
    }
}

#[async_trait]
impl UdpConnector for RoutedConnector {
    fn inbound_datagram(&self, received: bool, size: usize) {
        if received {
            self.inbound_traffic.read(size);
        } else {
            self.inbound_traffic.written(size);
        }
    }

    fn user_connection_idle(&self, level: u32) -> Option<Duration> {
        Some(crate::config::connection_idle(
            self.dispatcher.user_stats.policy.as_ref(),
            level,
        ))
    }

    async fn connect_udp_as_user(
        &self,
        source: SocketAddr,
        target: Destination,
        payload: &[u8],
        email: Option<&str>,
        level: u32,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let mut connector = self.clone();
        connector.inbound.source = Some(crate::inbound::endpoint(Network::Udp, source));
        connector.user = Arc::default();
        connector.authenticated(email, level, None);
        connector
            .connect_udp_with_payload(source, target, payload)
            .await
    }

    async fn connect_udp(
        &self,
        source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let sniffed = self.sniff_fake_dns(&target);
        if sniffed.is_none()
            && self.sniffing.inspects_payload()
            && self
                .fake_dns_target(&target)
                .is_some_and(|(holder, ip)| holder.is_fake_ip(ip))
        {
            return Ok(Some(Box::new(UnmappedFakeUdp::new(
                self.clone(),
                source,
                target,
            ))));
        }
        self.connect_udp_routed(source, target, sniffed).await
    }

    async fn connect_udp_with_payload(
        &self,
        source: SocketAddr,
        target: Destination,
        payload: &[u8],
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        self.connect_udp_with_payload_at(Some(source), target, payload, 0)
            .await
    }
}

impl RoutedConnector {
    async fn connect_udp_with_payload_at(
        &self,
        source: Option<SocketAddr>,
        target: Destination,
        payload: &[u8],
        hop: usize,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let sniffed = self.sniff_fake_dns(&target).or_else(|| {
            self.sniffing
                .inspects_payload()
                .then(|| sniff_udp(payload))
                .flatten()
        });
        self.connect_udp_routed_inner(source, target, sniffed, Some(payload), hop)
            .await
    }

    fn connect_udp_with_payload_boxed<'a>(
        &'a self,
        source: Option<SocketAddr>,
        target: Destination,
        payload: &'a [u8],
        hop: usize,
    ) -> UdpConnectFuture<'a> {
        Box::pin(self.connect_udp_with_payload_at(source, target, payload, hop))
    }

    pub(crate) async fn connect_udp_routed(
        &self,
        source: SocketAddr,
        original: Destination,
        sniffed: Option<Sniffed>,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        self.connect_udp_routed_inner(Some(source), original, sniffed, None, 0)
            .await
    }

    fn connect_udp_routed_boxed<'a>(
        &'a self,
        source: Option<SocketAddr>,
        original: Destination,
        sniffed: Option<Sniffed>,
        payload: Option<&'a [u8]>,
        hop: usize,
    ) -> UdpConnectFuture<'a> {
        Box::pin(self.connect_udp_routed_inner(source, original, sniffed, payload, hop))
    }

    async fn connect_udp_routed_inner(
        &self,
        source: Option<SocketAddr>,
        original: Destination,
        sniffed: Option<Sniffed>,
        payload: Option<&[u8]>,
        hop: usize,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        if original.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "UDP connector requires a UDP destination",
            ));
        }
        let mut inbound = self.routed_inbound();
        if !is_upstream_query()
            && let Some(source) = source
        {
            inbound.source = Some(crate::inbound::endpoint(Network::Udp, source));
        }
        let operation = async {
            let (target, session, content) = self.route_targets(&original, sniffed, "");
            let context = RouteContext {
                inbound: Some(&inbound),
                user: self.email(),
                outbound: Some(&session),
                content: Some(&content),
                authenticated: self.user.get().is_some(),
                ..RouteContext::default()
            }
            .with_target(&target);
            let outbound = self.select_outbound(context).await?;
            self.connect_udp_selected(
                inbound,
                original,
                target,
                &outbound,
                session,
                UdpRoute {
                    source,
                    payload,
                    hop,
                },
            )
            .await
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "UDP dial cancelled").into()),
            result = timeout(DialOptions::default().connect_timeout, operation) =>
                result.map_err(|_| ProxyError::Timeout("UDP dial"))?,
        }
    }

    async fn connect_udp_selected(
        &self,
        inbound: Inbound,
        original: Destination,
        target: Destination,
        outbound: &Outbound,
        session: SessionOutbound,
        route: UdpRoute<'_>,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let UdpRoute {
            source,
            payload,
            hop,
        } = route;
        let global_id = source.map_or([0; 8], |source| {
            crate::vless_udp::xudp_global_id(&inbound.name, source, &self.dispatcher.xudp_base_key)
        });
        outbound.dispatch(async {
            let mut connector = Self {
                inbound: inbound.clone(),
                ..self.clone()
            };
            let mut target = connector
                .prepare_outbound(outbound, session, target, is_upstream_query())
                .await?;
            let dispatched_address = target.address.clone();
            let mut udp_policy = match &outbound.handler {
                OutboundHandler::Freedom { policy, .. } => Some(*policy),
                OutboundHandler::Vless(vless) => Some(vless.policy),
                OutboundHandler::Vmess(vmess) => Some(vmess.policy),
                OutboundHandler::Trojan(trojan) => Some(trojan.policy),
                OutboundHandler::Shadowsocks(shadowsocks) => Some(shadowsocks.policy),
                OutboundHandler::Proxy(proxy) => Some(proxy.policy),
                _ => None,
            };
            let mut session = match &outbound.handler {
                OutboundHandler::Loopback {
                    inbound_tag,
                    sniffing,
                } => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    if hop >= MAX_LOOPBACK_HOPS {
                        return Err(io::Error::other("loopback routing loop detected").into());
                    }
                    connector.inbound.tag.clone_from(inbound_tag);
                    connector.sniffing.clone_from(sniffing);
                    if sniffing.request.enabled && sniffing.inspects_payload() && payload.is_none()
                    {
                        let pending = Box::new(PendingLoopbackUdp::new(
                            connector,
                            source,
                            target,
                            hop + 1,
                            DialScope::capture(),
                        ));
                        return Ok(Some(override_udp_endpoint(
                            pending,
                            &original.address,
                            dispatched_address,
                        )));
                    }
                    let sniffed = connector.sniff_fake_dns(&target).or_else(|| {
                        connector
                            .sniffing
                            .inspects_payload()
                            .then(|| payload.and_then(sniff_udp))
                            .flatten()
                    });
                    return connector
                        .connect_udp_routed_boxed(source, target, sniffed, payload, hop + 1)
                        .await
                        .map(|session| {
                            session.map(|inner| {
                                override_udp_endpoint(inner, &original.address, dispatched_address)
                            })
                        });
                }
                OutboundHandler::Management(_) => {
                    Err(ProxyError::Unsupported("management API UDP"))
                }
                OutboundHandler::Metrics(_) => Err(ProxyError::Unsupported("metrics UDP")),
                OutboundHandler::ReversePortal(portal) => {
                    if matches!(&target.address, Address::Domain(domain) if domain == INTERNAL_DOMAIN)
                    {
                        return Err(ProxyError::Unsupported("VLESS reverse control destination"));
                    }
                    let endpoints = inbound.source.as_ref().map(|source| FrameEndpoints {
                        source: Some(source.clone()),
                        local: inbound.local.clone(),
                    });
                    match portal
                        .open_udp_session(&outbound.tag, target.clone(), Some(global_id), endpoints)
                        .await
                    {
                        Ok(socket) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Accepted,
                                None,
                            );
                            Ok(Some(Box::new(ReversePortalUdp {
                                socket,
                                target: target.clone(),
                                traffic: outbound.traffic.clone(),
                            }) as Box<dyn UdpSession>))
                        }
                        Err(error) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Rejected,
                                Some(&error.to_string()),
                            );
                            Err(error)
                        }
                    }
                }
                OutboundHandler::Blackhole => {
                    self.log_from(
                        &inbound,
                        &original,
                        outbound,
                        AccessStatus::Rejected,
                        Some("blackhole"),
                    );
                    Ok(None)
                }
                OutboundHandler::Freedom {
                    address,
                    port,
                    strategy,
                    stream,
                    firewall,
                    noises,
                    ..
                } => {
                    let result: Result<Option<Box<dyn UdpSession>>, ProxyError> = async {
                        self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                        let mut block = |rule: &FirewallRule, blocked: &Destination| {
                            // Freedom only starts its connection-idle policy
                            // after dialing; firewall blackholes time themselves.
                            udp_policy = None;
                            Ok(Some(rule.blocked_udp(&self.logger, blocked, &original)))
                        };
                        if let Some(rule) = firewall.unconditional_block() {
                            return block(rule, &target);
                        }
                        // Replies from the resolved socket belong to the requested
                        // synthetic endpoint (e.g. in a SOCKS UDP response header).
                        let reply_source = self
                            .fake_dns_target(&original)
                            .filter(|(holder, ip)| {
                                target.address != original.address && holder.is_fake_ip(*ip)
                            })
                            .map(|(_, ip)| SocketAddr::new(ip, original.port.get()));
                        let override_port = port.get();
                        if let Some(address) = address {
                            target.address = address.clone();
                        }
                        if override_port != 0 {
                            target.port = *port;
                        }
                        let default_rule = firewall.default_rule(&inbound.name);
                        let firewall_active = firewall.active(default_rule);
                        let domain_target = matches!(target.address, Address::Domain(_));
                        if firewall_active {
                            match &target.address {
                                Address::Domain(_) => {
                                    for ip in self
                                        .dispatcher
                                        .resolve_ips(
                                            &target,
                                            *strategy,
                                            connector.source_ip(stream)?,
                                        )
                                        .await?
                                    {
                                        let address = Address::from(ip);
                                        if let Some(rule) = firewall.match_rule(
                                            target.network,
                                            &address,
                                            target.port,
                                            default_rule,
                                        ) && rule.is_block()
                                        {
                                            let blocked = Destination {
                                                network: target.network,
                                                address,
                                                port: target.port,
                                            };
                                            return block(rule, &blocked);
                                        }
                                    }
                                }
                                Address::Ipv4(_) | Address::Ipv6(_) | Address::Unix(_) => {
                                    if let Some(rule) = firewall.match_rule(
                                        target.network,
                                        &target.address,
                                        target.port,
                                        default_rule,
                                    ) && rule.is_block()
                                    {
                                        return block(rule, &target);
                                    }
                                }
                            }
                        }
                        let strategy = if connector.outbound.gateway.is_none()
                            || stream.dialer_proxy().is_some()
                        {
                            dynamic_strategy(*strategy, &original.address)
                        } else {
                            *strategy
                        };
                        let socket = connector
                            .connect_packet(stream.clone(), target.clone(), strategy)
                            .await?;
                        if firewall_active
                            && domain_target
                            && let Ok(remote) = socket.peer_addr()
                        {
                            let address = Address::from(remote.ip().to_canonical());
                            let port = Port::new(remote.port());
                            if let Some(rule) =
                                firewall.match_rule(Network::Udp, &address, port, default_rule)
                                && rule.is_block()
                            {
                                drop(socket);
                                let blocked = Destination {
                                    network: Network::Udp,
                                    address,
                                    port,
                                };
                                return block(rule, &blocked);
                            }
                        }
                        let remote_is_v6 = socket
                            .peer_addr()
                            .ok()
                            .map(|remote| remote.ip().to_canonical().is_ipv6())
                            .or(match &target.address {
                                Address::Ipv4(_) => Some(false),
                                Address::Ipv6(_) => Some(true),
                                Address::Domain(_) | Address::Unix(_) => None,
                            });
                        let noise = (!noises.is_empty() && override_port != 53)
                            .then(|| NoiseState::new(noises.clone(), remote_is_v6));
                        let logical_source = if address.is_some() || override_port != 0 {
                            Some(original.clone())
                        } else if domain_target && reply_source.is_none() {
                            Some(target)
                        } else {
                            None
                        };
                        let session: Box<dyn UdpSession> = Box::new(FreedomUdp {
                            socket,
                            traffic: outbound.traffic.clone(),
                            reply_source,
                            logical_source,
                            firewall: firewall.clone(),
                            default_rule,
                            noise,
                        });
                        Ok(Some(session))
                    }
                    .await;
                    result
                }
                OutboundHandler::Dns(dns) => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    Ok(Some(dns.udp(
                        connector,
                        target,
                        original.clone(),
                        outbound.traffic.clone(),
                    )))
                }
                OutboundHandler::WireGuard(client) => {
                    let session = client.udp(&connector, target, &outbound.traffic).await?;
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    Ok(Some(session))
                }
                OutboundHandler::Vless(vless) | OutboundHandler::VlessReverse(vless) => {
                    let mut flow =
                        FlowLog::new(self.logger.clone(), target.clone(), vless.server.clone());
                    let pool = match &vless.mux {
                        Some(mux) => mux.udp_pool(&target),
                        None => Ok(None),
                    };
                    let pool = pool.inspect_err(|error| {
                        self.log_from(
                            &inbound,
                            &original,
                            outbound,
                            AccessStatus::Rejected,
                            Some(&error.to_string()),
                        );
                    })?;
                    // Like Go, multiplex dispatch precedes standalone VLESS
                    // processing. Its UDP/443 policy governs pooled sessions.
                    if pool.is_none() && target.port.get() == 443 && vless.flow.drops_udp443() {
                        let _ = self.logger.log(Level::Debug, "hray.udp443.predial");
                        self.log_from(
                            &inbound,
                            &original,
                            outbound,
                            AccessStatus::Rejected,
                            Some(XTLS_UDP443_REJECTED),
                        );
                        return Ok(Some(
                            Box::new(DroppedUdp443::new(flow)) as Box<dyn UdpSession>
                        ));
                    }
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    let traffic = outbound.traffic.clone();
                    let session = if let Some(pool) = pool {
                        let socket = pool
                            .open_udp(target.clone(), global_id, &self.cancel, |options| async {
                                connect_vless_mux_optimistic(
                                    vless.dial(&connector).await?,
                                    &vless.client,
                                    options,
                                )
                                .await
                            })
                            .await?;
                        TunnelUdp::mux(socket, target, traffic)
                    } else if vless.flow.is_vision() || !matches!(target.port.get(), 53 | 443) {
                        let stream = connect_vless_xudp(
                            vless.dial_observed(&connector, Some(&mut flow)).await?,
                            &vless.client,
                            target.clone(),
                            global_id,
                        )?;
                        TunnelUdp::vless_xudp(stream, target, traffic)
                    } else {
                        let stream = connect_vless_udp_optimistic(
                            vless.dial_observed(&connector, Some(&mut flow)).await?,
                            &vless.client,
                            target.clone(),
                        )
                        .await?;
                        TunnelUdp::vless(stream, target, traffic)
                    };
                    Ok(Some(
                        Box::new(session.with_flow(flow)) as Box<dyn UdpSession>
                    ))
                }
                OutboundHandler::Hysteria(hysteria) => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    let stream = hysteria.dial(&connector, true).await?;
                    let session = connect_hysteria_udp(outbound.traffic.wrap(stream), target)?;
                    Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                }
                OutboundHandler::Masque(masque) => {
                    let result = masque.connect_udp(&connector, target).await;
                    match result {
                        Ok(session) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Accepted,
                                None,
                            );
                            Ok(Some(Box::new(MasqueTrafficUdp {
                                inner: session,
                                traffic: outbound.traffic.clone(),
                            }) as Box<dyn UdpSession>))
                        }
                        Err(error) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Rejected,
                                Some(&error.to_string()),
                            );
                            Err(error)
                        }
                    }
                }
                OutboundHandler::Trojan(trojan) => {
                    let result = async {
                        let stream = connector
                            .connect_stream(
                                trojan.stream.clone(),
                                trojan.server.clone(),
                                trojan.strategy,
                            )
                            .await?;
                        connect_trojan_udp(
                            outbound.traffic.wrap(stream),
                            &trojan.client,
                            target.clone(),
                        )
                        .await
                    }
                    .await;
                    match result {
                        Ok(session) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Accepted,
                                None,
                            );
                            Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                        }
                        Err(error) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Rejected,
                                Some(&error.to_string()),
                            );
                            Err(error)
                        }
                    }
                }
                OutboundHandler::Proxy(proxy) => match &proxy.client {
                    ProxyClient::Socks(client) => {
                        let result = async {
                            let stream = connector
                                .connect_stream(
                                    proxy.stream.clone(),
                                    proxy.server.clone(),
                                    proxy.strategy,
                                )
                                .await?;
                            if proxy.stream.dialer_proxy().is_some() || !proxy.stream.finalmask.udp.is_empty() {
                                return connect_socks5_udp_with_dialer(stream, client, &proxy.server, |relay| {
                                    connector.connect_packet(proxy.stream.clone(), relay, proxy.strategy)
                                }).await;
                            }
                            let proxy_addr = match stream.peer_addr() {
                                Ok(Some(StreamAddr::Ip(addr))) => addr,
                                _ => proxy_server_socket_addr(&proxy.server).await?,
                            };
                            connect_socks5_udp_with_packet(stream, client, proxy_addr, |relay| {
                                connector.connect_packet(
                                    proxy.stream.clone(),
                                    crate::inbound::endpoint(Network::Udp, relay),
                                    DomainStrategy::AsIs,
                                )
                            })
                            .await
                        }
                        .await;
                        match result {
                            Ok(client) => {
                                self.log_from(
                                    &inbound,
                                    &original,
                                    outbound,
                                    AccessStatus::Accepted,
                                    None,
                                );
                                Ok(Some(Box::new(SocksUdpSession {
                                    client,
                                    target,
                                    traffic: outbound.traffic.clone(),
                                })
                                    as Box<dyn UdpSession>))
                            }
                            Err(error) => {
                                self.log_from(
                                    &inbound,
                                    &original,
                                    outbound,
                                    AccessStatus::Rejected,
                                    Some(&error.to_string()),
                                );
                                Err(error)
                            }
                        }
                    }
                    ProxyClient::Http(_) => Err(ProxyError::Unsupported("HTTP outbound UDP")),
                },
                OutboundHandler::Vmess(vmess) => {
                    let session = vmess
                        .connect_udp(&connector, target, global_id, outbound.traffic.clone())
                        .await;
                    match session {
                        Ok(session) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Accepted,
                                None,
                            );
                            Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                        }
                        Err(error) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Rejected,
                                Some(&error.to_string()),
                            );
                            Err(error)
                        }
                    }
                }
                OutboundHandler::Shadowsocks(shadowsocks) => {
                    let result = shadowsocks
                        .connect_udp(&connector, target, outbound.traffic.clone())
                        .await;
                    match result {
                        Ok(session) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Accepted,
                                None,
                            );
                            Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                        }
                        Err(error) => {
                            self.log_from(
                                &inbound,
                                &original,
                                outbound,
                                AccessStatus::Rejected,
                                Some(&error.to_string()),
                            );
                            Err(error)
                        }
                    }
                }
            }?;
            if let Some(user) = self.user.get() {
                session = session.map(|session| user.traffic.wrap_udp(session, self.user.clone()));
            }
            if let Some(policy) = udp_policy {
                session = session.map(|inner| {
                    Box::new(PolicyTimeoutUdp::new(inner, policy.connection_idle))
                        as Box<dyn UdpSession>
                });
            }
            Ok(session
                .map(|inner| override_udp_endpoint(inner, &original.address, dispatched_address)))
        }).await
    }
}

fn override_udp_endpoint(
    inner: Box<dyn UdpSession>,
    original: &Address,
    dispatched: Address,
) -> Box<dyn UdpSession> {
    if *original == dispatched {
        return inner;
    }
    Box::new(EndpointOverrideUdp {
        inner,
        original: original.clone(),
        dispatched,
    })
}

struct EndpointOverrideUdp {
    inner: Box<dyn UdpSession>,
    original: Address,
    dispatched: Address,
}

#[async_trait]
impl UdpSession for EndpointOverrideUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.inner.rejection()
    }

    fn supports_target_change(&self) -> bool {
        self.inner.supports_target_change()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.inner.send(payload).await
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        if target.address == self.original {
            let target = Destination {
                address: self.dispatched.clone(),
                ..target.clone()
            };
            return self.inner.send_to(&target, payload).await;
        }
        self.inner.send_to(target, payload).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, mut source) = self.inner.recv(buffer).await?;
        if address_ip(&self.dispatched) == Some(source.ip().to_canonical())
            && let Some(ip) = address_ip(&self.original)
        {
            source.set_ip(ip);
        }
        Ok((size, source))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (size, mut source) = self.inner.recv_from(buffer).await?;
        if source.address == self.dispatched {
            source.address.clone_from(&self.original);
        }
        Ok((size, source))
    }
}

/// A loopback hop whose sniffing needs the first UDP datagram. The actual
/// outbound is selected lazily on the first send.
struct PendingLoopbackUdp {
    connector: RoutedConnector,
    source: Option<SocketAddr>,
    target: Destination,
    hop: usize,
    scope: DialScope,
    session: OnceCell<Result<Box<dyn UdpSession>, Arc<ProxyError>>>,
    ready: Notify,
}

impl PendingLoopbackUdp {
    fn new(
        connector: RoutedConnector,
        source: Option<SocketAddr>,
        target: Destination,
        hop: usize,
        scope: DialScope,
    ) -> Self {
        Self {
            connector,
            source,
            target,
            hop,
            scope,
            session: OnceCell::new(),
            ready: Notify::new(),
        }
    }

    fn connected(
        result: &Result<Box<dyn UdpSession>, Arc<ProxyError>>,
    ) -> Result<&dyn UdpSession, ProxyError> {
        result
            .as_deref()
            .map_err(|error| io::Error::other(error.clone()).into())
    }

    async fn wait(&self) -> Result<&dyn UdpSession, ProxyError> {
        loop {
            let ready = self.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(result) = self.session.get() {
                return Self::connected(result);
            }
            tokio::select! {
                () = &mut ready => {}
                () = self.connector.cancel.cancelled() => {
                    return Err(ProxyError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "loopback UDP cancelled",
                    )));
                }
            }
        }
    }

    async fn establish(&self, payload: &[u8]) -> Result<&dyn UdpSession, ProxyError> {
        let result = self
            .session
            .get_or_init(|| async {
                let connect = self.connector.connect_udp_with_payload_boxed(
                    self.source,
                    self.target.clone(),
                    payload,
                    self.hop,
                );
                let session = self.scope.clone().run(connect).await;
                session
                    .and_then(|session| {
                        session.ok_or_else(|| {
                            ProxyError::Io(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "loopback UDP session dropped",
                            ))
                        })
                    })
                    .map_err(Arc::new)
            })
            .await;
        self.ready.notify_waiters();
        Self::connected(result)
    }
}

#[async_trait]
impl UdpSession for PendingLoopbackUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.session.get()?.as_ref().ok()?.rejection()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.establish(payload).await?.send(payload).await
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.establish(payload)
            .await?
            .send_to(target, payload)
            .await
    }

    fn supports_target_change(&self) -> bool {
        self.session
            .get()
            .and_then(|result| result.as_ref().ok())
            .is_some_and(|session| session.supports_target_change())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        self.wait().await?.recv(buffer).await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.wait().await?.recv_from(buffer).await
    }
}

struct ReversePortalUdp {
    socket: ReverseUdpSocket,
    target: Destination,
    traffic: Traffic,
}

#[async_trait]
impl UdpSession for ReversePortalUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket
            .send_to(&self.target, payload)
            .await
            .map_err(ProxyError::from)?;
        self.traffic.written(payload.len());
        Ok(())
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket
            .send_to(target, payload)
            .await
            .map_err(ProxyError::from)?;
        self.traffic.written(payload.len());
        Ok(())
    }

    fn supports_target_change(&self) -> bool {
        true
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.recv_from(buffer).await?;
        let ip = match source.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "reverse UDP reply source is not an IP",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, source.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (source, payload) = self
            .socket
            .recv_packet()
            .await
            .map_err(ProxyError::from)?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "reverse UDP session closed")
            })?;
        let count = payload.len().min(buffer.len());
        buffer[..count].copy_from_slice(&payload[..count]);
        self.traffic.read(count);
        Ok((count, source))
    }
}

async fn proxy_server_socket_addr(server: &Destination) -> Result<SocketAddr, ProxyError> {
    let port = server.port.get();
    match &server.address {
        Address::Ipv4(ip) => Ok(SocketAddr::new((*ip).into(), port)),
        Address::Ipv6(ip) => Ok(SocketAddr::new((*ip).into(), port)),
        Address::Domain(host) => {
            let addresses = xrustcore_net::system_lookup(host, port).await?;
            addresses.into_iter().next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "SOCKS5 proxy server did not resolve",
                )
                .into()
            })
        }
        Address::Unix(_) => Err(ProxyError::Unsupported("SOCKS5 UDP over Unix proxy")),
    }
}

struct SocksUdpSession {
    client: xrustcore_proxy::socks::Socks5UdpClient<BoxStream>,
    target: Destination,
    traffic: Traffic,
}

#[async_trait]
impl UdpSession for SocksUdpSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.client.send_to(&self.target, payload).await?;
        self.traffic.written(payload.len());
        Ok(())
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.client.send_to(target, payload).await?;
        self.traffic.written(payload.len());
        Ok(())
    }

    fn supports_target_change(&self) -> bool {
        true
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.recv_from(buffer).await?;
        let ip = match source.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "SOCKS5 UDP source is not an IP address",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, source.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (size, source) = self.client.recv_from_buf(buffer).await?;
        self.traffic.read(size);
        Ok((size, source))
    }
}

struct PolicyTimeoutUdp {
    inner: Box<dyn UdpSession>,
    timeout: Duration,
    deadline: watch::Sender<Instant>,
}

async fn wait_udp_deadline(mut rx: watch::Receiver<Instant>) {
    loop {
        let deadline = *rx.borrow_and_update();
        if Instant::now() >= deadline {
            return;
        }
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                let current = *rx.borrow();
                if Instant::now() >= current {
                    return;
                }
            }
            result = rx.changed() => {
                if result.is_err() {
                    return;
                }
            }
        }
    }
}

impl PolicyTimeoutUdp {
    fn new(inner: Box<dyn UdpSession>, timeout: Duration) -> Self {
        let deadline = Instant::now() + timeout;
        let (deadline, _) = watch::channel(deadline);
        Self {
            inner,
            timeout,
            deadline,
        }
    }

    fn touch(&self) {
        let _ = self.deadline.send_replace(Instant::now() + self.timeout);
    }

    async fn limited<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, ProxyError>>,
    ) -> Result<T, ProxyError> {
        let rx = self.deadline.subscribe();
        tokio::pin!(operation);
        tokio::select! {
            biased;
            result = &mut operation => {
                if result.is_ok() {
                    self.touch();
                }
                result
            }
            () = wait_udp_deadline(rx) => Err(ProxyError::Timeout("UDP idle")),
        }
    }
}

#[async_trait]
impl UdpSession for PolicyTimeoutUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.inner.rejection()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.limited(self.inner.send(payload)).await
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.limited(self.inner.send_to(target, payload)).await
    }

    fn supports_target_change(&self) -> bool {
        self.inner.supports_target_change()
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        self.limited(self.inner.recv(buffer)).await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.limited(self.inner.recv_from(buffer)).await
    }
}

struct MasqueTrafficUdp {
    inner: Box<dyn UdpSession>,
    traffic: Traffic,
}

#[async_trait]
impl UdpSession for MasqueTrafficUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.inner.send(payload).await?;
        self.traffic.written(payload.len());
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let result = self.inner.recv(buffer).await?;
        self.traffic.read(result.0);
        Ok(result)
    }
}

struct FreedomUdp {
    socket: PacketIo,
    traffic: Traffic,
    reply_source: Option<SocketAddr>,
    logical_source: Option<Destination>,
    firewall: Arc<Firewall>,
    default_rule: Option<&'static FirewallRule>,
    noise: Option<NoiseState>,
}

#[async_trait]
impl UdpSession for FreedomUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        if let Some(noise) = &self.noise {
            noise.send(&self.socket, &self.traffic, payload).await
        } else {
            self.traffic.written(self.socket.send(payload).await?);
            Ok(())
        }
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        loop {
            let (size, source) = self.socket.recv_from(buffer).await?;
            if self.firewall.active(self.default_rule) {
                let address = Address::from(source.ip().to_canonical());
                let port = Port::new(source.port());
                if let Some(rule) =
                    self.firewall
                        .match_rule(Network::Udp, &address, port, self.default_rule)
                    && rule.is_block()
                {
                    continue;
                }
            }
            self.traffic.read(size);
            return Ok((size, self.reply_source.unwrap_or(source)));
        }
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (size, source) = self.recv(buffer).await?;
        // Go restores the dialed domain and omits the upstream source on a
        // redirect. A connected packet adapter may also report a virtual peer.
        let source = self
            .logical_source
            .clone()
            .unwrap_or_else(|| crate::inbound::endpoint(Network::Udp, source));
        Ok((size, source))
    }
}
