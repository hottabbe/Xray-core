use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::broadcast,
    time::{Instant, timeout},
};
use xrustcore_api::routing::RoutingContext;
use xrustcore_apps::{
    log::{AccessRecord, AccessStatus},
    observatory::ObservationStore,
};
use xrustcore_core::{CancellationToken, async_trait};
use xrustcore_dns::{DnsClient, DomainStrategy as Query, FakeDnsHolder};
use xrustcore_mux::{BoxStream as MuxBoxStream, FrameEndpoints, MuxOptions};
use xrustcore_net::{Address, Destination, DialOptions, Network, Port};
use xrustcore_proto::{
    Name,
    xray::{
        app::router::config::DomainStrategy as RoutingStrategy,
        transport::internet::{DomainStrategy, finalmask::proxyprotocol},
    },
};
use xrustcore_proxy::{
    AsyncStream, BoxStream, Connector, ProxyError,
    http::{HttpProxyClientConfig, connect_http_proxy},
    hysteria::{HysteriaClientConfig, connect_hysteria, connect_hysteria_udp},
    shadowsocks::{
        ShadowsocksClientConfig, ShadowsocksError, ShadowsocksUdpClient,
        connect_shadowsocks_with_config,
    },
    shadowsocks_2022::{
        Shadowsocks2022ClientConfig, Shadowsocks2022Error, Shadowsocks2022UdpClient,
        connect_shadowsocks_2022_with_config,
    },
    socks::{Socks5ClientConfig, connect_socks5},
    trojan::{TrojanClientConfig, connect_trojan},
    udp::{UdpConnector, UdpSession},
    vless::{
        VlessClientConfig,
        client::{connect_vless_udp_optimistic, connect_vless_with_flow_optimistic},
        connect_vless,
        encryption::{Client, EncryptionError},
        mux::connect_vless_mux_optimistic,
        reverse::{INTERNAL_DOMAIN, PublicPortal},
        vision::Flow,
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
    DialContext, MemoryStreamConfig, StreamAddr, TransportRegistry, finalmask::PacketIo,
};

use crate::{
    dns_outbound::DnsOutbound,
    log::RuntimeLogger,
    mux_pool::Multiplex,
    reverse::ReverseWorker,
    routing::RoutingState,
    sniff::{Sniffed, Sniffing, inspect_tcp, sniff_udp},
    stats::{Traffic, UserSession, UserStats},
    tagged::TaggedIo,
    vless_udp::TunnelUdp,
};

pub(crate) enum OutboundHandler {
    Freedom {
        address: Option<Address>,
        port: Port,
        strategy: DomainStrategy,
        stream: Arc<MemoryStreamConfig>,
        allow_reverse: bool,
    },
    ReversePortal(Arc<PublicPortal>),
    Vless(Box<VlessOutbound>),
    Vmess(Box<VmessOutbound>),
    Trojan(Box<TrojanOutbound>),
    Hysteria(Box<HysteriaOutbound>),
    Shadowsocks(Box<ShadowsocksOutbound>),
    Proxy(Box<ProxyOutbound>),
    Dns(Arc<DnsOutbound>),
    Blackhole,
    Management(tokio::sync::mpsc::Sender<TaggedIo>),
    Metrics(tokio::sync::mpsc::Sender<TaggedIo>),
}

pub(crate) enum ProxyClient {
    Socks(Socks5ClientConfig),
    Http(HttpProxyClientConfig),
}

pub(crate) struct ProxyOutbound {
    pub(crate) client: ProxyClient,
    pub(crate) server: Destination,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
}

impl ProxyOutbound {
    async fn connect(
        &self,
        connector: &RoutedConnector,
        target: Destination,
    ) -> Result<BoxStream, ProxyError> {
        let stream = connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await?;
        match &self.client {
            ProxyClient::Socks(client) => connect_socks5(stream, client, target).await,
            ProxyClient::Http(client) => {
                if self.stream.protocol_name == "raw"
                    && stream.tls_info().is_some_and(|tls| tls.alpn == Some(b"h2"))
                {
                    return Err(ProxyError::Unsupported("HTTP/2 CONNECT outbound"));
                }
                let peer = stream.peer_addr().ok().flatten();
                let local = stream.local_addr().ok().flatten();
                Ok(Box::new(ProxyOutboundStream {
                    inner: connect_http_proxy(stream, client, target).await?,
                    peer,
                    local,
                }))
            }
        }
    }
}

pub(crate) struct TrojanOutbound {
    pub(crate) server: Destination,
    pub(crate) client: TrojanClientConfig,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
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
        let mut ctx = DialContext::new(
            self.server.clone(),
            self.stream.clone(),
            connector.cancel.clone(),
        );
        ctx.resolved_addr = dispatcher
            .resolve_endpoint(&self.server, self.strategy)
            .await?;
        ctx.hysteria_datagram = datagram;
        dispatcher.dial_transport(ctx).await
    }
}

pub(crate) struct VmessOutbound {
    pub(crate) server: Destination,
    pub(crate) client: VmessClientConfig,
    pub(crate) strategy: DomainStrategy,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) response_start_timeout: Duration,
    pub(crate) mux: Option<Multiplex<VmessStream<MuxBoxStream>>>,
}

impl VmessOutbound {
    async fn dial(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await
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
                .open_udp(target.clone(), &connector.cancel, |options| {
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
        let socket = carrier.open_udp_session(target.clone()).await?;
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
        let mut ctx = DialContext::new(server, self.stream.clone(), connector.cancel.clone());
        ctx.resolved_addr = connector
            .dispatcher
            .resolve_endpoint(&ctx.destination, self.strategy)
            .await?;
        let socket = self
            .stream
            .finalmask
            .udp_chain()
            .map_err(io::Error::other)?
            .dial(&ctx, ctx.destination.clone())
            .await
            .map_err(io::Error::other)?;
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
    pub(crate) encryption: Option<Client>,
    pub(crate) mux: Option<Multiplex<MuxBoxStream>>,
    pub(crate) reverse: Option<Box<ReverseWorker>>,
}

impl VlessOutbound {
    async fn dial(&self, connector: &RoutedConnector) -> Result<BoxStream, ProxyError> {
        let stream = connector
            .connect_stream(self.stream.clone(), self.server.clone(), self.strategy)
            .await?;
        if let Some(encryption) = &self.encryption {
            let encrypted = timeout(self.client.handshake_timeout, encryption.handshake(stream))
                .await
                .map_err(|_| ProxyError::Timeout("VLESS encryption handshake"))?
                .map_err(io::Error::from)?;
            Ok(Box::new(encrypted))
        } else {
            Ok(stream)
        }
    }

    async fn connect_vision(
        &self,
        connector: &RoutedConnector,
        target: Destination,
    ) -> Result<BoxStream, ProxyError> {
        let stream = self.dial(connector).await?;
        let peer = stream.peer_addr().ok().flatten();
        let local = stream.local_addr().ok().flatten();
        Ok(Box::new(ProxyOutboundStream {
            inner: connect_vless_with_flow_optimistic(
                stream,
                &self.client,
                target,
                self.response_start_timeout,
            )
            .await?,
            peer,
            local,
        }))
    }
}

pub(crate) struct Outbound {
    pub(crate) tag: String,
    pub(crate) handler: OutboundHandler,
    pub(crate) traffic: Traffic,
}

pub(crate) struct Dispatcher {
    pub(crate) routing: Arc<RoutingState>,
    pub(crate) events: broadcast::Sender<RoutingContext>,
    pub(crate) user_stats: UserStats,
    pub(crate) dns: DnsClient,
    pub(crate) fake_dns: Option<Arc<FakeDnsHolder>>,
    dial_timeout: Duration,
    observations: Option<Arc<ObservationStore>>,
    pub(crate) transports: TransportRegistry,
}

impl Dispatcher {
    pub(crate) fn new(
        routing: Arc<RoutingState>,
        dns: DnsClient,
        fake_dns: Option<Arc<FakeDnsHolder>>,
        dial_timeout: Duration,
        observations: Option<Arc<ObservationStore>>,
        user_stats: UserStats,
    ) -> Self {
        Self {
            routing,
            events: broadcast::channel(128).0,
            user_stats,
            dns,
            fake_dns,
            dial_timeout,
            observations,
            transports: TransportRegistry::new(),
        }
    }

    pub(crate) async fn match_route<'a>(
        &self,
        (router, strategy): &'a (Router, RoutingStrategy),
        context: RouteContext<'_>,
    ) -> RouteResult<'a> {
        let health = || self.health();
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

    async fn select(&self, context: RouteContext<'_>, user_level: u32) -> Option<Arc<Outbound>> {
        let table = self.routing.snapshot();
        let mut group = None;
        let outbound = if let Some(router) = &table.compiled {
            let route = self.match_route(router, context).await;
            group = route.balancer_tag;
            if route.used_default {
                table.default.as_ref()
            } else {
                table.tagged(route.outbound_tag)
            }
        } else {
            table.default.as_ref()
        }?;
        if self.events.receiver_count() > 0 {
            let _ = self
                .events
                .send(routing_event(context, &outbound.tag, group, user_level));
        }
        Some(outbound.clone())
    }

    async fn resolve_endpoint(
        &self,
        target: &Destination,
        strategy: DomainStrategy,
    ) -> io::Result<Option<IpAddr>> {
        use DomainStrategy::*;
        let Address::Domain(name) = &target.address else {
            return Ok(None);
        };
        let (preferred, fallback) = match strategy {
            AsIs => return Ok(None),
            UseIp | ForceIp => (Query::UseIP, None),
            UseIp4 | ForceIp4 => (Query::UseIPv4, None),
            UseIp6 | ForceIp6 => (Query::UseIPv6, None),
            UseIp46 | ForceIp46 => (Query::UseIPv4, Some(Query::UseIPv6)),
            UseIp64 | ForceIp64 => (Query::UseIPv6, Some(Query::UseIPv4)),
        };
        let mut result = self.dns.resolve_ip_restricted(name, preferred).await;
        if result.is_err()
            && let Some(fallback) = fallback
        {
            result = self.dns.resolve_ip_restricted(name, fallback).await;
        }
        match result {
            Ok(ips) => Ok(ips.first().copied()),
            Err(error)
                if matches!(
                    strategy,
                    ForceIp | ForceIp4 | ForceIp6 | ForceIp46 | ForceIp64
                ) =>
            {
                Err(io::Error::other(error))
            }
            Err(_) => Ok(None), // UseIP strategies fall back to the system dialer.
        }
    }

    async fn dial_transport(&self, mut ctx: DialContext) -> Result<BoxStream, ProxyError> {
        ctx.timeout = self.dial_timeout;
        Ok(self.transports.dial(ctx).await.map_err(io::Error::other)?)
    }

    pub(crate) fn close_reverse_portals(&self) {
        for outbound in &self.routing.snapshot().outbounds {
            if let OutboundHandler::ReversePortal(portal) = &outbound.handler {
                portal.close();
            }
        }
    }

    pub(crate) async fn shutdown(&self) {
        for outbound in &self.routing.snapshot().outbounds {
            match &outbound.handler {
                OutboundHandler::Vless(vless) => {
                    if let Some(mux) = &vless.mux {
                        mux.shutdown().await;
                    }
                }
                OutboundHandler::Vmess(vmess) => {
                    if let Some(mux) = &vmess.mux {
                        mux.shutdown().await;
                    }
                }
                _ => {}
            }
        }
    }
}

fn routing_event(
    context: RouteContext<'_>,
    tag: &str,
    group: Option<&str>,
    user_level: u32,
) -> RoutingContext {
    use xrustcore_proto::xray::common::net::Network as ProtoNetwork;
    let ip = |destination: Option<&Destination>| -> Vec<Vec<u8>> {
        match destination.map(|dest| &dest.address) {
            Some(Address::Ipv4(ip)) => vec![ip.octets().to_vec()],
            Some(Address::Ipv6(ip)) => vec![ip.octets().to_vec()],
            _ => Vec::new(),
        }
    };
    let port = |destination: Option<&Destination>| {
        destination.map_or(0, |dest| u32::from(dest.port.get()))
    };
    let source = context.inbound.and_then(|inbound| inbound.source.as_ref());
    let local = context.inbound.and_then(|inbound| inbound.local.as_ref());
    let target = context.dial_target();
    RoutingContext {
        inbound_tag: context
            .inbound
            .map_or_else(String::new, |inbound| inbound.tag.clone()),
        network: match context.network() {
            Some(Network::Tcp) => ProtoNetwork::Tcp as i32,
            Some(Network::Udp) => ProtoNetwork::Udp as i32,
            Some(Network::Unix) => ProtoNetwork::Unix as i32,
            _ => ProtoNetwork::Unknown as i32,
        },
        source_i_ps: ip(source),
        target_i_ps: ip(target),
        local_i_ps: ip(local),
        source_port: port(source),
        target_port: port(target),
        local_port: port(local),
        target_domain: context.domain().unwrap_or_default().into(),
        protocol: context.protocol().unwrap_or_default().into(),
        user: context.user.unwrap_or_default().into(),
        user_level,
        attributes: context
            .content
            .into_iter()
            .flat_map(|content| content.attributes.iter::<String>())
            .map(|(key, value)| (key.to_owned(), value.clone()))
            .collect(),
        outbound_group_tags: group.into_iter().map(str::to_owned).collect(),
        outbound_tag: tag.into(),
        vless_route: context
            .inbound
            .and_then(|inbound| inbound.vless_route)
            .map_or(0, |port| u32::from(port.get())),
    }
}

#[derive(Clone)]
pub(crate) struct RoutedConnector {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) sniffing: Arc<Sniffing>,
    pub(crate) inbound: Inbound,
    pub(crate) user: Arc<OnceLock<UserSession>>,
    pub(crate) inbound_traffic: Traffic,
    pub(crate) logger: Arc<RuntimeLogger>,
    pub(crate) cancel: CancellationToken,
}

impl RoutedConnector {
    /// Keep the logical destination for SNI/Host and the original source for PROXY.
    pub(crate) async fn connect_stream(
        &self,
        stream: Arc<MemoryStreamConfig>,
        destination: Destination,
        strategy: DomainStrategy,
    ) -> Result<BoxStream, ProxyError> {
        let resolved = self
            .dispatcher
            .resolve_endpoint(&destination, strategy)
            .await?;
        let mut ctx = DialContext::new(destination, stream, self.cancel.clone());
        ctx.resolved_addr = resolved;
        if ctx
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
        self.dispatcher.dial_transport(ctx).await
    }

    // UDP uses the system packet socket under FinalMask, independently of
    // the stream carrier configured for TCP.
    pub(crate) async fn connect_packet(
        &self,
        stream: Arc<MemoryStreamConfig>,
        target: Destination,
        strategy: DomainStrategy,
    ) -> Result<PacketIo, ProxyError> {
        let resolved = self.dispatcher.resolve_endpoint(&target, strategy).await?;
        let mut ctx = DialContext::new(target, stream.clone(), self.cancel.clone());
        ctx.resolved_addr = resolved;
        Ok(stream
            .finalmask
            .udp_chain()
            .map_err(io::Error::other)?
            .dial(&ctx, ctx.destination.clone())
            .await
            .map_err(io::Error::other)?)
    }
}

#[async_trait]
impl Connector for RoutedConnector {
    fn authenticated(&self, email: Option<&str>, level: u32, route: Option<u16>) {
        if email.is_none() && level == 0 && route.is_none() {
            return;
        }
        self.user.get_or_init(|| {
            self.dispatcher
                .user_stats
                .session(email, level, route, self.inbound.source.as_ref())
        });
    }

    fn authenticated_request(&self, email: Option<&str>, level: u32) -> Option<Box<dyn Connector>> {
        if email.is_none() && level == 0 {
            return None;
        }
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
        let mut sniffed = self.sniff_fake_dns(&target);
        if sniffed.is_none() && self.inspects_payload() {
            sniffed = inspect_tcp(uplink, prefix).await;
        }
        self.connect_routed(target, sniffed, "").await
    }

    async fn connect_http(&self, target: Destination) -> Result<BoxStream, ProxyError> {
        self.connect_routed(target, None, "http/1.1").await
    }
}

impl RoutedConnector {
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
            ..Content::default()
        };
        (target, session, content)
    }

    async fn connect_routed(
        &self,
        original: Destination,
        sniffed: Option<Sniffed>,
        protocol: &str,
    ) -> Result<BoxStream, ProxyError> {
        let (target, session, content) = self.route_targets(&original, sniffed, protocol);
        let inbound = self.routed_inbound();
        let context = RouteContext {
            inbound: Some(&inbound),
            user: self.email(),
            outbound: Some(&session),
            content: Some(&content),
            ..RouteContext::default()
        }
        .with_target(&target);
        let outbound = self
            .dispatcher
            .select(context, self.level())
            .await
            .ok_or_else(|| io::Error::other("no outbound selected"))?;
        let stream = self.connect_outbound(&original, target, &outbound).await?;
        Ok(match self.user.get() {
            Some(user) => user.traffic.wrap(stream),
            None => stream,
        })
    }

    /// Probe a tagged handler without allowing a routing rule to reroute it.
    pub(crate) async fn connect_tagged(
        &self,
        target: Destination,
        outbound: &Outbound,
    ) -> Result<BoxStream, ProxyError> {
        self.connect_outbound(&target, target.clone(), outbound)
            .await
    }

    async fn connect_outbound(
        &self,
        original: &Destination,
        mut target: Destination,
        outbound: &Outbound,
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
            OutboundHandler::Freedom {
                address,
                port,
                strategy,
                stream,
                allow_reverse,
            } => {
                if self.inbound.name == "vless-reverse" && !allow_reverse {
                    let reason = "Freedom requires an explicit firewall allow for VLESS reverse";
                    self.log(original, outbound, AccessStatus::Rejected, Some(reason));
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason).into());
                }
                // Go Freedom TCP uses the configured transport to dial the target itself.
                self.log(original, outbound, AccessStatus::Accepted, None);
                if let Some(address) = address {
                    target.address = address.clone();
                }
                if port.get() != 0 {
                    target.port = *port;
                }
                self.connect_stream(stream.clone(), target, *strategy)
                    .await?
            }
            OutboundHandler::ReversePortal(portal) => {
                if matches!(&target.address, Address::Domain(domain) if domain == INTERNAL_DOMAIN) {
                    return Err(ProxyError::Unsupported("VLESS reverse control destination"));
                }
                let endpoints = self.inbound.source.as_ref().map(|source| FrameEndpoints {
                    source: Some(source.clone()),
                    local: self.inbound.local.clone(),
                });
                match portal.open_stream(target, endpoints).await {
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
            OutboundHandler::Vless(vless) if vless.flow.is_vision() => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                vless.connect_vision(self, target).await?
            }
            OutboundHandler::Vless(vless) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                if let Some(pool) = vless.mux.as_ref().and_then(|mux| mux.tcp.as_ref()) {
                    let stream = pool
                        .open_tcp(target, &self.cancel, |options| async {
                            connect_vless_mux_optimistic(
                                vless.dial(self).await?,
                                &vless.client,
                                options,
                            )
                            .await
                        })
                        .await?;
                    return Ok(outbound.traffic.wrap(stream));
                }
                match connect_vless(vless.dial(self).await?, &vless.client, target.clone()).await {
                    Err(ProxyError::Io(error))
                        if matches!(
                            error
                                .get_ref()
                                .and_then(|e| e.downcast_ref::<EncryptionError>()),
                            Some(EncryptionError::NewHandshake)
                        ) =>
                    {
                        // The client has discarded the rejected ticket. Only the VLESS
                        // header was sent, so a fresh transport can retry before relay.
                        connect_vless(vless.dial(self).await?, &vless.client, target).await?
                    }
                    result => result?,
                }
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
                connect_trojan(stream, &trojan.client, target).await?
            }
            OutboundHandler::Hysteria(hysteria) => {
                self.log(original, outbound, AccessStatus::Accepted, None);
                connect_hysteria(hysteria.dial(self, false).await?, &hysteria.client, target)
                    .await?
            }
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
            OutboundHandler::Proxy(proxy) => match proxy.connect(self, target).await {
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
        self.connect_udp_routed(source, target, sniffed).await
    }

    async fn connect_udp_with_payload(
        &self,
        source: SocketAddr,
        target: Destination,
        payload: &[u8],
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let sniffed = self.sniff_fake_dns(&target).or_else(|| {
            self.sniffing
                .inspects_payload()
                .then(|| sniff_udp(payload))
                .flatten()
        });
        self.connect_udp_routed(source, target, sniffed).await
    }
}

impl RoutedConnector {
    async fn connect_udp_routed(
        &self,
        source: SocketAddr,
        original: Destination,
        sniffed: Option<Sniffed>,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        if original.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "UDP connector requires a UDP destination",
            ));
        }
        let mut inbound = self.routed_inbound();
        inbound.source = Some(crate::inbound::endpoint(Network::Udp, source));
        let operation = async {
            let (mut target, session, content) = self.route_targets(&original, sniffed, "");
            let context = RouteContext {
                inbound: Some(&inbound),
                user: self.email(),
                outbound: Some(&session),
                content: Some(&content),
                ..RouteContext::default()
            }
            .with_target(&target);
            let outbound = self
                .dispatcher
                .select(context, self.level())
                .await
                .ok_or_else(|| io::Error::other("no outbound selected"))?;
            let outbound = outbound.as_ref();
            match &outbound.handler {
                OutboundHandler::Management(_) => {
                    Err(ProxyError::Unsupported("management API UDP"))
                }
                OutboundHandler::Metrics(_) => Err(ProxyError::Unsupported("metrics UDP")),
                OutboundHandler::ReversePortal(_) => {
                    Err(ProxyError::Unsupported("VLESS reverse UDP"))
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
                    ..
                } => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    // Replies from the resolved socket belong to the requested
                    // synthetic endpoint (e.g. in a SOCKS UDP response header).
                    let reply_source = self
                        .fake_dns_target(&original)
                        .filter(|(holder, ip)| {
                            target.address != original.address && holder.is_fake_ip(*ip)
                        })
                        .map(|(_, ip)| SocketAddr::new(ip, original.port.get()));
                    if let Some(address) = address {
                        target.address = address.clone();
                    }
                    if port.get() != 0 {
                        target.port = *port;
                    }
                    let socket = self
                        .connect_packet(stream.clone(), target, *strategy)
                        .await?;
                    let session: Box<dyn UdpSession> = Box::new(FreedomUdp {
                        socket,
                        traffic: outbound.traffic.clone(),
                        reply_source,
                    });
                    Ok(Some(session))
                }
                OutboundHandler::Dns(dns) => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    Ok(Some(dns.udp(
                        Self {
                            inbound,
                            ..self.clone()
                        },
                        target,
                        original,
                        outbound.traffic.clone(),
                    )))
                }
                OutboundHandler::Vless(vless) if vless.flow.is_vision() => {
                    let error = if target.port.get() == 443 && vless.flow.drops_udp443() {
                        ProxyError::from(xrustcore_mux::MuxSessionError::Udp443Rejected)
                    } else {
                        ProxyError::Unsupported("VLESS Vision UDP requires a Vision XUDP carrier")
                    };
                    self.log_from(
                        &inbound,
                        &original,
                        outbound,
                        AccessStatus::Rejected,
                        Some(&error.to_string()),
                    );
                    Err(error)
                }
                OutboundHandler::Vless(vless) => {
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
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    let traffic = outbound.traffic.clone();
                    let session = if let Some(pool) = pool {
                        let socket = pool
                            .open_udp(target.clone(), &self.cancel, |options| async {
                                connect_vless_mux_optimistic(
                                    vless.dial(self).await?,
                                    &vless.client,
                                    options,
                                )
                                .await
                            })
                            .await?;
                        TunnelUdp::mux(socket, target, traffic)
                    } else {
                        let stream = connect_vless_udp_optimistic(
                            vless.dial(self).await?,
                            &vless.client,
                            target.clone(),
                        )
                        .await?;
                        TunnelUdp::vless(stream, target, traffic)
                    };
                    Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                }
                OutboundHandler::Hysteria(hysteria) => {
                    self.log_from(&inbound, &original, outbound, AccessStatus::Accepted, None);
                    let stream = hysteria.dial(self, true).await?;
                    let session = connect_hysteria_udp(outbound.traffic.wrap(stream), target)?;
                    Ok(Some(Box::new(session) as Box<dyn UdpSession>))
                }
                OutboundHandler::Trojan(_) => Err(ProxyError::Unsupported("Trojan UDP")),
                OutboundHandler::Proxy(proxy) => {
                    Err(ProxyError::Unsupported(match &proxy.client {
                        ProxyClient::Socks(_) => "SOCKS5 outbound UDP ASSOCIATE",
                        ProxyClient::Http(_) => "HTTP outbound UDP",
                    }))
                }
                OutboundHandler::Vmess(vmess) => {
                    let session = vmess
                        .connect_udp(self, target, outbound.traffic.clone())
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
                        .connect_udp(self, target, outbound.traffic.clone())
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
            }
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "UDP dial cancelled").into()),
            result = timeout(DialOptions::default().connect_timeout, operation) => {
                let session = result.map_err(|_| ProxyError::Timeout("UDP dial"))??;
                Ok(match self.user.get() {
                    Some(user) => session.map(|session| user.traffic.wrap_udp(session, self.user.clone())),
                    None => session,
                })
            }
        }
    }
}

struct FreedomUdp {
    socket: PacketIo,
    traffic: Traffic,
    reply_source: Option<SocketAddr>,
}

#[async_trait]
impl UdpSession for FreedomUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.traffic.written(self.socket.send(payload).await?);
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.socket.recv_from(buffer).await?;
        self.traffic.read(size);
        Ok((size, self.reply_source.unwrap_or(source)))
    }
}
