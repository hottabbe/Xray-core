use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use tokio::{
    sync::Mutex as AsyncMutex,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_core::{CancellationToken, Component, ComponentResult, async_trait};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proto::xray::core::InboundHandlerConfig;
use xrustcore_proxy::{
    Connector, DirectConnector, ProxyError,
    http::server::{HttpServerConfig, handle_http},
    hysteria::{HysteriaServerConfig, handle_hysteria, handle_hysteria_udp},
    masque::{MasqueProxyConfig, MasqueProxyServer},
    shadowsocks::{ShadowsocksServerConfig, handle_shadowsocks, udp::serve_shadowsocks_udp_live},
    shadowsocks_2022::{
        Shadowsocks2022RelayConfig, Shadowsocks2022ServerConfig, handle_shadowsocks_2022,
        handle_shadowsocks_2022_relay, relay::serve_shadowsocks_2022_relay_udp_with_packet_io,
        udp::serve_shadowsocks_2022_udp_live,
    },
    socks::server::{
        SocksServerConfig, SocksUdpConfig, handle_socks_auto_stream, handle_socks_auto_with_udp,
    },
    trojan::{TrojanServerConfig, handle_trojan_with_udp_and_fallback_connector},
    vless::{
        VlessServerConfig,
        encryption::Server,
        fallback::{DirectFallbackConnector, FallbackMetadata, FallbackTable},
        server::{handle_vless_with_udp, handle_vless_with_udp_and_fallback},
    },
    vmess::{VmessServerConfig, handle_vmess},
};
use xrustcore_session::Inbound;
use xrustcore_transport::{
    BoxStream, ListenContext, Listener, MemoryStreamConfig, StreamAddr, TransportError,
    finalmask::PacketIo, tls::TlsVersion,
};

use crate::{
    BoundInbound, SettingsResult,
    config::RuntimeConfig,
    dispatch::{Dispatcher, RoutedConnector},
    dokodemo::{self, Dokodemo},
    masque::{InboundMasqueAuth, serve_masque},
    sniff::Sniffing,
    stats::Traffic,
    users::LiveProtocol,
    vless_udp::RoutedMuxUdp,
};

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
const MAX_CONNECTIONS_PER_LISTENER: usize = 1024;

#[derive(Clone)]
pub(crate) enum Protocol {
    Socks {
        server: SocksServerConfig,
        udp: Option<SocksUdpSettings>,
    },
    Http(HttpServerConfig),
    Vless {
        server: Box<VlessServerConfig>,
        decryption: Option<Arc<Server>>,
        fallbacks: FallbackTable,
        udp_idle: Duration,
    },
    Vmess(VmessServerConfig),
    Trojan(TrojanServerConfig),
    Hysteria(Box<HysteriaServerConfig>),
    Shadowsocks(ShadowsocksInbound<ShadowsocksServerConfig>),
    Shadowsocks2022(ShadowsocksInbound<Shadowsocks2022ServerConfig>),
    Shadowsocks2022Relay(ShadowsocksInbound<Shadowsocks2022RelayConfig>),
    Dokodemo(Dokodemo),
    WireGuard(Arc<crate::wireguard::Server>),
    Masque(Arc<MasqueProxyConfig>),
    Tun(Arc<crate::tun::TunInboundConfig>),
}

#[derive(Clone)]
pub(crate) struct SocksUdpSettings {
    pub(crate) bind_ip: Option<IpAddr>,
    pub(crate) idle_timeout: Duration,
}

#[derive(Clone)]
pub(crate) struct ShadowsocksInbound<S> {
    pub(crate) server: Arc<S>,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
}

impl Protocol {
    pub(crate) fn requires_startup_platform(&self) -> bool {
        matches!(self, Self::Tun(config) if config.tun_fd_env.is_some()
            || !config.auto_system_routing_table.is_empty()
            || config.auto_system_dns_to_gateway
            || !config.auto_outbounds_interface.is_empty())
    }

    pub(crate) fn listen_networks(&self) -> (bool, bool) {
        match self {
            Self::Dokodemo(config) => (config.tcp, config.udp),
            Self::Shadowsocks(config) => (config.tcp, config.udp),
            Self::Shadowsocks2022(config) => (config.tcp, config.udp),
            Self::Shadowsocks2022Relay(config) => (config.tcp, config.udp),
            Self::WireGuard(_) => (false, true),
            Self::Masque(_) | Self::Tun(_) => (false, false),
            _ => (true, false),
        }
    }

    fn handshake_timeout(&self) -> Duration {
        match self {
            Self::Socks { server, .. } => server.handshake_timeout,
            Self::Http(config) => config.handshake_timeout,
            Self::Vless { server, .. } => server.handshake_timeout,
            Self::Vmess(server) => server.handshake_timeout,
            Self::Trojan(server) => server.handshake_timeout,
            Self::Hysteria(server) => server.handshake_timeout,
            Self::Shadowsocks(config) => config.server.handshake_timeout,
            Self::Shadowsocks2022(config) => config.server.handshake_timeout,
            Self::Shadowsocks2022Relay(config) => config.server.handshake_timeout,
            Self::Dokodemo(config) => config.dial_timeout,
            Self::WireGuard(_) => Duration::ZERO,
            Self::Masque(config) => config.handshake_timeout(),
            Self::Tun(_) => Duration::ZERO,
        }
    }
}

#[derive(Clone)]
pub(crate) struct InboundConfig {
    pub(crate) tag: String,
    pub(crate) protocol: Arc<LiveProtocol>,
    pub(crate) endpoints: Vec<Destination>,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) traffic: Traffic,
    pub(crate) sniffing: Arc<Sniffing>,
}

impl InboundConfig {
    pub(crate) fn connector(
        &self,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<crate::log::RuntimeLogger>,
        cancel: CancellationToken,
        network: Network,
        peer: SocketAddr,
        local: Option<SocketAddr>,
    ) -> RoutedConnector {
        let local = local.map(|addr| endpoint(network, addr));
        RoutedConnector {
            outbound: Default::default(),
            dispatcher,
            sniffing: self.sniffing.clone(),
            inbound: Inbound {
                source: Some(endpoint(network, peer)),
                local: local.clone(),
                gateway: local,
                tag: self.tag.clone(),
                name: match self.protocol.snapshot().as_ref() {
                    Protocol::Socks { .. } => "socks",
                    Protocol::Http(_) => "http",
                    Protocol::Vless { .. } => "vless",
                    Protocol::Vmess(_) => "vmess",
                    Protocol::Trojan(_) => "trojan",
                    Protocol::Hysteria(_) => "hysteria",
                    Protocol::Shadowsocks(_) => "shadowsocks",
                    Protocol::Shadowsocks2022(_) => "shadowsocks-2022",
                    Protocol::Shadowsocks2022Relay(_) => "shadowsocks-2022-relay",
                    Protocol::Dokodemo(_) => "dokodemo-door",
                    Protocol::WireGuard(_) => "wireguard",
                    Protocol::Masque(_) => "masque",
                    Protocol::Tun(_) => "tun",
                }
                .into(),
                ..Inbound::default()
            },
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: self.traffic.clone(),
            logger,
            cancel,
        }
    }
}

enum BoundListener {
    Stream {
        listener: Box<dyn Listener>,
        #[cfg(unix)]
        _path: Option<crate::management::SocketPath>,
    },
    Datagram(PacketIo, Destination),
    Masque(MasqueProxyServer),
    Tun(crate::tun::TunBinding),
}

impl BoundListener {
    async fn close(self) {
        match self {
            Self::Stream { listener, .. } => listener.close().await,
            Self::Masque(listener) => listener.close().await,
            Self::Datagram(..) => {}
            Self::Tun(binding) => binding.close().await,
        }
    }
}

pub(crate) struct ActiveInbound {
    pub(crate) config: InboundHandlerConfig,
    pub(crate) inbound: Arc<InboundConfig>,
    addresses: Vec<BoundInbound>,
    cancel: CancellationToken,
    task: JoinHandle<ComponentResult>,
}

impl ActiveInbound {
    pub(crate) fn start(
        config: InboundHandlerConfig,
        inbound: Arc<InboundConfig>,
        bound: BoundListeners,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<crate::log::RuntimeLogger>,
        cancel: CancellationToken,
    ) -> Self {
        let task = tokio::spawn({
            let (inbound, cancel) = (inbound.clone(), cancel.clone());
            async move {
                let mut tasks = JoinSet::new();
                for listener in bound.listeners {
                    let (inbound, dispatcher, logger, cancel) = (
                        inbound.clone(),
                        dispatcher.clone(),
                        logger.clone(),
                        cancel.clone(),
                    );
                    tasks.spawn(async move {
                        match listener {
                            BoundListener::Stream { listener, .. } => {
                                accept_loop(listener, inbound, dispatcher, logger, cancel).await
                            }
                            BoundListener::Datagram(socket, gateway) => {
                                serve_udp(socket, gateway, inbound, dispatcher, logger, cancel)
                                    .await
                            }
                            BoundListener::Masque(listener) => {
                                serve_masque(listener, inbound, dispatcher, logger, cancel).await
                            }
                            BoundListener::Tun(binding) => {
                                let protocol = inbound.protocol.snapshot();
                                let Protocol::Tun(config) = protocol.as_ref() else {
                                    return Err("TUN listener requires a TUN inbound".into());
                                };
                                crate::tun::serve(
                                    binding,
                                    config.clone(),
                                    inbound,
                                    dispatcher,
                                    logger,
                                    cancel,
                                )
                                .await
                            }
                        }
                    });
                }
                let mut outcome = Ok(());
                while let Some(result) = tasks.join_next().await {
                    if let Err(error) = result.map_err(Into::into).and_then(|result| result) {
                        outcome = Err(error);
                    }
                }
                outcome
            }
        });
        Self {
            config,
            inbound,
            addresses: bound.addresses,
            cancel,
            task,
        }
    }

    pub(crate) async fn close(self) -> ComponentResult {
        self.cancel();
        self.task.await?
    }

    pub(crate) fn cancel(&self) {
        self.cancel.cancel();
    }
}

#[derive(Default)]
pub(crate) struct InboundManager {
    pub(crate) edits: Arc<AsyncMutex<()>>,
    pub(crate) active: Mutex<Vec<ActiveInbound>>,
    pub(crate) running: OnceLock<CancellationToken>,
}

#[derive(Default)]
pub(crate) struct BoundListeners {
    listeners: Vec<BoundListener>,
    addresses: Vec<BoundInbound>,
}

impl BoundListeners {
    pub(crate) async fn close(self) {
        for listener in self.listeners {
            listener.close().await;
        }
    }
}

pub(crate) struct Listeners {
    pending: Mutex<Vec<(InboundHandlerConfig, Arc<InboundConfig>)>>,
    tun_configs: HashMap<String, Arc<crate::tun::TunInboundConfig>>,
    manager: Arc<InboundManager>,
    dispatcher: Mutex<Option<Arc<Dispatcher>>>,
    log: Arc<crate::log::RuntimeLogger>,
    commander: Mutex<Option<crate::management::Commander>>,
    api_addr: Mutex<Option<SocketAddr>>,
    metrics: Mutex<Option<crate::metrics::Metrics>>,
    metrics_addr: Mutex<Option<SocketAddr>>,
    cancel: CancellationToken,
    tasks: AsyncMutex<JoinSet<ComponentResult>>,
    tun_attachments: Mutex<HashMap<String, crate::tun::TunAttachment>>,
}

impl Listeners {
    pub(crate) fn new(config: RuntimeConfig, cancel: CancellationToken) -> Self {
        let tun_configs = config
            .inbounds
            .iter()
            .filter_map(|(_, inbound)| match inbound.protocol.snapshot().as_ref() {
                Protocol::Tun(tun) => Some((inbound.tag.clone(), tun.clone())),
                _ => None,
            })
            .collect();
        Self {
            pending: Mutex::new(config.inbounds),
            tun_configs,
            manager: config.active_inbounds,
            dispatcher: Mutex::new(Some(config.dispatcher)),
            log: config.log,
            commander: Mutex::new(config.commander),
            api_addr: Mutex::default(),
            metrics: Mutex::new(config.metrics),
            metrics_addr: Mutex::default(),
            cancel,
            tasks: AsyncMutex::default(),
            tun_attachments: Mutex::default(),
        }
    }

    pub(crate) fn attach_tun(
        &self,
        tag: &str,
        attachment: crate::tun::TunAttachment,
    ) -> SettingsResult<()> {
        if !self.tun_configs.contains_key(tag) {
            return Err(format!("no TUN inbound with tag {tag:?}").into());
        }
        let mut attachments = self
            .tun_attachments
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if attachments.contains_key(tag) {
            return Err(format!("TUN inbound {tag:?} already has an attached device").into());
        }
        attachments.insert(tag.to_owned(), attachment);
        Ok(())
    }

    pub(crate) fn set_tun_admission(
        &self,
        tag: &str,
        admission: Option<crate::tun::TunFlowAdmission>,
    ) -> SettingsResult<()> {
        let config = if self.manager.running.get().is_some() {
            self.manager
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find_map(|active| {
                    if active.inbound.tag == tag
                        && let Protocol::Tun(config) = active.inbound.protocol.snapshot().as_ref()
                    {
                        return Some(config.clone());
                    }
                    None
                })
        } else {
            self.tun_configs.get(tag).cloned()
        }
        .ok_or_else(|| format!("no TUN inbound with tag {tag:?}"))?;
        *config
            .admission
            .write()
            .unwrap_or_else(|error| error.into_inner()) = admission;
        Ok(())
    }

    pub(crate) fn local_addrs(&self) -> Vec<BoundInbound> {
        self.manager
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .flat_map(|inbound| inbound.addresses.iter().cloned())
            .collect()
    }

    pub(crate) fn api_addr(&self) -> Option<SocketAddr> {
        *self
            .api_addr
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn metrics_addr(&self) -> Option<SocketAddr> {
        *self.metrics_addr.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl InboundConfig {
    pub(crate) async fn bind(
        self: &Arc<Self>,
        dispatcher: &Dispatcher,
        logger: &Arc<crate::log::RuntimeLogger>,
        attachment: Option<crate::tun::TunAttachment>,
        cancel: &CancellationToken,
    ) -> SettingsResult<BoundListeners> {
        let mut bound = BoundListeners::default();
        if let Err(error) = self
            .bind_into(dispatcher, logger, attachment, cancel, &mut bound)
            .await
        {
            cancel.cancel();
            bound.close().await;
            return Err(error);
        }
        Ok(bound)
    }

    async fn bind_into(
        self: &Arc<Self>,
        dispatcher: &Dispatcher,
        logger: &Arc<crate::log::RuntimeLogger>,
        attachment: Option<crate::tun::TunAttachment>,
        cancel: &CancellationToken,
        bound: &mut BoundListeners,
    ) -> SettingsResult<()> {
        let inbound = self;
        let BoundListeners {
            listeners,
            addresses,
        } = bound;
        let protocol = inbound.protocol.snapshot();
        if let Protocol::Tun(config) = protocol.as_ref() {
            let binding =
                crate::tun::open(&inbound.tag, config, attachment, dispatcher, logger).await?;
            listeners.push(BoundListener::Tun(binding));
            return Ok(());
        }
        if let Protocol::Masque(config) = protocol.as_ref() {
            let auth = Arc::new(InboundMasqueAuth::new(inbound.clone(), logger.clone()));
            let endpoints: Vec<_> = inbound
                .endpoints
                .iter()
                .map(|endpoint| {
                    let mut ctx = ListenContext::new(
                        endpoint.clone(),
                        inbound.stream.clone(),
                        cancel.clone(),
                    );
                    ctx.handshake_timeout = protocol.handshake_timeout();
                    ctx
                })
                .collect();
            if endpoints.is_empty() {
                return Ok(());
            }
            let listener = MasqueProxyServer::bind(&endpoints, config.clone(), auth)
                .await
                .map_err(|(index, error)| {
                    let endpoint = &endpoints[index].bind;
                    format!(
                        "inbound {:?}: could not bind {endpoint}: {error}",
                        inbound.tag
                    )
                })?;
            let bound_addrs: Option<Vec<_>> = listener
                .endpoint_addrs()
                .map(|addrs| masque_bound_addr(&inbound.stream, addrs))
                .collect();
            let Some(bound_addrs) = bound_addrs else {
                listener.close().await;
                return Err(format!(
                    "inbound {:?}: MASQUE listener has no bound address",
                    inbound.tag
                )
                .into());
            };
            for (addr, network) in bound_addrs {
                addresses.push(BoundInbound {
                    tag: inbound.tag.clone(),
                    addr,
                    network,
                });
            }
            listeners.push(BoundListener::Masque(listener));
            return Ok(());
        }
        let (stream_enabled, datagram_enabled) = protocol.listen_networks();
        for endpoint in &inbound.endpoints {
            let mut udp_port = endpoint.port;
            if stream_enabled {
                let mut ctx =
                    ListenContext::new(endpoint.clone(), inbound.stream.clone(), cancel.clone());
                ctx.handshake_timeout = protocol.handshake_timeout();
                if matches!(protocol.as_ref(), Protocol::Hysteria(_)) {
                    inbound.configure_hysteria(&mut ctx)?;
                }
                if inbound.stream.protocol_name == "hysteria" {
                    let logger = logger.clone();
                    ctx.hysteria_masquerade_error = Some(Arc::new(move |error| {
                        let _ = logger.log(
                            Level::Error,
                            format_args!(
                                "transport/internet/hysteria: HTTP reverse proxy error > {error}"
                            ),
                        );
                    }));
                }
                let listener = dispatcher.transports.listen(ctx).await.map_err(|error| {
                    format!(
                        "inbound {:?}: could not bind {endpoint}: {error}",
                        inbound.tag
                    )
                })?;
                // XDrive uses storage polling and reports a synthetic address.
                #[cfg(unix)]
                let path = match &endpoint.address {
                    xrustcore_net::Address::Unix(path) => {
                        crate::management::SocketPath::capture(path)?
                    }
                    _ => None,
                };
                let ip_addr = match listener.local_addr() {
                    StreamAddr::Ip(addr) => Some(*addr),
                    #[cfg(unix)]
                    StreamAddr::Unix(_) => None,
                };
                if inbound.stream.protocol_name != "xdrive"
                    && let Some(addr) = ip_addr
                {
                    udp_port = Port::new(addr.port());
                    addresses.push(BoundInbound {
                        tag: inbound.tag.clone(),
                        addr,
                        network: endpoint.network,
                    });
                }
                listeners.push(BoundListener::Stream {
                    listener,
                    #[cfg(unix)]
                    _path: path,
                });
            }
            if datagram_enabled && endpoint.network != Network::Unix {
                let endpoint = Destination {
                    network: Network::Udp,
                    address: endpoint.address.clone(),
                    port: udp_port,
                };
                let options =
                    xrustcore_transport::raw::listen_options(inbound.stream.sockopt.as_ref(), true)
                        .map_err(|error| {
                            format!(
                                "inbound {:?}: invalid sockopt for {endpoint}: {error}",
                                inbound.tag
                            )
                        })?;
                let masks = inbound.stream.finalmask.udp_chain()?;
                let bind_error = |error: &dyn std::fmt::Display| {
                    format!(
                        "inbound {:?}: could not bind {endpoint}: {error}",
                        inbound.tag
                    )
                };
                let socket = if matches!(protocol.as_ref(), Protocol::WireGuard(_)) {
                    masks
                        .listen(&options, &endpoint)
                        .await
                        .map_err(|error| bind_error(&error))?
                } else {
                    let socket = options
                        .listen_udp(&endpoint)
                        .await
                        .map_err(|error| bind_error(&error))?;
                    masks.wrap_server(socket)?
                };
                addresses.push(BoundInbound {
                    tag: inbound.tag.clone(),
                    addr: socket.local_addr()?,
                    network: Network::Udp,
                });
                listeners.push(BoundListener::Datagram(socket, endpoint));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Component for Listeners {
    async fn start(&self) -> ComponentResult {
        let dispatcher = self
            .dispatcher
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
            .ok_or("proxy listeners already started")?;
        let commander = self
            .commander
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let api = match commander {
            Some(commander) => Some(commander.bind(self.cancel.clone()).await?),
            None => None,
        };
        let metrics = self
            .metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let metrics = match metrics {
            Some(metrics) => Some(metrics.bind().await?),
            None => None,
        };
        let mut listeners = Vec::new();
        let table = dispatcher.routing.snapshot();
        let bound: SettingsResult<_> = async {
            // Open the instance logger first so platform setup during bind
            // (system routes, outbound interface, system DNS) can log like Go.
            self.log.start()?;
            if dispatcher.dns.has_script() || table.script.is_some() {
                let dispatcher = dispatcher.clone();
                tokio::task::spawn_blocking(move || dispatcher.start_scripts()).await??;
            }
            let pending =
                std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
            for (config, inbound) in pending {
                let attachment = self
                    .tun_attachments
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&inbound.tag);
                let cancel = self.cancel.child_token();
                let bound = inbound
                    .bind(&dispatcher, &self.log, attachment, &cancel)
                    .await?;
                listeners.push((config, inbound, bound, cancel));
            }
            Ok(())
        }
        .await;
        if let Err(error) = bound {
            for (_, _, bound, cancel) in listeners {
                cancel.cancel();
                bound.close().await;
            }
            dispatcher.shutdown().await;
            self.log.close().await;
            return Err(error);
        }
        *self
            .manager
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = listeners
            .into_iter()
            .map(|(config, inbound, bound, cancel)| {
                ActiveInbound::start(
                    config,
                    inbound,
                    bound,
                    dispatcher.clone(),
                    self.log.clone(),
                    cancel,
                )
            })
            .collect();
        let _ = self.manager.running.set(self.cancel.clone());
        let mut tasks = self.tasks.lock().await;
        for outbound in &table.outbounds {
            outbound.start_warm(&dispatcher, self.log.clone());
            outbound.start_reverse(&dispatcher, self.log.clone(), &self.cancel);
        }
        if let Some(api) = api {
            *self.api_addr.lock().unwrap_or_else(|e| e.into_inner()) = api.addr;
            tasks.spawn(api.serve());
        }
        if let Some(metrics) = metrics {
            *self.metrics_addr.lock().unwrap_or_else(|e| e.into_inner()) = metrics.addr;
            tasks.spawn(metrics.serve(self.cancel.clone()));
        }
        Ok(())
    }

    async fn shutdown(&self) -> ComponentResult {
        self.cancel.cancel();
        let dispatcher = self
            .dispatcher
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        self.api_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.metrics_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let mut outcome = Ok(());
        {
            let _edit = self.manager.edits.lock().await;
            if let Some(dispatcher) = &dispatcher {
                dispatcher.close_reverse_portals();
            }
            let inbounds = std::mem::take(
                &mut *self
                    .manager
                    .active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            for inbound in inbounds {
                if let Err(error) = inbound.close().await {
                    outcome = Err(error);
                }
            }
        }
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result.map_err(Into::into).and_then(|result| result) {
                outcome = Err(error);
            }
        }
        if let Some(dispatcher) = dispatcher {
            dispatcher.shutdown().await;
            if let Some(stats) = &dispatcher.user_stats.registry {
                stats.clear_online();
            }
        }
        self.log.close().await;
        outcome
    }
}

async fn serve_udp(
    socket: PacketIo,
    gateway: Destination,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<crate::log::RuntimeLogger>,
    cancel: CancellationToken,
) -> ComponentResult {
    let protocol = inbound.protocol.snapshot();
    if let Protocol::WireGuard(server) = protocol.as_ref() {
        return server
            .serve(socket, inbound, dispatcher, logger, cancel)
            .await;
    }
    if matches!(protocol.as_ref(), Protocol::Dokodemo(_)) {
        return dokodemo::serve_udp(socket, gateway, inbound, dispatcher, logger, cancel).await;
    }
    let local = socket.local_addr()?;
    // RoutedConnector substitutes the actual source for each UDP flow.
    let connector = Arc::new(inbound.connector(
        dispatcher,
        logger,
        cancel.clone(),
        Network::Udp,
        local,
        Some(local),
    ));
    match protocol.as_ref() {
        Protocol::Shadowsocks(config) => {
            serve_shadowsocks_udp_live(
                socket,
                connector,
                || match inbound.protocol.snapshot().as_ref() {
                    Protocol::Shadowsocks(current) => current.server.clone(),
                    _ => config.server.clone(),
                },
                cancel.cancelled(),
            )
            .await?;
        }
        Protocol::Shadowsocks2022(config) => {
            serve_shadowsocks_2022_udp_live(
                socket,
                connector,
                || match inbound.protocol.snapshot().as_ref() {
                    Protocol::Shadowsocks2022(current) => current.server.clone(),
                    _ => config.server.clone(),
                },
                cancel.cancelled(),
            )
            .await?;
        }
        Protocol::Shadowsocks2022Relay(config) => {
            serve_shadowsocks_2022_relay_udp_with_packet_io(
                socket,
                connector,
                config.server.clone(),
                cancel.cancelled(),
            )
            .await?;
        }
        _ => return Err(ProxyError::Unsupported("inbound UDP listener").into()),
    };
    Ok(())
}

async fn accept_loop(
    mut listener: Box<dyn Listener>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<crate::log::RuntimeLogger>,
    cancel: CancellationToken,
) -> ComponentResult {
    // Compare with this listener, not every port in the inbound range, nor
    // the accepted stream's (possibly redirected or PROXY) local endpoint.
    let gateway = match listener.local_addr() {
        StreamAddr::Ip(addr) => Some(*addr),
        #[cfg(unix)]
        StreamAddr::Unix(_) => None,
    };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    let _ = logger.log(Level::Error, format_args!("inbound {:?} task: {error}", inbound.tag));
                }
            }
            result = listener.accept(), if connections.len() < MAX_CONNECTIONS_PER_LISTENER => {
                match result {
                    Ok(stream) => {
                        connections.spawn(serve(stream, gateway, inbound.clone(), dispatcher.clone(), logger.clone(), cancel.clone()));
                    }
                    Err(TransportError::Cancelled) => break,
                    Err(error @ (TransportError::TlsHandshake(_)
                        | TransportError::TimedOut(_)
                        | TransportError::Upgrade(_)
                        | TransportError::HttpStatus(_)
                        | TransportError::Http2(_)
                        | TransportError::Grpc(_))) => {
                        let _ = logger.log(Level::Debug, format_args!("inbound {:?} accept: {error}", inbound.tag));
                    }
                    Err(error) => {
                        let _ = logger.log(Level::Warning, format_args!("inbound {:?} accept: {error}", inbound.tag));
                        tokio::select! {
                            () = cancel.cancelled() => break,
                            () = sleep(ACCEPT_RETRY) => {}
                        }
                    }
                }
            }
        }
    }
    listener.close().await;
    if timeout(SHUTDOWN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.shutdown().await;
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy connection shutdown timed out",
        )
        .into());
    }
    Ok(())
}

async fn serve(
    stream: BoxStream,
    gateway: Option<SocketAddr>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<crate::log::RuntimeLogger>,
    cancel: CancellationToken,
) {
    let peer_addr = stream.peer_addr();
    let peer = match &peer_addr {
        Ok(Some(StreamAddr::Ip(addr))) => *addr,
        #[cfg(unix)]
        Ok(Some(StreamAddr::Unix(_))) => SocketAddr::from(([0, 0, 0, 0], 0)),
        _ => {
            let _ = logger.log(
                Level::Debug,
                format_args!("inbound {:?}: missing stream peer address", inbound.tag),
            );
            return;
        }
    };
    let local = match stream.local_addr() {
        Ok(Some(StreamAddr::Ip(addr))) => Some(addr),
        _ => None,
    };
    let original_destination = stream.original_destination();
    if let (Some(gateway), Some(target)) = (gateway, &original_destination)
        && is_loopback_destination(gateway, target)
    {
        let _ = logger.log(
            Level::Error,
            format_args!("inbound {:?}: loopback connection detected", inbound.tag),
        );
        return;
    }
    let datagram = stream.hysteria_datagram().is_some();
    let identity = stream.hysteria_identity();
    let mut connector = inbound.connector(
        dispatcher,
        logger.clone(),
        cancel.clone(),
        if datagram { Network::Udp } else { Network::Tcp },
        peer,
        local,
    );
    connector.original_destination = original_destination;
    let protocol = inbound.protocol.snapshot();
    // Go dokodemo inspects tls.Interface after unwrapping stats only.
    // Logical XHTTP/gRPC/WS streams can expose carrier metadata for other
    // consumers, but their carrier SNI is not the redirected destination.
    if matches!(protocol.as_ref(), Protocol::Dokodemo(config) if config.follow_redirect)
        && inbound.stream.security_type == xrustcore_transport::SecurityType::Tls
        && matches!(inbound.stream.protocol_name.as_str(), "raw" | "mkcp")
        && let Some(tls) = stream.tls_info()
    {
        connector.inbound.mitm.server_name = tls.server_name.unwrap_or_default().to_owned();
        connector.inbound.mitm.http11 = tls.alpn != Some(b"h2");
    }
    #[cfg(unix)]
    let connector = {
        let mut connector = connector;
        if matches!(peer_addr, Ok(Some(StreamAddr::Unix(_)))) {
            connector.inbound.source = None;
            if let Ok(Some(StreamAddr::Unix(addr))) = stream.local_addr()
                && let Some(path) = addr.as_pathname().and_then(std::path::Path::to_str)
                && let Ok(address) = xrustcore_net::Address::unix(path)
                && let Ok(local) = Destination::new(Network::Unix, address, Port::default())
            {
                connector.inbound.local = Some(local.clone());
                connector.inbound.gateway = Some(local);
            }
        }
        connector
    };
    let level = identity.map_or(0, |identity| identity.level);
    if let Some(identity) = identity {
        connector.authenticated(
            identity.email.as_deref(),
            identity.level,
            Some(identity.vless_route),
        );
    }
    let connector = Arc::new(connector);
    let stream = inbound.traffic.wrap(stream);
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = async {
            match protocol.as_ref() {
                Protocol::Socks { server, udp } => {
                    if let Some(udp) = udp
                        && let Some(local) = udp.bind_ip.map(|ip| SocketAddr::new(ip, 0)).or(local)
                    {
                        handle_socks_auto_with_udp(stream, connector.clone(), server, connector, SocksUdpConfig {
                            local,
                            peer,
                            idle_timeout: udp.idle_timeout,
                        }).await
                    } else {
                        handle_socks_auto_stream(stream, connector, server).await
                    }
                }
                Protocol::Http(config) => handle_http(stream, connector, config).await,
                Protocol::Vmess(server) => {
                    let mut server = server.clone();
                    server.mux.cancel = Some(cancel.clone());
                    server.xudp = Some(connector.dispatcher.xudp.clone());
                    server.drain_headers = inbound.stream.protocol_name == "raw"
                        && inbound.stream.security_type == xrustcore_transport::SecurityType::None
                        && inbound.stream.finalmask.tcp.is_empty();
                    let udp = RoutedMuxUdp::new(connector.clone(), peer, server.relay_timeout)
                        .with_max_payload(xrustcore_proxy::vmess::MAX_CHUNK_SIZE);
                    server.udp_connector = Some(Arc::new(udp));
                    handle_vmess(stream, connector, &server).await
                }
                Protocol::Hysteria(server) => {
                    let policy = connector.dispatcher.user_stats.policy.as_ref();
                    let handshake_timeout = crate::config::handshake(policy, level).unwrap_or(server.handshake_timeout);
                    let relay_timeout = crate::config::connection_idle(policy, level);
                    let config = HysteriaServerConfig {
                        handshake_timeout,
                        relay_timeout,
                        ..HysteriaServerConfig::default()
                    };
                    if datagram {
                        let udp = RoutedMuxUdp::hysteria(connector, peer, relay_timeout);
                        handle_hysteria_udp(stream, &udp, &config).await
                    } else {
                        handle_hysteria(stream, connector, &config).await
                    }
                }
                Protocol::Shadowsocks(config) => handle_shadowsocks(stream, connector, &config.server).await,
                Protocol::Shadowsocks2022(config) => handle_shadowsocks_2022(stream, connector, &config.server).await,
                Protocol::Shadowsocks2022Relay(config) => handle_shadowsocks_2022_relay(stream, connector, &config.server).await,
                Protocol::Trojan(server) => {
                    let metadata = fallback_metadata(&stream, peer, local);
                    let direct = DirectFallbackConnector::new(Arc::new(DirectConnector {
                        connect_timeout: server.handshake_timeout,
                    }));
                    let udp_connector = connector.clone();
                    handle_trojan_with_udp_and_fallback_connector(
                        stream,
                        connector,
                        udp_connector.as_ref(),
                        peer,
                        server,
                        &direct,
                        metadata,
                    )
                    .await
                }
                Protocol::Vless { server, decryption, fallbacks, udp_idle } => {
                    let mut server = server.as_ref().clone();
                    server.allow_vision = decryption.is_some()
                        || stream.tls_info().is_some_and(|tls| tls.version == TlsVersion::Tls13);
                    server.xrc_v1 = fallbacks.is_empty()
                        && server.reverse_portals.is_empty()
                        && crate::xrc::transport_allows_v1(&inbound.stream, decryption.is_some());
                    server.mux.cancel = Some(cancel.clone());
                    server.xudp = Some(connector.dispatcher.xudp.clone());
                    server.udp_connector = Some(Arc::new(RoutedMuxUdp::new(
                        connector.clone(), peer, *udp_idle,
                    )));
                    if !fallbacks.is_empty() {
                        let metadata = fallback_metadata(&stream, peer, local);
                        // Go dials fallback services directly, outside the outbound dispatcher.
                        let direct = DirectFallbackConnector::new(Arc::new(DirectConnector {
                            connect_timeout: server.handshake_timeout,
                        }));
                        return handle_vless_with_udp_and_fallback(
                            stream,
                            connector.clone(),
                            &server,
                            (connector.as_ref(), peer),
                            fallbacks,
                            &direct,
                            metadata,
                        ).await;
                    }
                    let stream: BoxStream = if let Some(decryption) = decryption {
                        let decrypted = timeout(server.handshake_timeout, decryption.handshake(stream))
                            .await
                            .map_err(|_| ProxyError::Timeout("VLESS encryption handshake"))?
                            .map_err(io::Error::from)?;
                        Box::new(decrypted)
                    } else {
                        stream
                    };
                    handle_vless_with_udp(stream, connector.clone(), &server, connector.as_ref(), peer).await
                }
                Protocol::Dokodemo(config) => config.serve_tcp(stream, &connector).await,
                Protocol::WireGuard(_) => Err(ProxyError::Unsupported("WireGuard stream listener")),
                Protocol::Masque(_) => Err(ProxyError::Unsupported(
                    "MASQUE inbound listener",
                )),
                Protocol::Tun(_) => Err(ProxyError::Unsupported("TUN stream listener")),
            }
        } => result,
    };
    if let Err(error) = result {
        let _ = logger.log(
            Level::Debug,
            format_args!("inbound {:?} client {peer}: {error}", inbound.tag),
        );
    }
}

fn fallback_metadata(
    stream: &BoxStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
) -> FallbackMetadata {
    let (name, alpn) = stream.tls_info().map_or(("", ""), |info| {
        let alpn = info
            .alpn
            .and_then(|protocol| std::str::from_utf8(protocol).ok());
        (
            info.server_name.unwrap_or_default(),
            alpn.unwrap_or_default(),
        )
    });
    FallbackMetadata::new()
        .with_name(name)
        .with_alpn(alpn)
        .with_addresses(Some(peer), local)
}

fn is_loopback_destination(gateway: SocketAddr, target: &Destination) -> bool {
    if target.network != Network::Tcp || gateway.port() != target.port.get() {
        return false;
    }
    let Some(target) = target.socket_addr() else {
        return false;
    };
    let bind = gateway.ip().to_canonical();
    if bind.is_unspecified() {
        xrustcore_net::is_local_ip(target.ip())
    } else {
        bind == target.ip()
    }
}

#[test]
fn loopback_checks_only_the_accepting_tcp_listener() {
    let matches = |bind: &str, target: &str| {
        is_loopback_destination(bind.parse().unwrap(), &target.parse().unwrap())
    };
    assert!(matches("127.0.0.1:80", "[::ffff:127.0.0.1]:80"));
    assert!(!matches("127.0.0.1:80", "127.0.0.2:80"));
    assert!(!matches("127.0.0.1:80", "[::1]:80"));
    assert!(matches("[::]:80", "127.0.0.1:80"));
    assert!(matches("0.0.0.0:80", "127.0.0.1:80"));
    assert!(!matches("0.0.0.0:80", "127.0.0.1:81"));
    assert!(!matches("0.0.0.0:80", "udp:127.0.0.1:80"));
}

pub(crate) fn endpoint(network: Network, addr: SocketAddr) -> Destination {
    Destination {
        network,
        address: addr.ip().to_canonical().into(),
        port: Port::new(addr.port()),
    }
}

fn masque_bound_addr(
    stream: &MemoryStreamConfig,
    local_addrs: &[SocketAddr],
) -> Option<(SocketAddr, Network)> {
    let alpn = stream
        .security_settings
        .as_ref()
        .and_then(|settings| {
            settings
                .unpack::<xrustcore_proto::xray::transport::internet::tls::Config>()
                .ok()
        })
        .map(|tls| tls.next_protocol)
        .unwrap_or_default();
    let has_h2 = alpn.iter().any(|protocol| protocol == "h2");
    let has_h3 = alpn.iter().any(|protocol| protocol == "h3");
    let use_h2 = has_h2 && !has_h3;
    if use_h2 {
        local_addrs.last().copied().map(|addr| (addr, Network::Tcp))
    } else {
        local_addrs
            .first()
            .copied()
            .map(|addr| (addr, Network::Udp))
    }
}
