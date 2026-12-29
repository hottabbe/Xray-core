use std::{
    collections::HashSet,
    io,
    net::{Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
};

use futures_util::StreamExt;
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    net::TcpListener,
    sync::mpsc,
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use xrustcore_api::{
    ApiResult, ApiServer, HandlerBackend, RoutingBackend,
    routing::{BalancerMsg, ListRuleItem, OverrideInfo, PrincipleTargetInfo, RoutingContext},
    tonic::{
        Status,
        service::Routes,
        transport::{Server, server::Connected},
    },
};
use xrustcore_apps::{observatory::ObservationStore, stats::StatsRegistry};
use xrustcore_core::{CancellationToken, ComponentResult, async_trait};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    app::{self, commander, router::routing_rule::TargetTag},
    common::{net::Network as ProtoNetwork, protocol::User},
    core::{
        Config, InboundHandlerConfig, OutboundHandlerConfig,
        app::observatory::{HealthPingMeasurementResult, ObservationResult, OutboundStatus},
    },
    proxy::{hysteria, shadowsocks, shadowsocks_2022, trojan, vless, vmess},
};
use xrustcore_proxy::AsyncStream;
use xrustcore_router::RouteContext;
use xrustcore_session::{Content, Inbound};
use xrustcore_transport::StreamAddr;

use crate::{
    RuntimeError, SettingsResult,
    config::parse_ip,
    dispatch::{Dispatcher, Outbound, OutboundHandler},
    log::RuntimeLogger,
    stats::Traffic,
};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Service {
    Handler,
    Stats,
    Logger,
    Routing,
    Observatory,
    Reflection,
}

enum Listen {
    Tcp(String, u16),
    #[cfg(unix)]
    Unix(String),
    Tagged,
}

impl Listen {
    fn parse(value: &str) -> SettingsResult<Self> {
        if value.is_empty() {
            return Ok(Self::Tagged);
        }
        #[cfg(unix)]
        if value.starts_with('/')
            || (cfg!(any(target_os = "linux", target_os = "android")) && value.starts_with('@'))
        {
            if value.contains('\0') || matches!(value, "/" | "@") {
                return Err("invalid API Unix socket address".into());
            }
            return Ok(Self::Unix(value.to_owned()));
        }
        let invalid = || format!("invalid API listen address {value:?}: expected host:port");
        let (host, port) = value.rsplit_once(':').ok_or_else(invalid)?;
        let port = port.parse::<u16>().map_err(|_| invalid())?;
        let host = match host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            Some(address) if address.parse::<Ipv6Addr>().is_ok() => address,
            Some(_) => return Err(invalid().into()),
            None if host.is_empty() => "0.0.0.0",
            None if host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c)) =>
            {
                host
            }
            None => return Err(invalid().into()),
        };
        Ok(Self::Tcp(host.to_owned(), port))
    }
}

pub(crate) struct CommanderConfig {
    tag: String,
    listen: Listen,
    services: HashSet<Service>,
    tagged: Option<mpsc::Receiver<ApiIo>>,
}

impl CommanderConfig {
    pub(crate) fn parse(config: commander::Config) -> SettingsResult<Self> {
        if config.tag.is_empty() {
            return Err("API tag can't be empty.".into());
        }
        let listen = Listen::parse(&config.listen)?;
        let mut services = HashSet::new();
        for message in config.service {
            macro_rules! service {
                ($service:ident, $ty:ty) => {{
                    message.unpack::<$ty>()?;
                    Service::$service
                }};
            }
            let service = match message.r#type.as_str() {
                "xray.app.proxyman.command.Config" => {
                    service!(Handler, xrustcore_api::handler::Config)
                }
                "xray.app.stats.command.Config" => service!(Stats, xrustcore_api::stats::Config),
                "xray.app.log.command.Config" => service!(Logger, xrustcore_api::logger::Config),
                "xray.app.router.command.Config" => {
                    service!(Routing, xrustcore_api::routing::Config)
                }
                "xray.core.app.observatory.command.Config" => {
                    service!(Observatory, xrustcore_api::observatory::Config)
                }
                "xray.app.commander.ReflectionConfig" => {
                    service!(Reflection, commander::ReflectionConfig)
                }
                name => return Err(format!("unknown command service {name:?}").into()),
            };
            if !services.insert(service) {
                return Err(format!("duplicate command service {:?}", message.r#type).into());
            }
        }
        Ok(Self {
            tag: config.tag,
            listen,
            services,
            tagged: None,
        })
    }

    pub(crate) fn tagged_outbound(
        &mut self,
        stats: Option<&StatsRegistry>,
        policy: &app::policy::system_policy::Stats,
    ) -> Option<Outbound> {
        if !matches!(self.listen, Listen::Tagged) {
            return None;
        }
        let (send, receive) = mpsc::channel(4);
        self.tagged = Some(receive);
        Some(Outbound {
            tag: self.tag.clone(),
            handler: OutboundHandler::Management(send),
            traffic: Traffic::outbound(stats, &self.tag, policy),
        })
    }

    pub(crate) fn build(
        self,
        config: &Config,
        stats: Option<Arc<StatsRegistry>>,
        log: Arc<RuntimeLogger>,
        dispatcher: Arc<Dispatcher>,
        observations: Option<Arc<ObservationStore>>,
    ) -> Result<Commander, RuntimeError> {
        let enabled = |service| self.services.contains(&service);
        let mut server = ApiServer {
            reflection: enabled(Service::Reflection),
            ..ApiServer::default()
        };
        if enabled(Service::Handler) {
            server.handlers = Some(Arc::new(Handlers {
                inbounds: config.inbound.clone(),
                outbounds: config.outbound.clone(),
            }));
        }
        if enabled(Service::Stats) {
            // Go exposes system statistics even with a no-op stats manager.
            server.stats = Some(stats.unwrap_or_else(|| Arc::new(StatsRegistry::new())));
        }
        if enabled(Service::Logger) {
            server.logger = Some(Arc::new(move || {
                let log = log.clone();
                async move {
                    tokio::task::spawn_blocking(move || log.restart())
                        .await
                        .map_err(|_| Status::internal("logger restart task failed"))?
                        .map_err(|error| Status::internal(error.to_string()))
                }
            }));
        }
        if enabled(Service::Routing) {
            server.routing = Some(Arc::new(Routing { dispatcher }));
        }
        if enabled(Service::Observatory) {
            let observations = observations.ok_or_else(|| {
                RuntimeError::Config("observatory service requires an observatory".into())
            })?;
            server.observatory = Some(Arc::new(move || {
                let observations = observations.clone();
                async move { Ok(observation_result(&observations)) }
            }));
        }
        Ok(Commander {
            listen: self.listen,
            server,
            tagged: self.tagged,
        })
    }
}

pub(crate) struct Commander {
    listen: Listen,
    server: ApiServer,
    tagged: Option<mpsc::Receiver<ApiIo>>,
}

enum Incoming {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, Option<SocketPath>),
    Tagged(mpsc::Receiver<ApiIo>),
}

#[cfg(unix)]
struct SocketPath {
    path: PathBuf,
    created: fs::Metadata,
}

#[cfg(unix)]
impl Drop for SocketPath {
    fn drop(&mut self) {
        // Never unlink an existing socket during bind or a replacement placed
        // at the path while this instance was running.
        if let Ok(current) = fs::symlink_metadata(&self.path)
            && current.dev() == self.created.dev()
            && current.ino() == self.created.ino()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) struct BoundApi {
    incoming: Incoming,
    routes: Routes,
    cancel: CancellationToken,
    pub(crate) addr: Option<SocketAddr>,
}

impl Commander {
    pub(crate) async fn bind(self, cancel: CancellationToken) -> SettingsResult<BoundApi> {
        let routes = self.server.routes(cancel.clone())?;
        let (incoming, addr) = match self.listen {
            Listen::Tcp(host, port) => {
                let listener = TcpListener::bind((host.as_str(), port))
                    .await
                    .map_err(|error| {
                        format!("could not bind API listen {host:?}:{port}: {error}")
                    })?;
                let addr = listener.local_addr()?;
                (Incoming::Tcp(listener), Some(addr))
            }
            #[cfg(unix)]
            Listen::Unix(path) => {
                let listener = xrustcore_net::listen_unix(&path)
                    .map_err(|error| format!("could not bind API listen {path:?}: {error}"))?;
                let cleanup = if path.starts_with('/') {
                    let created = fs::symlink_metadata(&path)?;
                    if !created.file_type().is_socket() {
                        return Err("API Unix socket path changed during bind".into());
                    }
                    Some(SocketPath {
                        created,
                        path: path.into(),
                    })
                } else {
                    None
                };
                (Incoming::Unix(listener, cleanup), None)
            }
            Listen::Tagged => {
                let receive = self.tagged.ok_or("missing tagged API listener")?;
                (Incoming::Tagged(receive), None)
            }
        };
        Ok(BoundApi {
            incoming,
            routes,
            cancel,
            addr,
        })
    }
}

impl BoundApi {
    pub(crate) async fn serve(self) -> ComponentResult {
        let router = Server::builder().add_routes(self.routes);
        match self.incoming {
            Incoming::Tcp(listener) => {
                router
                    .serve_with_incoming_shutdown(
                        TcpListenerStream::new(listener),
                        self.cancel.cancelled_owned(),
                    )
                    .await?;
            }
            #[cfg(unix)]
            Incoming::Unix(listener, _cleanup) => {
                router
                    .serve_with_incoming_shutdown(
                        tokio_stream::wrappers::UnixListenerStream::new(listener),
                        self.cancel.cancelled_owned(),
                    )
                    .await?;
            }
            Incoming::Tagged(receive) => {
                router
                    .serve_with_incoming_shutdown(
                        ReceiverStream::new(receive).map(Ok::<_, io::Error>),
                        self.cancel.cancelled_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

/// One end of the in-memory TCP-like stream connecting the routed outbound
/// to tonic's incoming queue.
pub(crate) struct ApiIo(DuplexStream);

impl ApiIo {
    pub(crate) fn connect(send: &mpsc::Sender<Self>) -> io::Result<Self> {
        let permit = send.try_reserve().map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "tagged API not accepting connections",
            )
        })?;
        let (client, server) = tokio::io::duplex(16 * 1024);
        permit.send(Self(server));
        Ok(Self(client))
    }
}

impl Connected for ApiIo {
    type ConnectInfo = ();

    fn connect_info(&self) {}
}

impl AsyncStream for ApiIo {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

impl AsyncRead for ApiIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ApiIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct Handlers {
    inbounds: Vec<InboundHandlerConfig>,
    outbounds: Vec<OutboundHandlerConfig>,
}

#[async_trait]
impl HandlerBackend for Handlers {
    async fn list_inbounds(&self, only_tags: bool) -> ApiResult<Vec<InboundHandlerConfig>> {
        if only_tags {
            return Ok(self
                .inbounds
                .iter()
                .map(|inbound| InboundHandlerConfig {
                    tag: inbound.tag.clone(),
                    ..Default::default()
                })
                .collect());
        }
        Ok(self.inbounds.clone())
    }

    async fn list_outbounds(&self) -> ApiResult<Vec<OutboundHandlerConfig>> {
        Ok(self.outbounds.clone())
    }

    async fn inbound_users(&self, tag: &str, email: &str) -> ApiResult<Vec<User>> {
        let settings = self
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == tag)
            .ok_or_else(|| Status::not_found("unknown inbound tag"))?
            .proxy_settings
            .as_ref()
            .ok_or_else(|| Status::internal("missing inbound proxy settings"))?;
        macro_rules! users {
            ($ty:ty, $field:ident) => {
                settings
                    .unpack::<$ty>()
                    .map_err(|_| Status::internal("invalid inbound proxy settings"))?
                    .$field
            };
        }
        let mut users = match settings.r#type.as_str() {
            "xray.proxy.vless.inbound.Config" => users!(vless::inbound::Config, users),
            "xray.proxy.vmess.inbound.Config" => users!(vmess::inbound::Config, user),
            "xray.proxy.trojan.ServerConfig" => users!(trojan::ServerConfig, users),
            "xray.proxy.shadowsocks.ServerConfig" => users!(shadowsocks::ServerConfig, users),
            "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
                users!(shadowsocks_2022::MultiUserServerConfig, users)
            }
            "xray.proxy.hysteria.ServerConfig" => users!(hysteria::ServerConfig, users),
            _ => return Err(Status::failed_precondition("proxy is not a UserManager")),
        };
        if !email.is_empty() {
            users.retain(|user| user.email.eq_ignore_ascii_case(email));
        }
        Ok(users)
    }
}

struct Routing {
    dispatcher: Arc<Dispatcher>,
}

impl Routing {
    async fn update_rules(
        &self,
        edit: impl FnOnce(&mut app::router::Config) + Send + 'static,
    ) -> ApiResult<()> {
        let routing = self
            .dispatcher
            .routing
            .clone()
            .ok_or_else(|| Status::failed_precondition("routing app is not configured"))?;
        tokio::task::spawn_blocking(move || routing.update(edit))
            .await
            .map_err(|_| Status::internal("routing update task failed"))?
            .map_err(|error| Status::invalid_argument(error.to_string()))
    }
}

#[async_trait]
impl RoutingBackend for Routing {
    async fn list_rules(&self) -> ApiResult<Vec<ListRuleItem>> {
        let Some(routing) = &self.dispatcher.routing else {
            return Ok(Vec::new());
        };
        Ok(routing
            .snapshot()
            .config
            .rule
            .iter()
            .map(|rule| ListRuleItem {
                // Go lists an empty outbound tag for rules targeting a balancer.
                tag: match &rule.target_tag {
                    Some(TargetTag::Tag(tag)) => tag.clone(),
                    _ => String::new(),
                },
                rule_tag: rule.rule_tag.clone(),
            })
            .collect())
    }

    async fn get_balancer_info(&self, tag: &str) -> ApiResult<BalancerMsg> {
        let Some(routing) = &self.dispatcher.routing else {
            return Ok(BalancerMsg::default());
        };
        let table = routing.snapshot();
        let balancer = table
            .compiled
            .as_ref()
            .and_then(|(router, _)| router.balancer(tag))
            .ok_or_else(|| Status::not_found("unknown balancer tag"))?;
        Ok(BalancerMsg {
            r#override: Some(OverrideInfo::default()),
            principle_target: Some(PrincipleTargetInfo {
                tag: balancer.candidates().to_vec(),
            }),
        })
    }

    async fn add_rule(&self, config: app::router::Config, append: bool) -> ApiResult<()> {
        if !config.script.is_empty() {
            return Err(Status::invalid_argument("unsupported routing script"));
        }
        self.update_rules(move |current| {
            if !append {
                current.rule.clear();
                current.balancing_rule.clear();
            }
            // Go reloads the rules and balancers without changing the domain strategy.
            current.rule.extend(config.rule);
            current.balancing_rule.extend(config.balancing_rule);
        })
        .await
    }

    async fn remove_rule(&self, tag: &str) -> ApiResult<()> {
        let tag = tag.to_owned();
        self.update_rules(move |config| config.rule.retain(|rule| rule.rule_tag != tag))
            .await
    }

    async fn test_route(&self, mut context: RoutingContext) -> ApiResult<RoutingContext> {
        if context.source_i_ps.len() > 1 || context.local_i_ps.len() > 1 {
            return Err(Status::unimplemented(
                "TestRoute supports one source and local IP each",
            ));
        }
        let network = match ProtoNetwork::try_from(context.network) {
            Ok(ProtoNetwork::Tcp) => Network::Tcp,
            Ok(ProtoNetwork::Udp) => Network::Udp,
            // The runtime's network conditions can only match TCP or UDP.
            Ok(ProtoNetwork::Unix | ProtoNetwork::Unknown) => Network::Unix,
            Err(_) => return Err(Status::invalid_argument("invalid routing network")),
        };
        let parse = |bytes: &Vec<u8>| {
            parse_ip(bytes).map_err(|_| Status::invalid_argument("invalid routing IP address"))
        };
        let endpoint = |address, port| Destination {
            network,
            address,
            port: Port::new(port as u16),
        };
        let origin = |ips: &[Vec<u8>], port| {
            let ip = ips.first().map(parse).transpose()?;
            Ok::<_, Status>(Some(endpoint(
                ip.map_or_else(|| Address::Domain(String::new()), Address::from),
                port,
            )))
        };
        let inbound = Inbound {
            tag: context.inbound_tag.clone(),
            source: origin(&context.source_i_ps, context.source_port)?,
            local: origin(&context.local_i_ps, context.local_port)?,
            vless_route: Some(Port::new(context.vless_route as u16)),
            ..Default::default()
        };
        let ips = context
            .target_i_ps
            .iter()
            .map(parse)
            .collect::<ApiResult<Vec<_>>>()?;
        let target = endpoint(
            Address::Domain(context.target_domain.clone()),
            context.target_port,
        );
        let content = Content {
            protocol: context.protocol.clone(),
            ..Default::default()
        };
        let no_match = || Status::not_found("no matching route");
        let table = self
            .dispatcher
            .routing
            .as_ref()
            .map(|routing| routing.snapshot())
            .ok_or_else(no_match)?;
        let router = table.compiled.as_ref().ok_or_else(no_match)?;
        let route = self
            .dispatcher
            .match_route(
                router,
                RouteContext {
                    inbound: Some(&inbound),
                    user: Some(&context.user),
                    target: Some(&target),
                    resolved_target_ips: (!ips.is_empty()).then_some(&ips),
                    content: Some(&content),
                    ..Default::default()
                },
            )
            .await;
        if route.used_default {
            return Err(no_match());
        }
        context.outbound_tag = route.outbound_tag.to_owned();
        Ok(context)
    }
}

fn observation_result(store: &ObservationStore) -> ObservationResult {
    fn unix_seconds(time: SystemTime) -> i64 {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |time| signed(time.as_secs().into()))
    }
    fn nanos(time: Duration) -> i64 {
        signed(time.as_nanos())
    }
    fn signed(value: u128) -> i64 {
        i64::try_from(value).unwrap_or(i64::MAX)
    }
    let snapshot = store.snapshot(tokio::time::Instant::now().into_std());
    ObservationResult {
        status: snapshot
            .statuses
            .into_iter()
            .map(|status| OutboundStatus {
                alive: status.alive,
                delay: status.delay.map_or_else(
                    || if status.burst.is_some() { 0 } else { 99999999 },
                    |delay| signed(delay.as_millis()),
                ),
                last_error_reason: status.last_error.unwrap_or_default(),
                outbound_tag: status.outbound_tag,
                last_seen_time: status.last_seen.map_or(0, unix_seconds),
                last_try_time: unix_seconds(status.last_try),
                health_ping: status.burst.map(|stats| HealthPingMeasurementResult {
                    all: signed(stats.all.into()),
                    fail: signed(stats.fail.into()),
                    deviation: nanos(stats.deviation),
                    average: nanos(stats.average),
                    max: nanos(stats.max),
                    min: nanos(stats.min),
                }),
            })
            .collect(),
    }
}
