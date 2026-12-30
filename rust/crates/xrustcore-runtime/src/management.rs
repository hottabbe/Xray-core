use std::{
    collections::HashSet,
    io,
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
};

#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
};

use futures_util::StreamExt;
use tokio::{net::TcpListener, sync::mpsc};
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
    core::{Config, InboundHandlerConfig, OutboundHandlerConfig},
};
use xrustcore_router::RouteContext;
use xrustcore_session::{Content, Inbound};

use crate::{
    RuntimeError, SettingsResult,
    config::{parse_ip, parse_outbound},
    dispatch::{Dispatcher, Outbound, OutboundHandler},
    geo::GeoAssets,
    inbound::InboundConfig,
    log::RuntimeLogger,
    observatory::observation_result,
    stats::Traffic,
    tagged::TaggedIo,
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
    tagged: Option<mpsc::Receiver<TaggedIo>>,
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
        inbounds: &[Arc<InboundConfig>],
        settings: HandlerSettings,
        log: Arc<RuntimeLogger>,
        dispatcher: Arc<Dispatcher>,
        observations: Option<Arc<ObservationStore>>,
    ) -> Result<Commander, RuntimeError> {
        let enabled = |service| self.services.contains(&service);
        let mut server = ApiServer {
            reflection: enabled(Service::Reflection),
            ..ApiServer::default()
        };
        if enabled(Service::Stats) {
            // Go exposes system statistics even with a no-op stats manager.
            server.stats = Some(
                settings
                    .stats
                    .clone()
                    .unwrap_or_else(|| Arc::new(StatsRegistry::new())),
            );
        }
        if enabled(Service::Handler) {
            server.handlers = Some(Arc::new(Handlers {
                inbounds: config.inbound.clone(),
                active_inbounds: inbounds.to_vec(),
                dispatcher: dispatcher.clone(),
                settings: Arc::new(settings),
                logger: log.clone(),
            }));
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
            server.routing_stats = Some(dispatcher.events.clone());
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
    tagged: Option<mpsc::Receiver<TaggedIo>>,
}

enum Incoming {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, Option<SocketPath>),
    Tagged(mpsc::Receiver<TaggedIo>),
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

impl Connected for TaggedIo {
    type ConnectInfo = ();

    fn connect_info(&self) {}
}

struct Handlers {
    inbounds: Vec<InboundHandlerConfig>,
    active_inbounds: Vec<Arc<InboundConfig>>,
    dispatcher: Arc<Dispatcher>,
    settings: Arc<HandlerSettings>,
    logger: Arc<RuntimeLogger>,
}

pub(crate) struct HandlerSettings {
    pub(crate) stats: Option<Arc<StatsRegistry>>,
    pub(crate) policy: Option<app::policy::Config>,
    pub(crate) system: app::policy::system_policy::Stats,
    pub(crate) env: xrustcore_util::PlatformEnv,
    pub(crate) observations: Vec<Arc<ObservationStore>>,
}

impl Handlers {
    fn inbound(&self, tag: &str) -> ApiResult<&InboundConfig> {
        self.active_inbounds
            .iter()
            .find(|inbound| inbound.tag == tag)
            .map(Arc::as_ref)
            .ok_or_else(|| Status::not_found("unknown inbound tag"))
    }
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
        Ok(self.dispatcher.routing.snapshot().configs.clone())
    }

    async fn inbound_users(&self, tag: &str, email: &str) -> ApiResult<Vec<User>> {
        self.inbound(tag)?.protocol.users(email)
    }

    async fn inbound_users_count(&self, tag: &str) -> ApiResult<i64> {
        self.inbound(tag)?.protocol.count()
    }

    async fn add_user(&self, tag: &str, user: User) -> ApiResult<()> {
        self.inbound(tag)?.add_user(user)
    }

    async fn remove_user(&self, tag: &str, email: &str) -> ApiResult<()> {
        self.inbound(tag)?.remove_user(email)
    }

    async fn add_outbound(&self, config: OutboundHandlerConfig) -> ApiResult<()> {
        let dispatcher = self.dispatcher.clone();
        let settings = self.settings.clone();
        let logger = self.logger.clone();
        tokio::task::spawn_blocking(move || {
            dispatcher.routing.add_outbound(config.clone(), || {
                let outbound = parse_outbound(&config, settings.policy.as_ref(), None, &settings.system,
                    &mut GeoAssets::new(&settings.env), &settings.env)
                    .map_err(|error| Status::invalid_argument(error.to_string()))?;
                if matches!(&outbound.handler, OutboundHandler::Vless(vless) if vless.reverse.is_some()) {
                    return Err(Status::unimplemented("dynamic VLESS reverse outbound"));
                }
                Ok(outbound)
            }, |outbound| {
                outbound.traffic = Traffic::outbound(settings.stats.as_deref(), &outbound.tag, &settings.system);
                outbound.start_warm(&dispatcher, logger);
            })
        }).await.map_err(|_| Status::internal("outbound update task failed"))?
    }

    async fn remove_outbound(&self, tag: &str) -> ApiResult<()> {
        let routing = self.dispatcher.routing.clone();
        let settings = self.settings.clone();
        let tag = tag.to_owned();
        let removed = tokio::task::spawn_blocking(move || {
            routing.remove_outbound(&tag, || {
                for store in &settings.observations {
                    store.remove(&tag);
                }
            })
        })
        .await
        .map_err(|_| Status::internal("outbound update task failed"))??;
        if let Some(warm) = removed.as_deref().and_then(Outbound::warm) {
            warm.shutdown().await;
        }
        if let Some(OutboundHandler::WireGuard(client)) = removed.as_deref().map(|o| &o.handler) {
            client.shutdown().await;
        }
        Ok(())
    }
}

struct Routing {
    dispatcher: Arc<Dispatcher>,
}

impl Routing {
    async fn update_rules(
        &self,
        edit: impl FnOnce(&mut app::router::Config, &mut std::collections::HashMap<String, String>)
        + Send
        + 'static,
    ) -> ApiResult<()> {
        let routing = self.dispatcher.routing.clone();
        tokio::task::spawn_blocking(move || routing.update_rules(edit))
            .await
            .map_err(|_| Status::internal("routing update task failed"))?
    }
}

#[async_trait]
impl RoutingBackend for Routing {
    async fn list_rules(&self) -> ApiResult<Vec<ListRuleItem>> {
        let table = self.dispatcher.routing.snapshot();
        let Some(config) = &table.config else {
            return Ok(Vec::new());
        };
        Ok(config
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
        let table = self.dispatcher.routing.snapshot();
        if table.config.is_none() {
            return Ok(BalancerMsg::default());
        }
        let unknown = || Status::not_found("unknown balancer tag");
        let (router, _) = table.compiled.as_ref().ok_or_else(unknown)?;
        let balancer = router.balancer(tag).ok_or_else(unknown)?;
        Ok(BalancerMsg {
            r#override: Some(OverrideInfo {
                target: router.override_target(tag).unwrap_or_default().into(),
            }),
            principle_target: Some(PrincipleTargetInfo {
                tag: balancer.principle_targets(self.dispatcher.health().as_ref()),
            }),
        })
    }

    async fn override_balancer_target(&self, tag: &str, target: &str) -> ApiResult<()> {
        let routing = self.dispatcher.routing.clone();
        let (tag, target) = (tag.to_owned(), target.to_owned());
        tokio::task::spawn_blocking(move || routing.set_override(&tag, &target))
            .await
            .map_err(|_| Status::internal("routing update task failed"))?
    }

    async fn add_rule(&self, config: app::router::Config, append: bool) -> ApiResult<()> {
        if !config.script.is_empty() {
            return Err(Status::invalid_argument("unsupported routing script"));
        }
        self.update_rules(move |current, overrides| {
            if !append {
                current.rule.clear();
                current.balancing_rule.clear();
                overrides.clear();
            }
            // Go reloads the rules and balancers without changing the domain strategy.
            current.rule.extend(config.rule);
            current.balancing_rule.extend(config.balancing_rule);
        })
        .await
    }

    async fn remove_rule(&self, tag: &str) -> ApiResult<()> {
        let tag = tag.to_owned();
        self.update_rules(move |config, _| config.rule.retain(|rule| rule.rule_tag != tag))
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
        let table = self.dispatcher.routing.snapshot();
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
        context.outbound_group_tags = route.balancer_tag.into_iter().map(str::to_owned).collect();
        Ok(context)
    }
}
