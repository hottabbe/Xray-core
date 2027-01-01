use std::{
    collections::{BTreeMap, HashSet},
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
use tokio::{
    net::TcpListener,
    sync::{OnceCell, mpsc},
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
    core::{InboundHandlerConfig, OutboundHandlerConfig},
};
use xrustcore_proxy::vless::reverse::PublicPortal;
use xrustcore_router::RouteContext;
use xrustcore_session::{Content, Inbound};

use crate::{
    RuntimeError, SettingsResult,
    config::{parse_inbound, parse_ip, parse_outbound},
    dispatch::{Dispatcher, Outbound, OutboundHandler},
    geo::GeoAssets,
    inbound::{ActiveInbound, InboundConfig, InboundManager},
    log::RuntimeLogger,
    observatory::observation_result,
    reverse::ReversePortal,
    stats::{SystemStats, Traffic},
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
            sender: Default::default(),
            tag: self.tag.clone(),
            handler: OutboundHandler::Management(send),
            traffic: Traffic::outbound(stats, &self.tag, policy),
        })
    }

    pub(crate) fn build(
        self,
        inbounds: Arc<InboundManager>,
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
            server.stats = Some(Arc::new(SystemStats(
                settings
                    .stats
                    .clone()
                    .unwrap_or_else(|| Arc::new(StatsRegistry::new())),
            )));
        }
        if enabled(Service::Handler) {
            server.handlers = Some(Arc::new(Handlers {
                inbounds,
                dispatcher: dispatcher.clone(),
                settings: Arc::new(settings),
                logger: log.clone(),
            }));
        }
        if enabled(Service::Logger) {
            let log = log.clone();
            server.logger = Some(Arc::new(move || {
                let log = log.clone();
                async move {
                    tokio::task::spawn_blocking(move || log.restart())
                        .await
                        .map_err(|_| Status::internal("logger restart task failed"))?
                        .map_err(|error| {
                            Status::unknown(format!(
                                "app/log/command: failed to start logger > {error}"
                            ))
                        })
                }
            }));
        }
        if enabled(Service::Routing) {
            server.routing = Some(Arc::new(Routing {
                dispatcher,
                logger: log.clone(),
            }));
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
pub(crate) struct SocketPath {
    path: PathBuf,
    created: fs::Metadata,
}

#[cfg(unix)]
impl SocketPath {
    pub(crate) fn capture(path: &str) -> io::Result<Option<Self>> {
        if !path.starts_with('/') {
            return Ok(None);
        }
        let created = fs::symlink_metadata(path)?;
        if !created.file_type().is_socket() {
            return Err(io::Error::other("Unix socket path changed during bind"));
        }
        Ok(Some(Self {
            created,
            path: path.into(),
        }))
    }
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
                let cleanup = SocketPath::capture(&path)?;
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

#[derive(Clone)]
struct Handlers {
    inbounds: Arc<InboundManager>,
    dispatcher: Arc<Dispatcher>,
    settings: Arc<HandlerSettings>,
    logger: Arc<RuntimeLogger>,
}

pub(crate) struct HandlerSettings {
    pub(crate) stats: Option<Arc<StatsRegistry>>,
    pub(crate) policy: Option<app::policy::Config>,
    pub(crate) system: app::policy::system_policy::Stats,
    pub(crate) env: xrustcore_util::PlatformEnv,
    pub(crate) registry: Option<xrustcore_geodata::GeoRegistry>,
    pub(crate) dns_may_use_system_resolver: bool,
    pub(crate) observations: Vec<Arc<ObservationStore>>,
}

impl Handlers {
    /// Once an edit starts, complete its publication or cleanup even if the
    /// caller disconnects. Shutdown takes the same lock after cancellation.
    async fn edit<F>(
        &self,
        action: impl FnOnce(Self, CancellationToken) -> F + Send + 'static,
    ) -> ApiResult<()>
    where
        F: Future<Output = ApiResult<()>> + Send + 'static,
    {
        let edit = self.inbounds.edits.clone().lock_owned().await;
        let cancel = self.running()?.clone();
        let handlers = self.clone();
        tokio::spawn(async move {
            let _edit = edit;
            action(handlers, cancel).await
        })
        .await
        .map_err(|_| Status::internal("handler update task failed"))?
    }

    fn inbound(&self, tag: &str) -> ApiResult<Arc<InboundConfig>> {
        self.inbounds
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|inbound| !tag.is_empty() && inbound.config.tag == tag)
            .map(|inbound| inbound.inbound.clone())
            .ok_or_else(|| Status::unknown(format!(
                "app/proxyman/command: failed to get handler: {tag} > app/proxyman/inbound: handler not found: {tag}"
            )))
    }

    fn running(&self) -> ApiResult<&CancellationToken> {
        self.inbounds
            .running
            .get()
            .filter(|cancel| !cancel.is_cancelled())
            .ok_or_else(|| Status::unavailable("runtime is stopping"))
    }

    async fn bind_inbound(
        &self,
        config: InboundHandlerConfig,
        cancel: CancellationToken,
    ) -> ApiResult<()> {
        if config.proxy_settings.is_none() {
            return Err(Status::unknown("core: missing inbound proxy configuration"));
        }
        let cancel = cancel.child_token();
        if !config.tag.is_empty() && self.inbound(&config.tag).is_ok() {
            return Err(Status::unknown(format!(
                "app/proxyman/inbound: existing tag found: {}",
                config.tag
            )));
        }
        let settings = self.settings.clone();
        let (config, mut inbound) = tokio::task::spawn_blocking(move || {
            let inbound = parse_inbound(
                &config,
                settings.policy.as_ref(),
                None,
                &settings.system,
                &mut GeoAssets::new(&settings.env).with_registry(settings.registry.clone()),
                &settings.env,
                settings.dns_may_use_system_resolver,
            )
            .map_err(|error| Status::unknown(error.to_string()))?;
            Ok::<_, Status>((config, Arc::new(inbound)))
        })
        .await
        .map_err(|_| Status::internal("inbound build task failed"))??;
        if inbound.protocol.snapshot().requires_startup_platform() {
            return Err(Status::unknown("TUN requires startup platform setup"));
        }
        let bound = inbound
            .bind(&self.dispatcher, &self.logger, None, &cancel)
            .await
            .map_err(|error| Status::unknown(error.to_string()))?;
        let portals = inbound.protocol.reverse_portals();
        let handlers = self.clone();
        let registered = tokio::task::spawn_blocking(move || {
            handlers.running()?;
            handlers.attach_portals(&portals)
        })
        .await
        .unwrap_or_else(|_| Err(Status::internal("reverse portal add task failed")));
        if let Err(error) = registered {
            cancel.cancel();
            bound.close().await;
            return Err(error);
        }
        // Transport listeners can retain the inbound for live authentication.
        // Publish counters on their shared config only after every bind succeeds.
        Arc::make_mut(&mut inbound).traffic = Traffic::inbound(
            self.settings.stats.as_deref(),
            &config.tag,
            &self.settings.system,
        );
        self.inbounds
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ActiveInbound::start(
                config,
                inbound,
                bound,
                self.dispatcher.clone(),
                self.logger.clone(),
                cancel,
            ));
        Ok(())
    }

    async fn close_inbound(&self, tag: &str) -> ApiResult<()> {
        let inbound = self
            .inbound(tag)
            .map_err(|_| Status::unknown(crate::routing::NO_CLUE))?;
        if inbound.protocol.snapshot().requires_startup_platform() {
            return Err(Status::unknown("TUN is owned by startup platform setup"));
        }
        let portals = inbound.protocol.reverse_portals();
        let handlers = self.clone();
        tokio::task::spawn_blocking(move || handlers.detach_portals(&portals))
            .await
            .map_err(|_| Status::internal("reverse portal remove task failed"))??;
        let inbound = {
            let mut entries = self
                .inbounds
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let index = entries
                .iter()
                .position(|entry| Arc::ptr_eq(&entry.inbound, &inbound))
                .ok_or_else(|| Status::internal("inbound disappeared during removal"))?;
            entries[index].cancel();
            entries.remove(index)
        };
        inbound
            .close()
            .await
            .map_err(|error| Status::internal(error.to_string()))
    }

    fn attach_portals(&self, portals: &[Arc<PublicPortal>]) -> ApiResult<()> {
        if portals.is_empty() {
            return Ok(());
        }
        let snapshot = self.dispatcher.routing.snapshot();
        let mut groups = BTreeMap::new();
        for portal in portals {
            let tag = portal.tag();
            if groups.contains_key(tag) {
                continue;
            }
            let group = match snapshot.tagged(tag).map(|outbound| &outbound.handler) {
                Some(OutboundHandler::ReversePortal(portal)) => portal.clone(),
                Some(_) => {
                    return Err(Status::unknown(format!(
                        "reverse portal conflicts with outbound {tag:?}"
                    )));
                }
                None if snapshot.default.is_none() => {
                    return Err(Status::unknown("VLESS reverse requires a default outbound"));
                }
                None => Arc::default(),
            };
            groups.insert(tag, group);
        }
        let mut added = Vec::new();
        for (&tag, group) in &groups {
            if snapshot.tagged(tag).is_none() {
                if let Err(error) = self.register_portal(tag, group.clone()) {
                    for tag in added {
                        self.unregister_portal(tag)?;
                    }
                    return Err(error);
                }
                added.push(tag);
            }
        }
        for portal in portals {
            groups[portal.tag()].attach(portal.clone());
        }
        Ok(())
    }

    fn detach_portals(&self, portals: &[Arc<PublicPortal>]) -> ApiResult<()> {
        let snapshot = self.dispatcher.routing.snapshot();
        let groups: BTreeMap<_, _> = portals
            .iter()
            .filter_map(|portal| {
                let tag = portal.tag();
                let OutboundHandler::ReversePortal(group) = &snapshot.tagged(tag)?.handler else {
                    return None;
                };
                Some((tag, group))
            })
            .collect();
        let mut removed = Vec::new();
        for (&tag, group) in &groups {
            if group.all_in(portals) {
                if let Err(error) = self.unregister_portal(tag) {
                    for (tag, group) in removed {
                        self.register_portal(tag, group)?;
                    }
                    return Err(error);
                }
                removed.push((tag, (*group).clone()));
            }
        }
        for portal in portals {
            if let Some(group) = groups.get(portal.tag()) {
                group.detach(portal);
            } else {
                portal.close();
            }
        }
        Ok(())
    }

    fn register_portal(&self, tag: &str, portal: Arc<ReversePortal>) -> ApiResult<()> {
        self.dispatcher.routing.add_outbound(
            OutboundHandlerConfig {
                tag: tag.into(),
                ..Default::default()
            },
            || {
                Ok(Outbound {
                    sender: Default::default(),
                    tag: tag.into(),
                    handler: OutboundHandler::ReversePortal(portal),
                    traffic: Traffic::disabled(),
                })
            },
            |outbound| {
                outbound.traffic =
                    Traffic::outbound(self.settings.stats.as_deref(), tag, &self.settings.system)
            },
        )
    }

    fn unregister_portal(&self, tag: &str) -> ApiResult<()> {
        self.dispatcher
            .routing
            .remove_outbound(tag, || {
                for store in &self.settings.observations {
                    store.remove(tag);
                }
            })
            .map(|_| ())
    }
}

#[async_trait]
impl HandlerBackend for Handlers {
    async fn add_inbound(&self, config: InboundHandlerConfig) -> ApiResult<()> {
        self.edit(
            move |handlers, cancel| async move { handlers.bind_inbound(config, cancel).await },
        )
        .await
    }

    async fn remove_inbound(&self, tag: &str) -> ApiResult<()> {
        let tag = tag.to_owned();
        self.edit(move |handlers, _| async move { handlers.close_inbound(&tag).await })
            .await
    }

    async fn list_inbounds(&self, only_tags: bool) -> ApiResult<Vec<InboundHandlerConfig>> {
        Ok(self
            .inbounds
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|inbound| {
                if only_tags {
                    InboundHandlerConfig {
                        tag: inbound.config.tag.clone(),
                        ..Default::default()
                    }
                } else {
                    inbound.config.clone()
                }
            })
            .collect())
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
        let tag = tag.to_owned();
        self.edit(move |handlers, _| async move {
            let inbound = handlers.inbound(&tag)?;
            if let crate::inbound::Protocol::WireGuard(server) =
                inbound.protocol.snapshot().as_ref()
            {
                crate::users::ensure_user_account(&user)?;
                return server
                    .add_user(user)
                    .await
                    .map_err(|error| Status::unknown(error.message()));
            }
            tokio::task::spawn_blocking(move || {
                inbound.add_user(user, |portals| handlers.attach_portals(portals))
            })
            .await
            .map_err(|_| Status::internal("inbound user add task failed"))?
        })
        .await
    }

    async fn remove_user(&self, tag: &str, email: &str) -> ApiResult<()> {
        let (tag, email) = (tag.to_owned(), email.to_owned());
        self.edit(move |handlers, _| async move {
            let inbound = handlers.inbound(&tag)?;
            if let crate::inbound::Protocol::WireGuard(server) =
                inbound.protocol.snapshot().as_ref()
            {
                return server
                    .remove_user(email)
                    .await
                    .map_err(|error| Status::unknown(error.message()));
            }
            tokio::task::spawn_blocking(move || {
                inbound.remove_user(&email, |portals| handlers.detach_portals(portals))
            })
            .await
            .map_err(|_| Status::internal("inbound user remove task failed"))?
        })
        .await
    }

    async fn add_outbound(&self, config: OutboundHandlerConfig) -> ApiResult<()> {
        if config.proxy_settings.is_none() {
            return Err(Status::unknown(
                "core: missing outbound proxy configuration",
            ));
        }
        self.edit(move |handlers, cancel| async move {
            let dispatcher = handlers.dispatcher.clone();
            let settings = handlers.settings.clone();
            let logger = handlers.logger.clone();
            tokio::task::spawn_blocking(move || {
                dispatcher.routing.add_outbound(
                    config.clone(),
                    || {
                        parse_outbound(
                            &config,
                            settings.policy.as_ref(),
                            None,
                            &settings.system,
                            &mut GeoAssets::new(&settings.env)
                                .with_registry(settings.registry.clone()),
                            &settings.env,
                        )
                        .map_err(|error| Status::unknown(error.to_string()))
                    },
                    |outbound| {
                        outbound.traffic = Traffic::outbound(
                            settings.stats.as_deref(),
                            &outbound.tag,
                            &settings.system,
                        );
                        outbound.start_warm(&dispatcher, logger.clone());
                        outbound.start_reverse(&dispatcher, logger, &cancel);
                    },
                )
            })
            .await
            .map_err(|_| Status::internal("outbound add task failed"))?
        })
        .await
    }

    async fn remove_outbound(&self, tag: &str) -> ApiResult<()> {
        if tag.is_empty() {
            return Err(Status::unknown(crate::routing::NO_CLUE));
        }
        let tag = tag.to_owned();
        self.edit(move |handlers, _| async move {
            let routing = handlers.dispatcher.routing.clone();
            let settings = handlers.settings.clone();
            let removed = tokio::task::spawn_blocking(move || {
                if matches!(
                    routing
                        .snapshot()
                        .tagged(&tag)
                        .map(|outbound| &outbound.handler),
                    Some(OutboundHandler::ReversePortal(_))
                ) {
                    return Err(Status::unknown(
                        "remove the VLESS reverse users or their inbound",
                    ));
                }
                routing.remove_outbound(&tag, || {
                    for store in &settings.observations {
                        store.remove(&tag);
                    }
                })
            })
            .await
            .map_err(|_| Status::internal("outbound remove task failed"))??;
            if let Some(outbound) = removed {
                outbound
                    .stop_reverse()
                    .await
                    .map_err(|error| Status::unknown(error.to_string()))?;
                outbound.stop_preconnects().await;
                if let OutboundHandler::WireGuard(client) = &outbound.handler {
                    client.shutdown().await;
                }
                if let OutboundHandler::Proxy(proxy) = &outbound.handler {
                    proxy.close();
                }
            }
            Ok(())
        })
        .await
    }
}

struct Routing {
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
}

impl Routing {
    async fn update_rules(
        &self,
        retain_webhooks: bool,
        edit: impl FnOnce(
            &mut app::router::Config,
            &mut std::collections::HashMap<String, String>,
        ) -> ApiResult<()>
        + Send
        + 'static,
    ) -> ApiResult<()> {
        let routing = self.dispatcher.routing.clone();
        tokio::task::spawn_blocking(move || routing.update_rules(retain_webhooks, edit))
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
        let unknown = || Status::unknown("app/router: cannot find tag");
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
        self.update_rules(append, move |current, overrides| {
            if !append {
                current.rule.clear();
                current.balancing_rule.clear();
                overrides.clear();
            }
            // Go reloads rules and balancers without changing the domain strategy or script.
            current.rule.extend(config.rule);
            current.balancing_rule.extend(config.balancing_rule);
            Ok(())
        })
        .await
    }

    async fn remove_rule(&self, tag: &str) -> ApiResult<()> {
        let tag = tag.to_owned();
        self.update_rules(true, move |config, _| {
            if tag.is_empty() {
                return Err(Status::unknown("app/router: empty tag name!"));
            }
            config.rule.retain(|rule| rule.rule_tag != tag);
            Ok(())
        })
        .await
    }

    async fn test_route(&self, context: RoutingContext) -> ApiResult<RoutingContext> {
        self.test_route_with_projection(context, true).await
    }

    async fn test_route_with_projection(
        &self,
        mut context: RoutingContext,
        target_ips: bool,
    ) -> ApiResult<RoutingContext> {
        use app::router::config::DomainStrategy;

        let table = self.dispatcher.routing.snapshot();
        let network = match ProtoNetwork::try_from(context.network) {
            Ok(ProtoNetwork::Tcp) => Network::Tcp,
            Ok(ProtoNetwork::Udp) => Network::Udp,
            // The runtime's network conditions can only match TCP or UDP.
            _ => Network::Unix,
        };
        let endpoint = |address, port| Destination {
            network,
            address,
            port: Port::new(port as u16),
        };
        let addresses = |ips: &[Vec<u8>]| {
            ips.iter()
                .filter_map(|bytes| parse_ip(bytes).ok())
                .collect::<Vec<_>>()
        };
        let source_ips = addresses(&context.source_i_ps);
        let local_ips = addresses(&context.local_i_ps);
        let origin = |ips: &[Vec<u8>], port| {
            let ip = ips.first().and_then(|bytes| parse_ip(bytes).ok());
            Some(endpoint(
                ip.map_or_else(|| Address::Domain(String::new()), Address::from),
                port,
            ))
        };
        let inbound = Inbound {
            tag: context.inbound_tag.clone(),
            source: origin(&context.source_i_ps, context.source_port),
            local: origin(&context.local_i_ps, context.local_port),
            vless_route: Some(Port::new(context.vless_route as u16)),
            ..Default::default()
        };
        let ips = addresses(&context.target_i_ps);
        let target = endpoint(
            Address::Domain(context.target_domain.clone()),
            context.target_port,
        );
        let mut content = Content {
            protocol: context.protocol.clone(),
            ..Default::default()
        };
        for (key, value) in &context.attributes {
            content.attributes.insert(key.clone(), value.clone());
        }
        let no_match = || Status::unknown(crate::routing::NO_CLUE);
        let route_context = RouteContext {
            inbound: Some(&inbound),
            user: Some(&context.user),
            user_level: context.user_level as u16,
            target: Some(&target),
            source_ips: Some(&source_ips),
            local_ips: Some(&local_ips),
            resolved_target_ips: (!ips.is_empty()).then_some(&ips),
            content: Some(&content),
            ..Default::default()
        };
        if let Some(script) = table.script.as_ref() {
            let mut input = crate::routing::script_input(&route_context);
            // Unlike the static matcher, Lua distinguishes NetworkUnknown from NetworkUNIX.
            input.network = context.network;
            let router = table.compiled.as_ref().map(|(router, _)| router);
            let health = self.dispatcher.health();
            match script.pick_route(input, router, health.as_ref()).await {
                Ok(Some(route)) => {
                    context.outbound_tag = route.outbound_tag;
                    context.outbound_group_tags = Vec::new();
                    return Ok(context);
                }
                Ok(None) => return Err(no_match()),
                Err(error) => {
                    return Err(Status::unknown(error.to_string()));
                }
            }
        }
        let (router, strategy) = table.compiled.as_ref().ok_or_else(no_match)?;
        let health = || self.dispatcher.health();
        let resolved = OnceCell::new();
        let lookup = || {
            resolved.get_or_init(|| async {
                self.dispatcher
                    .dns
                    .resolve_ip(&context.target_domain)
                    .await
                    .ok()
            })
        };
        let match_original = || router.match_route_with_health_provider(&route_context, health);
        let match_with_lookup = || async {
            router
                .match_route_on_demand_with_health(
                    RouteContext {
                        resolved_target_ips: None,
                        ..route_context
                    },
                    || async { Some(lookup().await.clone().unwrap_or_else(|| ips.clone())) },
                    health,
                )
                .await
        };
        let (route, resolve) = match (strategy, route_context.domain()) {
            (DomainStrategy::IpOnDemand, Some(_)) => (match_with_lookup().await, true),
            (DomainStrategy::IpIfNonMatch, Some(_)) => {
                let route = match_original();
                if route.rule_index.is_none() {
                    (match_with_lookup().await, true)
                } else {
                    (route, false)
                }
            }
            _ => (match_original(), false),
        };
        if route.used_default {
            if route.balancer_tag.is_some() {
                return Err(Status::unknown(
                    "app/router: balancing strategy returns empty tag",
                ));
            }
            return Err(no_match());
        }
        if let Some(index) = route.rule_index {
            table.fire_test_route(index, &context, route.outbound_tag, &self.logger);
        }
        if resolve
            && target_ips
            && let Some(resolved) = lookup().await
        {
            context.target_i_ps = resolved
                .iter()
                .map(|ip| match ip {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                })
                .collect();
        }
        context.outbound_tag = route.outbound_tag.to_owned();
        // Go's static Router.PickRoute reports the picked outbound, even for
        // balancers, and does not populate OutboundGroupTags.
        context.outbound_group_tags.clear();
        Ok(context)
    }
}
