mod version;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use xrustcore_apps::{
    log::{DnsOutput, Level, LogConfig, LogOutput},
    observatory::ObservationStore,
    stats::StatsRegistry,
};
use xrustcore_dns::FakeDnsHolder;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    Name, TypedMessage, TypedMessageError,
    xray::{
        app::{
            self, log::LogType, policy::system_policy::Stats, proxyman::ReceiverConfig,
            proxyman::SenderConfig,
        },
        common::{
            log::Severity,
            net::{IpOrDomain, Network as ProtoNetwork, PortRange, ip_or_domain},
            protocol::User,
        },
        core::{Config, InboundHandlerConfig, OutboundHandlerConfig, app::observatory},
        proxy::{
            dokodemo, freedom, http, hysteria as hysteria_proxy, loopback, masque as masque_proto,
            shadowsocks, shadowsocks_2022, socks, trojan, vless, vmess,
        },
        transport::internet::{
            DomainStrategy, StreamConfig, headers, hysteria, masque as masque_transport, tls,
            xdrive,
        },
    },
};
use xrustcore_proxy::{
    http::{HttpProxyClientConfig, server::HttpServerConfig},
    hysteria::{HysteriaClientConfig, HysteriaServerConfig},
    masque::{MasqueProxyConfig, MasqueServerConfig, MasqueUser},
    shadowsocks::{ShadowsocksClientConfig, ShadowsocksServerConfig},
    shadowsocks_2022::{
        Shadowsocks2022ClientConfig, Shadowsocks2022RelayConfig, Shadowsocks2022ServerConfig,
    },
    socks::{
        Socks5ClientConfig,
        server::{SocksAuth, SocksServerConfig},
    },
    trojan::{TrojanClientConfig, TrojanServerConfig},
    vless::{
        VlessClientConfig, VlessServerConfig, VlessUser,
        encryption::{Client, EncryptionConfig, Server},
        fallback::FallbackTable,
        reverse::IntranetConfig,
        vision::{Flow, TestSeed, VisionError},
    },
    vmess::{VmessClientConfig, VmessServerConfig},
};
use xrustcore_transport::{
    MemoryStreamConfig, SecurityType, TransportError, TransportSettings, unified_protocol_name,
};
use xrustcore_util::PlatformEnv;

use crate::{
    RuntimeError, SettingsResult,
    dispatch::{
        Dispatcher, HysteriaOutbound, MasqueOutbound, Outbound, OutboundHandler, ProxyClient,
        ProxyOutbound, ShadowsocksClient, ShadowsocksOutbound, TrojanOutbound, VlessOutbound,
        VmessOutbound,
    },
    dns,
    dns_outbound::DnsOutbound,
    dokodemo::Dokodemo,
    geo::GeoAssets,
    inbound::{InboundConfig, Protocol, ShadowsocksInbound, SocksUdpSettings},
    log::RuntimeLogger,
    management::{Commander, CommanderConfig},
    metrics::{Metrics, MetricsConfig},
    mux_pool::{Multiplex, MuxPool},
    observatory::{DEFAULT_TIMEOUT, ProbeConfig, ProbeTarget},
    reverse::{ReversePortal, ReverseWorker, account_portal},
    routing,
    sender::{Sender, Via},
    sniff::Sniffing,
    stats::Traffic,
    wireguard,
};

pub(crate) struct RuntimeConfig {
    pub(crate) geodata: Option<crate::geodata::Plan>,
    pub(crate) inbounds: Vec<(InboundHandlerConfig, Arc<InboundConfig>)>,
    pub(crate) active_inbounds: Arc<crate::inbound::InboundManager>,
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) log: Arc<RuntimeLogger>,
    pub(crate) commander: Option<Commander>,
    pub(crate) metrics: Option<Metrics>,
    pub(crate) stats: Option<Arc<StatsRegistry>>,
    pub(crate) observatories: Vec<Arc<ProbeConfig>>,
}

impl RuntimeConfig {
    pub(crate) fn parse(config: &Config, env: &PlatformEnv) -> Result<Self, RuntimeError> {
        let apps = Apps::parse(&config.app)?;
        let geodata = scoped("application", "xray.app.geodata.Config", || {
            crate::geodata::Plan::parse(apps.geodata, env)
        })?;
        let registry = geodata.as_ref().map(|plan| plan.registry.clone());
        let dns_may_use_system_resolver =
            crate::tun_platform::dns_may_use_system_resolver(apps.dns.as_ref());
        let log = Arc::new(scoped("application", "xray.app.log.Config", || {
            RuntimeLogger::new(apps.log)
        })?);
        let stats = apps.stats.then(|| Arc::new(StatsRegistry::new()));
        let system = apps
            .policy
            .as_ref()
            .and_then(|policy| policy.system.as_ref())
            .and_then(|system| system.stats)
            .unwrap_or_default();
        let mut geo = GeoAssets::new(env).with_registry(registry.clone());
        let mut portals: HashMap<String, ReversePortal> = HashMap::new();
        let mut inbounds = Vec::new();
        let mut inbound_tags = HashSet::new();
        for inbound in &config.inbound {
            if !inbound.tag.is_empty() && !inbound_tags.insert(&inbound.tag) {
                return Err(RuntimeError::Config(format!(
                    "app/proxyman/inbound: existing tag found: {}",
                    inbound.tag
                )));
            }
            let config = scoped("inbound", &inbound.tag, || {
                parse_inbound(
                    inbound,
                    apps.policy.as_ref(),
                    stats.as_deref(),
                    &system,
                    &mut geo,
                    env,
                    dns_may_use_system_resolver,
                )
            })?;
            for portal in config.protocol.reverse_portals() {
                portals
                    .entry(portal.tag().to_owned())
                    .or_default()
                    .attach(portal);
            }
            inbounds.push((inbound.clone(), Arc::new(config)));
        }
        let mut outbounds = Vec::new();
        let mut outbound_tags = HashSet::new();
        for outbound in &config.outbound {
            if !outbound.tag.is_empty() && !outbound_tags.insert(outbound.tag.clone()) {
                return Err(RuntimeError::Config(format!(
                    "multierr: app/proxyman/outbound: existing tag found: {} | ",
                    outbound.tag
                )));
            }
            let parsed = scoped("outbound", &outbound.tag, || {
                parse_outbound(
                    outbound,
                    apps.policy.as_ref(),
                    stats.as_deref(),
                    &system,
                    &mut geo,
                    env,
                )
            })?;
            outbounds.push(parsed);
        }
        let mut commander = apps.commander;
        if let Some(commander) = &mut commander
            && let Some(outbound) = commander.tagged_outbound(stats.as_deref(), &system)
        {
            if !outbound_tags.insert(outbound.tag.clone()) {
                return Err(RuntimeError::Config(format!(
                    "tagged API outbound conflicts with outbound {:?}",
                    outbound.tag
                )));
            }
            outbounds.push(outbound);
        }
        let mut metrics = apps.metrics;
        if let Some(metrics) = &mut metrics
            && let Some(outbound) = metrics.tagged_outbound()
        {
            if !outbound_tags.insert(outbound.tag.clone()) {
                return Err(RuntimeError::Config(format!(
                    "tagged metrics outbound conflicts with outbound {:?}",
                    outbound.tag
                )));
            }
            outbounds.push(outbound);
        }
        let mut portals: Vec<_> = portals.into_iter().collect();
        portals.sort_by(|(left, _), (right, _)| left.cmp(right));
        let mut outbound_configs = config.outbound.clone();
        for (tag, portal) in portals {
            if !outbound_tags.insert(tag.clone()) {
                return Err(RuntimeError::Config(format!(
                    "VLESS reverse portal conflicts with outbound {tag:?}"
                )));
            }
            outbound_configs.push(OutboundHandlerConfig {
                tag: tag.clone(),
                ..Default::default()
            });
            outbounds.push(Outbound {
                sender: Sender::default(),
                traffic: Traffic::outbound(stats.as_deref(), &tag, &system),
                tag,
                handler: OutboundHandler::ReversePortal(Arc::new(portal)),
            });
        }
        let dns_dispatch = Arc::new(dns::DnsDispatch::default());
        let dns = Arc::new(scoped("application", "xray.app.dns.Config", || {
            dns::build(
                apps.dns.unwrap_or_default(),
                &mut geo,
                apps.fake_dns.as_ref(),
                dns_dispatch.clone(),
                env,
                log.clone(),
            )
        })?);
        let observatories = apps
            .observatories
            .into_iter()
            .map(|app| app.compile().map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;
        let router = Arc::new(routing::RoutingState::new(
            apps.router,
            outbounds,
            outbound_configs,
            env,
            dns.clone(),
            log.clone(),
            registry.clone(),
        )?);
        let observations = observatories.first().map(|app| app.observations.clone());
        let xudp_base_key = crate::vless_udp::xudp_base_key(env)
            .map_err(|error| RuntimeError::Config(error.to_string()))?;
        let dispatcher = Arc::new(Dispatcher::new(
            router,
            dns,
            apps.fake_dns,
            env,
            observations.clone(),
            crate::stats::UserStats {
                registry: stats.clone(),
                policy: apps.policy.clone(),
            },
            xudp_base_key,
        ));
        dns_dispatch.bind(&dispatcher, log.clone());
        let active_inbounds = Arc::default();
        let commander = commander
            .map(|api| {
                api.build(
                    Arc::clone(&active_inbounds),
                    crate::management::HandlerSettings {
                        stats: stats.clone(),
                        policy: apps.policy.clone(),
                        system,
                        env: env.clone(),
                        registry: registry.clone(),
                        dns_may_use_system_resolver,
                        observations: observatories
                            .iter()
                            .map(|probe| probe.observations.clone())
                            .collect(),
                    },
                    log.clone(),
                    dispatcher.clone(),
                    observations.clone(),
                )
            })
            .transpose()?;
        let metrics = metrics.map(|metrics| metrics.build(stats.clone(), observations));
        if let Some(registry) = registry {
            registry.clear_cache();
        }
        Ok(Self {
            geodata,
            dispatcher,
            inbounds,
            active_inbounds,
            log,
            commander,
            metrics,
            stats,
            observatories,
        })
    }
}

#[derive(Default)]
struct Apps {
    geodata: app::geodata::Config,
    log: Option<app::log::Config>,
    commander: Option<CommanderConfig>,
    metrics: Option<MetricsConfig>,
    stats: bool,
    policy: Option<app::policy::Config>,
    router: Option<app::router::Config>,
    dns: Option<app::dns::Config>,
    fake_dns: Option<Arc<FakeDnsHolder>>,
    observatories: Vec<ObservationApp>,
}

impl Apps {
    fn parse(apps: &[TypedMessage]) -> Result<Self, RuntimeError> {
        fn decode_error(error: TypedMessageError) -> RuntimeError {
            RuntimeError::Config(match error {
                TypedMessageError::UnknownType(_) => "proto: not found".into(),
                TypedMessageError::InvalidPayload { .. } => {
                    "proto: cannot parse invalid wire-format data".into()
                }
                TypedMessageError::TypeMismatch { .. } => error.to_string(),
            })
        }

        fn decode<M: Name + Default>(message: &TypedMessage) -> Result<M, RuntimeError> {
            message.unpack().map_err(decode_error)
        }

        let mut result = Self::default();
        let mut types = HashSet::new();
        let mut version = None;
        let mut commander = None;
        let mut metrics = None;
        let mut fake_pool = None;
        let mut fake_pools = None;
        // core.decodeApps decodes every payload before constructing services.
        for message in apps {
            let name = message.r#type.as_str();
            match name {
                "xray.app.version.Config" => version = Some(decode(message)?),
                "xray.app.log.Config" => result.log = Some(decode(message)?),
                "xray.app.commander.Config" => commander = Some(decode(message)?),
                "xray.app.metrics.Config" => metrics = Some(decode(message)?),
                "xray.app.router.Config" => result.router = Some(decode(message)?),
                "xray.app.dns.Config" => result.dns = Some(decode(message)?),
                "xray.app.dns.fakedns.FakeDnsPool" => fake_pool = Some(decode(message)?),
                "xray.app.dns.fakedns.FakeDnsPoolMulti" => fake_pools = Some(decode(message)?),
                "xray.app.geodata.Config" => result.geodata = decode(message)?,
                "xray.app.policy.Config" => result.policy = Some(decode(message)?),
                "xray.app.stats.Config" => {
                    decode::<app::stats::Config>(message)?;
                    result.stats = true;
                }
                "xray.app.proxyman.InboundConfig" => {
                    decode::<app::proxyman::InboundConfig>(message)?;
                }
                "xray.app.proxyman.OutboundConfig" => {
                    decode::<app::proxyman::OutboundConfig>(message)?;
                }
                "xray.app.dispatcher.Config" => {
                    decode::<app::dispatcher::Config>(message)?;
                }
                "xray.core.app.observatory.Config" => {
                    result
                        .observatories
                        .push(ObservationApp::Basic(decode(message)?));
                }
                "xray.core.app.observatory.burst.Config" => {
                    result
                        .observatories
                        .push(ObservationApp::Burst(decode(message)?));
                }
                _ => {
                    message.unpack_dynamic().map_err(decode_error)?;
                    return Err(RuntimeError::Config(format!(
                        "core: unsupported app configuration: {name}"
                    )));
                }
            }
            if !types.insert(name) {
                return Err(RuntimeError::Config(format!(
                    "core: duplicate app configuration: {name}"
                )));
            }
        }
        let fake_dns = match (fake_pool, fake_pools) {
            (Some(_), Some(_)) => {
                return Err(RuntimeError::Config(
                    "core: duplicate FakeDNS configuration".into(),
                ));
            }
            (Some(pool), None) => Some((
                "xray.app.dns.fakedns.FakeDnsPool",
                app::dns::fakedns::FakeDnsPoolMulti { pools: vec![pool] },
            )),
            (None, Some(pools)) => Some(("xray.app.dns.fakedns.FakeDnsPoolMulti", pools)),
            (None, None) => None,
        };
        if let Some(config) = version {
            version::validate(&config)
                .map_err(|e| RuntimeError::Config(format!("app/version: {e}")))?;
        }
        if let Some((name, pools)) = fake_dns {
            result.fake_dns = Some(scoped("application", name, || {
                Ok(Arc::new(FakeDnsHolder::from_proto(&pools)?))
            })?);
        }
        if !types.contains("xray.app.dispatcher.Config")
            && (result.router.is_some() || !result.observatories.is_empty())
        {
            return Err(RuntimeError::Config(
                "core: routing and observatory configuration require a dispatcher".into(),
            ));
        }
        if let Some(config) = commander {
            result.commander = Some(scoped("application", "xray.app.commander.Config", || {
                CommanderConfig::parse(config)
            })?);
        }
        if let Some(config) = metrics {
            result.metrics = Some(scoped("application", "xray.app.metrics.Config", || {
                MetricsConfig::parse(config)
            })?);
        }
        Ok(result)
    }
}

enum ObservationApp {
    Basic(observatory::Config),
    Burst(observatory::burst::Config),
}

impl ObservationApp {
    fn compile(self) -> Result<ProbeConfig, RuntimeError> {
        match self {
            Self::Basic(config) => scoped("application", "observatory", || {
                let url = if config.probe_url.is_empty() {
                    "https://www.google.com/generate_204"
                } else {
                    &config.probe_url
                };
                Ok(ProbeConfig {
                    selectors: config.subject_selector,
                    target: ProbeTarget::parse(url)?,
                    interval: probe_duration(
                        config.probe_interval,
                        "probeInterval",
                        Duration::from_secs(10),
                    )?,
                    timeout: DEFAULT_TIMEOUT,
                    concurrent: config.enable_concurrency,
                    method: ::http::Method::GET,
                    burst: None,
                    observations: Arc::new(ObservationStore::basic()),
                })
            }),
            Self::Burst(config) => scoped("application", "burstObservatory", || {
                let ping = config.ping_config.unwrap_or_default();
                let destination = match ping.destination.trim() {
                    "" => "https://connectivitycheck.gstatic.com/generate_204",
                    url => url,
                };
                let connectivity = match ping.connectivity.trim() {
                    "" => None,
                    url => {
                        let url = xrustcore_util::http::parse_url(url)
                            .map_err(|error| format!("invalid connectivity probe URL: {error}"))?;
                        if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
                            return Err("connectivity probe URL requires an HTTP(S) host".into());
                        }
                        Some(url)
                    }
                };
                let interval = match ping.interval {
                    0 => Duration::from_secs(60),
                    n => Duration::from_nanos(n.max(10_000_000_000) as u64),
                };
                let sampling = match ping.sampling_count {
                    n if n > 0 => n as u32,
                    _ => 10,
                };
                // Go durations are signed nanoseconds. Saturate the cycle
                // instead of letting an otherwise valid configuration wrap.
                let cycle = (interval * sampling).min(Duration::from_nanos(i64::MAX as u64));
                let timeout = match ping.timeout {
                    n if n > 0 => Duration::from_nanos(n as u64),
                    _ => DEFAULT_TIMEOUT,
                };
                let method = if ping.http_method.is_empty() {
                    ::http::Method::HEAD
                } else {
                    match ping.http_method.trim() {
                        "" => ::http::Method::GET,
                        method => method.parse()?,
                    }
                };
                Ok(ProbeConfig {
                    selectors: config.subject_selector,
                    target: ProbeTarget::parse(destination)?,
                    interval,
                    timeout,
                    concurrent: true,
                    method,
                    burst: Some(crate::observatory::BurstConfig {
                        sampling,
                        cycle,
                        connectivity,
                    }),
                    observations: Arc::new(ObservationStore::burst(sampling as usize, cycle * 2)),
                })
            }),
        }
    }
}

fn probe_duration(value: i64, field: &str, default: Duration) -> SettingsResult<Duration> {
    match value {
        0 => Ok(default),
        value if value > 0 => Ok(Duration::from_nanos(value as u64)),
        _ => Err(format!("{field} must not be negative").into()),
    }
}

pub(crate) fn scoped<T>(
    kind: &str,
    name: &str,
    parse: impl FnOnce() -> SettingsResult<T>,
) -> Result<T, RuntimeError> {
    parse().map_err(|error| RuntimeError::Config(format!("{kind} {name:?}: {error}")))
}

pub(crate) fn parse_log(config: &app::log::Config) -> SettingsResult<LogConfig> {
    fn output(kind: i32, path: &str) -> SettingsResult<LogOutput> {
        Ok(match LogType::try_from(kind)? {
            LogType::None => LogOutput::Disabled,
            LogType::Console => LogOutput::Stdout,
            LogType::File => LogOutput::File(path.into()),
            LogType::Event => return Err("unsupported event log output".into()),
        })
    }
    let level = match Severity::try_from(config.error_log_level)? {
        Severity::Unknown => Level::None,
        Severity::Error => Level::Error,
        Severity::Warning => Level::Warning,
        Severity::Info => Level::Info,
        Severity::Debug => Level::Debug,
    };
    Ok(LogConfig {
        level,
        access: output(config.access_log_type, &config.access_log_path)?,
        error: output(config.error_log_type, &config.error_log_path)?,
        dns: if config.enable_dns_log {
            DnsOutput::Access
        } else {
            DnsOutput::Disabled
        },
        mask: config.mask_address.parse()?,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_inbound(
    inbound: &InboundHandlerConfig,
    policy: Option<&app::policy::Config>,
    stats: Option<&StatsRegistry>,
    system: &Stats,
    geo: &mut GeoAssets<'_>,
    env: &PlatformEnv,
    dns_may_use_system_resolver: bool,
) -> SettingsResult<InboundConfig> {
    let settings = inbound
        .proxy_settings
        .as_ref()
        .ok_or("missing proxy_settings")?;
    let protocol = match settings.r#type.as_str() {
        "xray.proxy.socks.ServerConfig" => {
            let config = settings.unpack::<socks::ServerConfig>()?;
            let mut server = SocksServerConfig {
                auth: match socks::AuthType::try_from(config.auth_type)? {
                    socks::AuthType::NoAuth => SocksAuth::None,
                    socks::AuthType::Password => SocksAuth::UsernamePassword(config.accounts),
                },
                user_level: config.user_level,
                ..SocksServerConfig::default()
            };
            if let Some(timeout) = handshake(policy, config.user_level) {
                server.handshake_timeout = timeout;
            }
            let udp = if config.udp_enabled {
                let bind_ip = config
                    .address
                    .map(parse_address)
                    .transpose()?
                    .map(|address| match address {
                        Address::Ipv4(ip) => Ok(IpAddr::from(ip)),
                        Address::Ipv6(ip) => Ok(IpAddr::from(ip)),
                        _ => Err("expected an IP literal for SOCKS UDP bind"),
                    })
                    .transpose()?
                    .filter(|ip| !ip.is_unspecified());
                Some(SocksUdpSettings {
                    bind_ip,
                    idle_timeout: connection_idle(policy, config.user_level),
                })
            } else {
                None
            };
            Protocol::Socks { server, udp }
        }
        "xray.proxy.http.ServerConfig" => {
            let config = settings.unpack::<http::ServerConfig>()?;
            let mut server = HttpServerConfig {
                accounts: config.accounts,
                user_level: config.user_level,
                allow_transparent: config.allow_transparent,
                ..HttpServerConfig::default()
            };
            if let Some(timeout) = handshake(policy, config.user_level) {
                server.handshake_timeout = timeout;
            }
            Protocol::Http(server)
        }
        "xray.proxy.vless.inbound.Config" => parse_vless_inbound(settings.unpack()?, policy)?,
        "xray.proxy.vmess.inbound.Config" => {
            let mut server =
                VmessServerConfig::try_from(settings.unpack::<vmess::inbound::Config>()?)?;
            if server.users.is_empty() {
                return Err("VMess inbound requires at least one user".into());
            }
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            server = server.with_policy_timeouts(policy_timeouts(policy, 0));
            server.mux.connect_timeout = Some(server.handshake_timeout);
            server.mux.xudp_proxy_udp_443 = xrustcore_mux::XudpProxyUdp443::Allow;
            Protocol::Vmess(server)
        }
        "xray.proxy.trojan.ServerConfig" => {
            let mut server =
                TrojanServerConfig::try_from(settings.unpack::<trojan::ServerConfig>()?)?;
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            Protocol::Trojan(server)
        }
        "xray.proxy.hysteria.ServerConfig" => {
            let mut server =
                HysteriaServerConfig::try_from(settings.unpack::<hysteria_proxy::ServerConfig>()?)?;
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            Protocol::Hysteria(Box::new(server))
        }
        "xray.proxy.wireguard.DeviceConfig" => {
            Protocol::WireGuard(Arc::new(wireguard::Server::new(settings.unpack()?)?))
        }
        "xray.proxy.tun.Config" => Protocol::Tun(Arc::new(crate::tun::config(
            settings.unpack()?,
            policy,
            env,
            dns_may_use_system_resolver,
        )?)),
        "xray.proxy.shadowsocks.ServerConfig" => {
            let config = settings.unpack::<shadowsocks::ServerConfig>()?;
            let (tcp, udp) = shadowsocks_networks(&config.network, false)?;
            let mut server = ShadowsocksServerConfig::try_from(config)?;
            if server.users.is_empty() {
                return Err("Shadowsocks inbound requires at least one user".into());
            }
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            Protocol::Shadowsocks(ShadowsocksInbound {
                server: Arc::new(server),
                tcp,
                udp,
            })
        }
        "xray.proxy.shadowsocks_2022.ServerConfig"
        | "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            let (mut server, (tcp, udp)) = parse_shadowsocks_2022_inbound(settings)?;
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            Protocol::Shadowsocks2022(ShadowsocksInbound {
                server: Arc::new(server),
                tcp,
                udp,
            })
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            let config = settings.unpack::<shadowsocks_2022::RelayServerConfig>()?;
            let (tcp, udp) = shadowsocks_networks(&config.network, true)?;
            if config.destinations.is_empty() {
                return Err(
                    "Shadowsocks 2022 relay inbound requires at least one destination".into(),
                );
            }
            let mut server = Shadowsocks2022RelayConfig::try_from(config)?;
            if let Some(timeout) = handshake(policy, 0) {
                server.handshake_timeout = timeout;
            }
            server.relay_timeout = connection_idle(policy, 0);
            Protocol::Shadowsocks2022Relay(ShadowsocksInbound {
                server: Arc::new(server),
                tcp,
                udp,
            })
        }
        "xray.proxy.dokodemo.Config" => {
            Protocol::Dokodemo(parse_dokodemo(settings.unpack()?, policy)?)
        }
        "xray.proxy.masque.ServerConfig" => {
            let config = settings.unpack::<masque_proto::ServerConfig>()?;
            let mut users = Vec::with_capacity(config.users.len());
            for user in config.users {
                let account = user
                    .account
                    .ok_or("MASQUE user has no account")?
                    .unpack::<masque_proto::Account>()?;
                users.push(MasqueUser::new(user.email, account.password, user.level)?);
            }
            let proxy = MasqueProxyConfig::new(&MasqueServerConfig {
                users,
                addresses: config.address,
                mtu: config.mtu,
                handshake_timeout: handshake(policy, 0).unwrap_or(Duration::from_secs(20)),
                idle_timeout: connection_idle(policy, 0),
                reject_udp_443: hray_reject_udp_443(env),
            })?;
            Protocol::Masque(Arc::new(proxy))
        }
        other => return Err(format!("unsupported inbound protocol {other:?}").into()),
    };

    let mut receiver = inbound
        .receiver_settings
        .as_ref()
        .ok_or("missing receiver_settings")?
        .unpack::<ReceiverConfig>()?;
    if receiver.receive_original_destination {
        // Go always.go: followRedirect enables original destination capture
        // and defaults TPROXY mode to REDIRECT when the user left it Off.
        let stream_settings = receiver.stream_settings.get_or_insert_default();
        let socket = stream_settings.socket_settings.get_or_insert_default();
        if socket.tproxy == 0 {
            socket.tproxy =
                xrustcore_proto::xray::transport::internet::socket_config::TProxyMode::Redirect
                    .into();
        }
        socket.receive_original_dest_address = true;
    }
    let sniffing = Sniffing::build(receiver.sniffing_settings.unwrap_or_default(), geo)?;
    let hysteria = match &protocol {
        Protocol::Hysteria(server) if !server.users.is_empty() => HysteriaMode::ProxyWithUsers,
        Protocol::Hysteria(_) => HysteriaMode::Proxy,
        _ => HysteriaMode::Transport,
    };
    let mut stream = parse_stream(receiver.stream_settings, true, hysteria, env, geo)?;
    let wireguard = matches!(protocol, Protocol::WireGuard(_));
    let tun_protocol = matches!(protocol, Protocol::Tun(_));
    if wireguard {
        validate_wireguard_stream(&stream)?;
    }
    let masque_protocol = matches!(protocol, Protocol::Masque(_));
    if (stream.protocol_name == "masque") != masque_protocol {
        return Err(if masque_protocol {
            "MASQUE inbound requires the masque transport"
        } else {
            "the masque transport can only be used by the masque inbound"
        }
        .into());
    }
    if masque_protocol {
        if stream.security_type != SecurityType::Tls {
            return Err("MASQUE requires security: tls".into());
        }
        stream.validate_masque_settings()?;
    }
    let xdrive = stream.protocol_name == "xdrive";
    if xdrive {
        let Protocol::Vless {
            server, decryption, ..
        } = &protocol
        else {
            return Err("the xdrive transport can only be used by VLESS".into());
        };
        if decryption.is_none() {
            return Err("the xdrive transport needs VLESS decryption".into());
        }
        if server.users.iter().any(|user| user.flow.is_some()) {
            return Err("the xdrive transport doesn't support VLESS flow".into());
        }
        if let Some(ports) = &receiver.port_list
            && !matches!(ports.range.as_slice(), [p] if p.from == p.to && p.from != 0)
        {
            return Err("the xdrive transport can only listen on one port".into());
        }
    }
    // Go allows a Unix-style listener name with no port. XDrive ignores
    // the listening endpoint, including this name, and opens no socket.
    let unix_name = receiver.port_list.is_none()
        && matches!(
            receiver.listen.as_ref().and_then(|listen| listen.address.as_ref()),
            Some(ip_or_domain::Address::Domain(path)) if path.starts_with('/') || path.starts_with('@')
        );
    let address = match receiver.listen {
        None => Address::Ipv4(Ipv4Addr::UNSPECIFIED),
        Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Domain(domain)),
        }) if domain == "localhost" => Address::Ipv4(Ipv4Addr::LOCALHOST),
        Some(
            address @ IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(_)),
            },
        ) => parse_address(address)?,
        Some(_) if xdrive && unix_name => Address::Ipv4(Ipv4Addr::LOCALHOST),
        Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Domain(path)),
        }) if unix_name => {
            if !cfg!(unix)
                || !matches!(
                    &protocol,
                    Protocol::Http(_)
                        | Protocol::Vless { .. }
                        | Protocol::Vmess(_)
                        | Protocol::Trojan(_)
                        | Protocol::Dokodemo(Dokodemo { tcp: true, .. })
                )
            {
                return Err("unsupported protocol for Unix inbound listener".into());
            }
            if !matches!(
                stream.protocol_name.as_str(),
                "raw" | "websocket" | "httpupgrade"
            ) {
                return Err("unsupported transport for Unix inbound listener".into());
            }
            Address::unix(&path)?
        }
        Some(_) => {
            return Err("unsupported listen address: expected an IP literal or localhost".into());
        }
    };
    if let Protocol::Vless {
        server, decryption, ..
    } = &protocol
    {
        if server.users.iter().any(|user| user.flow.is_some()) {
            validate_vision_transport(&stream, decryption.is_some())?;
        }
        // A Vision user can be added to a live listener after bind. Only
        // authenticated Vision TCP may actually request the transition.
        stream.tls.vision_direct = stream.protocol_name == "raw" && decryption.is_none();
    }
    let network = if wireguard {
        Network::Udp
    } else if matches!(stream.protocol_name.as_str(), "mkcp" | "hysteria") {
        let (tcp, udp) = protocol.listen_networks();
        if matches!(&protocol, Protocol::Dokodemo(config) if config.udp) || (tcp && udp) {
            let name = if matches!(protocol, Protocol::Dokodemo(_)) {
                "dokodemo"
            } else {
                "Shadowsocks"
            };
            return Err(format!(
                "unsupported {name} UDP listener alongside {} transport",
                if stream.protocol_name == "mkcp" {
                    "mKCP"
                } else {
                    "Hysteria"
                }
            )
            .into());
        }
        Network::Udp
    } else {
        Network::Tcp
    };
    let mut endpoints = Vec::new();
    if matches!(&address, Address::Unix(_)) {
        endpoints.push(Destination::new(Network::Unix, address, Port::default())?);
    } else if !tun_protocol {
        let mut ports = if (xdrive && unix_name) || wireguard {
            receiver.port_list.unwrap_or_default()
        } else {
            receiver.port_list.ok_or("missing listen ports")?
        };
        if ports.range.is_empty() {
            // The text schema encodes numeric port 0 as a present, empty list.
            ports.range.push(PortRange::default());
        }
        let mut seen = HashSet::new();
        // WireGuard binds the inbound Source port (the first range's From in Go).
        let ranges = ports
            .range
            .into_iter()
            .take(if wireguard { 1 } else { usize::MAX });
        for range in ranges {
            let from = Port::try_from(range.from)?.get();
            let to = Port::try_from(range.to)?.get();
            if from > to {
                return Err(format!("invalid listen port range {from}-{to}").into());
            }
            let last = if wireguard { from } else { to };
            for port in from..=last {
                if seen.insert(port) {
                    endpoints.push(Destination::new(network, address.clone(), Port::new(port))?);
                }
            }
        }
    }
    Ok(InboundConfig {
        tag: inbound.tag.clone(),
        protocol: Arc::new(crate::users::LiveProtocol::new(protocol, settings)?),
        endpoints,
        stream: Arc::new(stream),
        sniffing: Arc::new(sniffing),
        traffic: Traffic::inbound(stats, &inbound.tag, system),
    })
}

fn shadowsocks_networks(networks: &[i32], modern: bool) -> SettingsResult<(bool, bool)> {
    // Schema Build supplies [TCP] when JSON omits network. The protocol
    // constructors also handle empty lists (explicit [] or raw protobuf).
    if networks.is_empty() {
        return Ok((true, modern));
    }
    let (mut tcp, mut udp) = (false, false);
    for &network in networks {
        match ProtoNetwork::try_from(network)? {
            ProtoNetwork::Tcp => tcp = true,
            ProtoNetwork::Udp => udp = true,
            other => {
                return Err(format!("unsupported Shadowsocks inbound network {other:?}").into());
            }
        }
    }
    Ok((tcp, udp))
}

fn parse_shadowsocks_2022_inbound(
    settings: &TypedMessage,
) -> SettingsResult<(Shadowsocks2022ServerConfig, (bool, bool))> {
    if settings.r#type == "xray.proxy.shadowsocks_2022.ServerConfig" {
        let config = settings.unpack::<shadowsocks_2022::ServerConfig>()?;
        let networks = shadowsocks_networks(&config.network, true)?;
        return Ok((Shadowsocks2022ServerConfig::try_from(config)?, networks));
    }
    let config = settings.unpack::<shadowsocks_2022::MultiUserServerConfig>()?;
    let networks = shadowsocks_networks(&config.network, true)?;
    let server = Shadowsocks2022ServerConfig::try_from(config)?;
    if server.user_count() == 0 {
        return Err("Shadowsocks 2022 multi-user inbound requires at least one user".into());
    }
    Ok((server, networks))
}

fn parse_dokodemo(
    config: dokodemo::Config,
    policy: Option<&app::policy::Config>,
) -> SettingsResult<Dokodemo> {
    let (mut tcp, mut udp) = (false, false);
    for network in config.allowed_networks {
        match ProtoNetwork::try_from(network)? {
            ProtoNetwork::Tcp => tcp = true,
            ProtoNetwork::Udp => udp = true,
            _ => return Err(format!("unsupported dokodemo network {network}").into()),
        }
    }
    if !tcp && !udp {
        return Err("dokodemo requires at least one network (tcp or udp)".into());
    }
    let follow_redirect = config.follow_redirect;
    let address = config.rewrite_address.map(parse_address).transpose()?;
    let port = Port::try_from(config.rewrite_port)?;
    let mut port_map = HashMap::new();
    for (listen_port, target) in config.port_map {
        let (host, port_text) =
            split_host_port(&target).ok_or_else(|| format!("invalid portMap: {target}"))?;
        let mapped_address = if host.is_empty() {
            None
        } else {
            Some(xrustcore_net::Address::parse_host(host)?)
        };
        let mapped_port = if port_text.is_empty() {
            None
        } else {
            Some(
                port_text
                    .parse::<Port>()
                    .map_err(|_| format!("invalid portMap: {target}"))?,
            )
        };
        port_map.insert(listen_port, (mapped_address, mapped_port));
    }
    Ok(Dokodemo {
        tcp,
        udp,
        address,
        port,
        follow_redirect,
        port_map,
        dial_timeout: handshake(policy, config.user_level).unwrap_or(Duration::from_secs(20)),
        idle_timeout: connection_idle(policy, config.user_level),
    })
}

pub(crate) fn connection_idle(policy: Option<&app::policy::Config>, level: u32) -> Duration {
    let idle = policy
        .and_then(|policy| policy.level.get(&level))
        .and_then(|policy| policy.timeout.as_ref())
        .and_then(|timeout| timeout.connection_idle)
        .map(|timeout| Duration::from_secs(timeout.value.into()));
    idle.unwrap_or_else(|| xrustcore_apps::policy::default_connection_idle(level, policy.is_some()))
}

pub(crate) fn handshake(policy: Option<&app::policy::Config>, level: u32) -> Option<Duration> {
    let timeout = policy?.level.get(&level)?.timeout.as_ref()?.handshake?;
    Some(Duration::from_secs(timeout.value.into()))
}

pub(crate) fn uplink_only(policy: Option<&app::policy::Config>, level: u32) -> Duration {
    let seconds = policy
        .and_then(|policy| policy.level.get(&level))
        .and_then(|level| level.timeout.as_ref())
        .and_then(|timeout| timeout.uplink_only)
        .map_or(1, |timeout| timeout.value);
    Duration::from_secs(seconds.into())
}

pub(crate) fn downlink_only(policy: Option<&app::policy::Config>, level: u32) -> Duration {
    let seconds = policy
        .and_then(|policy| policy.level.get(&level))
        .and_then(|level| level.timeout.as_ref())
        .and_then(|timeout| timeout.downlink_only)
        .map_or(1, |timeout| timeout.value);
    Duration::from_secs(seconds.into())
}

pub(crate) fn policy_timeouts(
    policy: Option<&app::policy::Config>,
    level: u32,
) -> xrustcore_proxy::PolicyTimeouts {
    xrustcore_proxy::PolicyTimeouts::new(
        connection_idle(policy, level),
        uplink_only(policy, level),
        downlink_only(policy, level),
    )
}

pub(crate) fn parse_outbound(
    outbound: &OutboundHandlerConfig,
    policy: Option<&app::policy::Config>,
    stats: Option<&StatsRegistry>,
    system: &Stats,
    geo: &mut GeoAssets<'_>,
    env: &PlatformEnv,
) -> SettingsResult<Outbound> {
    let mut socket_strategy = None;
    let mut stream = None;
    let mut outbound_sender = Sender::default();
    if let Some(sender) = &outbound.sender_settings {
        let mut sender = sender.unpack::<SenderConfig>()?;
        outbound_sender.target_strategy = DomainStrategy::try_from(sender.target_strategy)?;
        if sender.via.is_none() && !sender.via_cidr.is_empty() {
            return Err("invalid sendThrough CIDR: missing sendThrough address".into());
        }
        outbound_sender.via = sender
            .via
            .map(|via| -> SettingsResult<_> {
                let address = match via.address.ok_or("missing sendThrough address")? {
                    ip_or_domain::Address::Domain(domain) => Address::Domain(domain),
                    ip_or_domain::Address::Ip(ip) => Address::from(parse_ip(&ip)?),
                };
                Ok(Via::new(address, &sender.via_cidr)?)
            })
            .transpose()?;
        if let Some(stream) = &mut sender.stream_settings
            && let Some(socket) = &mut stream.socket_settings
        {
            outbound_sender.dialer_proxy = !socket.dialer_proxy.is_empty();
            // A penetrating XHTTP sockopt is also used for the independently
            // resolved downloadSettings endpoint.
            socket_strategy = Some(
                if socket.penetrate && unified_protocol_name(&stream.protocol_name) == "xhttp" {
                    socket.domain_strategy
                } else {
                    std::mem::take(&mut socket.domain_strategy)
                },
            );
        }
        stream = sender.stream_settings;
    }
    let settings = outbound
        .proxy_settings
        .as_ref()
        .ok_or("missing proxy_settings")?;
    let hysteria = if settings.r#type == "xray.proxy.hysteria.ClientConfig" {
        HysteriaMode::Proxy
    } else {
        HysteriaMode::Transport
    };
    let stream = parse_stream(stream, false, hysteria, env, geo)?;
    if stream.protocol_name == "xdrive" && settings.r#type != vless::outbound::Config::full_name() {
        return Err("the xdrive transport can only be used by VLESS".into());
    }
    let masque_protocol = settings.r#type == "xray.proxy.masque.ClientConfig";
    if (stream.protocol_name == "masque") != masque_protocol {
        return Err(if masque_protocol {
            "MASQUE outbound requires the masque transport"
        } else {
            "the masque transport can only be used by the masque outbound"
        }
        .into());
    }
    if masque_protocol {
        if stream.security_type != SecurityType::Tls {
            return Err("MASQUE requires security: tls".into());
        }
        stream.validate_masque_settings()?;
    }
    let handler = match settings.r#type.as_str() {
        "xray.proxy.freedom.Config" => {
            parse_freedom(settings.unpack()?, socket_strategy, stream, policy, geo)?
        }
        "xray.proxy.loopback.Config" => {
            let config = settings.unpack::<loopback::Config>()?;
            // Go only builds a sniffing request when enabled; disabled or
            // absent sniffing leaves the zero request.
            let sniffing = match config.sniffing {
                Some(sniffing) if sniffing.enabled => Sniffing::build(sniffing, geo)?,
                _ => Sniffing::default(),
            };
            OutboundHandler::Loopback {
                inbound_tag: config.inbound_tag,
                sniffing: Arc::new(sniffing),
            }
        }
        "xray.proxy.wireguard.DeviceConfig" => {
            validate_wireguard_stream(&stream)?;
            OutboundHandler::WireGuard(Box::new(wireguard::Client::new(
                settings.unpack()?,
                stream,
                DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                policy,
            )?))
        }
        "xray.proxy.dns.Config" => {
            let config: xrustcore_proto::xray::proxy::dns::Config = settings.unpack()?;
            let idle = connection_idle(policy, config.user_level);
            OutboundHandler::Dns(Arc::new(DnsOutbound::new(
                config,
                idle,
                stream,
                DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                geo,
            )?))
        }
        "xray.proxy.socks.ClientConfig" | "xray.proxy.http.ClientConfig" => {
            parse_proxy_outbound(settings, socket_strategy, stream, policy)?
        }
        "xray.proxy.vless.outbound.Config" => parse_vless_outbound(
            settings.unpack()?,
            socket_strategy,
            stream,
            policy,
            geo,
            env,
            outbound.tag == crate::hray::WARM_TAG,
            outbound_sender.via.clone(),
        )?,
        "xray.proxy.vmess.outbound.Config" => {
            let mut config = settings.unpack::<vmess::outbound::Config>()?;
            let mux = config
                .multiplex
                .take()
                .map(|config| parse_multiplex(config, false))
                .transpose()?;
            let mut client = VmessClientConfig::try_from(config)?;
            client.resolved_security()?;
            let server = client
                .server
                .take()
                .ok_or("missing VMess server endpoint")?;
            if stream.protocol_name == "chimera" {
                stream.validate_chimera_destination(&server)?;
            }
            if let Some(timeout) = handshake(policy, client.user.level) {
                client.handshake_timeout = timeout;
            }
            let timeouts = policy_timeouts(policy, client.user.level);
            OutboundHandler::Vmess(Box::new(VmessOutbound {
                server,
                response_start_timeout: timeouts.connection_idle,
                policy: timeouts,
                client,
                strategy: DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                stream: Arc::new(stream),
                mux,
            }))
        }
        "xray.proxy.trojan.ClientConfig" => {
            let mut client =
                TrojanClientConfig::try_from(settings.unpack::<trojan::ClientConfig>()?)?;
            let server = client
                .server
                .take()
                .ok_or("missing Trojan server endpoint")?;
            if stream.protocol_name == "chimera" {
                stream.validate_chimera_destination(&server)?;
            }
            if let Some(timeout) = handshake(policy, client.user.level) {
                client.handshake_timeout = timeout;
            }
            let timeouts = policy_timeouts(policy, client.user.level);
            OutboundHandler::Trojan(Box::new(TrojanOutbound {
                server,
                client,
                strategy: DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                stream: Arc::new(stream),
                policy: timeouts,
            }))
        }
        "xray.proxy.hysteria.ClientConfig" => {
            let mut client =
                HysteriaClientConfig::try_from(settings.unpack::<hysteria_proxy::ClientConfig>()?)?;
            let server = client
                .server
                .take()
                .ok_or("missing Hysteria server endpoint")?;
            if let Some(timeout) = handshake(policy, 0) {
                client.handshake_timeout = timeout;
            }
            OutboundHandler::Hysteria(Box::new(HysteriaOutbound {
                server,
                client,
                strategy: DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                stream: Arc::new(stream),
            }))
        }
        "xray.proxy.masque.ClientConfig" => {
            let config = settings.unpack::<masque_proto::ClientConfig>()?;
            let endpoint = config.server.ok_or("missing MASQUE server endpoint")?;
            let address = parse_address(endpoint.address.ok_or("missing MASQUE server address")?)?;
            if matches!(address, Address::Ipv4(ip) if ip.is_unspecified())
                || matches!(address, Address::Ipv6(ip) if ip.is_unspecified())
            {
                return Err("MASQUE server address must not be unspecified".into());
            }
            let port = Port::try_from(endpoint.port)?;
            if port.get() == 0 {
                return Err("MASQUE: \"port\" is not set".into());
            }
            let server = Destination::new(Network::Tcp, address, port)?;
            let remote_dns = if config.remote_dns.is_empty() {
                vec![
                    IpAddr::from([1, 1, 1, 1]),
                    IpAddr::from([1, 0, 0, 1]),
                    IpAddr::from([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]),
                    IpAddr::from([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001]),
                ]
            } else {
                config
                    .remote_dns
                    .iter()
                    .map(|value| {
                        let ip = value
                            .split_once('%')
                            .map_or(value.as_str(), |(ip, _)| ip)
                            .parse::<IpAddr>()
                            .map_err(|_| format!("MASQUE: invalid remoteDNS {value}"))?;
                        Ok(ip)
                    })
                    .collect::<SettingsResult<Vec<_>>>()?
            };
            let xmux = match &stream.transport_settings {
                Some(TransportSettings::Typed(message)) => {
                    message.unpack::<masque_transport::Config>()?.xmux
                }
                _ => None,
            };
            OutboundHandler::Masque(Box::new(MasqueOutbound::new(
                server,
                DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                Arc::new(stream),
                remote_dns,
                handshake(policy, 0).unwrap_or(Duration::from_secs(10)),
                xmux,
                hray_reject_udp_443(env),
            )))
        }
        "xray.proxy.shadowsocks.ClientConfig" | "xray.proxy.shadowsocks_2022.ClientConfig" => {
            let (client, server, timeouts) =
                if settings.r#type == "xray.proxy.shadowsocks.ClientConfig" {
                    let config = settings.unpack::<shadowsocks::ClientConfig>()?;
                    let level = config
                        .server
                        .as_ref()
                        .and_then(|server| server.user.as_ref())
                        .map_or(0, |user| user.level);
                    let mut client = ShadowsocksClientConfig::try_from(config)?;
                    if let Some(timeout) = handshake(policy, level) {
                        client.handshake_timeout = timeout;
                    }
                    let server = client.server.take();
                    (
                        ShadowsocksClient::Legacy(client),
                        server,
                        policy_timeouts(policy, level),
                    )
                } else {
                    let mut client = Shadowsocks2022ClientConfig::try_from(
                        settings.unpack::<shadowsocks_2022::ClientConfig>()?,
                    )?;
                    if let Some(timeout) = handshake(policy, 0) {
                        client.handshake_timeout = timeout;
                    }
                    let server = client.server.take();
                    (
                        ShadowsocksClient::Modern(client),
                        server,
                        policy_timeouts(policy, 0),
                    )
                };
            OutboundHandler::Shadowsocks(Box::new(ShadowsocksOutbound {
                client,
                server: server.ok_or("missing Shadowsocks server endpoint")?,
                strategy: DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
                stream: Arc::new(stream),
                policy: timeouts,
            }))
        }
        other => return Err(format!("unsupported outbound protocol {other:?}").into()),
    };
    Ok(Outbound {
        sender: outbound_sender,
        tag: outbound.tag.clone(),
        handler,
        traffic: Traffic::outbound(stats, &outbound.tag, system),
    })
}

fn parse_proxy_outbound(
    settings: &TypedMessage,
    socket_strategy: Option<i32>,
    stream: MemoryStreamConfig,
    policy: Option<&app::policy::Config>,
) -> SettingsResult<OutboundHandler> {
    let (client, server, timeouts) = if settings.r#type == socks::ClientConfig::full_name() {
        let config = settings.unpack::<socks::ClientConfig>()?;
        let level = config
            .server
            .as_ref()
            .and_then(|server| server.user.as_ref())
            .map_or(0, |user| user.level);
        let mut client = Socks5ClientConfig::try_from(&config)?;
        if let Some(timeout) = handshake(policy, level) {
            client.timeout = timeout;
        }
        let server = client.server.take();
        (
            ProxyClient::Socks(client),
            server,
            policy_timeouts(policy, level),
        )
    } else {
        let config = settings.unpack::<http::ClientConfig>()?;
        let level = config
            .server
            .as_ref()
            .and_then(|server| server.user.as_ref())
            .map_or(0, |user| user.level);
        let mut client = HttpProxyClientConfig::try_from(&config)?;
        if let Some(timeout) = handshake(policy, level) {
            client.timeout = timeout;
        }
        let browser = if stream.security_type == SecurityType::Tls
            && let Some(settings) = &stream.security_settings
        {
            let tls = settings.unpack::<tls::Config>()?;
            xrustcore_proxy::http::client_h2::Browser::from_fingerprint(&tls.fingerprint)
        } else {
            Default::default()
        };
        let server = client.server.take();
        (
            ProxyClient::Http(Box::new(crate::dispatch::HttpOutbound::new(
                client, browser,
            ))),
            server,
            policy_timeouts(policy, level),
        )
    };
    let server = server.ok_or("missing proxy server endpoint")?;
    if matches!(server.address, Address::Ipv4(ip) if ip.is_unspecified())
        || matches!(server.address, Address::Ipv6(ip) if ip.is_unspecified())
    {
        return Err("proxy server address must not be unspecified".into());
    }
    Ok(OutboundHandler::Proxy(Box::new(ProxyOutbound {
        client,
        server,
        strategy: DomainStrategy::try_from(socket_strategy.unwrap_or_default())?,
        stream: Arc::new(stream),
        policy: timeouts,
    })))
}

fn validate_wireguard_stream(stream: &MemoryStreamConfig) -> SettingsResult<()> {
    if stream.protocol_name != "raw"
        || stream.security_type != SecurityType::None
        || !stream.finalmask.tcp.is_empty()
    {
        return Err("WireGuard uses UDP; configure only UDP FinalMask in streamSettings".into());
    }
    Ok(())
}

fn parse_freedom(
    config: freedom::Config,
    socket_strategy: Option<i32>,
    stream: MemoryStreamConfig,
    policy: Option<&app::policy::Config>,
    geo: &mut GeoAssets<'_>,
) -> SettingsResult<OutboundHandler> {
    let timeouts = policy_timeouts(policy, config.user_level);
    let strategy = DomainStrategy::try_from(socket_strategy.unwrap_or(config.domain_strategy))?;
    let firewall_disabled = stream
        .sockopt
        .as_ref()
        .is_some_and(|socket| !socket.dialer_proxy.is_empty());
    let blackhole = !firewall_disabled
        && config.destination_override.is_none()
        && matches!(config.firewall.as_slice(), [rule]
        if rule.action == i32::from(freedom::RuleAction::Block)
            && rule.networks.is_empty()
            && rule.port_list.is_none()
            && rule.ip.is_empty()
            && rule.delay == Some(freedom::Range::default())
            && rule.log_level == Some(Severity::Unknown.into())
            && rule.reply.as_ref().is_none_or(|reply| {
                matches!(reply.r#type.as_str(), "" | "none")
                    && reply.custom_response_data.is_empty()
            }));
    let fragment = config
        .fragment
        .map(crate::freedom::parse_fragment)
        .transpose()?;
    let noises = crate::freedom::parse_noises(config.noises)?;
    let firewall = crate::freedom::Firewall::parse(config.firewall, geo, firewall_disabled)?;
    let mut address = None;
    let mut port = Port::default();
    if let Some(override_) = config.destination_override {
        let server = override_
            .server
            .ok_or("missing Freedom redirect endpoint")?;
        address = server
            .address
            .map(parse_address)
            .transpose()?
            .filter(|addr| {
                !matches!(addr, Address::Ipv4(ip) if ip.is_unspecified())
                    && !matches!(addr, Address::Ipv6(ip) if ip.is_unspecified())
            });
        port = Port::try_from(server.port)?;
    }
    if blackhole {
        // Current Go and Rust schema builders encode blackhole as this rule.
        return Ok(OutboundHandler::Blackhole);
    }
    Ok(OutboundHandler::Freedom {
        address,
        port,
        strategy,
        stream: Arc::new(stream),
        firewall: Arc::new(firewall),
        fragment,
        noises,
        policy: timeouts,
    })
}

fn parse_vless_inbound(
    config: vless::inbound::Config,
    policy: Option<&app::policy::Config>,
) -> SettingsResult<Protocol> {
    if !config.fallbacks.is_empty() && !matches!(config.decryption.as_str(), "" | "none") {
        return Err(
            "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"".into(),
        );
    }
    let fallbacks = FallbackTable::from_proto(&config.fallbacks)?;
    let decryption = EncryptionConfig::from_inbound(&config)?
        .map(Server::new)
        .transpose()?
        .map(Arc::new);
    let mut inbound_portals = HashMap::new();
    let users = config
        .users
        .into_iter()
        .map(|user| {
            let (mut user, account) = parse_inbound_vless_user(user)?;
            if let Some((key, portal)) = account_portal(&mut user, &account)? {
                inbound_portals.insert(key, portal);
            }
            Ok(user)
        })
        .collect::<SettingsResult<Vec<_>>>()?;
    let mut server = VlessServerConfig::new(users).with_policy_timeouts(policy_timeouts(policy, 0));
    server.reverse_portals = inbound_portals;
    // The inbound handshake starts before the user is known (Go uses level 0).
    if let Some(timeout) = handshake(policy, 0) {
        server.handshake_timeout = timeout;
    }
    server.mux.connect_timeout = Some(server.handshake_timeout);
    // UDP/443 mux policy belongs to the outbound, not to the VLESS listener.
    server.mux.xudp_proxy_udp_443 = xrustcore_mux::XudpProxyUdp443::Allow;
    Ok(Protocol::Vless {
        server: Box::new(server),
        decryption,
        fallbacks,
        udp_idle: connection_idle(policy, 0),
    })
}

pub(crate) fn parse_inbound_vless_user(user: User) -> SettingsResult<(VlessUser, vless::Account)> {
    let account = vless_account(&user)?;
    if !matches!(account.encryption.as_str(), "" | "none") {
        return Err("VLESS encryption belongs to inbound decryption, not to a user".into());
    }
    let flow = Flow::parse_inbound(&account.flow)
        .map_err(|_| format!("unsupported VLESS inbound flow {:?}", account.flow))?;
    Ok((parse_vless_user(user, &account, flow)?, account))
}

#[allow(clippy::too_many_arguments)]
fn parse_vless_outbound(
    config: vless::outbound::Config,
    socket_strategy: Option<i32>,
    mut stream: MemoryStreamConfig,
    policy: Option<&app::policy::Config>,
    geo: &mut GeoAssets<'_>,
    env: &PlatformEnv,
    warm: bool,
    via: Option<Via>,
) -> SettingsResult<OutboundHandler> {
    let mut multiplex = config.multiplex;
    let server = config.vnext.ok_or("missing VLESS server (vnext)")?;
    let address = parse_address(server.address.ok_or("missing VLESS server address")?)?;
    let port = Port::try_from(server.port)?;
    if port.get() == 0 {
        return Err("VLESS server port must be nonzero".into());
    }
    let user = server.user.ok_or("missing VLESS server user")?;
    let account = vless_account(&user)?;
    let mut strategy = DomainStrategy::try_from(socket_strategy.unwrap_or_default())?;
    let xdrive = stream.protocol_name == "xdrive";
    if xdrive {
        if account.testpre != 0 {
            return Err("the xdrive transport doesn't support VLESS \"testpre\"".into());
        }
        if matches!(account.encryption.as_str(), "" | "none") {
            return Err("the xdrive transport needs VLESS encryption".into());
        }
        if !account.flow.is_empty() {
            return Err("the xdrive transport doesn't support VLESS flow".into());
        }
        let mux = multiplex.get_or_insert_with(vless::Multiplex::default);
        if mux.xudp_proxy_udp443 == "skip" {
            return Err("the xdrive transport does not support xudpProxyUDP443: skip".into());
        }
        if let Some(TransportSettings::Typed(settings)) = &stream.transport_settings {
            let settings = settings.unpack::<xdrive::Config>()?;
            // Only a default S3/Drive front uses the VLESS server address.
            if stream.address.is_some() || matches!(settings.service.as_str(), "local" | "template")
            {
                strategy = DomainStrategy::AsIs;
            }
        }
    }
    let mux = multiplex
        .map(|config| parse_multiplex(config, xdrive))
        .transpose()?;
    let flow = Flow::parse_outbound(&account.flow)
        .map_err(|_| format!("unsupported VLESS outbound flow {:?}", account.flow))?;
    let user = parse_vless_user(user, &account, flow)?;
    let encryption = EncryptionConfig::from_account(&account)?
        .map(Client::new)
        .transpose()?
        .map(Arc::new);
    if flow.is_vision() {
        validate_vision_transport(&stream, encryption.is_some())?;
        stream.tls.vision_direct = stream.protocol_name == "raw" && encryption.is_none();
        if stream.security_type == SecurityType::Tls
            && (encryption.is_none() || stream.protocol_name == "raw")
        {
            // Some transports (e.g. WS with early data) only perform the TLS
            // handshake on first write. Require TLS 1.3 in the dialer itself.
            let settings = stream
                .security_settings
                .as_mut()
                .ok_or("missing TLS settings")?;
            let mut tls = settings.unpack::<tls::Config>()?;
            if tls.max_version == "1.2" {
                return Err("VLESS Vision with outer TLS 1.2 is unsupported".into());
            }
            if matches!(tls.min_version.as_str(), "" | "1.2") {
                tls.min_version = "1.3".into();
                *settings = TypedMessage::pack(&tls);
            }
        }
    }
    let mut client = VlessClientConfig {
        user,
        ..VlessClientConfig::default()
    };
    if let Some(timeout) = handshake(policy, client.user.level) {
        client.handshake_timeout = timeout;
    }
    let server = Destination::new(Network::Tcp, address, port)?;
    if stream.protocol_name == "chimera" {
        stream.validate_chimera_destination(&server)?;
    }
    let timeouts = policy_timeouts(policy, client.user.level);
    let reverse = account
        .reverse
        .as_ref()
        .map(|settings| -> SettingsResult<_> {
            let mut config = IntranetConfig::from_proto(settings, server.clone(), client.clone())?;
            config.validate()?;
            config.dispatch_timeout = Some(client.handshake_timeout);
            let sniffing = config
                .sniffing
                .take()
                .map(|sniffing| Sniffing::build(sniffing, geo))
                .transpose()?
                .unwrap_or_default();
            Ok(Box::new(ReverseWorker {
                config,
                sniffing: Arc::new(sniffing),
                encryption: encryption.clone(),
                running: Default::default(),
                policy: timeouts,
            }))
        })
        .transpose()?;
    if reverse.is_none()
        && !flow.is_vision()
        && mux
            .as_ref()
            .is_some_and(|mux| mux.tcp.is_some() || mux.xudp.is_some())
        && crate::xrc::transport_allows_v1(&stream, encryption.is_some())
    {
        client.xrc_v1 = true;
    }
    let preconnect = if reverse.is_none() && account.testpre != 0 {
        Some(crate::hray::PreconnectPool::new(account.testpre))
    } else {
        None
    };
    let warm = warm.then_some(env)
        .filter(|_| reverse.is_none() && encryption.is_none() && account.testpre == 0)
        // A preconnected carrier cannot carry the future inbound's PROXY
        // protocol source address.
        .filter(|_| !stream.finalmask.tcp.iter().any(|mask| {
            mask.r#type == xrustcore_proto::xray::transport::internet::finalmask::proxyprotocol::Config::full_name()
        }))
        .map(|env| {
            let refill = env.get_os("xray.hray.warm.refill")
                .or_else(|| env.get_os("hray.warm.refill"))
                .is_some_and(|value| value == "true");
            crate::hray::WarmPool::new(refill)
        });
    let outbound = Box::new(VlessOutbound {
        server,
        strategy,
        stream: Arc::new(stream),
        flow,
        response_start_timeout: timeouts.connection_idle,
        policy: timeouts,
        client,
        encryption,
        mux,
        reverse,
        warm,
        preconnect,
        via,
    });
    Ok(if outbound.reverse.is_some() {
        OutboundHandler::VlessReverse(outbound)
    } else {
        OutboundHandler::Vless(outbound)
    })
}

fn parse_multiplex<S>(config: vless::Multiplex, xdrive: bool) -> SettingsResult<Multiplex<S>> {
    let mut max_streams = u32::try_from(config.max_inner_conns)
        .map_err(|_| "multiplex maxInnerConns must be non-negative")?;
    let mut max_reuse = u32::try_from(config.max_reuse_times)
        .map_err(|_| "multiplex maxReuseTimes must be non-negative")?;
    let mut xudp_streams = u32::try_from(config.xudp_max_inner_conns)
        .map_err(|_| "multiplex xudpMaxInnerConns must be non-negative")?;
    let mut xudp_reuse = u32::try_from(config.xudp_max_reuse_times)
        .map_err(|_| "multiplex xudpMaxReuseTimes must be non-negative")?;
    if config.hray_no_udp_mux && xudp_streams != 0 {
        return Err("multiplex hrayNoUdpMux cannot be combined with xudpMaxInnerConns".into());
    }
    if xdrive {
        // Go uses wider, longer-lived native mux carriers for XDrive.
        max_streams = max_streams.max(128);
        max_reuse = u32::from(u16::MAX);
        if xudp_streams != 0 {
            xudp_streams = xudp_streams.max(128);
            xudp_reuse = u32::from(u16::MAX);
        }
    }
    let policy =
        xrustcore_mux::XudpProxyUdp443::parse(&config.xudp_proxy_udp443).ok_or_else(|| {
            format!(
                "invalid multiplex xudpProxyUDP443 {:?}",
                config.xudp_proxy_udp443
            )
        })?;
    let options = xrustcore_mux::MuxOptions {
        hray_no_udp_mux: config.hray_no_udp_mux,
        xudp_proxy_udp_443: policy,
        ..xrustcore_mux::MuxOptions::client_default()
    };
    Ok(Multiplex {
        tcp: (max_streams != 0).then(|| MuxPool::new(max_streams, max_reuse, &options)),
        xudp: (xudp_streams != 0).then(|| MuxPool::new(xudp_streams, xudp_reuse, &options)),
        options,
    })
}

fn vless_account(user: &User) -> SettingsResult<vless::Account> {
    Ok(user
        .account
        .as_ref()
        .ok_or("missing VLESS user account")?
        .unpack()?)
}

fn parse_vless_user(user: User, account: &vless::Account, flow: Flow) -> SettingsResult<VlessUser> {
    let mut parsed = VlessUser::new(account.id.parse()?).with_level(user.level);
    if flow.is_vision() {
        let seed = TestSeed::from_slice(&account.testseed).values();
        if seed[0] != 0 && seed[1] == 0 {
            return Err(VisionError::InvalidTestSeed(1).into());
        }
        if seed[3] == 0 {
            return Err(VisionError::InvalidTestSeed(3).into());
        }
        parsed = parsed
            .with_flow(flow.as_str())
            .with_testseed(account.testseed.clone());
    }
    if !user.email.is_empty() {
        parsed = parsed.with_email(user.email);
    }
    Ok(parsed)
}

pub(crate) fn validate_vision_transport(
    stream: &MemoryStreamConfig,
    encrypted: bool,
) -> SettingsResult<()> {
    if !encrypted
        && !matches!(
            stream.security_type,
            SecurityType::Tls | SecurityType::Reality
        )
    {
        return Err("VLESS Vision requires outer TLS 1.3 or VLESS Encryption".into());
    }
    Ok(())
}

#[derive(PartialEq)]
enum HysteriaMode {
    Transport,
    Proxy,
    ProxyWithUsers,
}

/// Hray `hray.icmp.reject443` / `xray.hray.icmp.reject443` (and normalized
/// `HRAY_*` / `XRAY_HRAY_*` spellings via PlatformEnv). Only exact "true".
pub(crate) fn hray_reject_udp_443(env: &PlatformEnv) -> bool {
    env.get("hray.icmp.reject443")
        .or_else(|| env.get("xray.hray.icmp.reject443"))
        == Some("true")
}

fn parse_stream(
    config: Option<StreamConfig>,
    inbound: bool,
    hysteria: HysteriaMode,
    env: &PlatformEnv,
    geo: &GeoAssets<'_>,
) -> SettingsResult<MemoryStreamConfig> {
    let config = config.unwrap_or_default();
    let protocol = unified_protocol_name(&config.protocol_name);
    if hysteria != HysteriaMode::Transport && protocol != "hysteria" {
        return Err("not hysteria transport".into());
    }
    if !matches!(
        protocol,
        "raw"
            | "websocket"
            | "httpupgrade"
            | "grpc"
            | "chimera"
            | "xhttp"
            | "mkcp"
            | "hysteria"
            | "masque"
            | "xdrive"
    ) {
        return Err(TransportError::UnsupportedTransport(protocol.to_owned()).into());
    }
    let mut stream = MemoryStreamConfig::try_from(config)?;
    stream.finalmask.platform_env = Some(env.clone());
    stream.finalmask.geo_registry = geo.registry.clone();
    let tls = match stream.security_type {
        SecurityType::None => None,
        SecurityType::Tls => Some(
            stream
                .security_settings
                .as_ref()
                .ok_or("missing TLS security settings (xray.transport.internet.tls.Config)")?
                .unpack::<tls::Config>()?,
        ),
        SecurityType::Reality => {
            stream.validate_reality_settings(inbound)?;
            None
        }
        other => return Err(TransportError::UnsupportedSecurity(other).into()),
    };
    // Stream endpoints and quicParams are shared fields. Only transports
    // that use them select a front endpoint or configure a QUIC connection.
    // Transport validators check UDP framing against their own MTU. For a
    // TCP carrier, also validate the lists that the socket may never use.
    if !matches!(
        stream.protocol_name.as_str(),
        "mkcp" | "hysteria" | "xdrive"
    ) {
        stream.finalmask.tcp_chain()?;
        stream.finalmask.udp_chain()?;
    }
    if inbound && stream.protocol_name != "xdrive" && !stream.finalmask.udp.is_empty() {
        stream.finalmask.udp_chain()?.validate_server()?;
    }
    match stream.protocol_name.as_str() {
        "websocket" | "httpupgrade" => stream.validate_upgrade_settings()?,
        "grpc" => stream.validate_grpc_settings()?,
        "chimera" => stream.validate_chimera_role(inbound)?,
        "xhttp" => stream.validate_xhttp_client_settings(
            !inbound && !env.get_or("xray.browser.dialer", "").is_empty(),
        )?,
        "mkcp" => stream.validate_kcp_settings()?,
        "hysteria" => {
            let tls = tls.ok_or("Hysteria transport requires security: tls")?;
            if inbound {
                stream.validate_hysteria_server_settings()?;
            } else {
                stream.validate_hysteria_settings()?;
            }
            if hysteria != HysteriaMode::ProxyWithUsers
                && !matches!(&stream.transport_settings, Some(TransportSettings::Typed(settings))
                    if !settings.unpack::<hysteria::Config>()?.auth.is_empty())
            {
                return Err("Hysteria transport requires nonempty hysteriaSettings.auth".into());
            }
            if inbound
                && !tls.certificate.iter().any(|cert| {
                    cert.usage == i32::from(tls::certificate::Usage::Encipherment)
                        && (!cert.certificate.is_empty() || !cert.certificate_path.is_empty())
                        && (!cert.key.is_empty() || !cert.key_path.is_empty())
                })
            {
                return Err("Hysteria inbound requires a TLS certificate and private key".into());
            }
        }
        _ => {}
    }
    if let Some(TransportSettings::Raw(raw)) = &stream.transport_settings
        && let Some(header) = &raw.header_settings
    {
        // Go decodes the HTTP cover at initialization. The RAW backend
        // still rejects unsupported framing before opening a socket.
        if header.r#type == headers::http::Config::full_name() {
            header.unpack::<headers::http::Config>()?;
        } else if header.r#type == headers::noop::ConnectionConfig::full_name() {
            header.unpack::<headers::noop::ConnectionConfig>()?;
        } else {
            return Err("unsupported RAW header".into());
        }
    }
    // Listener-only fields and dial-only fields may coexist. Validate kernel
    // options at the actual bind/dial, with its network and role.
    if let Some(socket) = &mut stream.sockopt
        && (socket
            .happy_eyeballs
            .is_some_and(|happy| happy.try_delay_ms == 0 || happy.max_concurrent_try == 0)
            || !socket.dialer_proxy.is_empty())
    {
        socket.happy_eyeballs = None;
    }
    if stream.protocol_name == "xdrive" {
        stream.validate_xdrive_settings()?;
    }
    Ok(stream)
}

fn split_host_port(input: &str) -> Option<(&str, &str)> {
    let (host, port) = input.rsplit_once(':')?;
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.strip_suffix(']')?
    } else {
        if host.contains(':') {
            return None;
        }
        host
    };
    if host.contains(['[', ']']) || port.contains(['[', ']']) {
        return None;
    }
    Some((host, port))
}

pub(crate) fn parse_ip(bytes: &[u8]) -> SettingsResult<IpAddr> {
    match bytes {
        [a, b, c, d] => Ok(IpAddr::from([*a, *b, *c, *d])),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| "expected 4 or 16 IP address bytes")?;
            Ok(IpAddr::from(octets))
        }
    }
}

pub(crate) fn parse_address(address: IpOrDomain) -> SettingsResult<Address> {
    match address.address.ok_or("missing IP or domain")? {
        ip_or_domain::Address::Ip(ip) => Ok(Address::from(parse_ip(&ip)?)),
        ip_or_domain::Address::Domain(domain) => Ok(Address::parse_host(&domain)?),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use xrustcore_proto::xray::{app::policy, core::app::observatory::burst};
    use xrustcore_util::PlatformEnv;

    use super::{ObservationApp, hray_reject_udp_443, policy_timeouts};

    #[test]
    fn burst_defaults_and_short_intervals_match_go() {
        for (interval, sampling, timeout, expected_interval, expected_count, expected_timeout) in [
            (0, 0, 0, 60, 10, 5),
            (-1, -3, -1, 10, 10, 5),
            (1, 1025, 2_000_000_000, 10, 1025, 2),
        ] {
            let compiled = ObservationApp::Burst(burst::Config {
                ping_config: Some(burst::HealthPingConfig {
                    interval,
                    sampling_count: sampling,
                    timeout,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .compile()
            .unwrap();
            let burst = compiled.burst.unwrap();
            assert_eq!(burst.sampling, expected_count);
            assert_eq!(
                burst.cycle,
                Duration::from_secs(expected_interval * u64::from(expected_count))
            );
            assert_eq!(compiled.timeout, Duration::from_secs(expected_timeout));
            assert_eq!(compiled.method, ::http::Method::HEAD);
        }
    }

    #[test]
    fn absent_and_empty_policy_level_one() {
        let mut policy = policy::Config::default();
        for level in [0, 1, 2] {
            let expected = if level == 1 { 600 } else { 300 };
            assert_eq!(
                policy_timeouts(None, level).connection_idle,
                Duration::from_secs(expected)
            );
            assert_eq!(
                policy_timeouts(Some(&policy), level).connection_idle,
                Duration::from_secs(300)
            );
        }
        policy.level.entry(1).or_default().timeout = Some(policy::policy::Timeout {
            connection_idle: Some(policy::Second { value: 0 }),
            ..Default::default()
        });
        assert_eq!(
            policy_timeouts(Some(&policy), 1).connection_idle,
            Duration::ZERO
        );
    }

    #[test]
    fn hray_reject_udp443_env_aliases_and_exact_true() {
        for key in [
            "hray.icmp.reject443",
            "HRAY_ICMP_REJECT443",
            "xray.hray.icmp.reject443",
            "XRAY_HRAY_ICMP_REJECT443",
        ] {
            let env = PlatformEnv::from_iter([(key, "true")]);
            assert!(hray_reject_udp_443(&env), "{key}");
        }
        for value in ["false", "TRUE", "1", "", " true"] {
            let env = PlatformEnv::from_iter([("hray.icmp.reject443", value)]);
            assert!(!hray_reject_udp_443(&env), "{value:?}");
        }
        let env = PlatformEnv::from_iter([("UNRELATED", "true")]);
        assert!(!hray_reject_udp_443(&env));
    }
}
