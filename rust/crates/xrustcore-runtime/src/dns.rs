use std::{
    future::Future,
    io,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};

use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use xrustcore_core::async_trait;
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsCore, DnsDatagram, DnsError, DnsScript, DnsStream,
    DomainStrategy, FakeDnsHolder, HostMapping, HostValue, NameServer, UpstreamDispatcher,
    wire::RCode,
};
use xrustcore_geodata::{GeoIpMatcher, GeoSiteMatcher, domain::Type};
use xrustcore_lua::{
    LuaError, LuaIpList, Module, NativeError, Pool, Program, StateSetup,
    geodata::GeodataService,
    log::{LogLevel, LuaLogger},
    mlua::{self, Lua, MultiValue, Value, Variadic},
    push_error, push_ip_list, read_error, read_uint32, wrap_function,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    app::dns,
    common::{
        geodata::{DomainRule, IpRule, domain_rule, ip_rule},
        net::{self, ip_or_domain},
    },
};
use xrustcore_proxy::udp::UdpSession;
use xrustcore_session::Inbound;

use crate::{
    SettingsResult,
    config::parse_ip,
    dispatch::{Dispatcher, RoutedConnector},
    geo::GeoAssets,
    log::RuntimeLogger,
};

tokio::task_local! {
    // This marker is internal session metadata; matching a configured tag
    // does not turn real inbound traffic into DNS upstream traffic.
    pub(crate) static UPSTREAM_QUERY: ();
}

pub(crate) fn is_upstream_query() -> bool {
    UPSTREAM_QUERY.try_with(|()| ()).is_ok()
}

#[derive(Default)]
pub(crate) struct DnsDispatch {
    runtime: OnceLock<(Weak<Dispatcher>, Arc<RuntimeLogger>)>,
}

impl DnsDispatch {
    pub(crate) fn bind(&self, dispatcher: &Arc<Dispatcher>, logger: Arc<RuntimeLogger>) {
        let _ = self.runtime.set((Arc::downgrade(dispatcher), logger));
    }

    fn connector(&self, tag: &str) -> io::Result<RoutedConnector> {
        let (dispatcher, logger) = self.runtime.get().ok_or(io::ErrorKind::NotConnected)?;
        let dispatcher = dispatcher.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        Ok(RoutedConnector {
            outbound: Default::default(),
            cancel: dispatcher.cancel.clone(),
            dispatcher,
            sniffing: Arc::default(),
            inbound: Inbound {
                tag: tag.to_owned(),
                name: "dns".to_owned(),
                ..Inbound::default()
            },
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
            logger: logger.clone(),
        })
    }
}

#[async_trait]
impl UpstreamDispatcher for DnsDispatch {
    async fn tcp(
        &self,
        tag: &str,
        protocol: &str,
        target: Destination,
    ) -> io::Result<Box<dyn DnsStream>> {
        let connector = self.connector(tag)?;
        let stream = UPSTREAM_QUERY
            .scope((), connector.connect_routed(target, None, protocol))
            .await
            .map_err(io::Error::other)?;
        Ok(Box::new(stream))
    }

    async fn udp(&self, tag: &str, target: Destination) -> io::Result<Box<dyn DnsDatagram>> {
        let connector = self.connector(tag)?;
        let session = UPSTREAM_QUERY
            .scope(
                (),
                connector.connect_udp_routed(([0, 0, 0, 0], 0).into(), target, None),
            )
            .await
            .map_err(io::Error::other)?
            .ok_or(io::ErrorKind::PermissionDenied)?;
        Ok(Box::new(RoutedDatagram(session)))
    }
}

struct RoutedDatagram(Box<dyn UdpSession>);

#[async_trait]
impl DnsDatagram for RoutedDatagram {
    async fn send(&self, request: &[u8]) -> io::Result<()> {
        self.0.send(request).await.map_err(io::Error::other)
    }

    async fn recv(&self, response: &mut [u8]) -> io::Result<usize> {
        self.0
            .recv_from(response)
            .await
            .map(|(len, _)| len)
            .map_err(io::Error::other)
    }
}

const SCRIPT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(6);

/// Per-call execution state exposed to Lua callbacks.
#[derive(Clone)]
pub(crate) struct LuaCallContext {
    pub(crate) handle: Handle,
    pub(crate) deadline: Instant,
    pub(crate) cancel: CancellationToken,
    pub(crate) pool_cancel: CancellationToken,
}

impl LuaCallContext {
    pub(crate) fn from_lua(lua: &Lua, message: &str) -> mlua::Result<Self> {
        let context = lua
            .app_data_ref::<Self>()
            .ok_or_else(|| mlua::Error::runtime(message))?;
        Ok((*context).clone())
    }

    pub(crate) fn check(&self) -> Result<(), LuaError> {
        if self.cancel.is_cancelled() || self.pool_cancel.is_cancelled() {
            return Err(LuaError::message("context canceled"));
        }
        if Instant::now() >= self.deadline {
            return Err(LuaError::message("context deadline exceeded"));
        }
        Ok(())
    }

    /// Synchronously wait for an async operation while the caller still
    /// drives the Tokio runtime. The future runs as an independent runtime
    /// task so current-thread runtimes make progress instead of deadlocking.
    pub(crate) fn block_on<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, LuaError> {
        self.check()?;
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Result<T, LuaError>>(1);
        let cancel = self.cancel.clone();
        let pool_cancel = self.pool_cancel.clone();
        let deadline = self.deadline;
        let task = self.handle.spawn(async move {
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(LuaError::message("context canceled")),
                () = pool_cancel.cancelled() => Err(LuaError::message("context canceled")),
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    Err(LuaError::message("context deadline exceeded"))
                }
                result = future => Ok(result),
            };
            let _ = sender.send(result);
        });
        loop {
            if self.cancel.is_cancelled() || self.pool_cancel.is_cancelled() {
                task.abort();
                return Err(LuaError::message("context canceled"));
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                task.abort();
                return Err(LuaError::message("context deadline exceeded"));
            }
            match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
                Ok(result) => return result,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(LuaError::message("context canceled"));
                }
            }
        }
    }
}

struct RuntimeLuaLogger(Arc<RuntimeLogger>);

pub(crate) fn lua_logger(logger: Arc<RuntimeLogger>) -> Arc<dyn LuaLogger> {
    Arc::new(RuntimeLuaLogger(logger))
}

impl LuaLogger for RuntimeLuaLogger {
    fn enabled(&self, _: LogLevel) -> bool {
        true
    }

    fn log(&self, level: LogLevel, message: &str) {
        let level = match level {
            LogLevel::Debug => xrustcore_apps::log::Level::Debug,
            LogLevel::Info => xrustcore_apps::log::Level::Info,
            LogLevel::Warning => xrustcore_apps::log::Level::Warning,
            LogLevel::Error => xrustcore_apps::log::Level::Error,
        };
        let _ = self.0.log(level, message);
    }
}

fn string_arg(args: &[Value], index: usize, message: &str) -> mlua::Result<String> {
    match args.get(index) {
        Some(Value::String(value)) => Ok(value.to_str()?.to_owned()),
        _ => Err(mlua::Error::runtime(message)),
    }
}

fn bool_arg(args: &[Value], index: usize, argument: usize) -> mlua::Result<bool> {
    match args.get(index) {
        Some(Value::Boolean(value)) => Ok(*value),
        _ => Err(mlua::Error::runtime(format!(
            "bad argument #{argument} (boolean expected)"
        ))),
    }
}

fn query_result(
    lua: &Lua,
    result: Result<(Vec<IpAddr>, u32), DnsError>,
) -> mlua::Result<MultiValue> {
    match result {
        Ok((ips, ttl)) => {
            let ips = push_ip_list(lua, Some(&ips))?;
            Ok(MultiValue::from_vec(vec![
                ips,
                Value::Integer(i64::from(ttl)),
                Value::Nil,
            ]))
        }
        Err(error) => {
            let error = push_error(lua, Some(NativeError::new(error)))?;
            Ok(MultiValue::from_vec(vec![
                Value::Nil,
                Value::Integer(0),
                error,
            ]))
        }
    }
}

/// Create the `xray.dns` module. `client` is only present for routing
/// scripts, which additionally receive `dns.Query`.
pub(crate) fn dns_module(core: Arc<DnsCore>, client: Option<Arc<DnsClient>>) -> Module {
    Module::new("xray.dns", move |lua| {
        let module = lua.create_table()?;
        let servers = lua.create_table()?;
        for index in 0..core.server_count() {
            let server = lua.create_table()?;
            server.set("ID", core.server_id(index).unwrap_or_default().to_owned())?;
            let query_core = core.clone();
            let query = wrap_function(
                lua,
                lua.create_function(move |lua, args: Variadic<Value>| {
                    let domain = string_arg(args.as_slice(), 1, "server:Query requires a domain")?;
                    let ipv4 = bool_arg(args.as_slice(), 2, 3)?;
                    let ipv6 = bool_arg(args.as_slice(), 3, 4)?;
                    let fake = bool_arg(args.as_slice(), 4, 5)?;
                    let call =
                        LuaCallContext::from_lua(lua, "server:Query requires an active DNS query")?;
                    if query_core.server_is_fake_dns(index) && !fake {
                        return query_result(lua, Err(DnsError::NoRecords));
                    }
                    let core = query_core.clone();
                    let future =
                        async move { core.resolve_server(index, &domain, ipv4, ipv6, fake).await };
                    let result = call
                        .block_on(future)
                        .map_err(|error| mlua::Error::runtime(error.to_string()))?;
                    query_result(lua, result)
                })?,
            )?;
            server.set("Query", query)?;
            servers.set(index + 1, server)?;
        }
        module.set("Servers", servers)?;
        if let Some(client) = client.clone() {
            let query = wrap_function(
                lua,
                lua.create_function(move |lua, args: Variadic<Value>| {
                    let domain = string_arg(args.as_slice(), 0, "dns.Query requires a domain")?;
                    let ipv4 = bool_arg(args.as_slice(), 1, 2)?;
                    let ipv6 = bool_arg(args.as_slice(), 2, 3)?;
                    let fake = bool_arg(args.as_slice(), 3, 4)?;
                    let call =
                        LuaCallContext::from_lua(lua, "dns.Query requires an active DNS query")?;
                    let client = client.clone();
                    let future =
                        async move { client.resolve_query(&domain, ipv4, ipv6, fake).await };
                    let result = call
                        .block_on(future)
                        .map_err(|error| mlua::Error::runtime(error.to_string()))?;
                    query_result(lua, result)
                })?,
            )?;
            module.set("Query", query)?;
        }
        Ok(Value::Table(module))
    })
}

struct DnsScriptEngine {
    program: Program,
    setup: StateSetup,
    pool: Mutex<Option<Arc<Pool>>>,
}

impl DnsScriptEngine {
    fn new(
        script: &str,
        env: &xrustcore_util::PlatformEnv,
        core: Arc<DnsCore>,
        logger: Arc<RuntimeLogger>,
        registry: Option<xrustcore_geodata::GeoRegistry>,
    ) -> Result<Arc<Self>, String> {
        let program = Program::compile(script, env)
            .map_err(|error| format!("failed to prepare DNS script: {error}"))?;
        let geodata = Arc::new(GeodataService::new(env).with_registry(registry));
        let setup = StateSetup::new()
            .module(xrustcore_lua::geodata::module(geodata))
            .module(xrustcore_lua::log::module(Arc::new(RuntimeLuaLogger(
                logger,
            ))))
            .module(dns_module(core, None))
            .validate(|lua| {
                let value: Value = lua.globals().get("HandleDNSQuery")?;
                if !matches!(value, Value::Function(_)) {
                    return Err(LuaError::message(
                        "DNS script must define HandleDNSQuery(...)",
                    ));
                }
                Ok(())
            });
        Ok(Arc::new(Self {
            program,
            setup,
            pool: Mutex::new(None),
        }))
    }

    fn ensure_pool(&self) -> Result<Arc<Pool>, LuaError> {
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pool) = guard.as_ref() {
            return Ok(pool.clone());
        }
        let factory = self
            .program
            .new_state_factory(SCRIPT_EXECUTION_TIMEOUT * 20, self.setup.clone());
        let pool = Arc::new(Pool::new(SCRIPT_EXECUTION_TIMEOUT, factory)?);
        *guard = Some(pool.clone());
        Ok(pool)
    }
}

fn read_lua_query_result(
    addresses: &Value,
    ttl: &Value,
    error: &Value,
) -> Result<(Vec<IpAddr>, u32), NativeError> {
    let parsed_error = read_error(error, "DNS script error must be an error or string")
        .map_err(|error| NativeError::message(error.to_string()))?;
    if let Some(error) = parsed_error {
        return Err(error);
    }
    let ttl = read_uint32(ttl, "DNS script returned invalid TTL")
        .map_err(|error| NativeError::message(error.to_string()))?;
    let addresses = match addresses {
        Value::Nil => return Err(NativeError::new(DnsError::NoRecords)),
        Value::UserData(userdata) => match userdata.borrow::<LuaIpList>() {
            Ok(list) => {
                if list.ips.is_empty() {
                    return Err(NativeError::new(DnsError::NoRecords));
                }
                list.ips.to_vec()
            }
            Err(_) => {
                return Err(NativeError::message(
                    "DNS script IPs must be native IP slice userdata",
                ));
            }
        },
        _ => {
            return Err(NativeError::message(
                "DNS script IPs must be native IP slice userdata",
            ));
        }
    };
    Ok((addresses, ttl))
}

fn map_native_error(error: NativeError) -> DnsError {
    if let Some(dns) = error.downcast_ref::<DnsError>() {
        match dns {
            DnsError::NoRecords => return DnsError::NoRecords,
            DnsError::Timeout => return DnsError::Timeout,
            DnsError::ResponseCode(code) => return DnsError::ResponseCode(*code),
            _ => {}
        }
    }
    DnsError::Script(error.to_string())
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[async_trait]
impl DnsScript for DnsScriptEngine {
    fn start(&self) -> Result<(), String> {
        self.ensure_pool()
            .map(|_| ())
            .map_err(|error| format!("failed to initialize DNS script: {error}"))
    }

    async fn query(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        let pool = self
            .ensure_pool()
            .map_err(|error| DnsError::Script(error.to_string()))?;
        let handle = Handle::try_current()
            .map_err(|_| DnsError::Script("DNS script requires a Tokio runtime".into()))?;
        let domain = domain.to_ascii_lowercase();
        let cancel = CancellationToken::new();
        let guard = CancelOnDrop(cancel.clone());
        let timeout = pool.timeout();
        let result = tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + timeout;
            let call = LuaCallContext {
                handle,
                deadline,
                cancel: cancel.clone(),
                pool_cancel: pool.pool_cancel(),
            };
            let mut outcome: Option<Result<(Vec<IpAddr>, u32), NativeError>> = None;
            let work = pool.with_state(None, &cancel, |lua| {
                lua.set_app_data(call.clone());
                let value: Value = lua.globals().get("HandleDNSQuery")?;
                let Value::Function(function) = value else {
                    return Err(LuaError::message(
                        "DNS script must define HandleDNSQuery(...)",
                    ));
                };
                let values: MultiValue = function.call((domain.as_str(), ipv4, ipv6, fake))?;
                let mut values: Vec<Value> = values.into_iter().collect();
                while values.len() < 3 {
                    values.push(Value::Nil);
                }
                values.truncate(3);
                outcome = Some(read_lua_query_result(&values[0], &values[1], &values[2]));
                Ok(())
            });
            match work {
                Err(error) => Err(DnsError::Script(error.to_string())),
                Ok(()) => match outcome {
                    Some(Ok((ips, ttl))) => Ok((ips, ttl)),
                    Some(Err(error)) => Err(map_native_error(error)),
                    None => Err(DnsError::Script("DNS script produced no result".into())),
                },
            }
        })
        .await
        .map_err(|error| DnsError::Script(format!("DNS script task failed: {error}")))?;
        drop(guard);
        result
    }
}

pub(crate) fn build(
    config: dns::Config,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
    dispatcher: Arc<DnsDispatch>,
    env: &xrustcore_util::PlatformEnv,
    logger: Arc<RuntimeLogger>,
) -> SettingsResult<DnsClient> {
    let global_client_ip = parse_client_ip(&config.client_ip)?;
    let (strategy, use_system_routes) = query_strategy(config.query_strategy)?;
    let script = config.script.clone();
    let default_tag = if config.tag.is_empty() {
        format!("xray.system.{}", xrustcore_util::Uuid::new_v4()?)
    } else {
        config.tag
    };
    let mut name_servers = config
        .name_server
        .into_iter()
        .enumerate()
        .map(|(index, server)| {
            nameserver(server, geo, fake_dns, &default_tag, global_client_ip)
                .map_err(|error| format!("nameserver #{index}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if name_servers.is_empty() {
        let mut server = NameServer::system();
        server.id = "localhost".into();
        name_servers.push(server);
    }
    let host_mappings = config
        .static_hosts
        .into_iter()
        .map(|mapping| {
            let domain = domain(mapping.domain.ok_or("missing DNS hosts domain")?, geo)?;
            let value = if mapping.proxied_domain.is_empty() {
                HostValue::Addresses(
                    mapping
                        .ip
                        .iter()
                        .map(|ip| parse_ip(ip))
                        .collect::<SettingsResult<_>>()?,
                )
            } else if let Some(code) = mapping.proxied_domain.strip_prefix('#') {
                HostValue::ResponseCode(RCode(code.parse()?))
            } else {
                HostValue::Alias(mapping.proxied_domain.parse()?)
            };
            Ok(HostMapping { domain, value })
        })
        .collect::<SettingsResult<_>>()?;
    let mut client = DnsClient::with_upstream_dispatcher(
        DnsClientConfig {
            name_servers,
            host_mappings,
            strategy,
            use_system_routes,
            disable_cache: config.disable_cache,
            disable_fallback: config.disable_fallback,
            disable_fallback_if_match: config.disable_fallback_if_match,
            apply_server_selection: true,
            parallel_query: config.enable_parallel_query,
            ..DnsClientConfig::default()
        },
        dispatcher,
    )?;
    if !script.is_empty() {
        let engine =
            DnsScriptEngine::new(&script, env, client.core(), logger, geo.registry.clone())?;
        client.set_script(engine);
    }
    Ok(client)
}

fn query_strategy(value: i32) -> SettingsResult<(DomainStrategy, bool)> {
    Ok(match dns::QueryStrategy::try_from(value)? {
        dns::QueryStrategy::UseIp => (DomainStrategy::UseIP, false),
        dns::QueryStrategy::UseIp4 => (DomainStrategy::UseIPv4, false),
        dns::QueryStrategy::UseIp6 => (DomainStrategy::UseIPv6, false),
        dns::QueryStrategy::UseSys => (DomainStrategy::UseIP, true),
    })
}

fn parse_client_ip(bytes: &[u8]) -> SettingsResult<Option<IpAddr>> {
    match bytes.len() {
        0 => Ok(None),
        4 => {
            let mut octets = [0; 4];
            octets.copy_from_slice(bytes);
            Ok(Some(IpAddr::from(octets)))
        }
        16 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(bytes);
            Ok(Some(IpAddr::from(octets)))
        }
        len => Err(format!("unexpected client IP length {len}").into()),
    }
}

fn nameserver(
    config: dns::NameServer,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
    default_tag: &str,
    global_client_ip: Option<IpAddr>,
) -> SettingsResult<NameServer> {
    let id = config.id.clone();
    let client_ip = parse_client_ip(&config.client_ip)?.or(global_client_ip);
    let endpoint = config.address.ok_or("missing DNS endpoint")?;
    let address = endpoint
        .address
        .and_then(|address| address.address)
        .ok_or("missing DNS address")?;
    let network = match net::Network::try_from(endpoint.network)? {
        net::Network::Unknown | net::Network::Udp => Network::Udp,
        net::Network::Tcp => Network::Tcp,
        other => return Err(format!("unsupported DNS endpoint network {other:?}").into()),
    };
    let port = if endpoint.port == 0 {
        Port::new(53)
    } else {
        Port::try_from(endpoint.port)?
    };
    let mut server = match address {
        ip_or_domain::Address::Domain(host) if host.eq_ignore_ascii_case("localhost") => {
            NameServer::system()
        }
        ip_or_domain::Address::Domain(host) if host.eq_ignore_ascii_case("fakedns") => {
            NameServer::fake_dns(
                Destination::new(network, Address::parse_host(&host)?, port)?,
                fake_dns
                    .ok_or("fakedns nameserver requires a FakeDNS engine")?
                    .clone(),
            )
        }
        address => {
            if let ip_or_domain::Address::Domain(host) = &address
                && host.contains("://")
            {
                NameServer::parse(host)?
            } else {
                let address = match address {
                    ip_or_domain::Address::Ip(ip) => parse_ip(&ip)?.into(),
                    ip_or_domain::Address::Domain(host) => Address::parse_host(&host)?,
                };
                NameServer::new(Destination::new(network, address, port)?)
            }
        }
    };
    if config.timeout_ms != 0 {
        // Go stores milliseconds in a signed duration measured in nanoseconds.
        if config.timeout_ms > i64::MAX as u64 / 1_000_000 {
            return Err("DNS timeoutMs is too large".into());
        }
        server.timeout = Duration::from_millis(config.timeout_ms);
    }
    server.retries = 0;
    let (strategy, use_system_routes) = query_strategy(config.query_strategy)?;
    server.strategy = strategy;
    server.use_system_routes = use_system_routes;
    server.client_ip = client_ip;
    server.skip_fallback = config.skip_fallback;
    server.final_query = config.final_query;
    server.disable_cache = config.disable_cache;
    server.domains = config
        .domain
        .into_iter()
        .map(|rule| domain(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.expected_ips = config
        .expected_ip
        .into_iter()
        .map(|rule| ip(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.unexpected_ips = config
        .unexpected_ip
        .into_iter()
        .map(|rule| ip(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.prefer_expected_ips = config.act_prior;
    server.avoid_unexpected_ips = config.act_unprior;
    server.policy_id = config.policy_id;
    server.id = id;
    Ok(server.with_tag(if config.tag.is_empty() {
        default_tag.to_owned()
    } else {
        config.tag
    }))
}

pub(crate) fn domain(
    rule: DomainRule,
    geo: &mut GeoAssets<'_>,
) -> SettingsResult<(Arc<GeoSiteMatcher>, bool)> {
    match rule.value.ok_or("missing DNS domain rule value")? {
        domain_rule::Value::Geosite(rule) => geo.site(&rule),
        domain_rule::Value::Custom(mut domain) => {
            if matches!(Type::try_from(domain.r#type)?, Type::Full | Type::Domain) {
                domain
                    .value
                    .truncate(domain.value.trim_end_matches('.').len());
            }
            Ok((Arc::new(GeoSiteMatcher::new([domain])?), false))
        }
    }
}

fn ip(rule: IpRule, geo: &mut GeoAssets<'_>) -> SettingsResult<(Arc<GeoIpMatcher>, bool)> {
    match rule.value.ok_or("missing DNS IP rule value")? {
        ip_rule::Value::Geoip(rule) => Ok((geo.ip(&rule)?, rule.reverse_match)),
        ip_rule::Value::Custom(rule) => {
            let cidr = rule.cidr.ok_or("missing CIDR in DNS IP rule")?;
            Ok((
                Arc::new(GeoIpMatcher::new([cidr], false)?),
                rule.reverse_match,
            ))
        }
    }
}
