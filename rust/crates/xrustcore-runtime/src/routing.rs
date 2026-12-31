use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::{
    path::PathBuf,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
#[cfg(unix)]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::{task::JoinHandle, time::timeout};
use xrustcore_api::tonic::Status;
use xrustcore_apps::log::Level;
use xrustcore_net::{Address, Destination, Network as NetNetwork, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::router::{self, config::DomainStrategy, routing_rule::TargetTag},
        common::{
            geodata::{DomainRule, IpRule, domain::Type, domain_rule, ip_rule},
            net::{Network, PortList},
        },
        core::OutboundHandlerConfig,
        transport::internet::tls,
    },
};
#[cfg(unix)]
use xrustcore_proxy::AsyncStream;
use xrustcore_proxy::{BoxStream, Connector, DirectConnector};
use xrustcore_router::{
    BalancerConfig, Conditions, HealthSnapshot, LeastLoadConfig, RouteContext, Router,
    RouterConfig, RuleConfig, Strategy, StrategyCost,
};
use xrustcore_session::CancellationToken;
#[cfg(unix)]
use xrustcore_transport::StreamAddr;
use xrustcore_transport::{
    DialContext, MemoryStreamConfig, SecurityType,
    tls::{SecurityLayer, TlsSecurity},
};
use xrustcore_util::PlatformEnv;

use xrustcore_dns::DnsClient;
use xrustcore_lua::{
    LuaError, Module, NativeError, Pool, Program, StateSetup,
    geodata::GeodataService,
    mlua::{self, MetaMethod, MultiValue, UserData, UserDataMethods, Value, Variadic},
    push_error, push_ip_list, read_error, read_optional_string, wrap_function,
};

use crate::{
    RuntimeError, SettingsResult,
    config::parse_ip,
    dispatch::Outbound,
    dns::{LuaCallContext, dns_module},
    geo::{GeoAssets, ip_file, site_file},
    log::RuntimeLogger,
};

#[derive(Clone)]
pub(crate) struct RouteTable {
    registry: Option<xrustcore_geodata::GeoRegistry>,
    pub(crate) config: Option<router::Config>,
    pub(crate) compiled: Option<(Router, DomainStrategy)>,
    pub(crate) script: Option<Arc<RouterScriptEngine>>,
    pub(crate) outbounds: Vec<Arc<Outbound>>,
    pub(crate) configs: Vec<OutboundHandlerConfig>,
    pub(crate) default: Option<Arc<Outbound>>,
    tags: HashMap<String, Arc<Outbound>>,
    overrides: HashMap<String, String>,
    webhooks: Vec<Option<Arc<WebhookNotifier>>>,
}

impl RouteTable {
    pub(crate) fn tagged(&self, tag: &str) -> Option<&Arc<Outbound>> {
        self.tags.get(tag)
    }

    pub(crate) fn fire_webhook(
        &self,
        rule_index: usize,
        context: &RouteContext<'_>,
        outbound_tag: &str,
        user_level: u32,
        logger: &Arc<RuntimeLogger>,
    ) {
        if let Some(Some(notifier)) = self.webhooks.get(rule_index) {
            notifier.fire(context, outbound_tag, user_level, logger);
        }
    }

    pub(crate) fn fire_test_route(
        &self,
        rule_index: usize,
        context: &xrustcore_api::routing::RoutingContext,
        outbound_tag: &str,
        logger: &Arc<RuntimeLogger>,
    ) {
        if let Some(Some(notifier)) = self.webhooks.get(rule_index) {
            notifier.fire_test_route(context, outbound_tag, logger);
        }
    }

    fn rebuild(&mut self, deferred: &[String], env: &PlatformEnv) -> Result<(), RuntimeError> {
        self.tags = self
            .outbounds
            .iter()
            .filter(|out| !out.tag.is_empty())
            .map(|out| (out.tag.clone(), out.clone()))
            .collect();
        self.recompile(self.tags.keys().cloned().collect(), deferred, env)
    }

    fn recompile(
        &mut self,
        tags: Vec<String>,
        deferred: &[String],
        env: &PlatformEnv,
    ) -> Result<(), RuntimeError> {
        self.compiled = match &self.config {
            Some(config) => compile(
                config.clone(),
                tags,
                deferred,
                GeoAssets::new(env).with_registry(self.registry.clone()),
            )?,
            None => None,
        };
        self.apply_overrides();
        Ok(())
    }

    fn apply_overrides(&mut self) {
        if let Some((router, _)) = &mut self.compiled {
            for (tag, target) in &self.overrides {
                router.set_override(tag, target.clone());
            }
        }
    }

    fn edit(&self) -> Self {
        Self {
            registry: self.registry.clone(),
            config: self.config.clone(),
            outbounds: self.outbounds.clone(),
            script: self.script.clone(),
            configs: self.configs.clone(),
            default: self.default.clone(),
            overrides: self.overrides.clone(),
            tags: HashMap::new(),
            compiled: None,
            webhooks: Vec::new(),
        }
    }

    fn deferred_tags(&self) -> Vec<String> {
        self.config
            .iter()
            .flat_map(|config| {
                let rule_tags = config
                    .rule
                    .iter()
                    .filter_map(|rule| match &rule.target_tag {
                        Some(TargetTag::Tag(tag)) => Some(tag),
                        _ => None,
                    });
                let fallback_tags = config.balancing_rule.iter().map(|rule| &rule.fallback_tag);
                rule_tags.chain(fallback_tags)
            })
            .filter(|tag| !tag.is_empty() && !self.tags.contains_key(*tag))
            .cloned()
            .collect()
    }
}

pub(crate) struct RoutingState {
    current: RwLock<Arc<RouteTable>>,
    // Compilation may read geodata. Serialize updates without blocking
    // lookups, and publish config and matchers together only after success.
    updates: Mutex<()>,
    env: PlatformEnv,
}

impl RoutingState {
    pub(crate) fn new(
        config: Option<router::Config>,
        outbounds: Vec<Outbound>,
        configs: Vec<OutboundHandlerConfig>,
        env: &PlatformEnv,
        dns: Arc<DnsClient>,
        logger: Arc<RuntimeLogger>,
        registry: Option<xrustcore_geodata::GeoRegistry>,
    ) -> Result<Self, RuntimeError> {
        let script = match config.as_ref() {
            Some(config) if !config.script.is_empty() => Some(RouterScriptEngine::new(
                &config.script,
                env,
                dns,
                logger,
                registry.clone(),
            )?),
            _ => None,
        };
        let outbounds: Vec<_> = outbounds.into_iter().map(Arc::new).collect();
        let mut table = RouteTable {
            registry,
            config,
            default: outbounds.first().cloned(),
            outbounds,
            configs,
            tags: HashMap::new(),
            compiled: None,
            script,
            overrides: HashMap::new(),
            webhooks: Vec::new(),
        };
        table.rebuild(&[], env)?;
        table.webhooks = compile_webhooks(table.config.as_ref());
        Ok(Self {
            current: RwLock::new(Arc::new(table)),
            updates: Mutex::new(()),
            env: env.clone(),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<RouteTable> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn start_script(&self) -> Result<(), String> {
        let table = self.snapshot();
        if let Some(script) = &table.script {
            script.start()?;
        }
        Ok(())
    }

    pub(crate) fn update_rules(
        &self,
        edit: impl FnOnce(&mut router::Config, &mut HashMap<String, String>),
    ) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let mut next = current.edit();
        let config = next
            .config
            .as_mut()
            .ok_or_else(|| Status::failed_precondition("routing app is not configured"))?;
        edit(config, &mut next.overrides);
        if next.config == current.config && next.overrides == current.overrides {
            return Ok(());
        }
        self.publish(next, &current.deferred_tags())?;
        Ok(())
    }

    pub(crate) fn set_override(&self, tag: &str, target: &str) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        if current.config.is_none() {
            return Err(Status::failed_precondition("routing app is not configured"));
        }
        let mut next = current.as_ref().clone();
        let Some((router, _)) = next
            .compiled
            .as_mut()
            .filter(|(router, _)| router.balancer(tag).is_some())
        else {
            return Err(Status::not_found("unknown balancer tag"));
        };
        router.set_override(tag, target.to_owned());
        if target.is_empty() {
            next.overrides.remove(tag);
        } else {
            next.overrides.insert(tag.to_owned(), target.to_owned());
        }
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub(crate) fn add_outbound(
        &self,
        config: OutboundHandlerConfig,
        build: impl FnOnce() -> Result<Outbound, Status>,
        init: impl FnOnce(&mut Outbound),
    ) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        if current.tagged(&config.tag).is_some() {
            return Err(Status::already_exists("outbound tag already exists"));
        }
        let mut next = current.edit();
        let mut outbound = build()?;
        let mut tags: Vec<_> = current.tags.keys().cloned().collect();
        tags.extend((!config.tag.is_empty()).then(|| config.tag.clone()));
        // Validate the new matcher before registering stats or exposing the handler.
        next.recompile(tags, &current.deferred_tags(), &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        next.webhooks = current.webhooks.clone();
        init(&mut outbound);
        let outbound = Arc::new(outbound);
        next.tags = current.tags.clone();
        if !config.tag.is_empty() {
            next.tags.insert(config.tag.clone(), outbound.clone());
        }
        if next.default.is_none() {
            next.default = Some(outbound.clone());
        }
        next.outbounds.push(outbound);
        next.configs.push(config);
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub(crate) fn remove_outbound(
        &self,
        tag: &str,
        on_remove: impl FnOnce(),
    ) -> Result<Option<Arc<Outbound>>, Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let Some(outbound) = current.tagged(tag) else {
            return Ok(None);
        };
        if !current.configs.iter().any(|config| config.tag == tag) {
            return Err(Status::failed_precondition(
                "cannot remove an application-owned outbound",
            ));
        }
        if matches!(&outbound.handler, crate::dispatch::OutboundHandler::Vless(vless) if vless.reverse.is_some())
        {
            return Err(Status::failed_precondition(
                "cannot remove a VLESS reverse outbound",
            ));
        }
        let mut next = current.edit();
        next.outbounds.retain(|out| out.tag != tag);
        next.configs.retain(|config| config.tag != tag);
        if next.default.as_ref().is_some_and(|out| out.tag == tag) {
            next.default = None;
        }
        let mut deferred = current.deferred_tags();
        deferred.push(tag.to_owned());
        next.rebuild(&deferred, &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        next.webhooks = current.webhooks.clone();
        let mut active = self.current.write().unwrap_or_else(|e| e.into_inner());
        outbound.close_preconnects();
        on_remove();
        *active = Arc::new(next);
        Ok(Some(outbound.clone()))
    }

    pub(crate) fn if_current(&self, outbound: &Arc<Outbound>, action: impl FnOnce()) {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        if current
            .tagged(&outbound.tag)
            .is_some_and(|active| Arc::ptr_eq(active, outbound))
        {
            action();
        }
    }

    fn publish(&self, mut next: RouteTable, deferred: &[String]) -> Result<(), Status> {
        next.rebuild(deferred, &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        next.webhooks = compile_webhooks(next.config.as_ref());
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub(crate) async fn close(&self) {
        let table = self.snapshot();
        let mut notifiers = Vec::new();
        for notifier in table.webhooks.iter().flatten() {
            notifiers.push(notifier.clone());
        }
        for notifier in notifiers {
            notifier.close().await;
        }
    }
}

const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_MAX_REDIRECTS: usize = 10;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ABSTRACT_SOCKET_MAX: usize = 107;

fn compile_webhooks(config: Option<&router::Config>) -> Vec<Option<Arc<WebhookNotifier>>> {
    let Some(config) = config else {
        return Vec::new();
    };
    config
        .rule
        .iter()
        .map(|rule| rule.webhook.as_ref().and_then(WebhookNotifier::new))
        .collect()
}

struct WebhookSender {
    url: String,
    socket_path: Option<String>,
    headers: HashMap<String, String>,
    cancel: CancellationToken,
}

struct WebhookNotifier {
    sender: Arc<WebhookSender>,
    deduplication: u32,
    closed: AtomicBool,
    seen: Mutex<SeenEmails>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    close_lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct SeenEmails {
    entries: HashMap<String, Instant>,
    last_sweep: Option<Instant>,
}

#[derive(Debug)]
struct WebhookEvent {
    email: Option<String>,
    level: Option<u32>,
    protocol: Option<String>,
    network: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    original_target: Option<String>,
    route_target: Option<String>,
    inbound_tag: Option<String>,
    inbound_name: Option<String>,
    inbound_local: Option<String>,
    outbound_tag: Option<String>,
    timestamp: i64,
}

impl WebhookNotifier {
    fn new(config: &router::WebhookConfig) -> Option<Arc<Self>> {
        if config.url.is_empty() {
            return None;
        }
        let (url, socket_path) = split_http_unix_url(&config.url);
        Some(Arc::new(Self {
            sender: Arc::new(WebhookSender {
                url,
                socket_path,
                headers: config.headers.clone(),
                cancel: CancellationToken::new(),
            }),
            deduplication: config.deduplication,
            closed: AtomicBool::new(false),
            seen: Mutex::new(SeenEmails::default()),
            tasks: Mutex::new(Vec::new()),
            close_lock: tokio::sync::Mutex::new(()),
        }))
    }

    fn fire(
        self: &Arc<Self>,
        context: &RouteContext<'_>,
        outbound_tag: &str,
        user_level: u32,
        logger: &Arc<RuntimeLogger>,
    ) {
        let event = build_event(context, outbound_tag, user_level);
        self.fire_event(event, logger);
    }

    fn fire_test_route(
        self: &Arc<Self>,
        context: &xrustcore_api::routing::RoutingContext,
        outbound_tag: &str,
        logger: &Arc<RuntimeLogger>,
    ) {
        let event = build_test_route_event(context, outbound_tag);
        self.fire_event(event, logger);
    }

    fn fire_event(self: &Arc<Self>, event: WebhookEvent, logger: &Arc<RuntimeLogger>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let email = event.email.as_deref().unwrap_or_default();
        if self.is_duplicate(email) {
            return;
        }
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        tasks.retain(|task| !task.is_finished());
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let sender = self.sender.clone();
        let logger = logger.clone();
        tasks.push(handle.spawn(async move {
            sender.post(event, logger).await;
        }));
    }

    fn is_duplicate(&self, email: &str) -> bool {
        if self.deduplication == 0 || email.is_empty() {
            return false;
        }
        let ttl = Duration::from_secs(u64::from(self.deduplication));
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let sweep = seen
            .last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= ttl);
        if sweep {
            seen.last_sweep = Some(now);
            seen.entries
                .retain(|_, timestamp| now.saturating_duration_since(*timestamp) < ttl);
        }
        if let Some(previous) = seen.entries.get(email).copied() {
            if now.saturating_duration_since(previous) < ttl {
                return true;
            }
            seen.entries.insert(email.to_owned(), now);
        } else {
            seen.entries.insert(email.to_owned(), now);
        }
        false
    }

    async fn close(&self) {
        let _guard = self.close_lock.lock().await;
        self.closed.store(true, Ordering::Release);
        self.sender.cancel.cancel();
        let handles = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *tasks)
        };
        for handle in handles {
            let _ = handle.await;
        }
    }
}

impl WebhookSender {
    async fn post(&self, event: WebhookEvent, logger: Arc<RuntimeLogger>) {
        let body = match encode_event(&event) {
            Ok(body) => body,
            Err(error) => {
                let _ = logger.log(
                    Level::Warning,
                    format_args!("webhook: marshal failed: {error}"),
                );
                return;
            }
        };
        let cancel = self.cancel.clone();
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = timeout(WEBHOOK_TIMEOUT, self.deliver(body)) => result,
        };
        match result {
            Err(_) => {
                let _ = logger.log(Level::Info, "webhook: POST failed: request timed out");
            }
            Ok(Err(PostError::Build(message))) => {
                let _ = logger.log(
                    Level::Warning,
                    format_args!("webhook: request build failed: {message}"),
                );
            }
            Ok(Err(PostError::Failed(message))) => {
                let _ = logger.log(Level::Info, format_args!("webhook: POST failed: {message}"));
            }
            Ok(Ok(status)) => {
                if status >= 400 {
                    let _ = logger.log(
                        Level::Warning,
                        format_args!("webhook: POST returned status {status}"),
                    );
                }
            }
        }
    }

    async fn deliver(&self, body: Vec<u8>) -> Result<u16, PostError> {
        let mut target = ParsedUrl::parse(&self.url)?;
        let base_headers = self.request_headers()?;
        let mut method = Method::POST;
        let mut body = Some(Bytes::from(body));
        let mut redirects = 0usize;
        loop {
            let response = self
                .send_request(&target, &method, body.clone(), &base_headers)
                .await?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308)
                && let Some(location) = response
                    .location
                    .as_deref()
                    .filter(|value| !value.is_empty())
            {
                if redirects >= WEBHOOK_MAX_REDIRECTS {
                    return Err(PostError::Failed("stopped after 10 redirects".into()));
                }
                redirects += 1;
                let next = target.resolve_reference(location)?;
                if matches!(response.status, 301..=303)
                    && method != Method::GET
                    && method != Method::HEAD
                {
                    method = Method::GET;
                    body = None;
                }
                target = next;
                continue;
            }
            return Ok(response.status);
        }
    }

    fn request_headers(&self) -> Result<HeaderMap, PostError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        for (key, value) in &self.headers {
            let name = HeaderName::from_bytes(key.as_bytes()).map_err(|error| {
                PostError::Build(format!("invalid header name {key:?}: {error}"))
            })?;
            let value = HeaderValue::from_str(value).map_err(|error| {
                PostError::Build(format!("invalid header value for {key:?}: {error}"))
            })?;
            headers.insert(name, value);
        }
        Ok(headers)
    }

    async fn send_request(
        &self,
        target: &ParsedUrl,
        method: &Method,
        body: Option<Bytes>,
        base_headers: &HeaderMap,
    ) -> Result<WebhookResponse, PostError> {
        let stream = open_webhook_stream(target, self.socket_path.as_deref(), &self.cancel)
            .await
            .map_err(PostError::Failed)?;
        let (mut sender, connection) = http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|error| PostError::Failed(error.to_string()))?;
        let mut headers = base_headers.clone();
        if !headers.contains_key(header::HOST) {
            headers.insert(
                header::HOST,
                HeaderValue::from_str(&target.host_header)
                    .map_err(|error| PostError::Build(format!("invalid Host header: {error}")))?,
            );
        }
        if !headers.contains_key(header::USER_AGENT) {
            headers.insert(
                header::USER_AGENT,
                HeaderValue::from_static("Go-http-client/1.1"),
            );
        }
        if !headers.contains_key(header::ACCEPT_ENCODING) {
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if let Some(userinfo) = &target.userinfo
            && !headers.contains_key(header::AUTHORIZATION)
        {
            let credentials = basic_authorization(userinfo);
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&credentials).map_err(|error| {
                    PostError::Build(format!("invalid Authorization header: {error}"))
                })?,
            );
        }
        let request = Request::builder()
            .method(method.clone())
            .uri(target.path_and_query.as_str())
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|error| PostError::Build(error.to_string()))?;
        let mut request = request;
        *request.headers_mut() = headers;
        let exchange = async {
            let mut response = sender
                .send_request(request)
                .await
                .map_err(|error| PostError::Failed(error.to_string()))?;
            let status = response.status().as_u16();
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            while let Some(frame) = response.body_mut().frame().await {
                if frame.is_err() {
                    break;
                }
            }
            Ok::<_, PostError>((status, location))
        };
        tokio::pin!(exchange);
        tokio::pin!(connection);
        let result = tokio::select! {
            biased;
            result = &mut exchange => result,
            _ = &mut connection => exchange.await,
        };
        result.map(|(status, location)| WebhookResponse { status, location })
    }
}

impl Drop for WebhookNotifier {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.sender.cancel.cancel();
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

struct WebhookResponse {
    status: u16,
    location: Option<String>,
}

enum PostError {
    Build(String),
    Failed(String),
}

struct ParsedUrl {
    scheme: String,
    authority: String,
    host_header: String,
    address: Address,
    port: u16,
    path_and_query: String,
    userinfo: Option<String>,
    https: bool,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self, PostError> {
        let uri: Uri = raw
            .parse()
            .map_err(|error| PostError::Build(format!("invalid URL {raw:?}: {error}")))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| PostError::Build(format!("missing protocol scheme in {raw:?}")))?;
        let https = match scheme {
            "http" => false,
            "https" => true,
            other => {
                return Err(PostError::Failed(format!(
                    "unsupported protocol scheme {other:?}"
                )));
            }
        };
        let authority = uri
            .authority()
            .ok_or_else(|| PostError::Build("http: no Host in request URL".into()))?;
        let full_authority = authority.as_str();
        let (userinfo, host_port) = match full_authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo.to_owned()), host_port),
            None => (None, full_authority),
        };
        if host_port.is_empty() {
            return Err(PostError::Build("http: no Host in request URL".into()));
        }
        let host = authority.host();
        let port = match authority.port_u16() {
            Some(port) => port,
            None => {
                let rest = host_port.strip_prefix(host).unwrap_or_default();
                let explicit = rest.strip_prefix(':').unwrap_or_default();
                if explicit.is_empty() {
                    if https { 443 } else { 80 }
                } else {
                    return Err(PostError::Build(format!("invalid port in URL {raw:?}")));
                }
            }
        };
        let address = Address::parse_host(host)
            .map_err(|_| PostError::Build(format!("invalid URL host {host:?}")))?;
        let mut path_and_query = uri
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_default();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        } else if !path_and_query.starts_with('/') {
            path_and_query.insert(0, '/');
        }
        Ok(Self {
            scheme: scheme.to_owned(),
            authority: full_authority.to_owned(),
            host_header: host_port.to_owned(),
            address,
            port,
            path_and_query,
            userinfo,
            https,
        })
    }

    fn resolve_reference(&self, location: &str) -> Result<Self, PostError> {
        let location = location.trim();
        let joined = if location.starts_with("http://")
            || location.starts_with("https://")
            || location.contains("://")
        {
            location.to_owned()
        } else if location.starts_with("//") {
            format!("{}:{}", self.scheme, location)
        } else if location.starts_with('/') {
            format!("{}://{}{}", self.scheme, self.authority, location)
        } else if location.starts_with('?') {
            let path = self.path_and_query.split('?').next().unwrap_or("/");
            format!("{}://{}{}{}", self.scheme, self.authority, path, location)
        } else if location.starts_with('#') {
            format!(
                "{}://{}{}",
                self.scheme, self.authority, self.path_and_query
            )
        } else {
            let path = self.path_and_query.split('?').next().unwrap_or("/");
            let directory = match path.rfind('/') {
                Some(index) => &path[..=index],
                None => "/",
            };
            format!(
                "{}://{}{}{}",
                self.scheme, self.authority, directory, location
            )
        };
        Self::parse(&joined).map_err(|error| {
            let message = match error {
                PostError::Build(message) | PostError::Failed(message) => message,
            };
            PostError::Failed(format!(
                "failed to parse Location header {location:?}: {message}"
            ))
        })
    }
}

fn split_http_unix_url(raw: &str) -> (String, Option<String>) {
    if raw.is_empty() || (!raw.starts_with('/') && !raw.starts_with('@')) {
        return (raw.to_owned(), None);
    }
    if let Some(index) = raw.find(":/") {
        return (
            format!("http://localhost{}", &raw[index + 1..]),
            Some(raw[..index].to_owned()),
        );
    }
    ("http://localhost/".into(), Some(raw.to_owned()))
}

async fn open_webhook_stream(
    target: &ParsedUrl,
    socket_path: Option<&str>,
    cancel: &CancellationToken,
) -> Result<BoxStream, String> {
    let stream = if let Some(path) = socket_path {
        open_unix_box_stream(path)
            .await
            .map_err(|error| format!("dial unix {path}: {error}"))?
    } else {
        let destination = Destination::new(
            NetNetwork::Tcp,
            target.address.clone(),
            Port::new(target.port),
        )
        .map_err(|error| error.to_string())?;
        DirectConnector {
            connect_timeout: WEBHOOK_TIMEOUT,
        }
        .connect(destination)
        .await
        .map_err(|error| error.to_string())?
    };
    if target.https {
        let config = Arc::new(MemoryStreamConfig {
            security_type: SecurityType::Tls,
            security_settings: Some(TypedMessage::pack(&tls::Config {
                next_protocol: vec!["http/1.1".into()],
                ..tls::Config::default()
            })),
            ..MemoryStreamConfig::default()
        });
        let destination = Destination::new(
            NetNetwork::Tcp,
            target.address.clone(),
            Port::new(target.port),
        )
        .map_err(|error| error.to_string())?;
        let mut context = DialContext::new(destination, config, cancel.clone());
        context.timeout = WEBHOOK_TIMEOUT;
        return TlsSecurity
            .connect(stream, &context)
            .await
            .map_err(|error| error.to_string());
    }
    Ok(stream)
}

#[cfg(unix)]
struct WebhookUnixStream(tokio::net::UnixStream);

#[cfg(unix)]
impl AsyncRead for WebhookUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

#[cfg(unix)]
impl AsyncWrite for WebhookUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(unix)]
impl AsyncStream for WebhookUnixStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

#[cfg(unix)]
async fn open_unix_box_stream(path: &str) -> io::Result<BoxStream> {
    if path.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(rest) = path.strip_prefix('@') {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let name = if let Some(padded) = rest.strip_prefix('@') {
            let mut bytes = vec![0u8; ABSTRACT_SOCKET_MAX];
            let source = padded.as_bytes();
            let count = source.len().min(bytes.len());
            bytes[..count].copy_from_slice(&source[..count]);
            bytes
        } else {
            rest.as_bytes().to_vec()
        };
        if name.len() > ABSTRACT_SOCKET_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "abstract socket name too long",
            ));
        }
        let mut raw = Vec::with_capacity(name.len() + 1);
        raw.push(0);
        raw.extend_from_slice(&name);
        let path = PathBuf::from(OsString::from_vec(raw));
        let stream = tokio::net::UnixStream::connect(path).await?;
        return Ok(Box::new(WebhookUnixStream(stream)));
    }
    if path.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Unix socket path",
        ));
    }
    let stream = tokio::net::UnixStream::connect(path).await?;
    Ok(Box::new(WebhookUnixStream(stream)))
}

#[cfg(not(unix))]
async fn open_unix_box_stream(path: &str) -> io::Result<BoxStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("Unix socket webhooks are not supported on this platform: {path}"),
    ))
}

fn build_event(context: &RouteContext<'_>, outbound_tag: &str, user_level: u32) -> WebhookEvent {
    let source_endpoint = context.inbound.and_then(|inbound| inbound.source.as_ref());
    let source = source_endpoint.and_then(|destination| {
        webhook_destination_ip(destination)
            .map(|ip| join_host_port(&ip.to_string(), destination.port.get()))
    });
    let target = context.dial_target();
    let target_port = target.map_or(0, |destination| destination.port.get());
    let destination = if let Some(domain) = context.domain().filter(|domain| !domain.is_empty()) {
        Some(join_host_port(domain, target_port))
    } else {
        let ip = if let Some(ips) = context.resolved_target_ips {
            ips.first().copied()
        } else {
            target.and_then(webhook_destination_ip)
        };
        ip.map(|ip| join_host_port(&ip.to_string(), target_port))
    };
    let local_endpoint = context.inbound.and_then(|inbound| inbound.local.as_ref());
    let inbound_local = local_endpoint.and_then(|destination| {
        webhook_destination_ip(destination)
            .map(|ip| join_host_port(&ip.to_string(), destination.port.get()))
    });
    WebhookEvent {
        email: context
            .user
            .filter(|email| !email.is_empty())
            .map(str::to_owned),
        level: (context.inbound.is_some() && context.authenticated).then_some(user_level),
        protocol: Some(context.protocol().unwrap_or_default().to_owned()),
        network: Some(
            context
                .network()
                .map_or_else(|| "unknown".to_owned(), |network| network.to_string()),
        ),
        source,
        destination,
        original_target: context
            .outbound
            .and_then(|outbound| outbound.original_target.as_ref())
            .map(ToString::to_string),
        route_target: context
            .outbound
            .and_then(|outbound| outbound.route_target.as_ref())
            .map(ToString::to_string),
        inbound_tag: Some(
            context
                .inbound
                .map_or("", |inbound| inbound.tag.as_str())
                .to_owned(),
        ),
        inbound_name: context.inbound.map(|inbound| inbound.name.clone()),
        inbound_local,
        outbound_tag: Some(outbound_tag.to_owned()),
        timestamp: unix_timestamp(),
    }
}

fn build_test_route_event(
    context: &xrustcore_api::routing::RoutingContext,
    outbound_tag: &str,
) -> WebhookEvent {
    let source = first_test_ip(&context.source_i_ps)
        .map(|ip| join_host_port(&ip.to_string(), context.source_port as u16));
    let destination = if !context.target_domain.is_empty() {
        Some(join_host_port(
            &context.target_domain,
            context.target_port as u16,
        ))
    } else {
        first_test_ip(&context.target_i_ps)
            .map(|ip| join_host_port(&ip.to_string(), context.target_port as u16))
    };
    let inbound_local = first_test_ip(&context.local_i_ps)
        .map(|ip| join_host_port(&ip.to_string(), context.local_port as u16));
    let network = match Network::try_from(context.network) {
        Ok(Network::Tcp) => "tcp",
        Ok(Network::Udp) => "udp",
        Ok(Network::Unix) => "unix",
        _ => "unknown",
    };
    WebhookEvent {
        email: (!context.user.is_empty()).then(|| context.user.clone()),
        level: None,
        protocol: Some(context.protocol.clone()),
        network: Some(network.to_owned()),
        source,
        destination,
        original_target: None,
        route_target: None,
        inbound_tag: Some(context.inbound_tag.clone()),
        inbound_name: None,
        inbound_local,
        outbound_tag: Some(outbound_tag.to_owned()),
        timestamp: unix_timestamp(),
    }
}

fn first_test_ip(ips: &[Vec<u8>]) -> Option<IpAddr> {
    let bytes = ips.first()?;
    match bytes.len() {
        4 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn webhook_destination_ip(destination: &Destination) -> Option<IpAddr> {
    match &destination.address {
        Address::Ipv4(ip) => Some((*ip).into()),
        Address::Ipv6(ip) => Some((*ip).into()),
        Address::Domain(_) | Address::Unix(_) => None,
    }
}

fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn encode_event(event: &WebhookEvent) -> Result<Vec<u8>, serde_json::Error> {
    let mut output = String::with_capacity(256);
    output.push_str("{\"email\":");
    push_optional_string(&mut output, event.email.as_deref())?;
    output.push_str(",\"level\":");
    match event.level {
        Some(level) => output.push_str(&level.to_string()),
        None => output.push_str("null"),
    }
    for (name, value) in [
        ("protocol", &event.protocol),
        ("network", &event.network),
        ("source", &event.source),
        ("destination", &event.destination),
        ("originalTarget", &event.original_target),
        ("routeTarget", &event.route_target),
        ("inboundTag", &event.inbound_tag),
        ("inboundName", &event.inbound_name),
        ("inboundLocal", &event.inbound_local),
        ("outboundTag", &event.outbound_tag),
    ] {
        output.push(',');
        output.push('"');
        output.push_str(name);
        output.push_str("\":");
        push_optional_string(&mut output, value.as_deref())?;
    }
    output.push_str(",\"ts\":");
    output.push_str(&event.timestamp.to_string());
    output.push('}');
    Ok(output.into_bytes())
}

fn push_optional_string(output: &mut String, value: Option<&str>) -> Result<(), serde_json::Error> {
    match value {
        Some(value) => {
            let mut encoded = serde_json::to_string(value)?;
            if encoded.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
                encoded = encoded
                    .replace('&', "\\u0026")
                    .replace('<', "\\u003c")
                    .replace('>', "\\u003e")
                    .replace('\u{2028}', "\\u2028")
                    .replace('\u{2029}', "\\u2029");
            }
            output.push_str(&encoded);
        }
        None => output.push_str("null"),
    }
    Ok(())
}

fn basic_authorization(userinfo: &str) -> String {
    let (username, password) = match userinfo.split_once(':') {
        Some((username, password)) => (username, password),
        None => (userinfo, ""),
    };
    let credentials = format!("{}:{}", percent_decode(username), percent_decode(password));
    format!(
        "Basic {}",
        xrustcore_util::base64::STANDARD.encode(credentials.as_bytes())
    )
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const ROUTER_SCRIPT_TIMEOUT: Duration = Duration::from_secs(6);

fn goos() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ScriptRoute {
    pub(crate) outbound_tag: String,
    pub(crate) rule_tag: String,
}

pub(crate) struct ScriptInput {
    inbound_tag: String,
    source_port: u16,
    target_port: u16,
    local_port: u16,
    target_domain: String,
    pub(crate) network: i32,
    protocol: String,
    user: String,
    vless_route: u16,
    skip_dns_resolve: bool,
    source_ips: Option<Vec<IpAddr>>,
    target_ips: Option<Vec<IpAddr>>,
    local_ips: Option<Vec<IpAddr>>,
    attributes: Arc<BTreeMap<String, String>>,
    original_target: Option<xrustcore_net::Destination>,
}

fn destination_ips(destination: Option<&xrustcore_net::Destination>) -> Option<Vec<IpAddr>> {
    let destination = destination?;
    match &destination.address {
        xrustcore_net::Address::Ipv4(ip) => Some(vec![(*ip).into()]),
        xrustcore_net::Address::Ipv6(ip) => Some(vec![(*ip).into()]),
        _ => None,
    }
}

pub(crate) fn script_input(context: &RouteContext<'_>) -> ScriptInput {
    let inbound = context.inbound;
    let source_ips = destination_ips(inbound.and_then(|inbound| inbound.source.as_ref()));
    let local_ips = destination_ips(inbound.and_then(|inbound| inbound.local.as_ref()));
    let target_ips = context
        .resolved_target_ips
        .map(<[IpAddr]>::to_vec)
        .or_else(|| destination_ips(context.dial_target()));
    let network = match context.network() {
        Some(xrustcore_net::Network::Tcp) => 2,
        Some(xrustcore_net::Network::Udp) => 3,
        Some(xrustcore_net::Network::Unix) => 4,
        None => 0,
    };
    let attributes = context
        .content
        .into_iter()
        .flat_map(|content| content.attributes.iter::<String>())
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .collect();
    ScriptInput {
        inbound_tag: inbound.map_or_else(String::new, |inbound| inbound.tag.clone()),
        source_port: inbound
            .and_then(|inbound| inbound.source.as_ref())
            .map_or(0, |source| source.port.get()),
        target_port: context.dial_target().map_or(0, |target| target.port.get()),
        local_port: inbound
            .and_then(|inbound| inbound.local.as_ref())
            .map_or(0, |local| local.port.get()),
        target_domain: context.domain().unwrap_or_default().to_lowercase(),
        network,
        protocol: context.protocol().unwrap_or_default().to_owned(),
        user: context.user.unwrap_or_default().to_owned(),
        vless_route: inbound
            .and_then(|inbound| inbound.vless_route)
            .map_or(0, |port| port.get()),
        skip_dns_resolve: context
            .content
            .is_some_and(|content| content.skip_dns_resolve),
        source_ips,
        target_ips,
        local_ips,
        attributes: Arc::new(attributes),
        original_target: context
            .outbound
            .and_then(|outbound| outbound.original_target.clone()),
    }
}

struct AttributesUserData(Arc<BTreeMap<String, String>>);

impl UserData for AttributesUserData {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            match this.0.get(key.to_str()?.as_ref()) {
                Some(value) => Ok(Value::String(lua.create_string(value)?)),
                None => Ok(Value::Nil),
            }
        });
    }
}

struct RouteContextUserData(Arc<ScriptInput>);

impl UserData for RouteContextUserData {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("GetSourceIPs", |lua, this, _: Variadic<Value>| {
            push_ip_list(lua, this.0.source_ips.as_deref())
        });
        methods.add_method("GetTargetIPs", |lua, this, _: Variadic<Value>| {
            push_ip_list(lua, this.0.target_ips.as_deref())
        });
        methods.add_method("GetLocalIPs", |lua, this, _: Variadic<Value>| {
            push_ip_list(lua, this.0.local_ips.as_deref())
        });
        methods.add_method("GetAttributes", |lua, this, _: Variadic<Value>| {
            Ok(Value::UserData(lua.create_userdata(AttributesUserData(
                this.0.attributes.clone(),
            ))?))
        });
        methods.add_meta_method(MetaMethod::Index, |_, _, _: Value| Ok(Value::Nil));
    }
}

struct RouterCallData {
    router: Option<Router>,
    health: Option<HealthSnapshot>,
}

fn push_process_error(lua: &mlua::Lua, error: Option<NativeError>) -> mlua::Result<MultiValue> {
    Ok(MultiValue::from_vec(vec![
        Value::Integer(0),
        Value::String(lua.create_string("")?),
        Value::String(lua.create_string("")?),
        push_error(lua, error)?,
    ]))
}

pub(crate) fn router_module() -> Module {
    Module::new("xray.router", |lua| {
        let module = lua.create_table()?;
        module.set("NetworkUnknown", 0)?;
        module.set("NetworkTCP", 2)?;
        module.set("NetworkUDP", 3)?;
        module.set("NetworkUNIX", 4)?;
        module.set("LocalOS", goos())?;

        let pick_outbound = wrap_function(
            lua,
            lua.create_function(|lua, args: Variadic<Value>| {
                let tag = match args.first() {
                    Some(Value::String(tag)) => tag.to_str()?.to_owned(),
                    _ => {
                        return Err(mlua::Error::runtime(
                            "bad argument #1 to 'PickOutbound' (balancer tag must be a string)",
                        ));
                    }
                };
                enum Picked {
                    Tag(String),
                    Missing,
                    Failed(&'static str),
                }
                let picked = {
                    let data = lua.app_data_ref::<RouterCallData>().ok_or_else(|| {
                        mlua::Error::runtime("PickOutbound requires an active route lookup")
                    })?;
                    match data.router.as_ref() {
                        None => Picked::Missing,
                        Some(router) => match router.balancer(&tag) {
                            None => Picked::Missing,
                            Some(balancer) => {
                                if let Some(target) = router
                                    .override_target(&tag)
                                    .filter(|target| !target.is_empty())
                                {
                                    Picked::Tag(target.to_owned())
                                } else {
                                    match balancer.pick(data.health.as_ref()) {
                                        Some(target) => Picked::Tag(target.to_owned()),
                                        None => {
                                            Picked::Failed("balancing strategy returns empty tag")
                                        }
                                    }
                                }
                            }
                        },
                    }
                };
                match picked {
                    Picked::Tag(tag) => Ok(MultiValue::from_vec(vec![
                        Value::String(lua.create_string(&tag)?),
                        Value::Nil,
                    ])),
                    Picked::Missing => {
                        let error = push_error(
                            lua,
                            Some(NativeError::message(format!("balancer {tag} not found"))),
                        )?;
                        Ok(MultiValue::from_vec(vec![Value::Nil, error]))
                    }
                    Picked::Failed(message) => {
                        let error = push_error(lua, Some(NativeError::message(message)))?;
                        Ok(MultiValue::from_vec(vec![
                            Value::String(lua.create_string("")?),
                            error,
                        ]))
                    }
                }
            })?,
        )?;
        module.set("PickOutbound", pick_outbound)?;

        let find_process = wrap_function(
            lua,
            lua.create_function(|lua, args: Variadic<Value>| {
                let context = match args.first() {
                    Some(Value::UserData(userdata)) => {
                        match userdata.borrow::<RouteContextUserData>() {
                            Ok(context) => context.0.clone(),
                            Err(_) => {
                                return Err(mlua::Error::runtime(
                                    "bad argument #1 to 'FindProcess' (routing context expected)",
                                ));
                            }
                        }
                    }
                    _ => {
                        return Err(mlua::Error::runtime(
                            "bad argument #1 to 'FindProcess' (routing context expected)",
                        ));
                    }
                };
                let source_ips = context.source_ips.as_deref().unwrap_or(&[]);
                if source_ips.is_empty() {
                    return push_process_error(
                        lua,
                        Some(NativeError::message("process lookup requires a source IP")),
                    );
                }
                let network = match context.network {
                    2 => "tcp",
                    3 => "udp",
                    _ => {
                        return push_process_error(
                            lua,
                            Some(NativeError::message("process lookup requires TCP or UDP")),
                        );
                    }
                };
                let (target_ip, target_port) = match context.original_target.as_ref() {
                    Some(destination) => match &destination.address {
                        xrustcore_net::Address::Ipv4(ip) => {
                            (ip.to_string(), destination.port.get())
                        }
                        xrustcore_net::Address::Ipv6(ip) => {
                            (ip.to_string(), destination.port.get())
                        }
                        _ => (String::new(), 0),
                    },
                    None => (String::new(), 0),
                };
                let source = source_ips[0].to_string();
                match xrustcore_net::find_process(
                    network,
                    &source,
                    context.source_port,
                    &target_ip,
                    target_port,
                ) {
                    Ok(info) => Ok(MultiValue::from_vec(vec![
                        Value::Integer(i64::from(info.pid)),
                        Value::String(lua.create_string(&info.name)?),
                        Value::String(lua.create_string(&info.path)?),
                        Value::Nil,
                    ])),
                    Err(error) => push_process_error(lua, Some(NativeError::new(error))),
                }
            })?,
        )?;
        module.set("FindProcess", find_process)?;
        Ok(Value::Table(module))
    })
}

enum RouteRead {
    Route(ScriptRoute),
    NoMatch,
    Error(NativeError),
}

fn read_route_result(outbound: &Value, rule: &Value, error: &Value) -> RouteRead {
    let parsed_error = match read_error(error, "routing script error must be an error or string") {
        Ok(error) => error,
        Err(error) => return RouteRead::Error(NativeError::message(error.to_string())),
    };
    if let Some(error) = parsed_error {
        return RouteRead::Error(error);
    }
    let outbound = match read_optional_string(
        outbound,
        "routing script outboundTag must be a string or nil",
    ) {
        Ok(outbound) => outbound,
        Err(error) => return RouteRead::Error(NativeError::message(error.to_string())),
    };
    if outbound.is_empty() {
        return RouteRead::NoMatch;
    }
    let rule = match read_optional_string(rule, "routing script ruleTag must be a string") {
        Ok(rule) => rule,
        Err(error) => return RouteRead::Error(NativeError::message(error.to_string())),
    };
    RouteRead::Route(ScriptRoute {
        outbound_tag: outbound,
        rule_tag: rule,
    })
}

pub(crate) struct RouterScriptEngine {
    program: Program,
    setup: StateSetup,
    pool: Mutex<Option<Arc<Pool>>>,
}

impl RouterScriptEngine {
    fn new(
        script: &str,
        env: &PlatformEnv,
        dns: Arc<DnsClient>,
        logger: Arc<RuntimeLogger>,
        registry: Option<xrustcore_geodata::GeoRegistry>,
    ) -> Result<Arc<Self>, RuntimeError> {
        let program = Program::compile(script, env).map_err(|error| {
            RuntimeError::Config(format!(
                "routing: failed to prepare routing script: {error}"
            ))
        })?;
        let geodata = Arc::new(GeodataService::new(env).with_registry(registry));
        let setup = StateSetup::new()
            .module(xrustcore_lua::geodata::module(geodata))
            .module(xrustcore_lua::log::module(crate::dns::lua_logger(logger)))
            .module(dns_module(dns.core(), Some(dns)))
            .module(router_module())
            .validate(|lua| {
                let value: Value = lua.globals().get("HandleRoute")?;
                if !matches!(value, Value::Function(_)) {
                    return Err(LuaError::message(
                        "routing script must define HandleRoute(...)",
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
            .new_state_factory(ROUTER_SCRIPT_TIMEOUT * 20, self.setup.clone());
        let pool = Arc::new(Pool::new(ROUTER_SCRIPT_TIMEOUT, factory)?);
        *guard = Some(pool.clone());
        Ok(pool)
    }

    fn start(&self) -> Result<(), String> {
        self.ensure_pool()
            .map(|_| ())
            .map_err(|error| format!("failed to initialize routing script: {error}"))
    }

    pub(crate) async fn pick_route(
        &self,
        input: ScriptInput,
        router: Option<&Router>,
        health: Option<&HealthSnapshot>,
    ) -> Result<Option<ScriptRoute>, NativeError> {
        let pool = self
            .ensure_pool()
            .map_err(|error| NativeError::message(error.to_string()))?;
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| NativeError::message("routing script requires a Tokio runtime"))?;
        let cancel = CancellationToken::new();
        let guard = CancelScriptOnDrop(cancel.clone());
        let timeout = pool.timeout();
        let router = router.cloned();
        let health = health.cloned();
        let result = tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + timeout;
            let call = LuaCallContext {
                handle,
                deadline,
                cancel: cancel.clone(),
                pool_cancel: pool.pool_cancel(),
            };
            let mut outcome: Option<RouteRead> = None;
            let work = pool.with_state(None, &cancel, |lua| {
                lua.set_app_data(call.clone());
                lua.set_app_data(RouterCallData {
                    router: router.clone(),
                    health: health.clone(),
                });
                let input = Arc::new(input);
                let context = lua.create_userdata(RouteContextUserData(input.clone()))?;
                let value: Value = lua.globals().get("HandleRoute")?;
                let Value::Function(function) = value else {
                    return Err(LuaError::message(
                        "routing script must define HandleRoute(...)",
                    ));
                };
                let args = MultiValue::from_vec(vec![
                    Value::UserData(context),
                    Value::String(lua.create_string(&input.inbound_tag)?),
                    Value::Integer(i64::from(input.source_port)),
                    Value::Integer(i64::from(input.target_port)),
                    Value::Integer(i64::from(input.local_port)),
                    Value::String(lua.create_string(&input.target_domain)?),
                    Value::Integer(i64::from(input.network)),
                    Value::String(lua.create_string(&input.protocol)?),
                    Value::String(lua.create_string(&input.user)?),
                    Value::Integer(i64::from(input.vless_route)),
                    Value::Boolean(input.skip_dns_resolve),
                ]);
                let values: MultiValue = function.call(args)?;
                let mut values: Vec<Value> = values.into_iter().collect();
                while values.len() < 3 {
                    values.push(Value::Nil);
                }
                values.truncate(3);
                outcome = Some(read_route_result(&values[0], &values[1], &values[2]));
                Ok(())
            });
            match work {
                Err(error) => Err(NativeError::message(error.to_string())),
                Ok(()) => match outcome {
                    Some(RouteRead::Route(route)) => Ok(Some(route)),
                    Some(RouteRead::NoMatch) => Ok(None),
                    Some(RouteRead::Error(error)) => Err(error),
                    None => Err(NativeError::message("routing script produced no result")),
                },
            }
        })
        .await
        .map_err(|error| NativeError::message(format!("routing script task failed: {error}")))?;
        drop(guard);
        result
    }
}

struct CancelScriptOnDrop(CancellationToken);

impl Drop for CancelScriptOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn compile(
    config: router::Config,
    mut tags: Vec<String>,
    deferred: &[String],
    mut geo: GeoAssets<'_>,
) -> Result<Option<(Router, DomainStrategy)>, RuntimeError> {
    let result = (|| -> SettingsResult<Option<(Router, DomainStrategy)>> {
        let scripted = !config.script.is_empty();
        let strategy = DomainStrategy::try_from(config.domain_strategy)?;
        if config.rule.is_empty() && config.balancing_rule.is_empty() && !scripted {
            return Ok(None);
        }
        let mut rule_tags = std::collections::HashSet::new();
        for rule in &config.rule {
            if !rule.rule_tag.is_empty() && !rule_tags.insert(&rule.rule_tag) {
                return Err(format!("duplicate ruleTag {:?}", rule.rule_tag).into());
            }
        }
        let rules = config
            .rule
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                parse_rule(rule, &mut geo).map_err(|error| format!("rule #{index}: {error}"))
            })
            .collect::<Result<_, _>>()?;
        // Go expands the selector prefixes against tagged outbounds and sorts
        // the results before passing them to a strategy.
        tags.sort();
        let balancers = config
            .balancing_rule
            .into_iter()
            .map(|rule| -> SettingsResult<_> {
                let strategy = rule.strategy.parse()?;
                let least_load = match (strategy, rule.strategy_settings) {
                    (Strategy::LeastLoad, Some(settings)) => {
                        least_load_settings(settings.unpack()?)
                    }
                    (_, None) => LeastLoadConfig::default(),
                    (_, Some(_)) => {
                        return Err(format!(
                            "unsupported strategy settings for balancer {:?}",
                            rule.tag
                        )
                        .into());
                    }
                };
                let selectors = tags
                    .iter()
                    .filter(|tag| {
                        rule.outbound_selector
                            .iter()
                            .any(|prefix| tag.starts_with(prefix))
                    })
                    .cloned()
                    .collect();
                Ok(BalancerConfig {
                    tag: rule.tag,
                    selector: selectors,
                    strategy,
                    least_load,
                    fallback_tag: (!rule.fallback_tag.is_empty()).then_some(rule.fallback_tag),
                })
            })
            .collect::<SettingsResult<_>>()?;
        // A named rule may outlive its outbound. Its missing tag must still
        // be selected by that rule, never become a candidate or use the default.
        tags.extend(deferred.iter().cloned());
        tags.sort_unstable();
        tags.dedup();
        if tags.is_empty() {
            tags.push(String::from("\0default"));
        }
        Ok(Some((
            Router::new(
                RouterConfig {
                    outbounds: tags,
                    rules,
                    balancers,
                    ..RouterConfig::default()
                },
                Some(Arc::new(geo.data)),
            )?,
            strategy,
        )))
    })();
    result.map_err(|error| RuntimeError::Config(format!("routing: {error}")))
}

fn least_load_settings(config: router::StrategyLeastLoadConfig) -> LeastLoadConfig {
    LeastLoadConfig {
        costs: config
            .costs
            .into_iter()
            .map(|cost| StrategyCost {
                pattern: cost.r#match,
                regexp: cost.regexp,
                value: f64::from(cost.value),
            })
            .collect(),
        baselines: config
            .baselines
            .into_iter()
            .filter(|&value| value > 0)
            .map(|value| Duration::from_nanos(value as u64))
            .collect(),
        expected: config.expected.max(0) as usize,
        max_rtt: (config.max_rtt > 0).then(|| Duration::from_nanos(config.max_rtt as u64)),
        tolerance: f64::from(config.tolerance.clamp(0.0, 1.0)),
    }
}

fn parse_rule(rule: router::RoutingRule, geo: &mut GeoAssets<'_>) -> SettingsResult<RuleConfig> {
    let (outbound_tag, balancer_tag) = match rule
        .target_tag
        .ok_or("missing outboundTag or balancerTag")?
    {
        TargetTag::Tag(tag) => (Some(tag), None),
        TargetTag::BalancingTag(tag) => (None, Some(tag)),
    };
    let network = rule
        .networks
        .into_iter()
        .map(|network| match Network::try_from(network) {
            Ok(Network::Tcp) => Ok("tcp".to_owned()),
            Ok(Network::Udp) => Ok("udp".to_owned()),
            _ => Err(format!("unsupported routing network {network}")),
        })
        .collect::<Result<_, _>>()?;
    let user_level = rule
        .user_level_list
        .map(|list| ports(Some(list)))
        .transpose()?;
    let attrs = rule
        .attributes
        .into_iter()
        .map(|(key, value)| (key, vec![value]))
        .collect();
    Ok(RuleConfig {
        conditions: Conditions {
            inbound_tag: rule.inbound_tag,
            user: rule.user_email,
            vless_route: ports(rule.vless_route_list)?,
            protocol: rule.protocol,
            process: rule.process,
            domain: rule
                .domain
                .into_iter()
                .map(|rule| domain(rule, geo))
                .collect::<SettingsResult<_>>()?,
            ip: ip_rules(rule.ip, geo)?,
            port: ports(rule.port_list)?,
            network,
            source: ip_rules(rule.source_ip, geo)?,
            source_port: ports(rule.source_port_list)?,
            local_ip: ip_rules(rule.local_ip, geo)?,
            local_port: ports(rule.local_port_list)?,
            attrs,
            local_os: rule.local_os,
            user_level,
        },
        outbound_tag,
        balancer_tag,
    })
}

fn domain(rule: DomainRule, geo: &mut GeoAssets<'_>) -> SettingsResult<String> {
    match rule.value.ok_or("missing domain rule value")? {
        domain_rule::Value::Geosite(rule) => {
            geo.site(&rule)?;
            let code = if rule.attrs.is_empty() {
                rule.code.clone()
            } else {
                format!("{}@{}", rule.code, rule.attrs)
            };
            Ok(format!("ext:{}:{}", site_file(&rule), code))
        }
        domain_rule::Value::Custom(domain) => {
            let prefix = match Type::try_from(domain.r#type)? {
                Type::Substr => "keyword",
                Type::Regex => "regexp",
                Type::Domain => "domain",
                Type::Full => "full",
            };
            Ok(format!("{prefix}:{}", domain.value))
        }
    }
}

fn ip_rules(rules: Vec<IpRule>, geo: &mut GeoAssets<'_>) -> SettingsResult<Vec<String>> {
    rules
        .into_iter()
        .map(|rule| match rule.value.ok_or("missing IP rule value")? {
            ip_rule::Value::Geoip(rule) => {
                geo.ip(&rule)?;
                let invert = if rule.reverse_match { "!" } else { "" };
                Ok(format!("{invert}ext:{}:{}", ip_file(&rule), rule.code))
            }
            ip_rule::Value::Custom(rule) => {
                let cidr = rule.cidr.ok_or("missing CIDR in IP rule")?;
                let address = parse_ip(&cidr.ip)?;
                let invert = if rule.reverse_match { "!" } else { "" };
                Ok(format!("{invert}{address}/{}", cidr.prefix))
            }
        })
        .collect()
}

fn ports(ports: Option<PortList>) -> SettingsResult<Vec<String>> {
    let Some(ports) = ports else {
        return Ok(Vec::new());
    };
    // An empty Go port matcher cannot match. Dropping it would broaden a rule.
    if ports.range.is_empty() {
        return Err("unsupported empty routing port list".into());
    }
    Ok(ports
        .range
        .into_iter()
        .map(|range| format!("{}-{}", range.from, range.to))
        .collect())
}
