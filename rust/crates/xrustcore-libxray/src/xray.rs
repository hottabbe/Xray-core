//! Runtime-backed Xray lifecycle and ping batch execution.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use http::{Method, Request, StatusCode, header};
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use url::Url;
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_core::CancellationToken;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls};
use xrustcore_runtime::Runtime as CoreRuntime;
use xrustcore_transport::tls::{SecurityLayer, TlsSecurity};
use xrustcore_transport::{BoxStream, DialContext, MemoryStreamConfig, SecurityType};

use crate::share::validate_outbound;

pub const PING_DELAY_ERROR: i64 = 10000;
pub const PING_DELAY_TIMEOUT: i64 = 11000;
pub const MAX_PING_BATCH_CONFIGS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingBatchItem {
    pub xray_json: String,
    pub outbound_tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingBatchResult {
    pub success: bool,
    pub delay: i64,
    pub error: String,
}

#[derive(Default)]
struct ManagedState {
    instance: Option<Arc<CoreRuntime>>,
}

fn managed() -> &'static Mutex<ManagedState> {
    static MANAGED: OnceLock<Mutex<ManagedState>> = OnceLock::new();
    MANAGED.get_or_init(|| Mutex::new(ManagedState::default()))
}

fn lock_managed() -> std::sync::MutexGuard<'static, ManagedState> {
    managed().lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

fn parse_built_config(xray_json: &str) -> Result<xrustcore_config::BuiltConfig, String> {
    let value =
        xrustcore_config::parse_json(xray_json.as_bytes(), false).map_err(|e| e.to_string())?;
    build_config_with_env(&ConfigValue::Json(value)).map_err(|e| e.to_string())
}

pub fn test_xray(xray_json: &str) -> Result<(), String> {
    let state = lock_managed();
    if state.instance.is_some() {
        return Err("testXray requires an isolated process without a managed Xray instance".into());
    }
    let built = parse_built_config(xray_json)?;
    let runtime = CoreRuntime::from_built_config(&built).map_err(|e| e.to_string())?;
    runtime.validate_for_test().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn run_xray(xray_json: &str) -> Result<(), String> {
    let mut state = lock_managed();
    if state.instance.is_some() {
        return Err("xray is already running".into());
    }
    let built = parse_built_config(xray_json)?;
    let runtime = CoreRuntime::from_built_config(&built).map_err(|e| e.to_string())?;
    if let Some(raw_fd) = built
        .platform_env()
        .get("xray.tun.fd")
        .filter(|value| !value.is_empty())
    {
        attach_tun_descriptors(&runtime, raw_fd)?;
    }
    let runtime = Arc::new(runtime);
    let starter = runtime.clone();
    let started = crate::executor::block_on(async move {
        starter.start().await.map_err(|error| error.to_string())
    })?;
    if let Err(error) = started {
        let stopper = runtime.clone();
        let _ = crate::executor::block_on(async move { stopper.shutdown().await });
        return Err(error);
    }
    state.instance = Some(runtime);
    Ok(())
}

#[cfg(unix)]
fn attach_tun_descriptors(runtime: &CoreRuntime, raw: &str) -> Result<(), String> {
    let tags = runtime.tun_inbound_tags();
    if tags.is_empty() {
        return Ok(());
    }
    let Some(provider) = crate::hooks::tun_fd_provider() else {
        // The native runtime handles inherited Linux and Android descriptors.
        return Ok(());
    };
    let raw_fd: i32 = raw
        .parse()
        .map_err(|error| format!("invalid xray.tun.fd {raw:?}: {error}"))?;
    if raw_fd < 3 {
        return Err(format!(
            "invalid xray.tun.fd: file descriptor must be >= 3 (got {raw_fd})"
        ));
    }
    for tag in tags {
        let descriptor = provider.duplicate_tun_fd(raw_fd)?;
        runtime
            .attach_tun_fd(&tag, descriptor)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn attach_tun_descriptors(runtime: &CoreRuntime, _raw: &str) -> Result<(), String> {
    if runtime.tun_inbound_tags().is_empty() {
        Ok(())
    } else {
        Err("xray.tun.fd is only supported on Unix/Android".into())
    }
}

pub fn stop_xray() -> Result<(), String> {
    let mut state = lock_managed();
    let Some(runtime) = state.instance.take() else {
        return Ok(());
    };
    crate::executor::block_on(async move {
        runtime.shutdown().await.map_err(|error| error.to_string())
    })?
}

pub fn get_xray_state() -> bool {
    let state = lock_managed();
    state
        .instance
        .as_ref()
        .is_some_and(|runtime| runtime.is_running())
}

pub fn xray_version() -> String {
    xrustcore_core::version_statement()
}

/// Validates the batch envelope before any configuration is loaded.
pub fn validate_ping_batch_request(
    items: &[PingBatchItem],
    timeout: i64,
    target_url: &str,
) -> Result<(), String> {
    if items.is_empty() {
        return Err("ping batch configs are empty".into());
    }
    if items.len() > MAX_PING_BATCH_CONFIGS {
        return Err(format!(
            "ping batch contains more than {MAX_PING_BATCH_CONFIGS} configs"
        ));
    }
    if timeout <= 0 {
        return Err("ping batch timeout must be greater than zero".into());
    }
    if !valid_ping_url(target_url) {
        return Err("ping batch URL must be an absolute HTTP or HTTPS URL".into());
    }
    Ok(())
}

fn valid_ping_url(target_url: &str) -> bool {
    if target_url.is_empty() || target_url.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = target_url.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return false;
    }
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    !(host.is_empty() || host.starts_with(':'))
}

/// Parses the JSONC Xray document and returns only its root `outbounds`.
pub fn read_ping_outbounds(xray_json: &str) -> Result<Vec<Value>, String> {
    if xray_json.is_empty() {
        return Err("ping Xray JSON is empty".into());
    }
    let stripped = xrustcore_config::strip_comments(xray_json.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut stream = serde_json::Deserializer::from_slice(&stripped).into_iter::<Value>();
    let first = stream
        .next()
        .ok_or_else(|| "unexpected end of JSON input".to_string())?
        .map_err(|error| error.to_string())?;
    match stream.next() {
        None => {}
        Some(Ok(_)) => return Err("ping config contains multiple JSON values".into()),
        Some(Err(error)) => return Err(error.to_string()),
    }
    let config = match first {
        Value::Null => return Err("ping config has no outbounds".into()),
        Value::Object(config) => config,
        _ => return Err("invalid ping config".into()),
    };
    let outbounds = match get_ci(&config, "outbounds") {
        None | Some(Value::Null) => return Err("ping config has no outbounds".into()),
        Some(Value::Array(outbounds)) => outbounds,
        Some(_) => return Err("invalid outbounds".into()),
    };
    if outbounds.is_empty() {
        return Err("ping config has no outbounds".into());
    }
    let mut result = Vec::with_capacity(outbounds.len());
    for outbound in outbounds {
        match outbound {
            Value::Null => result.push(Value::Object(Default::default())),
            Value::Object(map) => result.push(Value::Object(map.clone())),
            _ => return Err("invalid outbound".into()),
        }
    }
    Ok(result)
}

fn get_ci<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

fn tag_of(outbound: &Value) -> Result<String, String> {
    let Some(map) = outbound.as_object() else {
        return Ok(String::new());
    };
    match get_ci(map, "tag") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(tag)) => Ok(tag.clone()),
        Some(_) => Err("invalid outbound tag".into()),
    }
}

fn dialer_proxy_of(outbound: &Value) -> Result<String, String> {
    let Some(map) = outbound.as_object() else {
        return Ok(String::new());
    };
    let Some(stream) = get_ci(map, "streamSettings") else {
        return Ok(String::new());
    };
    if stream.is_null() {
        return Ok(String::new());
    }
    let Some(stream) = stream.as_object() else {
        return Ok(String::new());
    };
    let Some(sockopt) = get_ci(stream, "sockopt") else {
        return Ok(String::new());
    };
    if sockopt.is_null() {
        return Ok(String::new());
    }
    let Some(sockopt) = sockopt.as_object() else {
        return Ok(String::new());
    };
    match get_ci(sockopt, "dialerProxy") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err("invalid dialerProxy".into()),
    }
}

fn set_ci(map: &mut serde_json::Map<String, Value>, canonical: &str, value: Value) {
    if let Some(existing) = map.get_mut(canonical) {
        *existing = value;
        return;
    }
    if let Some(found) = map
        .keys()
        .find(|key| key.eq_ignore_ascii_case(canonical))
        .cloned()
    {
        map.remove(&found);
    }
    map.insert(canonical.to_owned(), value);
}

fn get_mut_ci<'a>(map: &'a mut serde_json::Map<String, Value>, key: &str) -> Option<&'a mut Value> {
    if map.contains_key(key) {
        return map.get_mut(key);
    }
    let found = map
        .keys()
        .find(|name| name.eq_ignore_ascii_case(key))
        .cloned()?;
    map.get_mut(&found)
}

pub fn prepare_ping_outbounds(
    outbounds: &[Value],
    requested_tag: &str,
    item_index: usize,
) -> Result<(Vec<Value>, String), String> {
    if outbounds.is_empty() {
        return Err("ping config has no outbounds".into());
    }
    let tags: Vec<String> = outbounds.iter().map(tag_of).collect::<Result<_, _>>()?;
    let deps: Vec<String> = outbounds
        .iter()
        .map(dialer_proxy_of)
        .collect::<Result<_, _>>()?;

    let mut tag_indexes: HashMap<String, usize> = HashMap::new();
    let mut duplicate_tags: HashSet<String> = HashSet::new();
    for (index, tag) in tags.iter().enumerate() {
        if tag.is_empty() {
            continue;
        }
        if tag_indexes.contains_key(tag) {
            duplicate_tags.insert(tag.clone());
        } else {
            tag_indexes.insert(tag.clone(), index);
        }
    }

    let mut target_index = 0usize;
    if !requested_tag.is_empty() {
        if duplicate_tags.contains(requested_tag) {
            return Err(format!("duplicate outbound tag {requested_tag:?}"));
        }
        target_index = *tag_indexes
            .get(requested_tag)
            .ok_or_else(|| format!("outbound tag {requested_tag:?} not found"))?;
    } else if let Some(&proxy_index) = tag_indexes.get("proxy") {
        if duplicate_tags.contains("proxy") {
            return Err("duplicate outbound tag \"proxy\"".into());
        }
        target_index = proxy_index;
    }

    let mut states = vec![0u8; outbounds.len()];
    let mut selected = Vec::new();
    visit_ping_outbound(
        target_index,
        &tags,
        &deps,
        &tag_indexes,
        &duplicate_tags,
        &mut states,
        &mut selected,
    )?;

    let mut namespaced = HashMap::new();
    for (order, &index) in selected.iter().enumerate() {
        namespaced.insert(index, format!("__libxray_ping_{item_index}_{order}"));
    }
    let target_namespaced = namespaced
        .get(&target_index)
        .cloned()
        .expect("target outbound was selected");

    let mut prepared = Vec::with_capacity(selected.len());
    for &index in &selected {
        let mut outbound = outbounds[index].as_object().cloned().unwrap_or_default();
        set_ci(
            &mut outbound,
            "tag",
            Value::String(namespaced[&index].clone()),
        );
        if !deps[index].is_empty() {
            let dependency_index = tag_indexes[&deps[index]];
            let dependency_tag = namespaced[&dependency_index].clone();
            if let Some(stream) = get_mut_ci(&mut outbound, "streamSettings")
                && let Some(stream) = stream.as_object_mut()
                && let Some(sockopt) = get_mut_ci(stream, "sockopt")
                && let Some(sockopt) = sockopt.as_object_mut()
            {
                set_ci(sockopt, "dialerProxy", Value::String(dependency_tag));
            }
        }
        let value = Value::Object(outbound);
        validate_outbound(&value)
            .map_err(|error| format!("failed to build outbound {:?}: {error}", tags[index]))?;
        prepared.push(value);
    }
    Ok((prepared, target_namespaced))
}

fn visit_ping_outbound(
    index: usize,
    tags: &[String],
    deps: &[String],
    tag_indexes: &HashMap<String, usize>,
    duplicate_tags: &HashSet<String>,
    states: &mut [u8],
    selected: &mut Vec<usize>,
) -> Result<(), String> {
    match states[index] {
        1 => {
            return Err(format!(
                "outbound dependency cycle detected at tag {:?}",
                tags[index]
            ));
        }
        2 => return Ok(()),
        _ => {}
    }
    states[index] = 1;
    selected.push(index);
    if !deps[index].is_empty() {
        let dependency_tag = &deps[index];
        if duplicate_tags.contains(dependency_tag) {
            return Err(format!(
                "outbound {:?} depends on duplicate outbound tag {:?}",
                tags[index], dependency_tag
            ));
        }
        let Some(&dependency_index) = tag_indexes.get(dependency_tag) else {
            return Err(format!(
                "outbound {:?} depends on missing outbound {:?}",
                tags[index], dependency_tag
            ));
        };
        visit_ping_outbound(
            dependency_index,
            tags,
            deps,
            tag_indexes,
            duplicate_tags,
            states,
            selected,
        )?;
    }
    states[index] = 2;
    Ok(())
}

struct PreparedPing {
    result_index: usize,
    outbound_tag: String,
}

/// Runs a ping batch: invalid configurations produce per-item errors, while
/// valid outbounds are merged into one isolated runtime and probed
/// concurrently through their namespaced target outbound.
pub fn ping_batch(
    items: &[PingBatchItem],
    timeout: i64,
    target_url: &str,
) -> Result<Vec<PingBatchResult>, String> {
    validate_ping_batch_request(items, timeout, target_url)?;
    let state = lock_managed();
    if state.instance.is_some() {
        return Err(
            "pingBatch requires an isolated process without a managed Xray instance".into(),
        );
    }
    let mut results = vec![
        PingBatchResult {
            success: false,
            delay: PING_DELAY_ERROR,
            error: String::new(),
        };
        items.len()
    ];
    let mut prepared = Vec::new();
    let mut merged_outbounds = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let outcome = read_ping_outbounds(&item.xray_json)
            .and_then(|outbounds| prepare_ping_outbounds(&outbounds, &item.outbound_tag, index));
        match outcome {
            Ok((namespaced, target)) => {
                prepared.push(PreparedPing {
                    result_index: index,
                    outbound_tag: target,
                });
                merged_outbounds.extend(namespaced);
            }
            Err(error) => {
                results[index] = PingBatchResult {
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error,
                };
            }
        }
    }
    if prepared.is_empty() {
        return Ok(results);
    }
    let config = ConfigValue::Json(json!({"outbounds": merged_outbounds}));
    let built = build_config_with_env(&config)
        .map_err(|error| format!("failed to build ping batch config: {error}"))?;
    let runtime = CoreRuntime::from_built_config(&built)
        .map_err(|error| format!("failed to create ping batch instance: {error}"))?;
    let target = target_url.to_owned();
    let outcome = crate::executor::block_on(async move {
        let runtime = Arc::new(runtime);
        if let Err(error) = runtime.start().await {
            let _ = runtime.shutdown().await;
            return Err(format!("failed to start ping batch instance: {error}"));
        }
        let mut jobs = JoinSet::new();
        for item in prepared {
            let runtime = runtime.clone();
            let target = target.clone();
            jobs.spawn(async move {
                let result = probe_outbound(runtime, item.outbound_tag, timeout, target).await;
                (item.result_index, result)
            });
        }
        let mut outcomes = Vec::new();
        let mut worker_error = None;
        while let Some(joined) = jobs.join_next().await {
            match joined {
                Ok(outcome) => outcomes.push(outcome),
                Err(error) => worker_error = Some(error.to_string()),
            }
        }
        let _ = runtime.shutdown().await;
        if let Some(error) = worker_error {
            return Err(format!("ping batch worker failed: {error}"));
        }
        Ok(outcomes)
    });
    let outcomes = match outcome {
        Ok(Ok(values)) => values,
        Ok(Err(error)) | Err(error) => return Err(error),
    };
    for (index, result) in outcomes {
        results[index] = result;
    }
    Ok(results)
}

fn timeout_duration(timeout: i64) -> Duration {
    Duration::from_secs(u64::try_from(timeout).unwrap_or(u64::MAX))
}

async fn probe_outbound(
    runtime: Arc<CoreRuntime>,
    outbound_tag: String,
    timeout: i64,
    target_url: String,
) -> PingBatchResult {
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout_duration(timeout),
        http_head(&runtime, &outbound_tag, &target_url),
    )
    .await;
    match result {
        Ok(Ok(())) => PingBatchResult {
            success: true,
            delay: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
            error: String::new(),
        },
        Ok(Err(error)) => failed_ping_result(started, timeout, error),
        Err(_) => failed_ping_result(started, timeout, "request timed out".into()),
    }
}

fn failed_ping_result(started: Instant, timeout: i64, error: String) -> PingBatchResult {
    let delay = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let precision = delay.saturating_sub(timeout.saturating_mul(1000));
    let delay = if precision.saturating_abs() < 50 {
        PING_DELAY_TIMEOUT
    } else {
        PING_DELAY_ERROR
    };
    PingBatchResult {
        success: false,
        delay,
        error,
    }
}

async fn http_head(
    runtime: &Arc<CoreRuntime>,
    outbound_tag: &str,
    target_url: &str,
) -> Result<(), String> {
    let mut url =
        Url::parse(target_url).map_err(|error| format!("invalid URL {target_url:?}: {error}"))?;
    for redirects in 0..=10 {
        let (status, location) = http_head_once(runtime, outbound_tag, &url).await?;
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let Some(location) = location else {
                return Ok(());
            };
            if redirects == 10 {
                return Err("stopped after 10 redirects".into());
            }
            url = url
                .join(&location)
                .map_err(|error| format!("invalid redirect location {location:?}: {error}"))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(format!("unsupported redirect scheme {:?}", url.scheme()));
            }
            continue;
        }
        return Ok(());
    }
    Err("stopped after 10 redirects".into())
}

async fn http_head_once(
    runtime: &Arc<CoreRuntime>,
    outbound_tag: &str,
    url: &Url,
) -> Result<(StatusCode, Option<String>), String> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported URL scheme {scheme:?}"));
    }
    let raw_host = url.host_str().ok_or("URL has no host")?;
    let (host, bracketed) = if let Some(inner) = raw_host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        (inner, true)
    } else {
        (raw_host, raw_host.contains(':'))
    };
    let port = url.port_or_known_default().ok_or("URL has no port")?;
    let address = Address::parse_host(host).map_err(|error| error.to_string())?;
    let destination = Destination::new(Network::Tcp, address, Port::new(port))
        .map_err(|error| error.to_string())?;
    let stream = runtime
        .dial_tcp_outbound(outbound_tag, destination.clone())
        .await
        .map_err(|error| error.to_string())?;
    let stream = if scheme == "https" {
        tls_wrap(stream, destination).await?
    } else {
        stream
    };
    let h2 = scheme == "https" && stream.tls_info().and_then(|tls| tls.alpn) == Some(b"h2");
    let host_display = if bracketed {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let host_header = match url.port() {
        Some(port) => format!("{host_display}:{port}"),
        None => host_display,
    };
    let mut path = url.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let request = Request::builder().method(Method::HEAD);
    let request = if h2 {
        request
            .uri(format!("https://{host_header}{path}"))
            .header(header::USER_AGENT, "Go-http-client/2.0")
    } else {
        request
            .uri(&path)
            .header(header::HOST, host_header)
            .header(header::CONNECTION, "close")
            .header(header::USER_AGENT, "Go-http-client/1.1")
    }
    .body(Empty::<Bytes>::new())
    .map_err(|error| error.to_string())?;
    let io = TokioIo::new(stream);
    let response = async {
        if h2 {
            let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await?;
            let response = sender.send_request(request);
            tokio::pin!(response);
            tokio::select! {
                result = &mut response => result,
                result = connection => { result?; response.await }
            }
        } else {
            let (mut sender, connection) = http1::handshake(io).await?;
            let response = sender.send_request(request);
            tokio::pin!(response);
            tokio::select! {
                result = &mut response => result,
                result = connection => { result?; response.await }
            }
        }
    }
    .await
    .map_err(|error| error.to_string())?;
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Ok((response.status(), location))
}

async fn tls_wrap(stream: BoxStream, destination: Destination) -> Result<BoxStream, String> {
    let memory = MemoryStreamConfig {
        security_type: SecurityType::Tls,
        security_settings: Some(TypedMessage::pack(&tls::Config {
            next_protocol: vec!["h2".into(), "http/1.1".into()],
            // Honor an explicit native CA override while retaining the
            // bundled roots by default, including in mobile embeddings.
            use_system_ca: cfg!(unix)
                && ["SSL_CERT_FILE", "SSL_CERT_DIR"]
                    .iter()
                    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty())),
            ..tls::Config::default()
        })),
        ..MemoryStreamConfig::default()
    };
    let ctx = DialContext::new(destination, Arc::new(memory), CancellationToken::new());
    TlsSecurity
        .connect(stream, &ctx)
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_ping_batch_requests() {
        let one = vec![PingBatchItem::default()];
        assert_eq!(
            validate_ping_batch_request(&[], 1, "https://example.com").unwrap_err(),
            "ping batch configs are empty"
        );
        assert!(
            validate_ping_batch_request(&one, 1, "example.com")
                .unwrap_err()
                .contains("absolute HTTP")
        );
        let six = vec![PingBatchItem::default(); 6];
        assert!(
            validate_ping_batch_request(&six, 1, "https://example.com")
                .unwrap_err()
                .contains("more than 5 configs")
        );
        assert!(validate_ping_batch_request(&one, 0, "https://example.com").is_err());
        assert!(validate_ping_batch_request(&one, 1, "ftp://example.com").is_err());
        assert!(validate_ping_batch_request(&one, 1, "https://").is_err());
        assert!(validate_ping_batch_request(&one, 1, "https://example.com").is_ok());
        let five = vec![PingBatchItem::default(); 5];
        assert!(validate_ping_batch_request(&five, 1, "http://127.0.0.1/p").is_ok());
    }

    #[test]
    fn reads_ping_outbounds_and_ignores_other_root_fields() {
        let outbounds = read_ping_outbounds(
            r#"{
                // These fields are deliberately invalid for the full Xray schema.
                "inbounds": "ignored",
                "routing": 42,
                "dns": false,
                "outbounds": [
                    {"protocol": "freedom", "tag": "proxy"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["tag"], "proxy");
        assert_eq!(
            read_ping_outbounds("").unwrap_err(),
            "ping Xray JSON is empty"
        );
        assert!(!read_ping_outbounds("not JSON").unwrap_err().is_empty());
        assert!(
            read_ping_outbounds("{}{}")
                .unwrap_err()
                .contains("multiple JSON values")
        );
        assert_eq!(
            read_ping_outbounds(r#"{"outbounds":[]}"#).unwrap_err(),
            "ping config has no outbounds"
        );
    }

    #[test]
    fn prepare_selects_dependencies_and_rewrites_dialer_proxy() {
        let outbounds: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"blackhole","tag":"unused"},
            {"protocol":"not-a-protocol","tag":"unused"},
            {
                "protocol":"freedom",
                "tag":"proxy",
                "streamSettings":{"sockopt":{"dialerProxy":"fragment"}}
            },
            {"protocol":"freedom","tag":"fragment"}
        ]))
        .unwrap();
        let (prepared, target) = prepare_ping_outbounds(&outbounds, "", 7).unwrap();
        assert_eq!(prepared.len(), 2);
        assert_eq!(target, "__libxray_ping_7_0");
        assert_eq!(prepared[0]["tag"], target);
        assert_eq!(prepared[1]["tag"], "__libxray_ping_7_1");
        assert_eq!(
            prepared[0]["streamSettings"]["sockopt"]["dialerProxy"],
            prepared[1]["tag"]
        );
    }

    #[test]
    fn prepare_rejects_proxy_settings_and_dependency_errors() {
        let outbounds = read_ping_outbounds(
            r#"{"outbounds":[
                {"protocol":"freedom","tag":"proxy","proxySettings":{"tag":"transport"}},
                {"protocol":"freedom","tag":"transport"}
            ]}"#,
        )
        .unwrap();
        let error = prepare_ping_outbounds(&outbounds, "proxy", 1).unwrap_err();
        assert!(error.contains("proxySettings"), "{error}");

        let cycle: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy","streamSettings":{"sockopt":{"dialerProxy":"next"}}},
            {"protocol":"freedom","tag":"next","streamSettings":{"sockopt":{"dialerProxy":"proxy"}}}
        ]))
        .unwrap();
        let error = prepare_ping_outbounds(&cycle, "", 0).unwrap_err();
        assert!(error.contains("cycle"), "{error}");

        let missing: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy","streamSettings":{"sockopt":{"dialerProxy":"gone"}}}
        ]))
        .unwrap();
        assert!(
            prepare_ping_outbounds(&missing, "", 0)
                .unwrap_err()
                .contains("missing outbound")
        );
        let duplicate: Vec<Value> = serde_json::from_value(json!([
            {"protocol":"freedom","tag":"proxy"},
            {"protocol":"freedom","tag":"proxy"}
        ]))
        .unwrap();
        assert!(
            prepare_ping_outbounds(&duplicate, "proxy", 0)
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(
            prepare_ping_outbounds(&duplicate, "other", 0)
                .unwrap_err()
                .contains("not found")
        );
    }

    fn head_server(
        response: &'static str,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stream in listener.incoming().take(1) {
                let mut stream = stream.unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 512];
                while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = stream.read(&mut chunk).unwrap();
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                requests.push(String::from_utf8_lossy(&buffer).into_owned());
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
            requests
        });
        (address, handle)
    }

    #[test]
    fn ping_batch_keeps_item_errors_and_runs_valid_requests() {
        let _lock = test_lock();
        let _ = stop_xray();
        let (address, server) = head_server(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let config = r#"{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#;
        let results = ping_batch(
            &[
                PingBatchItem {
                    xray_json: "not JSON".into(),
                    outbound_tag: String::new(),
                },
                PingBatchItem {
                    xray_json: r#"{"outbounds":[]}"#.into(),
                    outbound_tag: String::new(),
                },
                PingBatchItem {
                    xray_json: config.into(),
                    outbound_tag: String::new(),
                },
            ],
            2,
            &format!("http://{address}/ping?x=1"),
        )
        .unwrap();
        assert_eq!(results.len(), 3);
        assert!(!results[0].success);
        assert_eq!(results[0].delay, PING_DELAY_ERROR);
        assert!(!results[0].error.is_empty());
        assert!(!results[1].success);
        assert_eq!(results[1].delay, PING_DELAY_ERROR);
        assert_eq!(results[1].error, "ping config has no outbounds");
        assert!(results[2].success, "{:?}", results[2]);
        assert!(results[2].error.is_empty());
        let request = server.join().unwrap().remove(0);
        assert!(
            request.starts_with("HEAD /ping?x=1 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.to_ascii_lowercase().contains("host: 127.0.0.1:"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ping_batch_negotiates_https_and_follows_redirect_to_http1() {
        use http::{Response, Version};
        use hyper::{server::conn, service::service_fn};
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use std::{convert::Infallible, process::Command};
        use tokio::{net::TcpListener, time::timeout};
        use tokio_rustls::TlsAcceptor;

        const CHILD_URL: &str = "XRUST_TEST_PING_BATCH_TLS_URL";
        if let Ok(url) = std::env::var(CHILD_URL) {
            std::thread::spawn(move || {
                let results = ping_batch(
                    &[PingBatchItem {
                        xray_json: r#"{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#.into(),
                        outbound_tag: "proxy".into(),
                    }],
                    5,
                    &url,
                )
                .unwrap();
                assert!(results[0].success, "{results:?}");
            })
            .join()
            .unwrap();
            return;
        }

        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(cert_file.path(), cert.pem()).unwrap();

        #[allow(deprecated, reason = "use the workspace ring TLS provider")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];

        let h2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_url = format!(
            "https://localhost:{}/ping?x=1",
            h2.local_addr().unwrap().port()
        );
        let h1_authority = format!("localhost:{}", h1.local_addr().unwrap().port());
        let redirect = format!("https://{h1_authority}/next");

        let h2_accept = TlsAcceptor::from(Arc::new(tls.clone()));
        // Also cover an HTTPS origin without ALPN.
        tls.alpn_protocols.clear();
        let h1_accept = TlsAcceptor::from(Arc::new(tls));
        let h2_origin = tokio::spawn(async move {
            let (socket, _) = h2.accept().await.unwrap();
            let stream = h2_accept.accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            assert_eq!(stream.get_ref().1.server_name(), Some("localhost"));
            let service = service_fn(|request: Request<_>| {
                let redirect = redirect.clone();
                async move {
                    assert_eq!(request.version(), Version::HTTP_2);
                    assert_eq!(request.method(), Method::HEAD);
                    assert_eq!(request.uri().path_and_query().unwrap(), "/ping?x=1");
                    assert!(
                        request
                            .uri()
                            .authority()
                            .unwrap()
                            .as_str()
                            .starts_with("localhost:")
                    );
                    assert_eq!(request.headers()[header::USER_AGENT], "Go-http-client/2.0");
                    assert!(!request.headers().contains_key(header::CONNECTION));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(302)
                            .header(header::LOCATION, redirect)
                            .body(Empty::<Bytes>::new())
                            .unwrap(),
                    )
                }
            });
            let _ = conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let h1_origin = tokio::spawn(async move {
            let (socket, _) = h1.accept().await.unwrap();
            let stream = h1_accept.accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), None);
            assert_eq!(stream.get_ref().1.server_name(), Some("localhost"));
            let service = service_fn(|request: Request<_>| {
                let authority = h1_authority.clone();
                async move {
                    assert_eq!(request.version(), Version::HTTP_11);
                    assert_eq!(request.method(), Method::HEAD);
                    assert_eq!(request.uri().path(), "/next");
                    assert_eq!(request.headers()[header::HOST], authority.as_str());
                    assert_eq!(request.headers()[header::USER_AGENT], "Go-http-client/1.1");
                    Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
                }
            });
            let _ = conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        // Isolate SSL_CERT_FILE to the probe process, without mutating the
        // environment of the parallel test runner.
        let output = tokio::task::spawn_blocking(move || {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "xray::tests::ping_batch_negotiates_https_and_follows_redirect_to_http1",
                ])
                .env(CHILD_URL, h2_url)
                .env("SSL_CERT_FILE", cert_file.path())
                .output()
                .unwrap()
        });
        let output = output.await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        timeout(Duration::from_secs(2), async {
            h2_origin.await.unwrap();
            h1_origin.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn run_xray_attaches_tun_descriptor_from_provider_before_start() {
        use std::os::fd::OwnedFd;
        use std::sync::atomic::{AtomicI32, Ordering};

        struct Provider(Arc<AtomicI32>);

        impl crate::hooks::TunFdProvider for Provider {
            fn duplicate_tun_fd(&self, raw_fd: i32) -> Result<OwnedFd, String> {
                self.0.store(raw_fd, Ordering::SeqCst);
                let file = std::fs::File::open("/dev/null").map_err(|error| error.to_string())?;
                Ok(file.into())
            }
        }

        let _lock = test_lock();
        let _ = stop_xray();
        let seen = Arc::new(AtomicI32::new(0));
        crate::hooks::set_tun_fd_provider(Some(Arc::new(Provider(seen.clone()))));
        let config = r#"{
            "log":{"loglevel":"none"},
            "env":{"xray.tun.fd":"7"},
            "inbounds":[{
                "tag":"tun",
                "protocol":"tun",
                "settings":{
                    "name":"xrtun",
                    "mtu":1400,
                    "gateway":["10.0.0.1/24"],
                    "dns":["192.0.2.53"]
                }
            }],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }"#;
        let error = run_xray(config).unwrap_err();
        assert!(error.to_lowercase().contains("tun"), "{error}");
        assert_eq!(seen.load(Ordering::SeqCst), 7);
        assert!(!get_xray_state());
        crate::hooks::set_tun_fd_provider(None);
        stop_xray().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn run_xray_uses_registered_listener_controller() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _lock = test_lock();
        let _ = stop_xray();
        let calls = Arc::new(AtomicUsize::new(0));
        let sink = calls.clone();
        crate::hooks::register_dialer_controller(None);
        crate::hooks::register_listener_controller(Some(Arc::new(move |fd| {
            assert!(fd >= 0);
            sink.fetch_add(1, Ordering::SeqCst);
            true
        })));
        let config = r#"{
            "log":{"loglevel":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }"#;
        run_xray(config).unwrap();
        assert!(get_xray_state());
        assert!(calls.load(Ordering::SeqCst) >= 1);
        stop_xray().unwrap();
        crate::hooks::register_listener_controller(None);
        assert!(!get_xray_state());
    }

    #[cfg(unix)]
    #[test]
    fn repeated_run_stop_cycles_reinstall_hooks_and_restore_dns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _lock = test_lock();
        let _ = stop_xray();
        crate::hooks::reset_dns();
        crate::hooks::register_listener_controller(None);
        let config = r#"{
            "log":{"loglevel":"none"},
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }"#;
        for _ in 0..2 {
            let calls = Arc::new(AtomicUsize::new(0));
            let sink = calls.clone();
            crate::hooks::register_listener_controller(Some(Arc::new(move |fd| {
                assert!(fd >= 0);
                sink.fetch_add(1, Ordering::SeqCst);
                true
            })));
            crate::hooks::set_dns(Arc::new(|_| true), "127.0.0.1:53").unwrap();
            run_xray(config).unwrap();
            assert!(get_xray_state());
            assert!(calls.load(Ordering::SeqCst) >= 1);
            stop_xray().unwrap();
            crate::hooks::reset_dns();
            crate::hooks::register_listener_controller(None);
            assert!(!get_xray_state());
            assert!(xrustcore_net::system_resolver().is_none());
        }
    }

    #[test]
    fn runtime_lifecycle_and_test_xray_are_stateful() {
        let _lock = test_lock();
        let _ = stop_xray();
        let config = r#"{
            "log":{"loglevel":"none"},
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        }"#;
        assert!(!get_xray_state());
        test_xray(config).unwrap();
        assert!(!get_xray_state());
        run_xray(config).unwrap();
        assert!(get_xray_state());
        assert_eq!(run_xray(config).unwrap_err(), "xray is already running");
        assert_eq!(
            test_xray(config).unwrap_err(),
            "testXray requires an isolated process without a managed Xray instance"
        );
        let rejected = ping_batch(
            &[PingBatchItem {
                xray_json: r#"{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}"#.into(),
                outbound_tag: String::new(),
            }],
            1,
            "http://127.0.0.1:1/",
        )
        .unwrap_err();
        assert!(rejected.contains("isolated process"), "{rejected}");
        stop_xray().unwrap();
        assert!(!get_xray_state());
        stop_xray().unwrap();
        assert!(test_xray(r#"{"outbounds":"bad"}"#).is_err());
        assert!(!xray_version().is_empty());
    }
}
