//! Go-compatible REALM UPnP IGD and NAT-PMP UDP port mapping.

mod natpmp;
#[cfg(test)]
mod tests;
mod upnp;

use std::{
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use xrustcore_session::CancellationToken;

pub(crate) use natpmp::NatPmpGateway;

pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_LIFETIME: Duration = Duration::from_secs(10 * 60);
pub(crate) const PORT_MAP_DESCRIPTION: &str = "hysteria-realm";
pub(crate) const PORT_MAP_PROTOCOL: &str = "udp";
pub(crate) const SSDP_ADDR: &str = "239.255.255.250:1900";
pub(crate) const NATPMP_PORT: u16 = 5351;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortMapError(String);

impl PortMapError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for PortMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PortMapError {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PortMapConfig {
    pub(crate) timeout: Duration,
    pub(crate) lifetime: Duration,
}

impl PortMapConfig {
    /// Convert protobuf seconds (where zero selects the default) into a
    /// validated configuration. Negative values are rejected like Go's
    /// `PortMapConfig.withDefaults`.
    pub(crate) fn from_seconds(timeout: i64, lifetime: i64) -> Result<Self, PortMapError> {
        if timeout < 0 {
            return Err(PortMapError::new(
                "invalid port mapping config: timeout must not be negative",
            ));
        }
        if lifetime < 0 {
            return Err(PortMapError::new(
                "invalid port mapping config: lifetime must not be negative",
            ));
        }
        Ok(Self {
            timeout: if timeout == 0 {
                DEFAULT_TIMEOUT
            } else {
                Duration::from_secs(timeout as u64)
            },
            lifetime: if lifetime == 0 {
                DEFAULT_LIFETIME
            } else {
                Duration::from_secs(lifetime as u64)
            },
        })
    }

    pub(crate) fn with_defaults(self) -> Result<Self, PortMapError> {
        Ok(Self {
            timeout: if self.timeout.is_zero() {
                DEFAULT_TIMEOUT
            } else {
                self.timeout
            },
            lifetime: if self.lifetime.is_zero() {
                DEFAULT_LIFETIME
            } else {
                self.lifetime
            },
        })
    }
}

pub(crate) type GatewayFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, PortMapError>> + Send + 'a>>;

/// The subset of go-nat's NAT interface used by REALM.
pub(crate) trait Gateway: Send + Sync {
    fn kind(&self) -> &'static str;

    fn device_address(&self) -> IpAddr;

    fn get_external_address<'a>(
        &'a self,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, IpAddr>;

    fn add_port_mapping<'a>(
        &'a self,
        timeout: Duration,
        protocol: &'a str,
        internal_port: u16,
        description: &'a str,
        lifetime: Duration,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, u16>;

    fn delete_port_mapping<'a>(
        &'a self,
        timeout: Duration,
        protocol: &'a str,
        internal_port: u16,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, ()>;
}

#[derive(Clone, Debug)]
pub(crate) struct DiscoveryOptions {
    pub(crate) ssdp_targets: Vec<SocketAddr>,
    pub(crate) ssdp_wait: Duration,
    pub(crate) natpmp_targets: Vec<SocketAddr>,
    pub(crate) default_gateway: Option<IpAddr>,
}

pub(crate) fn production_discovery_options() -> DiscoveryOptions {
    let gateway = default_gateway_ipv4().map(IpAddr::V4);
    DiscoveryOptions {
        ssdp_targets: vec![SSDP_ADDR.parse().expect("valid SSDP address")],
        ssdp_wait: Duration::from_secs(2),
        natpmp_targets: gateway
            .into_iter()
            .map(|ip| SocketAddr::new(ip, NATPMP_PORT))
            .collect(),
        default_gateway: gateway,
    }
}

#[cfg(test)]
static TEST_DISCOVERY: Mutex<Option<DiscoveryOptions>> = Mutex::new(None);

#[cfg(test)]
pub(crate) struct TestDiscoveryGuard;

#[cfg(test)]
impl Drop for TestDiscoveryGuard {
    fn drop(&mut self) {
        *TEST_DISCOVERY.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
pub(crate) fn set_test_discovery(options: DiscoveryOptions) -> TestDiscoveryGuard {
    *TEST_DISCOVERY.lock().unwrap_or_else(|e| e.into_inner()) = Some(options);
    TestDiscoveryGuard
}

fn discovery_options() -> DiscoveryOptions {
    #[cfg(test)]
    if let Some(options) = TEST_DISCOVERY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return options;
    }
    production_discovery_options()
}

/// Select gateways with go-nat's preference heuristic: prefer the last
/// discovered gateway, except that a known default gateway always wins over
/// a gateway that does not match it.
fn select_gateway(
    gateways: Vec<Arc<dyn Gateway>>,
    default_gateway: Option<IpAddr>,
) -> Option<Arc<dyn Gateway>> {
    let mut iter = gateways.into_iter();
    let mut best = iter.next()?;
    let mut best_is_gw = default_gateway == Some(best.device_address());
    for gateway in iter {
        let is_gw = default_gateway == Some(gateway.device_address());
        if best_is_gw && !is_gw {
            continue;
        }
        best = gateway;
        best_is_gw = is_gw;
    }
    Some(best)
}

pub(crate) async fn discover_gateway_with(
    timeout: Duration,
    options: DiscoveryOptions,
) -> Result<Arc<dyn Gateway>, PortMapError> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Arc<dyn Gateway>>();
    let mut tasks = Vec::new();
    for target in options.natpmp_targets.iter().copied() {
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            let gateway: Arc<dyn Gateway> = Arc::new(NatPmpGateway::new(target));
            let cancel = CancellationToken::new();
            if gateway.get_external_address(timeout, cancel).await.is_ok() {
                let _ = tx.send(gateway);
            }
        }));
    }
    if !options.ssdp_targets.is_empty() {
        let tx = tx.clone();
        let targets = options.ssdp_targets.clone();
        let wait = options.ssdp_wait;
        tasks.push(tokio::spawn(async move {
            upnp::discover(targets, wait, timeout, tx).await;
        }));
    }
    drop(tx);

    let deadline = Instant::now() + timeout;
    let mut gateways = Vec::new();
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => break,
            item = rx.recv() => match item {
                Some(gateway) => gateways.push(gateway),
                None => break,
            },
        }
    }
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    select_gateway(gateways, options.default_gateway)
        .ok_or_else(|| PortMapError::new("no NAT found"))
}

pub(crate) struct PortMapper {
    gateway: Arc<dyn Gateway>,
    internal_port: u16,
    config: PortMapConfig,
    external: Mutex<Option<SocketAddr>>,
}

impl PortMapper {
    pub(crate) async fn new(
        internal_port: i32,
        config: PortMapConfig,
    ) -> Result<Self, PortMapError> {
        let options = discovery_options();
        Self::new_with_options(internal_port, config, options).await
    }

    pub(crate) async fn new_with_options(
        internal_port: i32,
        config: PortMapConfig,
        options: DiscoveryOptions,
    ) -> Result<Self, PortMapError> {
        if !(1..=65535).contains(&internal_port) {
            return Err(PortMapError::new(format!(
                "invalid port mapping config: invalid internal port {internal_port}"
            )));
        }
        let config = config.with_defaults()?;
        let gateway = discover_gateway_with(config.timeout, options)
            .await
            .map_err(|e| PortMapError::new(format!("gateway discovery failed: {e}")))?;
        Self::new_with_gateway(internal_port, config, gateway).await
    }

    pub(crate) async fn new_with_gateway(
        internal_port: i32,
        config: PortMapConfig,
        gateway: Arc<dyn Gateway>,
    ) -> Result<Self, PortMapError> {
        if !(1..=65535).contains(&internal_port) {
            return Err(PortMapError::new(format!(
                "invalid port mapping config: invalid internal port {internal_port}"
            )));
        }
        let config = config.with_defaults()?;
        let mapper = Self {
            gateway,
            internal_port: internal_port as u16,
            config,
            external: Mutex::new(None),
        };
        mapper.renew().await?;
        Ok(mapper)
    }

    /// (Re-)request the mapping and refresh the external address. Reports
    /// whether the external address changed since the previous call.
    pub(crate) async fn renew(&self) -> Result<bool, PortMapError> {
        self.renew_with_cancel(None).await
    }

    pub(crate) async fn renew_with_cancel(
        &self,
        cancel: Option<&CancellationToken>,
    ) -> Result<bool, PortMapError> {
        let token = match cancel {
            Some(parent) => parent.child_token(),
            None => CancellationToken::new(),
        };
        let deadline = Instant::now() + self.config.timeout;
        let future = async {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PortMapError::new("timed out"));
            }
            let external_port = self
                .gateway
                .add_port_mapping(
                    remaining,
                    PORT_MAP_PROTOCOL,
                    self.internal_port,
                    PORT_MAP_DESCRIPTION,
                    self.config.lifetime,
                    token.clone(),
                )
                .await
                .map_err(|e| PortMapError::new(format!("add port mapping failed: {e}")))?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PortMapError::new("timed out"));
            }
            let ip = self
                .gateway
                .get_external_address(remaining, token.clone())
                .await
                .map_err(|e| PortMapError::new(format!("get external address failed: {e}")))?;
            let ip = ip.to_canonical();
            if ip.is_unspecified() || ip.is_loopback() {
                return Err(PortMapError::new(format!(
                    "gateway returned unusable external address: {ip}"
                )));
            }
            let external = SocketAddr::new(ip, external_port);
            let mut guard = self.external.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *guard != Some(external);
            *guard = Some(external);
            Ok(changed)
        };
        tokio::select! {
            _ = token.cancelled() => Err(PortMapError::new("cancelled")),
            result = timeout_at(deadline, future) => result.map_err(|_| PortMapError::new("timed out"))?,
        }
    }

    pub(crate) fn external_addr(&self) -> Option<SocketAddr> {
        *self.external.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn internal_port(&self) -> u16 {
        self.internal_port
    }

    pub(crate) fn lifetime(&self) -> Duration {
        self.config.lifetime
    }

    pub(crate) fn gateway_type(&self) -> &'static str {
        self.gateway.kind()
    }

    /// Remove the mapping. The caller decides whether errors are best effort.
    pub(crate) async fn close(&self) -> Result<(), PortMapError> {
        let token = CancellationToken::new();
        let deadline = Instant::now() + self.config.timeout;
        tokio::select! {
            _ = token.cancelled() => Err(PortMapError::new("cancelled")),
            result = timeout_at(deadline, self.gateway.delete_port_mapping(
                self.config.timeout,
                PORT_MAP_PROTOCOL,
                self.internal_port,
                token.clone(),
            )) => result.map_err(|_| PortMapError::new("timed out"))?,
        }
    }
}

/// Owns the renewal task for a mapper attached to a live connection or
/// listener. Dropping the session cancels the task; the task removes the
/// mapping before exiting. Call [`shutdown`](Self::shutdown) to await cleanup.
pub(crate) struct PortMapSession {
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl PortMapSession {
    pub(crate) fn start(mapper: Arc<PortMapper>) -> Self {
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_mapper = mapper.clone();
        let task = tokio::spawn(async move {
            port_map_loop(task_mapper, task_cancel).await;
        });
        Self {
            cancel,
            task: Mutex::new(Some(task)),
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.cancel.cancel();
        let handle = self.task.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for PortMapSession {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn port_map_loop(mapper: Arc<PortMapper>, cancel: CancellationToken) {
    let interval = {
        let half = mapper.lifetime() / 2;
        if half.is_zero() {
            Duration::from_secs(60)
        } else {
            half
        }
    };
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut failing = false;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                match mapper.renew_with_cancel(Some(&cancel)).await {
                    Ok(changed) => {
                        tracing::debug!(
                            "[realm] [port mapping] [{}] external {:?}, changed {changed}",
                            mapper.internal_port(),
                            mapper.external_addr(),
                        );
                        if failing {
                            tracing::warn!(
                                "[realm] [port mapping] [{}] recovered",
                                mapper.internal_port(),
                            );
                            failing = false;
                        }
                    }
                    Err(e) => {
                        if cancel.is_cancelled() {
                            break;
                        }
                        if !failing {
                            tracing::warn!(
                                "[realm] [port mapping] [{}] renewal failed: {e}",
                                mapper.internal_port(),
                            );
                            failing = true;
                        }
                    }
                }
            }
        }
    }
    let error = mapper.close().await;
    tracing::debug!(
        "[realm] [port mapping] [{}] removed {:?}",
        mapper.internal_port(),
        error.map_err(|e| e.to_string()),
    );
}

fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        if let Some(gateway) = linux_default_gateway() {
            return Some(gateway);
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Some(gateway) = route_command_default_gateway() {
            return Some(gateway);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_default_gateway() -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let destination = u32::from_str_radix(fields[1], 16).ok()?;
        let flags = u32::from_str_radix(fields[3], 16).ok()?;
        let metric = fields[6].parse::<u32>().ok()?;
        if destination != 0 || flags & 0x2 == 0 {
            continue;
        }
        let gateway = u32::from_str_radix(fields[2], 16).ok()?;
        let gateway = if cfg!(target_endian = "little") {
            gateway.swap_bytes()
        } else {
            gateway
        };
        let gateway = Ipv4Addr::from(gateway);
        if gateway.is_unspecified() {
            continue;
        }
        if best.is_none_or(|(best_metric, _)| metric < best_metric) {
            best = Some((metric, gateway));
        }
    }
    best.map(|(_, gateway)| gateway)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn route_command_default_gateway() -> Option<Ipv4Addr> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if let Some(value) = line.trim().strip_prefix("gateway:") {
            return value.trim().parse().ok();
        }
    }
    None
}
