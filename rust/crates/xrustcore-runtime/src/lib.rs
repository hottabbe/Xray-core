//! Configuration-driven TCP and UDP proxy runtime.

// Proving Send for observatory probes traverses loopback routing and the full DNS stack.
#![recursion_limit = "256"]

mod config;
mod dispatch;
mod dns;
mod dns_outbound;
mod dokodemo;
mod fakedns;
mod freedom;
mod geo;
mod geodata;
mod hray;
mod inbound;
mod log;
mod management;
mod masque;
mod metrics;
mod mux_pool;
mod observatory;
mod reverse;
mod routing;
mod sender;
pub mod sniff;
mod stats;
mod tagged;
mod tun;
mod tun_platform;
mod users;
mod vless_udp;
mod wireguard;

use std::{net::SocketAddr, sync::Arc};

use xrustcore_apps::observatory::ObservationStore;
pub use xrustcore_apps::observatory::{
    BurstStatistics, ObservationSnapshot, ObservatoryKind, OutboundStatus,
};
use xrustcore_apps::stats::StatsRegistry;
use xrustcore_config::{BuiltConfig, ConfigError, ConfigValue, build_config_with_env};
use xrustcore_core::{
    CancellationToken, Component, ComponentResult, CoreError, Instance, async_trait,
};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray;
pub use xrustcore_tun::{IpDevice, MultiQueueDevice};
use xrustcore_util::PlatformEnv;

use inbound::{Listeners, Protocol};
pub use tun::TunFlowAdmission;

/// Return a multithreaded Tokio builder configured for serving proxy traffic.
pub fn tokio_runtime_builder() -> tokio::runtime::Builder {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    // Unoptimized connection futures (e.g. VLESS Vision over TLS or REALITY)
    // need more stack space to be polled than Tokio's default worker provides.
    builder.thread_stack_size(16 * 1024 * 1024).enable_all();
    builder
}

/// Failure to build or run a proxy instance.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Build(#[from] ConfigError),
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    Dial(String),
    #[error(transparent)]
    Lifecycle(#[from] CoreError),
}

/// A local address, in inbound and port configuration order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundInbound {
    pub tag: String,
    pub addr: SocketAddr,
    /// Network of the listening socket (UDP for WireGuard, mKCP and Hysteria).
    pub network: Network,
}

/// One proxy instance. Construction validates configuration without opening
/// sockets. Like [`Instance`], it can be started once and shut down repeatedly.
pub struct Runtime {
    instance: Instance,
    listeners: Arc<Listeners>,
    dispatcher: Arc<dispatch::Dispatcher>,
    logger: Arc<log::RuntimeLogger>,
    cancel: CancellationToken,
    tun_inbound_tags: Vec<String>,
    stats: Option<Arc<StatsRegistry>>,
    observatories: Vec<Arc<ObservationStore>>,
}

struct BrowserDialerService {
    dispatcher: Arc<dispatch::Dispatcher>,
    env: PlatformEnv,
}

#[async_trait]
impl Component for BrowserDialerService {
    async fn start(&self) -> ComponentResult {
        self.dispatcher
            .transports
            .reload_browser_dialer(&self.env)
            .await?;
        Ok(())
    }

    async fn shutdown(&self) -> ComponentResult {
        self.dispatcher
            .transports
            .reload_browser_dialer(&PlatformEnv::default())
            .await?;
        Ok(())
    }
}

impl Runtime {
    /// Validate file-backed application scripts for `run -test` without
    /// initializing a VM or requiring runnable transports and listeners.
    pub fn validate_scripts(built: &BuiltConfig) -> Result<(), RuntimeError> {
        let env = built.platform_env();
        for app in &built.config.app {
            let (kind, script) = match app.r#type.as_str() {
                "xray.app.router.Config" => (
                    "routing",
                    app.unpack::<xray::app::router::Config>()
                        .map(|config| config.script),
                ),
                "xray.app.dns.Config" => (
                    "DNS",
                    app.unpack::<xray::app::dns::Config>()
                        .map(|config| config.script),
                ),
                _ => continue,
            };
            let script = script.map_err(|error| RuntimeError::Config(error.to_string()))?;
            if !script.is_empty() {
                xrustcore_lua::Program::compile(&script, &env).map_err(|error| {
                    RuntimeError::Config(format!(
                        "failed to prepare {kind} script {script:?}: {error}"
                    ))
                })?;
            }
        }
        Ok(())
    }

    pub fn from_config_value(config: &ConfigValue) -> Result<Self, RuntimeError> {
        Self::from_built_config(&build_config_with_env(config)?)
    }

    pub fn from_proto(config: &xray::core::Config) -> Result<Self, RuntimeError> {
        Self::from_proto_with_env(config, &PlatformEnv::from_process_env())
    }

    /// Use the same instance environment for asset lookup as the schema builder.
    pub fn from_built_config(built: &BuiltConfig) -> Result<Self, RuntimeError> {
        Self::from_proto_with_env(&built.config, &built.platform_env())
    }

    pub fn from_proto_with_env(
        config: &xray::core::Config,
        env: &PlatformEnv,
    ) -> Result<Self, RuntimeError> {
        let mut config = config::RuntimeConfig::parse(config, env)?;
        let geodata = config.geodata.take();
        let instance = Instance::new();
        let stats = config.stats.clone();
        let dispatcher = config.dispatcher.clone();
        let logger = config.log.clone();
        let probes = config.observatories.clone();
        let cancel = instance.child_token();
        let tun_inbound_tags = config
            .inbounds
            .iter()
            .filter_map(|(_, inbound)| match inbound.protocol.snapshot().as_ref() {
                Protocol::Tun(_) => Some(inbound.tag.clone()),
                _ => None,
            })
            .collect();
        let listeners = Arc::new(Listeners::new(config, cancel.clone()));
        instance.register_component(
            "browser dialer",
            Arc::new(BrowserDialerService {
                dispatcher: dispatcher.clone(),
                env: env.clone(),
            }),
        )?;
        instance.register_component("proxy listeners", listeners.clone())?;
        if let Some(plan) = geodata {
            instance.register_component(
                "geodata",
                Arc::new(geodata::Service::new(
                    plan,
                    dispatcher.clone(),
                    logger.clone(),
                    instance.child_token(),
                )),
            )?;
        }
        let mut observatories = Vec::new();
        for probe in probes {
            let observations = probe.observations.clone();
            let name = match observations.kind() {
                ObservatoryKind::Basic => "observatory",
                ObservatoryKind::Burst => "burstObservatory",
            };
            instance.register_component(
                name,
                Arc::new(observatory::Observatory::new(
                    probe,
                    dispatcher.clone(),
                    instance.child_token(),
                )),
            )?;
            observatories.push(observations);
        }
        Ok(Self {
            instance,
            listeners,
            dispatcher,
            logger,
            cancel,
            tun_inbound_tags,
            stats,
            observatories,
        })
    }

    /// Tags of configured `protocol: tun` inbounds, in configuration order.
    pub fn tun_inbound_tags(&self) -> Vec<String> {
        self.tun_inbound_tags.clone()
    }

    /// Perform construction-side effects needed by libXray `testXray`:
    /// open/create configured log sinks and close them again. Listeners and
    /// TUN devices are not opened, and the instance is not started.
    pub fn validate_for_test(&self) -> Result<(), RuntimeError> {
        self.logger
            .validate()
            .map_err(|error| RuntimeError::Config(error.to_string()))
    }

    /// Whether the proxy instance is currently started.
    pub fn is_running(&self) -> bool {
        self.instance.is_running()
    }

    /// Dial a TCP target through the named outbound, bypassing initial routing.
    /// A loopback outbound re-dispatches through routing rules.
    /// Requires a started runtime.
    pub async fn dial_tcp_outbound(
        &self,
        outbound_tag: &str,
        target: Destination,
    ) -> Result<xrustcore_proxy::BoxStream, RuntimeError> {
        if !self.instance.is_running() {
            return Err(RuntimeError::Dial("runtime is not running".into()));
        }
        if target.network != Network::Tcp {
            return Err(RuntimeError::Dial(format!(
                "outbound {outbound_tag:?} requires a TCP destination, got {}",
                target.network
            )));
        }
        self.dispatcher
            .connect_tagged_by_name(
                outbound_tag,
                target,
                self.logger.clone(),
                self.cancel.clone(),
            )
            .await
            .map_err(|error| RuntimeError::Dial(error.to_string()))
    }

    /// Open all configured listeners before starting the proxy accept loops.
    pub async fn start(&self) -> Result<(), RuntimeError> {
        self.instance.start().await?;
        Ok(())
    }

    /// Cancel listeners and active connections, then wait for their tasks.
    pub async fn shutdown(&self) -> Result<(), RuntimeError> {
        // Wake both sides of any nested lookup before draining connections.
        self.dispatcher.close_scripts();
        self.instance.shutdown().await?;
        Ok(())
    }

    pub async fn close(&self) -> Result<(), RuntimeError> {
        self.shutdown().await
    }

    /// Re-read the browser dialer address for this running instance.
    pub async fn reload_browser_dialer(
        &self,
        env: &PlatformEnv,
    ) -> Result<Option<SocketAddr>, RuntimeError> {
        if !self.instance.is_running() {
            return Err(RuntimeError::Config("runtime is not running".into()));
        }
        self.dispatcher
            .transports
            .reload_browser_dialer(env)
            .await
            .map_err(|error| RuntimeError::Config(format!("browser dialer: {error}")))
    }

    /// Bound browser dialer address, if the instance has enabled it.
    pub async fn browser_dialer_addr(&self) -> Option<SocketAddr> {
        if !self.instance.is_running() {
            return None;
        }
        self.dispatcher.transports.browser_dialer_addr().await
    }

    /// Bound socket addresses, available only while the instance is running.
    /// Storage-backed XDrive listeners do not bind sockets.
    pub fn local_addrs(&self) -> Vec<BoundInbound> {
        if self.instance.is_running() {
            self.listeners.local_addrs()
        } else {
            Vec::new()
        }
    }

    /// Attach a pre-built packet device to a configured `protocol: tun`
    /// inbound, replacing native device creation. Must be called before
    /// [`Self::start`]. The runtime takes ownership of `device`. A
    /// [`MultiQueueDevice`] can bundle several virtio-net queues; native TUN
    /// creation enables Linux TSO/GSO offload by default when supported.
    pub fn attach_tun_device<D: IpDevice + 'static>(
        &self,
        tag: &str,
        device: D,
    ) -> Result<(), RuntimeError> {
        if self.instance.is_running() {
            return Err(RuntimeError::Config(
                "cannot attach a TUN device while the runtime is running".into(),
            ));
        }
        self.listeners
            .attach_tun(tag, tun::TunAttachment::Device(Arc::new(device)))
            .map_err(|error| RuntimeError::Config(error.to_string()))
    }

    /// Attach an already-open TUN queue descriptor to a configured
    /// `protocol: tun` inbound. Must be called before [`Self::start`].
    #[cfg(unix)]
    pub fn attach_tun_fd(&self, tag: &str, fd: std::os::fd::OwnedFd) -> Result<(), RuntimeError> {
        if self.instance.is_running() {
            return Err(RuntimeError::Config(
                "cannot attach a TUN descriptor while the runtime is running".into(),
            ));
        }
        self.listeners
            .attach_tun(tag, tun::TunAttachment::Fd(fd))
            .map_err(|error| RuntimeError::Config(error.to_string()))
    }

    /// Install or clear the flow admission callback of a `protocol: tun`
    /// inbound. The callback runs before routing for every new flow.
    pub fn set_tun_flow_admission(
        &self,
        tag: &str,
        admission: Option<TunFlowAdmission>,
    ) -> Result<(), RuntimeError> {
        self.listeners
            .set_tun_admission(tag, admission)
            .map_err(|error| RuntimeError::Config(error.to_string()))
    }

    /// Bound TCP management addresses. Unix and tagged listeners have no TCP address.
    /// Like [`Self::local_addrs`], this is empty while the instance is stopped.
    pub fn api_addrs(&self) -> Vec<SocketAddr> {
        if self.instance.is_running() {
            self.listeners.api_addr().into_iter().collect()
        } else {
            Vec::new()
        }
    }

    /// Bound TCP metrics addresses. Empty before startup, after shutdown, and
    /// when metrics are absent or reachable only via an outbound tag.
    pub fn metrics_addrs(&self) -> Vec<SocketAddr> {
        if self.instance.is_running() {
            self.listeners.metrics_addr().into_iter().collect()
        } else {
            Vec::new()
        }
    }

    /// Traffic counters, when the config includes the stats app.
    pub fn stats(&self) -> Option<&StatsRegistry> {
        self.stats.as_deref()
    }

    /// Snapshot from the first configured observatory, also used by routing.
    pub fn observatory_snapshot(&self) -> Option<ObservationSnapshot> {
        self.observatories
            .first()
            .map(|store| store.snapshot(tokio::time::Instant::now().into_std()))
    }

    /// Inspect a particular observatory when both kinds are configured.
    pub fn observatory_snapshot_for(&self, kind: ObservatoryKind) -> Option<ObservationSnapshot> {
        self.observatories
            .iter()
            .find(|store| store.kind() == kind)
            .map(|store| store.snapshot(tokio::time::Instant::now().into_std()))
    }
}

type SettingsResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
