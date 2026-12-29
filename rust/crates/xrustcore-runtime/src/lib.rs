//! Configuration-driven runtime for the RAW TCP proxy stack.

mod config;
mod dispatch;
mod inbound;
mod routing;
mod stats;

use std::{net::SocketAddr, sync::Arc};

use xrustcore_apps::stats::StatsRegistry;
use xrustcore_config::{ConfigError, ConfigValue, build_config};
use xrustcore_core::{CoreError, Instance};
use xrustcore_proto::xray;

use inbound::Listeners;

/// Failure to build or run a proxy instance.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Build(#[from] ConfigError),
    #[error("{0}")]
    Config(String),
    #[error(transparent)]
    Lifecycle(#[from] CoreError),
}

/// A local address, in inbound and port configuration order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundInbound {
    pub tag: String,
    pub addr: SocketAddr,
}

/// One proxy instance. Construction validates configuration without opening
/// sockets. Like [`Instance`], it can be started once and shut down repeatedly.
pub struct Runtime {
    instance: Instance,
    listeners: Arc<Listeners>,
    stats: Option<Arc<StatsRegistry>>,
}

impl Runtime {
    pub fn from_config_value(config: &ConfigValue) -> Result<Self, RuntimeError> {
        Self::from_proto(&build_config(config)?)
    }

    pub fn from_proto(config: &xray::core::Config) -> Result<Self, RuntimeError> {
        let config = config::RuntimeConfig::parse(config)?;
        let instance = Instance::new();
        let stats = config.stats.clone();
        let listeners = Arc::new(Listeners::new(config, instance.child_token()));
        instance.register_component("proxy listeners", listeners.clone())?;
        Ok(Self {
            instance,
            listeners,
            stats,
        })
    }

    /// Bind all configured ports before starting any accept loop.
    pub async fn start(&self) -> Result<(), RuntimeError> {
        self.instance.start().await?;
        Ok(())
    }

    /// Cancel listeners and active connections, then wait for their tasks.
    pub async fn shutdown(&self) -> Result<(), RuntimeError> {
        self.instance.shutdown().await?;
        Ok(())
    }

    pub async fn close(&self) -> Result<(), RuntimeError> {
        self.shutdown().await
    }

    /// Addresses are available only while the instance is running.
    pub fn local_addrs(&self) -> Vec<BoundInbound> {
        if self.instance.is_running() {
            self.listeners.local_addrs()
        } else {
            Vec::new()
        }
    }

    /// Traffic counters, when the config includes the stats app.
    pub fn stats(&self) -> Option<&StatsRegistry> {
        self.stats.as_deref()
    }
}

type SettingsResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
