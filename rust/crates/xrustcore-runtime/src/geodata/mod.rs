//! Scheduled, runtime-local geodata maintenance.
mod download;
#[cfg(test)]
mod tests;
mod transaction;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use tokio::{sync::Mutex, task::JoinHandle};
use xrustcore_apps::log::Level;
use xrustcore_config::geodata::{Schedule, https_url};
use xrustcore_core::{CancellationToken, Component, ComponentResult, async_trait};
use xrustcore_geodata::GeoRegistry;
use xrustcore_proto::xray::app::geodata::Config;
use xrustcore_util::{PlatformEnv, platform::executable_dir};

use crate::{
    SettingsResult,
    dispatch::{Dispatcher, RoutedConnector},
    log::RuntimeLogger,
};

pub(crate) struct Plan {
    config: Config,
    env: PlatformEnv,
    schedule: Schedule,
    pub(crate) registry: GeoRegistry,
}

fn resolve(env: &PlatformEnv, file: &str) -> SettingsResult<PathBuf> {
    if file.split('/').any(|part| matches!(part, "" | ".")) {
        return Err("asset path must stay in asset directory".into());
    }
    let path = env.asset_path(&executable_dir(), Path::new(file))?;
    if !path.metadata()?.is_file() {
        return Err("asset is not a regular file".into());
    }
    Ok(path)
}

impl Plan {
    pub(crate) fn parse(config: Config, env: &PlatformEnv) -> SettingsResult<Option<Self>> {
        if config.cron.is_empty() {
            return Ok(None);
        }
        if config.assets.len() > 100 {
            return Err("geodata supports at most 100 assets".into());
        }
        for asset in &config.assets {
            if !asset.file.to_ascii_lowercase().ends_with(".dat") {
                return Err("geodata asset file extension must be .dat".into());
            }
            resolve(env, &asset.file)
                .map_err(|e| format!("invalid geodata asset file: {}: {e}", asset.file))?;
            if https_url(&asset.url).is_none() {
                return Err(format!("invalid geodata asset url: {}", asset.url).into());
            }
        }
        let schedule = Schedule::parse(&config.cron).ok_or("invalid geodata cron")?;
        if matches!(schedule, Schedule::Every(d) if d < Duration::from_secs(60)) {
            return Err("geodata cron interval must be at least 1 minute".into());
        }
        Ok(Some(Self {
            config,
            env: env.clone(),
            schedule,
            registry: GeoRegistry::new(env.clone()),
        }))
    }

    async fn execute(
        &self,
        connector: &RoutedConnector,
        tls: Option<&tokio_rustls::TlsConnector>,
    ) -> SettingsResult<()> {
        let mut stages = Vec::new();
        if let Some(tls) = tls {
            for asset in &self.config.assets {
                let target = resolve(&self.env, &asset.file)?;
                let _ = connector.logger.log(
                    Level::Info,
                    format_args!(
                        "downloading geodata asset from {} to {}",
                        asset.url,
                        target.display()
                    ),
                );
                let url = https_url(&asset.url).ok_or("invalid geodata asset url")?;
                stages.push(
                    download::stage(connector, &self.config.outbound, tls, url, target).await?,
                );
            }
        }
        if connector.cancel.is_cancelled() {
            return Ok(());
        }
        // Once the first rename happens shutdown must wait for commit/rollback.
        let registry = self.registry.clone();
        let logger = connector.logger.clone();
        tokio::task::spawn_blocking(move || transaction::apply(stages, &registry, &logger)).await?
    }
}

pub(crate) struct Service {
    plan: Arc<Plan>,
    connector: RoutedConnector,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Service {
    pub(crate) fn new(
        plan: Plan,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        cancel: CancellationToken,
    ) -> Self {
        let connector = RoutedConnector {
            outbound: Default::default(),
            dispatcher,
            logger,
            cancel,
            sniffing: Arc::default(),
            inbound: Default::default(),
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
        };
        Self {
            plan: Arc::new(plan),
            connector,
            worker: Mutex::default(),
        }
    }
}

async fn tick(schedule: &Schedule) {
    let now = SystemTime::now();
    match schedule.next(now) {
        Some(next) => tokio::time::sleep(next.duration_since(now).unwrap_or_default()).await,
        None => std::future::pending().await,
    }
}

// Keep the clock running while the job runs. Consume overlapping ticks rather
// than queuing work or starting a new interval when the job finishes.
async fn run<F: Future<Output = ()>>(
    schedule: &Schedule,
    cancel: &CancellationToken,
    mut job: impl FnMut() -> F,
) {
    let timer = tick(schedule);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = &mut timer => timer.set(tick(schedule)),
        }
        let work = job();
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                _ = &mut timer => timer.set(tick(schedule)),
                _ = &mut work => break,
            }
        }
    }
}

#[async_trait]
impl Component for Service {
    async fn start(&self) -> ComponentResult {
        let connector = self.connector.clone();
        let plan = self.plan.clone();
        let tls = if plan.config.assets.is_empty() {
            None
        } else {
            Some(tokio::task::spawn_blocking(download::client).await?)
        };
        let _ = connector.logger.log(
            Level::Info,
            format_args!("scheduled geodata reload with cron: {}", plan.config.cron),
        );
        *self.worker.lock().await = Some(tokio::spawn(async move {
            run(&plan.schedule, &connector.cancel, || async {
                if let Err(error) = plan.execute(&connector, tls.as_ref()).await
                    && !connector.cancel.is_cancelled()
                {
                    let _ = connector.logger.log(
                        Level::Error,
                        format_args!("scheduled geodata reload failed: {error}"),
                    );
                }
            })
            .await;
        }));
        Ok(())
    }

    async fn shutdown(&self) -> ComponentResult {
        self.connector.cancel.cancel();
        let mut worker = self.worker.lock().await;
        if let Some(task) = worker.as_mut() {
            task.await?;
            *worker = None;
        }
        Ok(())
    }
}
