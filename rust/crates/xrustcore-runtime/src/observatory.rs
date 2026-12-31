use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use futures_util::{StreamExt, stream};
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::{
    sync::Mutex,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use xrustcore_apps::observatory::ObservationStore;
use xrustcore_core::{CancellationToken, Component, ComponentResult, async_trait};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        core::app::observatory::{HealthPingMeasurementResult, ObservationResult, OutboundStatus},
        transport::internet::tls,
    },
};
use xrustcore_proxy::{BoxStream, Connector, DirectConnector};
use xrustcore_session::Inbound;
use xrustcore_transport::{
    DialContext, MemoryStreamConfig, SecurityType,
    tls::{SecurityLayer, TlsSecurity},
};

use crate::{
    SettingsResult,
    dispatch::{Dispatcher, RoutedConnector},
    sniff::Sniffing,
};

pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IN_FLIGHT: usize = 16;

pub(crate) fn observation_result(store: &ObservationStore) -> ObservationResult {
    fn unix_seconds(time: SystemTime) -> i64 {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |time| signed(time.as_secs().into()))
    }
    fn nanos(time: Duration) -> i64 {
        signed(time.as_nanos())
    }
    fn signed(value: u128) -> i64 {
        i64::try_from(value).unwrap_or(i64::MAX)
    }
    let snapshot = store.snapshot(Instant::now().into_std());
    ObservationResult {
        status: snapshot
            .statuses
            .into_iter()
            .map(|status| OutboundStatus {
                alive: status.alive,
                delay: status.delay.map_or_else(
                    || if status.burst.is_some() { 0 } else { 99999999 },
                    |delay| signed(delay.as_millis()),
                ),
                last_error_reason: status.last_error.unwrap_or_default(),
                outbound_tag: status.outbound_tag,
                last_seen_time: status.last_seen.map_or(0, unix_seconds),
                last_try_time: unix_seconds(status.last_try),
                health_ping: status.burst.map(|stats| HealthPingMeasurementResult {
                    all: signed(stats.all.into()),
                    fail: signed(stats.fail.into()),
                    deviation: nanos(stats.deviation),
                    average: nanos(stats.average),
                    max: nanos(stats.max),
                    min: nanos(stats.min),
                }),
            })
            .collect(),
    }
}

pub(crate) struct ProbeTarget {
    destination: Destination,
    host: String,
    path: String,
    tls: Option<Arc<MemoryStreamConfig>>,
}

impl ProbeTarget {
    pub(crate) fn parse(url: &str) -> SettingsResult<Self> {
        let uri: Uri = url
            .split_once('#')
            .map_or(url, |(url, _)| url)
            .parse()
            .map_err(|error| format!("invalid probe URL: {error}"))?;
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err("probe URL requires http or https".into()),
        };
        let authority = uri.authority().ok_or("probe URL requires a host")?;
        let host = authority.host();
        if authority.as_str().contains('@') {
            return Err("probe URL must not contain credentials".into());
        }
        let port = if host.len() == authority.as_str().len() {
            if https { 443 } else { 80 }
        } else {
            authority
                .port_u16()
                .filter(|port| *port != 0)
                .ok_or("invalid probe URL port")?
        };
        let address = Address::parse_host(host).map_err(|_| "invalid probe URL host")?;
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let tls = https.then(|| {
            Arc::new(MemoryStreamConfig {
                security_type: SecurityType::Tls,
                security_settings: Some(TypedMessage::pack(&tls::Config {
                    next_protocol: vec!["http/1.1".into()],
                    ..tls::Config::default()
                })),
                ..MemoryStreamConfig::default()
            })
        });
        Ok(Self {
            destination,
            host: authority.to_string(),
            path,
            tls,
        })
    }

    async fn request(
        &self,
        stream: BoxStream,
        method: &Method,
        drain_body: bool,
        cancel: CancellationToken,
        deadline: Duration,
    ) -> SettingsResult<()> {
        let stream = match &self.tls {
            Some(config) => {
                let mut ctx = DialContext::new(self.destination.clone(), config.clone(), cancel);
                ctx.timeout = deadline;
                TlsSecurity.connect(stream, &ctx).await?
            }
            None => stream,
        };
        let (mut client, connection) = http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await?;
        let request = Request::builder()
            .method(method.clone())
            .uri(self.path.as_str())
            .header(header::HOST, &self.host)
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        let exchange = async {
            let mut response = client.send_request(request).await?;
            // Go measures HTTP reachability regardless of status and does
            // not follow redirects for tagged requests.
            if drain_body {
                while let Some(frame) = response.body_mut().frame().await {
                    frame?;
                }
            }
            Ok(())
        };
        tokio::pin!(exchange, connection);
        tokio::select! {
            biased;
            result = &mut exchange => result,
            _ = &mut connection => exchange.await,
        }
    }
}

pub(crate) struct ProbeConfig {
    pub(crate) selectors: Vec<String>,
    pub(crate) target: ProbeTarget,
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) concurrent: bool,
    pub(crate) method: Method,
    pub(crate) burst: bool,
    pub(crate) connectivity: Option<ProbeTarget>,
    pub(crate) observations: Arc<ObservationStore>,
}

pub(crate) struct Observatory {
    config: Arc<ProbeConfig>,
    dispatcher: Arc<Dispatcher>,
    cancel: CancellationToken,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Observatory {
    pub(crate) fn new(
        config: Arc<ProbeConfig>,
        dispatcher: Arc<Dispatcher>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            config,
            dispatcher,
            cancel,
            worker: Mutex::default(),
        }
    }
}

#[async_trait]
impl Component for Observatory {
    async fn start(&self) -> ComponentResult {
        if self.config.selectors.is_empty() {
            return Ok(());
        }
        let connector = RoutedConnector {
            outbound: Default::default(),
            dispatcher: self.dispatcher.clone(),
            sniffing: Arc::new(Sniffing::default()),
            inbound: Inbound::default(),
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
            logger: Arc::new(crate::log::RuntimeLogger::default()),
            cancel: self.cancel.clone(),
        };
        let config = self.config.clone();
        let mut worker = self.worker.lock().await;
        *worker = Some(tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = connector.cancel.cancelled() => {},
                () = config.run(&connector) => {},
            }
        }));
        Ok(())
    }

    async fn shutdown(&self) -> ComponentResult {
        self.cancel.cancel();
        let mut worker = self.worker.lock().await;
        if let Some(task) = worker.as_mut() {
            let result = task.await;
            *worker = None;
            result?;
        }
        Ok(())
    }
}

impl ProbeConfig {
    async fn run(&self, connector: &RoutedConnector) {
        loop {
            let mut outbounds: Vec<_> = connector
                .dispatcher
                .routing
                .snapshot()
                .outbounds
                .iter()
                .filter(|out| {
                    !out.tag.is_empty()
                        && self
                            .selectors
                            .iter()
                            .any(|prefix| out.tag.starts_with(prefix))
                })
                .cloned()
                .collect();
            outbounds.sort_unstable_by(|left, right| left.tag.cmp(&right.tag));
            if self.concurrent {
                stream::iter(outbounds)
                    .map(|outbound| self.probe(connector, outbound))
                    .buffer_unordered(MAX_IN_FLIGHT)
                    .for_each(|()| async {})
                    .await;
                sleep(self.interval).await;
            } else if outbounds.is_empty() {
                sleep(self.interval).await;
            } else {
                // Go waits between individual probes in sequential mode.
                for outbound in outbounds {
                    self.probe(connector, outbound).await;
                    sleep(self.interval).await;
                }
            }
        }
    }

    async fn probe(&self, connector: &RoutedConnector, outbound: Arc<crate::dispatch::Outbound>) {
        let start = Instant::now();
        let drain_body = self.burst && self.method == Method::GET;
        let result = timeout(self.timeout, async {
            // A tagged dial may open a shared mux carrier. Keep its cancel
            // token scoped to the component; the timeout drops just this dial
            // or logical stream.
            let stream = connector
                .connect_tagged(self.target.destination.clone(), &outbound)
                .await?;
            self.target
                .request(
                    stream,
                    &self.method,
                    drain_body,
                    connector.cancel.clone(),
                    self.timeout,
                )
                .await
        })
        .await;
        let result = match result {
            Ok(Ok(())) => Ok(start.elapsed()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("HTTP probe timed out".into()),
        };
        if result.is_err()
            && let Some(target) = &self.connectivity
            && !self.online(target, &connector.cancel).await
        {
            // A failed system connectivity check is not a sample against
            // this outbound. Previous observations expire normally.
            return;
        }
        connector.dispatcher.routing.if_current(&outbound, || {
            self.observations
                .record(&outbound.tag, Instant::now().into_std(), result);
        });
    }

    async fn online(&self, target: &ProbeTarget, parent: &CancellationToken) -> bool {
        let cancel = parent.child_token();
        let _cancel_on_drop = cancel.drop_guard_ref();
        matches!(
            timeout(self.timeout, async {
                let stream = DirectConnector {
                    connect_timeout: self.timeout,
                }
                .connect(target.destination.clone())
                .await?;
                target
                    .request(
                        stream,
                        &self.method,
                        self.method == Method::GET,
                        cancel.clone(),
                        self.timeout,
                    )
                    .await
            })
            .await,
            Ok(Ok(()))
        )
    }
}
