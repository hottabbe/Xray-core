use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use futures_util::{StreamExt, stream, stream::FuturesUnordered};
use http::{HeaderMap, Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::{
    sync::Mutex,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval_at, sleep, sleep_until, timeout},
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
use xrustcore_proxy::BoxStream;
use xrustcore_session::Inbound;
use xrustcore_transport::{
    DialContext, MemoryStreamConfig, SecurityType,
    tls::{SecurityLayer, TlsSecurity},
};
use xrustcore_util::{
    browser::{HeaderVariant, try_default_headers},
    http::{BodyLimit, HttpClient, Url},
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
            .map(|status| {
                let burst = status.burst.is_some();
                OutboundStatus {
                    alive: status.alive,
                    delay: status
                        .delay
                        .map_or(if burst { 0 } else { 99999999 }, |delay| {
                            signed(delay.as_millis())
                        }),
                    last_error_reason: if burst {
                        String::new()
                    } else {
                        status.last_error.unwrap_or_default()
                    },
                    outbound_tag: status.outbound_tag,
                    last_seen_time: if burst {
                        0
                    } else {
                        status.last_seen.map_or(0, unix_seconds)
                    },
                    last_try_time: if burst {
                        0
                    } else {
                        unix_seconds(status.last_try)
                    },
                    health_ping: status.burst.map(|stats| HealthPingMeasurementResult {
                        all: signed(stats.all.into()),
                        fail: signed(stats.fail.into()),
                        deviation: nanos(stats.deviation),
                        average: nanos(stats.average),
                        max: nanos(stats.max),
                        min: nanos(stats.min),
                    }),
                }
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
        let mut request = Request::builder()
            .method(method.clone())
            .uri(self.path.as_str())
            .header(header::HOST, &self.host)
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        try_default_headers(request.headers_mut(), HeaderVariant::Nav);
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
    pub(crate) burst: Option<BurstConfig>,
    pub(crate) observations: Arc<ObservationStore>,
}

pub(crate) struct BurstConfig {
    pub(crate) sampling: u32,
    pub(crate) cycle: Duration,
    pub(crate) connectivity: Option<Url>,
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
    fn selected(&self, connector: &RoutedConnector) -> Vec<String> {
        connector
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
            .map(|out| out.tag.clone())
            .collect()
    }

    async fn run(&self, connector: &RoutedConnector) {
        if let Some(burst) = &self.burst {
            let client = burst
                .connectivity
                .as_ref()
                .map(|_| HttpClient::new(self.timeout, None));
            let connectivity = client.as_ref().zip(burst.connectivity.as_ref());
            let now = Instant::now();
            let initial = self.burst_round(connector, connectivity, now, now, 1);
            let scheduled = burst_schedule(burst.cycle, |start| {
                self.burst_round(
                    connector,
                    connectivity,
                    start,
                    start + burst.cycle,
                    burst.sampling,
                )
            });
            tokio::join!(initial, scheduled);
            return;
        }
        loop {
            let mut outbounds = self.selected(connector);
            outbounds.sort_unstable();
            if self.concurrent {
                stream::iter(outbounds)
                    .map(|outbound| self.probe(connector, outbound, None))
                    .buffer_unordered(MAX_IN_FLIGHT)
                    .for_each(|()| async {})
                    .await;
                sleep(self.interval).await;
            } else if outbounds.is_empty() {
                sleep(self.interval).await;
            } else {
                // Go waits between individual probes in sequential mode.
                for outbound in outbounds {
                    self.probe(connector, outbound, None).await;
                    sleep(self.interval).await;
                }
            }
        }
    }

    async fn burst_round(
        &self,
        connector: &RoutedConnector,
        connectivity: Option<(&HttpClient, &Url)>,
        start: Instant,
        end: Instant,
        sampling: u32,
    ) {
        let mut samples =
            stream::select_all(self.selected(connector).into_iter().map(|outbound| {
                stream::unfold(
                    (outbound, start, sampling),
                    move |(outbound, previous, remaining)| async move {
                        if remaining == 0 {
                            return None;
                        }
                        let next = next_sample(previous, end, remaining, fastrand::f64());
                        if next > Instant::now() {
                            sleep_until(next).await;
                        }
                        Some((outbound.clone(), (outbound, next, remaining - 1)))
                    },
                )
                .boxed()
            }));
        let mut probes = FuturesUnordered::new();
        loop {
            tokio::select! {
                sample = samples.next(), if !samples.is_empty() => {
                    if let Some(outbound) = sample {
                        probes.push(self.probe(connector, outbound, connectivity));
                    }
                },
                _ = probes.next(), if !probes.is_empty() => {},
                else => return,
            }
        }
    }

    async fn probe(
        &self,
        connector: &RoutedConnector,
        tag: String,
        connectivity: Option<(&HttpClient, &Url)>,
    ) {
        let Some(outbound) = connector
            .dispatcher
            .routing
            .snapshot()
            .tagged(&tag)
            .cloned()
        else {
            return;
        };
        let start = Instant::now();
        let drain_body = self.burst.is_some() && self.method == Method::GET;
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
            && let Some((client, url)) = connectivity
            && !self.online(client, url).await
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

    async fn online(&self, client: &HttpClient, url: &Url) -> bool {
        let mut headers = HeaderMap::new();
        try_default_headers(&mut headers, HeaderVariant::Nav);
        // The system HTTP client applies ordinary redirects, including a new
        // system dial when the origin changes. It never uses the outbound tag.
        match client
            .send(url.clone(), self.method.clone(), headers, None, false)
            .await
        {
            Ok(response) if self.method == Method::GET => {
                response.read(BodyLimit::Discard).await.is_ok()
            }
            Ok(_) => true,
            Err(_) => false,
        }
    }
}

// Draw the next order statistic of `remaining` uniform samples on the
// remaining interval. This has the same distribution as sorting Go's
// independent delays, without allocating sampling × tags timers up front.
fn next_sample(previous: Instant, end: Instant, remaining: u32, uniform: f64) -> Instant {
    let fraction = -((-uniform).ln_1p() / f64::from(remaining)).exp_m1();
    previous + (end - previous).mul_f64(fraction)
}

async fn burst_schedule<F: Future<Output = ()>>(cycle: Duration, round: impl Fn(Instant) -> F) {
    let start = Instant::now();
    let mut ticker = interval_at(start + cycle, cycle);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = ticker.tick() => continue,
            () = round(Instant::now()) => {},
        }
        ticker.tick().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn burst_projection_keeps_health_only() {
        let store = ObservationStore::burst(2, Duration::from_secs(60));
        let now = Instant::now().into_std();
        store.record("node", now, Ok(Duration::from_millis(12)));
        store.record("node", now, Err("offline".into()));
        let status = observation_result(&store).status.pop().unwrap();
        assert!(status.alive);
        assert_eq!((status.last_seen_time, status.last_try_time), (0, 0));
        assert!(status.last_error_reason.is_empty());
        assert_eq!(status.delay, 12);
        let rtt = status.health_ping.unwrap();
        assert_eq!((rtt.all, rtt.fail, rtt.average), (2, 1, 12_000_000));
    }

    #[test]
    fn lazy_uniform_samples_span_the_round_in_time_order() {
        let start = Instant::now();
        let end = start + Duration::from_secs(60);
        let mut rng = fastrand::Rng::with_seed(5);
        let mut previous = start;
        for remaining in (1..=60).rev() {
            let sample = next_sample(previous, end, remaining, rng.f64());
            assert!(sample > previous && sample < end);
            if remaining == 60 {
                assert!(sample - start < Duration::from_secs(10));
            }
            previous = sample;
        }
        assert!(end - previous < Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_round_is_dropped_before_the_next_round_starts() {
        struct Active<'a>(&'a AtomicUsize);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let active = AtomicUsize::new(0);
        let (events, mut rounds) = tokio::sync::mpsc::unbounded_channel();
        let cycle = Duration::from_secs(10);
        let first = Instant::now();
        let mut scheduler = Box::pin(burst_schedule(cycle, |start| {
            let events = &events;
            let active = &active;
            async move {
                assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
                let _guard = Active(active);
                events.send(start).unwrap();
                sleep(cycle * 10).await;
                panic!("scheduled round wasn't canceled");
            }
        }));
        for n in 0..3 {
            tokio::select! {
                () = &mut scheduler => unreachable!(),
                round = rounds.recv() => assert_eq!(round, Some(first + cycle * n)),
            }
        }
        drop(scheduler);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
}
