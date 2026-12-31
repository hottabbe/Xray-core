use std::{collections::BTreeMap, convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Map, Value, json};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use xrustcore_apps::{observatory::ObservationStore, stats::StatsRegistry};
use xrustcore_core::{CancellationToken, ComponentResult};
use xrustcore_net::{Destination, listen_tcp};
use xrustcore_proto::xray::app::metrics;
use xrustcore_proxy::BoxStream;

use crate::{
    SettingsResult,
    dispatch::{Outbound, OutboundHandler},
    observatory::observation_result,
    stats::Traffic,
    tagged::TaggedIo,
};

const MAX_CONNECTIONS: usize = 1024;
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";
const JSON: &str = "application/json; charset=utf-8";
const PROFILES: &[&str] = &[
    "allocs",
    "block",
    "goroutine",
    "goroutineleak",
    "heap",
    "mutex",
    "profile",
    "symbol",
    "threadcreate",
    "trace",
];

pub(crate) struct MetricsConfig {
    tag: String,
    listen: Option<Destination>,
    tagged: Option<mpsc::Receiver<TaggedIo>>,
}

impl MetricsConfig {
    pub(crate) fn parse(config: metrics::Config) -> SettingsResult<Self> {
        let listen = &config.listen;
        if listen.is_empty() && config.tag.is_empty() {
            return Err("metrics must have a tag or listen address".into());
        }
        let listen = if listen.is_empty() {
            None
        } else {
            let invalid =
                || format!("invalid metrics listen address {listen:?}: expected host:port");
            if listen.contains('/') || listen.contains(char::is_whitespace) {
                return Err(invalid().into());
            }
            // Go's empty host binds a dual-stack wildcard where supported.
            let listen = if listen.starts_with(':') {
                format!("tcp:[::]{listen}")
            } else {
                format!("tcp:{listen}")
            };
            Some(listen.parse().map_err(|_| invalid())?)
        };
        Ok(Self {
            tag: config.tag,
            listen,
            tagged: None,
        })
    }

    pub(crate) fn tagged_outbound(&mut self) -> Option<Outbound> {
        if self.tag.is_empty() {
            return None;
        }
        let (send, receive) = mpsc::channel(4);
        self.tagged = Some(receive);
        Some(Outbound {
            sender: Default::default(),
            tag: self.tag.clone(),
            handler: OutboundHandler::Metrics(send),
            // The synthetic Go handler does not register outbound counters.
            traffic: Traffic::disabled(),
        })
    }

    pub(crate) fn build(
        self,
        stats: Option<Arc<StatsRegistry>>,
        observations: Option<Arc<ObservationStore>>,
    ) -> Metrics {
        Metrics {
            listen: self.listen,
            tagged: self.tagged,
            vars: Vars {
                args: std::env::args_os()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect(),
                stats,
                observations,
            },
        }
    }
}

pub(crate) struct Metrics {
    listen: Option<Destination>,
    tagged: Option<mpsc::Receiver<TaggedIo>>,
    vars: Vars,
}

pub(crate) struct BoundMetrics {
    tcp: Option<TcpListener>,
    tagged: Option<mpsc::Receiver<TaggedIo>>,
    vars: Arc<Vars>,
    pub(crate) addr: Option<SocketAddr>,
}

impl Metrics {
    pub(crate) async fn bind(self) -> SettingsResult<BoundMetrics> {
        let (tcp, addr) = if let Some(listen) = &self.listen {
            let socket = listen_tcp(listen)
                .await
                .map_err(|error| format!("could not bind metrics listen {listen}: {error}"))?;
            let addr = socket.local_addr()?;
            (Some(socket), Some(addr))
        } else {
            (None, None)
        };
        Ok(BoundMetrics {
            tcp,
            tagged: self.tagged,
            vars: Arc::new(self.vars),
            addr,
        })
    }
}

impl BoundMetrics {
    pub(crate) async fn serve(self, cancel: CancellationToken) -> ComponentResult {
        let tcp = stream::iter(self.tcp)
            .flat_map(TcpListenerStream::new)
            .map(|result| result.map(|socket| Box::new(socket) as BoxStream));
        let tagged = stream::iter(self.tagged)
            .flat_map(ReceiverStream::new)
            .map(|socket| Ok(Box::new(socket) as BoxStream));
        let mut incoming = stream::select(tcp, tagged);
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = result {
                        result?;
                    }
                }
                accepted = incoming.next(), if connections.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Some(Ok(socket)) => {
                            connections.spawn(serve_connection(socket, self.vars.clone(), cancel.clone()));
                        }
                        Some(Err(_)) => tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = sleep(ACCEPT_RETRY) => {}
                        },
                        None => break,
                    }
                }
            }
        }
        drop(incoming);
        while let Some(result) = connections.join_next().await {
            result?;
        }
        Ok(())
    }
}

async fn serve_connection(socket: BoxStream, vars: Arc<Vars>, cancel: CancellationToken) {
    let service = service_fn(|request| async { Ok::<_, Infallible>(vars.respond(request)) });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .half_close(true)
        .serve_connection(TokioIo::new(socket), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = &mut connection => {}
        _ = cancel.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = timeout(DRAIN_TIMEOUT, connection).await;
        }
    }
}

struct Vars {
    args: Vec<String>,
    stats: Option<Arc<StatsRegistry>>,
    observations: Option<Arc<ObservationStore>>,
}

type TrafficStats = BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>;

impl Vars {
    fn stats(&self) -> TrafficStats {
        let mut grouped: TrafficStats = ["inbound", "outbound", "user"]
            .map(|kind| (kind.to_owned(), BTreeMap::new()))
            .into();
        if let Some(stats) = &self.stats {
            for (name, value) in stats.snapshot() {
                let mut parts = name.split(">>>");
                if let (Some(kind), Some(tag), Some(_), Some(direction)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                {
                    grouped
                        .entry(kind.to_owned())
                        .or_default()
                        .entry(tag.to_owned())
                        .or_default()
                        .insert(direction.to_owned(), value);
                }
            }
        }
        grouped
    }

    fn observatory(&self) -> Option<BTreeMap<String, Map<String, Value>>> {
        let store = self.observations.as_deref()?;
        let statuses = observation_result(store).status;
        Some(
            statuses
                .into_iter()
                .map(|status| {
                    // Go uses encoding/json on its generated struct, which
                    // omits zero values and uses snake_case keys and integers.
                    let mut fields = Map::new();
                    fields.insert("outbound_tag".into(), json!(&status.outbound_tag));
                    if status.alive {
                        fields.insert("alive".into(), json!(true));
                    }
                    insert_nonzero(&mut fields, "delay", status.delay);
                    if let Some(health) = status.health_ping {
                        let mut ping = Map::new();
                        for (key, value) in [
                            ("all", health.all),
                            ("fail", health.fail),
                            ("deviation", health.deviation),
                            ("average", health.average),
                            ("max", health.max),
                            ("min", health.min),
                        ] {
                            insert_nonzero(&mut ping, key, value);
                        }
                        fields.insert("health_ping".into(), Value::Object(ping));
                    } else {
                        // The Go burst observer doesn't publish timestamps or errors.
                        insert_nonzero(&mut fields, "last_try_time", status.last_try_time);
                        insert_nonzero(&mut fields, "last_seen_time", status.last_seen_time);
                        if !status.last_error_reason.is_empty() {
                            fields.insert(
                                "last_error_reason".into(),
                                json!(status.last_error_reason),
                            );
                        }
                    }
                    (status.outbound_tag, fields)
                })
                .collect(),
        )
    }

    fn debug_vars(&self) -> Response<Full<Bytes>> {
        let payload = json!({
            "cmdline": self.args,
            // There is no Go heap or GC in this process.
            "memstats": {},
            "stats": self.stats(),
            "observatory": self.observatory(),
        });
        response(StatusCode::OK, JSON, payload.to_string())
    }

    fn respond<B>(&self, request: Request<B>) -> Response<Full<Bytes>> {
        let path = request.uri().path();
        let route = match path {
            "/debug/vars" => Route::Vars,
            "/debug/pprof" => Route::PprofRedirect,
            "/debug/pprof/" => Route::PprofIndex,
            "/debug/pprof/cmdline" => Route::Cmdline,
            path if path
                .strip_prefix("/debug/pprof/")
                .is_some_and(|profile| PROFILES.contains(&profile)) =>
            {
                Route::Profile
            }
            _ => return response(StatusCode::NOT_FOUND, TEXT, "404 page not found\n"),
        };
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            let mut denied = response(StatusCode::METHOD_NOT_ALLOWED, TEXT, "method not allowed\n");
            denied
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return denied;
        }
        match route {
            Route::Vars => self.debug_vars(),
            Route::PprofRedirect => {
                let mut moved = response(StatusCode::MOVED_PERMANENTLY, HTML, "");
                moved
                    .headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_static("/debug/pprof/"));
                moved
            }
            Route::PprofIndex => response(
                StatusCode::OK,
                HTML,
                "<!doctype html><title>/debug/pprof/</title><h1>/debug/pprof/</h1>\
                 <p><a href=\"cmdline\">cmdline</a></p><p>Go runtime profiles are unavailable.</p>",
            ),
            Route::Cmdline => response(StatusCode::OK, TEXT, self.args.join("\0")),
            Route::Profile => response(
                StatusCode::NOT_IMPLEMENTED,
                TEXT,
                "Go runtime profiles are unavailable in XRustCore\n",
            ),
        }
    }
}

enum Route {
    Vars,
    PprofRedirect,
    PprofIndex,
    Cmdline,
    Profile,
}

fn insert_nonzero(fields: &mut Map<String, Value>, key: &str, value: i64) {
    if value != 0 {
        fields.insert(key.into(), json!(value));
    }
}

fn response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}
