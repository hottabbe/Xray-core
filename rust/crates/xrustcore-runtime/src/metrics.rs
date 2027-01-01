use std::{
    borrow::Cow, collections::BTreeMap, convert::Infallible, net::SocketAddr, sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, stream};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Bytes, Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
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

mod pprof;
pub(crate) mod process;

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
    let service = service_fn(|request| async { Ok::<_, Infallible>(vars.respond(request).await) });
    // Let Hyper drop a pending service future when the peer disconnects,
    // releasing the CPU/trace/delta permit even during the sampling window.
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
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

    fn debug_vars(&self) -> MetricsResponse {
        let payload = json!({
            "cmdline": self.args,
            "memstats": process::Memory::read().memstats(),
            "observatory": self.observatory(),
            "stats": self.stats(),
        });
        let payload = payload
            .to_string()
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        response(StatusCode::OK, Some(JSON), payload)
    }

    async fn respond(&self, request: Request<Incoming>) -> MetricsResponse {
        let uri = request.uri().clone();
        let path = uri.path();
        // Xray registers on its own ServeMux without Go's method-qualified
        // patterns from the expvar and pprof package initializers.
        let clean = if *request.method() == Method::CONNECT {
            Cow::Borrowed(path)
        } else {
            clean_path(path)
        };
        let mut segments = clean.strip_prefix('/').unwrap_or_default().splitn(3, '/');
        if segments.next().map(decode).as_deref() == Some("debug") {
            let name = segments.next().map(decode);
            let tail = segments.next();
            if name.as_deref() == Some("pprof") && tail.is_none() {
                return redirect(request.method(), format!("{clean}/"), uri.query());
            }
            if clean == path {
                match (name.as_deref(), tail) {
                    (Some("vars"), None) => return self.debug_vars(),
                    (Some("pprof"), Some(tail)) => {
                        return pprof::respond(request, &decode(tail), &self.args).await;
                    }
                    _ => {}
                }
            }
        }
        if clean != path && path.starts_with('/') {
            return redirect(request.method(), clean.into_owned(), uri.query());
        }
        nosniff(response(
            StatusCode::NOT_FOUND,
            Some(TEXT),
            "404 page not found\n",
        ))
    }
}

fn decode(value: &str) -> Cow<'_, str> {
    percent_decode_str(value).decode_utf8_lossy()
}

fn clean_path(path: &str) -> Cow<'_, str> {
    if !path.contains("//") && !path.split('/').any(|part| matches!(part, "." | "..")) {
        return Cow::Borrowed(path);
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut clean = format!("/{}", parts.join("/"));
    if clean != "/" && path.ends_with('/') {
        clean.push('/');
    }
    Cow::Owned(clean)
}

fn redirect(method: &Method, mut location: String, query: Option<&str>) -> MetricsResponse {
    if let Some(query) = query.filter(|query| !query.is_empty()) {
        location.push('?');
        location.push_str(query);
    }
    let content_type = matches!(*method, Method::GET | Method::HEAD).then_some(HTML);
    let body = if *method == Method::GET {
        let link = location
            .replace('&', "&amp;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!("<a href=\"{link}\">Temporary Redirect</a>.\n\n")
    } else {
        String::new()
    };
    let mut reply = response(StatusCode::TEMPORARY_REDIRECT, content_type, body);
    if let Ok(value) = HeaderValue::from_str(&location) {
        reply.headers_mut().insert(header::LOCATION, value);
    }
    reply
}

fn insert_nonzero(fields: &mut Map<String, Value>, key: &str, value: i64) {
    if value != 0 {
        fields.insert(key.into(), json!(value));
    }
}

type MetricsBody = UnsyncBoxBody<Bytes, Infallible>;
type MetricsResponse = Response<MetricsBody>;

fn response(
    status: StatusCode,
    content_type: Option<&'static str>,
    body: impl Into<Bytes>,
) -> MetricsResponse {
    let bytes = body.into();
    // net/http only infers Content-Length for writes up to 2 KiB.
    let body = if bytes.len() > 2048 {
        streamed(bytes)
    } else {
        Full::new(bytes).boxed_unsync()
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    if let Some(content_type) = content_type {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    response
}

fn streamed(bytes: Bytes) -> MetricsBody {
    StreamBody::new(stream::iter([Ok(Frame::data(bytes))])).boxed_unsync()
}

fn nosniff(mut response: MetricsResponse) -> MetricsResponse {
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}
