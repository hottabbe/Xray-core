//! Shared storage HTTP clients. The front changes the socket address, not
//! the HTTP authority or the TLS verification name.

mod h3;
#[cfg(test)]
mod tests;
mod xmux;

pub(super) use xmux::Pool;

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::IpAddr,
    sync::{Arc, Mutex as SyncMutex, Weak},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
    header::{CONTENT_LENGTH, DATE, HOST, LOCATION, RETRY_AFTER, USER_AGENT},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Body as _,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use tokio::{
    sync::{Mutex, Notify, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls::Config};
use xrustcore_session::CancellationToken;
use xrustcore_util::{
    browser::{HeaderVariant, try_default_headers},
    http::{parse_url, redirect_headers, resolve_location},
};
use xrustcore_utls::ClientHelloSpec;

use super::{InvalidConfig, Result, invalid_data};
use crate::{DialContext, MemoryStreamConfig, SecurityType, TransportError, raw, tls};

const TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const RESCUE: Duration = Duration::from_secs(5);
#[derive(Clone, Copy)]
pub(super) struct Rescue<'a> {
    pub(super) eligible: &'a (dyn Fn() -> bool + Sync),
    pub(super) changed: &'a Notify,
}

// Each wait begins after the last progress event (headers or nonempty data),
// or when the consumer is ready to read again after applying backpressure.
async fn wait<T>(rescue: Option<Rescue<'_>>, operation: impl Future<Output = T>) -> Result<T> {
    let operation = timeout(TIMEOUT, operation);
    let Some(rescue) = rescue else {
        return operation
            .await
            .map_err(|_| TransportError::TimedOut(TIMEOUT));
    };
    let idle = async {
        tokio::time::sleep(RESCUE).await;
        loop {
            let changed = rescue.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if (rescue.eligible)() {
                return TransportError::TimedOut(RESCUE);
            }
            tokio::select! {
                () = changed => (),
                // A shared cooldown can expire without a session event.
                () = tokio::time::sleep(RESCUE) => (),
            }
        }
    };
    tokio::select! {
        biased;
        result = operation => result.map_err(|_| TransportError::TimedOut(TIMEOUT)),
        error = idle => Err(error),
    }
}
const MAX_ERROR: usize = 64 << 10;
pub(super) const META: usize = 1 << 20;
pub(super) const LIST: usize = 32 << 20;
pub(super) const MAX_PAGES: usize = 1024;
pub(super) const MAX_HEADER: usize = 64 << 10;
pub(super) const ATTEMPTS: u32 = 8;

pub(super) const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(super) fn query(input: &str) -> String {
    utf8_percent_encode(input, ESCAPE)
        .to_string()
        .replace("%20", "+")
}

pub(super) fn retryable(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

pub(super) fn transient(error: &TransportError) -> bool {
    match error {
        TransportError::Socket(_)
        | TransportError::TimedOut(_)
        | TransportError::Quic(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
        | TransportError::Http3(_)
        | TransportError::Http3Stream(_) => true,
        TransportError::Io(e) => !matches!(
            e.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

pub(super) fn backoff(attempt: u32) -> Duration {
    let ms = (200 << attempt.min(6)).min(8000);
    Duration::from_millis(fastrand::u64(ms / 2..ms))
}

pub(super) fn retry_after(headers: &HeaderMap, use_server_clock: bool) -> Duration {
    let Some(value) = headers.get(RETRY_AFTER).and_then(|v| v.to_str().ok()) else {
        return Duration::ZERO;
    };
    if let Ok(seconds) = value.parse::<u64>() {
        return Duration::from_secs(seconds);
    }
    let now = headers
        .get(DATE)
        .filter(|_| use_server_clock)
        .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok())
        .unwrap_or_else(SystemTime::now);
    httpdate::parse_http_date(value)
        .ok()
        .and_then(|t| t.duration_since(now).ok())
        .unwrap_or_default()
}

pub(super) fn h3_enabled(memory: &MemoryStreamConfig) -> Result<bool> {
    let Some(settings) = memory
        .security_settings
        .as_ref()
        .filter(|_| memory.security_type == SecurityType::Tls)
    else {
        return Ok(false);
    };
    Ok(settings.unpack::<Config>()?.next_protocol == ["h3"])
}

pub(super) fn validate_h3(memory: &MemoryStreamConfig, pool: &Pool) -> Result<()> {
    h3::setup(memory, pool.keep_alive()).map(|_| ())
}

pub(super) fn endpoint(uri: &Uri) -> Result<Destination> {
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") => 443,
        _ => return Err(InvalidConfig("XDrive needs an HTTP(S) URL")),
    };
    let authority = uri
        .authority()
        .ok_or(InvalidConfig("missing XDrive URL authority"))?;
    let port = authority.port_u16().unwrap_or(default_port);
    if authority.as_str().contains('@')
        || port == 0
        || (authority.as_str().len() > authority.host().len() && authority.port_u16().is_none())
    {
        return Err(InvalidConfig("invalid XDrive URL authority"));
    }
    Ok(Destination::new(
        Network::Tcp,
        Address::parse_host(authority.host())?,
        Port::new(port),
    )?)
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
    H3(h3::Channel),
}

struct Connection {
    sender: Sender,
    driver: Option<Arc<Driver>>,
    last_used: Instant,
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Origin {
    multiplexed: Mutex<Option<Connection>>,
    idle: SyncMutex<Vec<Connection>>,
}

#[derive(Default)]
struct Sockets(Mutex<HashMap<String, Arc<Origin>>>);

impl Sockets {
    async fn origin(&self, uri: &Uri) -> Result<Arc<Origin>> {
        let key = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority()
                .ok_or(InvalidConfig("missing XDrive URL authority"))?
        );
        let mut origins = self.0.lock().await;
        if origins.len() >= 64 && !origins.contains_key(&key) {
            // A signed URL may refer to a different peer on every request.
            origins.retain(|_, origin| Arc::strong_count(origin) > 1);
            if origins.len() >= 64 {
                return Ok(Arc::default());
            }
        }
        Ok(origins.entry(key).or_default().clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Wal,
    DriveMetadata,
    DrivePriority,
    DriveMedia,
}

static SHARED: SyncMutex<Vec<Weak<Shared>>> = SyncMutex::new(Vec::new());

pub(super) struct Client {
    shared: Arc<Shared>,
    pinned: SyncMutex<Option<xmux::Running>>,
}

#[derive(Clone, Default)]
pub(super) struct Route {
    pub(super) front: Option<Destination>,
    pub(super) front_prepared: bool,
    pub(super) resolved_addr: Option<IpAddr>,
    pub(super) tcp_candidates: Arc<[IpAddr]>,
    pub(super) tag: Option<String>,
    pub(super) dialer: Option<Arc<dyn crate::DialerProxy>>,
    pub(super) source_ip: Option<IpAddr>,
}

struct Shared {
    identity: Arc<MemoryStreamConfig>,
    config: Arc<MemoryStreamConfig>,
    route: Route,
    permits: Arc<Semaphore>,
    role: Role,
    manager: SyncMutex<xmux::Manager>,
    keep_alive: i64,
    h3: bool,
    user_agent: &'static str,
}

fn browser_user_agent(fingerprint: &str) -> &'static str {
    match ClientHelloSpec::from_fingerprint(fingerprint) {
        Ok(ClientHelloSpec::Firefox148) => "firefox",
        Ok(ClientHelloSpec::Safari26_3) => "safari",
        // Go maps the legacy Firefox and Safari ClientHello IDs to the
        // same HTTP identity, whether or not TLS supports the old profile.
        _ => match fingerprint {
            "hellofirefox_55" | "hellofirefox_56" | "hellofirefox_63" | "hellofirefox_65"
            | "hellofirefox_99" | "hellofirefox_102" | "hellofirefox_105" | "hellofirefox_120" => {
                "firefox"
            }
            "hellosafari_16_0" => "safari",
            _ => "chrome",
        },
    }
}

impl Client {
    pub(super) async fn new(
        identity: Arc<MemoryStreamConfig>,
        mut route: Route,
        concurrency: usize,
        pool: &Pool,
        role: Role,
        urls: &[Uri],
    ) -> Result<Self> {
        if let Some(tag) = &route.tag
            && route.dialer.is_none()
        {
            return Err(TransportError::UnsupportedDialerProxy(tag.clone()));
        }
        route.front = identity.destination()?.or(route.front);
        let mut config = identity.clone();
        let use_h3 = h3_enabled(&config)?;
        if config.security_type == SecurityType::None {
            let cfg = Arc::make_mut(&mut config);
            cfg.security_type = SecurityType::Tls;
            cfg.security_settings = Some(TypedMessage::pack(&Config::default()));
        } else if !use_h3 && let Some(message) = &config.security_settings {
            let mut settings: Config = message.unpack()?;
            if settings.next_protocol.iter().any(|p| p == "h3") {
                settings.next_protocol.retain(|p| p != "h3");
                Arc::make_mut(&mut config).security_settings = Some(TypedMessage::pack(&settings));
            }
        }
        let settings = config
            .security_settings
            .as_ref()
            .map(|message| message.unpack::<Config>())
            .transpose()?
            .unwrap_or_default();
        let shared = Shared {
            identity,
            config,
            route,
            permits: Arc::new(Semaphore::new(concurrency)),
            role,
            manager: SyncMutex::new(pool.manager(role == Role::DriveMedia)),
            keep_alive: pool.keep_alive(),
            h3: use_h3,
            user_agent: browser_user_agent(&settings.fingerprint),
        };
        for uri in urls {
            if uri.scheme_str() == Some("https") {
                let context = shared.context(uri)?;
                if use_h3 {
                    tls::Client::h3(&context, &tls::h3_settings(&shared.config)?).await?;
                } else {
                    tls::Client::prepare(&context).await?;
                }
            }
        }
        // Share only the same effective runtime configuration and front;
        // pointer identity also separates differently configured TLS policies.
        let mut pools = SHARED.lock().unwrap();
        pools.retain(|entry| entry.strong_count() > 0);
        let cached = pools.iter().filter_map(Weak::upgrade).find(|entry| {
            Arc::ptr_eq(&entry.identity, &shared.identity)
                && entry.route.front == shared.route.front
                && entry.route.front_prepared == shared.route.front_prepared
                && entry.route.resolved_addr == shared.route.resolved_addr
                && entry.route.tcp_candidates == shared.route.tcp_candidates
                && entry.route.tag == shared.route.tag
                && entry.route.source_ip == shared.route.source_ip
                && entry.role == role
        });
        let shared = cached.unwrap_or_else(|| {
            let shared = Arc::new(shared);
            pools.push(Arc::downgrade(&shared));
            shared
        });
        Ok(Self {
            shared,
            pinned: SyncMutex::default(),
        })
    }

    pub(super) fn session(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            pinned: SyncMutex::default(),
        }
    }
}

impl Shared {
    fn context(&self, uri: &Uri) -> Result<DialContext> {
        let mut ctx = DialContext::new(
            endpoint(uri)?,
            self.config.clone(),
            CancellationToken::new(),
        );
        ctx.timeout = TIMEOUT;
        ctx.dialer_proxy.clone_from(&self.route.tag);
        ctx.proxy_dialer.clone_from(&self.route.dialer);
        ctx.source_ip = self.route.source_ip;
        Ok(ctx)
    }

    fn apply_front(&self, ctx: &mut DialContext) {
        if let Some(front) = &self.route.front {
            ctx.destination.address = front.address.clone();
            if front.port.get() != 0 {
                ctx.destination.port = front.port;
            }
            if self.route.front_prepared {
                ctx.socket_endpoint = Some(crate::stream::SocketEndpoint::Original);
            }
            ctx.resolved_addr = self.route.resolved_addr;
            ctx.tcp_candidates.clone_from(&self.route.tcp_candidates);
        }
    }

    async fn connect(&self, uri: &Uri) -> Result<Connection> {
        let mut ctx = self.context(uri)?;
        let secure = uri.scheme_str() == Some("https");
        if secure && self.h3 {
            let cfg = tls::h3_settings(&self.config)?;
            let (crypto, name) = tls::Client::h3(&ctx, &cfg).await?;
            let setup = h3::setup(&self.config, self.keep_alive)?;
            self.apply_front(&mut ctx);
            let link = setup.connect_rustls(&ctx, crypto, name).await?;
            return Ok(Connection {
                sender: Sender::H3(h3::Channel::open(link.conn).await?),
                driver: None,
                last_used: Instant::now(),
            });
        }
        let tls = if secure {
            Some(tls::Client::prepare(&ctx).await?)
        } else {
            None
        };
        self.apply_front(&mut ctx);
        let mut socket = raw::dial_raw(&ctx, self.config.sockopt.as_ref()).await?;
        if let Some(tls) = tls {
            socket = tls.connect(socket).await?;
        }
        let (sender, task) = match socket.tls_info().and_then(|i| i.alpn) {
            Some(b"h2") => {
                let mut builder = http2::Builder::new(TokioExecutor::new());
                if self.keep_alive >= 0 {
                    let (interval, stall) = match (self.keep_alive, self.role) {
                        (0, Role::Wal) => {
                            (Duration::from_millis(1500), Duration::from_millis(2500))
                        }
                        (0, _) => (Duration::from_secs(10), Duration::from_secs(10)),
                        (n, _) => (Duration::from_secs(n as u64), TIMEOUT),
                    };
                    builder
                        .timer(hyper_util::rt::TokioTimer::new())
                        .keep_alive_interval(interval)
                        .keep_alive_timeout(stall);
                }
                let (sender, driver) = builder
                    .handshake(TokioIo::new(socket))
                    .await
                    .map_err(io::Error::other)?;
                (
                    Sender::H2(sender),
                    tokio::spawn(async move {
                        let _ = driver.await;
                    }),
                )
            }
            Some(b"http/1.1") | None => {
                let (sender, driver) = http1::handshake(TokioIo::new(socket))
                    .await
                    .map_err(io::Error::other)?;
                (
                    Sender::H1(sender),
                    tokio::spawn(async move {
                        let _ = driver.await;
                    }),
                )
            }
            _ => return Err(InvalidConfig("invalid XDrive HTTP ALPN")),
        };
        Ok(Connection {
            sender,
            driver: Some(Arc::new(Driver(task))),
            last_used: Instant::now(),
        })
    }
}

impl Connection {
    fn multiplex(&self) -> Option<Self> {
        let sender = match &self.sender {
            Sender::H2(sender) if !sender.is_closed() => Sender::H2(sender.clone()),
            Sender::H3(channel) if !channel.is_closed() => Sender::H3(channel.clone()),
            _ => return None,
        };
        Some(Self {
            sender,
            driver: self.driver.clone(),
            last_used: Instant::now(),
        })
    }
}

enum Incoming {
    Hyper(hyper::body::Incoming),
    H3(h3::Body),
}

pub(super) struct Body {
    active: Option<Download>,
    remaining: usize,
}

// Drop the stream before the connection and release the XMUX lease and
// semaphore even if the body is never read.
struct Download {
    incoming: Incoming,
    conn: Connection,
    origin: Arc<Origin>,
    lease: xmux::RequestLease,
    _permit: tokio::sync::OwnedSemaphorePermit,
    measure: bool,
    received: usize,
    elapsed: Duration,
}

impl Download {
    fn finish(mut self) {
        drop(self.incoming);
        if self.measure {
            self.lease.delivered(self.received, self.elapsed);
        }
        if matches!(self.conn.sender, Sender::H1(_)) {
            let mut idle = self.origin.idle.lock().unwrap();
            if idle.len() < 4 {
                self.conn.last_used = Instant::now();
                idle.push(self.conn);
            }
        }
    }
}

impl Incoming {
    async fn chunk(&mut self) -> Result<Option<Bytes>> {
        loop {
            let data = match self {
                Self::Hyper(body) => match body.frame().await {
                    Some(frame) => frame.map_err(io::Error::other)?.into_data().ok(),
                    None => return Ok(None),
                },
                Self::H3(body) => match body.chunk().await? {
                    Some(data) => Some(data),
                    None => return Ok(None),
                },
            };
            if let Some(data) = data.filter(|data| !data.is_empty()) {
                return Ok(Some(data));
            }
        }
    }
}

impl Body {
    pub(super) async fn chunk(&mut self, rescue: Option<Rescue<'_>>) -> Result<Option<Bytes>> {
        let Some(active) = &mut self.active else {
            return Ok(None);
        };
        let start = Instant::now();
        let result = wait(rescue, active.incoming.chunk()).await.and_then(|r| r);
        active.elapsed += start.elapsed();
        match result {
            Ok(Some(data)) if data.len() <= self.remaining => {
                self.remaining -= data.len();
                active.received += data.len();
                Ok(Some(data))
            }
            Ok(None) => {
                self.active.take().unwrap().finish();
                Ok(None)
            }
            Err(error) => {
                self.active = None;
                Err(error)
            }
            Ok(Some(_)) => {
                self.active = None;
                Err(invalid_data("oversized XDrive HTTP response"))
            }
        }
    }

    pub(super) async fn collect(self) -> Result<Bytes> {
        self.collect_with(None).await
    }

    pub(super) async fn collect_with(mut self, rescue: Option<Rescue<'_>>) -> Result<Bytes> {
        let mut bytes = Vec::new();
        while let Some(data) = self.chunk(rescue).await? {
            bytes.extend_from_slice(&data);
        }
        Ok(bytes.into())
    }
}

impl Client {
    pub(super) async fn request(
        &self,
        mut req: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        let original = req.headers().clone();
        let initial_uri = req.uri().clone();
        let mut strip_sensitive = false;
        let mut drop_body = false;
        for hop in 0..10 {
            let response = self.download(req.clone(), limit, None).await?;
            let location = response.headers().get(LOCATION);
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308)
                || location.is_none_or(HeaderValue::is_empty)
            {
                let (parts, body) = response.into_parts();
                return Ok(Response::from_parts(parts, body.collect().await?));
            }
            if hop == 9 {
                return Err(invalid_data("stopped after 10 XDrive redirects"));
            }
            let bad_url = |err| io::Error::new(io::ErrorKind::InvalidData, err);
            let initial = parse_url(&initial_uri.to_string()).map_err(bad_url)?;
            let previous = parse_url(&req.uri().to_string()).map_err(bad_url)?;
            let mut next = resolve_location(&previous, location.expect("checked Location"))
                .map_err(bad_url)?;
            next.set_fragment(None);
            let uri = next
                .as_str()
                .parse()
                .map_err(|_| invalid_data("invalid XDrive redirect URL"))?;
            endpoint(&uri)?;
            if matches!(response.status().as_u16(), 301..=303) {
                if req.method() != Method::GET && req.method() != Method::HEAD {
                    *req.method_mut() = Method::GET;
                }
                *req.body_mut() = Bytes::new();
                drop_body = true;
            }
            *req.headers_mut() = redirect_headers(
                &original,
                &initial,
                &previous,
                &next,
                &mut strip_sensitive,
                drop_body,
            )?;
            *req.uri_mut() = uri;
            // Release the lease before the next request. Like Go, only
            // drain small bodies for connection reuse.
            if response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
                .is_none_or(|length| length <= 2048)
            {
                let mut body = response.into_body();
                body.remaining = 2048;
                let _ = body.collect().await;
            }
        }
        unreachable!("the last redirect returns an error")
    }

    pub(super) async fn request_once(
        &self,
        req: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        let (parts, body) = self.download(req, limit, None).await?.into_parts();
        Ok(Response::from_parts(parts, body.collect().await?))
    }

    pub(super) async fn download(
        &self,
        mut req: Request<Bytes>,
        limit: usize,
        rescue: Option<Rescue<'_>>,
    ) -> Result<Response<Body>> {
        let permit = self
            .shared
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| TransportError::Cancelled)?;
        let media = self.shared.role == Role::DriveMedia;
        let work = req.body().len().max(limit) + (64 << 10);
        let lease = self
            .shared
            .manager
            .lock()
            .unwrap()
            .acquire(&self.pinned, media, work);
        let origin = lease.sockets().origin(req.uri()).await?;
        let started = Instant::now();
        let mut conn = wait(rescue, async {
            let mut multiplexed = origin.multiplexed.lock().await;
            if let Some(conn) = &mut *multiplexed
                && conn.last_used.elapsed() < Duration::from_secs(300)
                && let Some(request) = conn.multiplex()
            {
                conn.last_used = Instant::now();
                return Ok(request);
            }
            *multiplexed = None;
            {
                let mut idle = origin.idle.lock().unwrap();
                idle.retain(|c| {
                    c.last_used.elapsed() < Duration::from_secs(300)
                        && c.driver.as_ref().is_some_and(|d| !d.0.is_finished())
                });
                if let Some(conn) = idle.pop() {
                    return Ok(conn);
                }
            }
            let conn = self.shared.connect(req.uri()).await?;
            *multiplexed = conn.multiplex();
            Ok::<_, TransportError>(conn)
        })
        .await??;
        let headers = req.headers_mut();
        headers
            .entry(USER_AGENT)
            .or_insert(HeaderValue::from_static(self.shared.user_agent));
        try_default_headers(headers, HeaderVariant::Fetch);
        match headers.get(USER_AGENT) {
            Some(value) if value.is_empty() => {
                headers.remove(USER_AGENT);
            }
            None => {
                // The "golang" alias delegates User-Agent to Go's HTTP codec.
                let default = match &conn.sender {
                    Sender::H1(_) => "Go-http-client/1.1",
                    Sender::H2(_) => "Go-http-client/2.0",
                    Sender::H3(_) => "quic-go HTTP/3",
                };
                headers.insert(USER_AGENT, HeaderValue::from_static(default));
            }
            _ => {}
        }
        let measure = media && req.method() == http::Method::GET;
        let response = if let Sender::H3(channel) = &mut conn.sender {
            channel.exchange(req, rescue).await?.map(Incoming::H3)
        } else {
            wait(rescue, Self::exchange(&mut conn.sender, req))
                .await??
                .map(Incoming::Hyper)
        };
        let success = response.status().is_success();
        Ok(response.map(|incoming| {
            // Metadata polling often gets an empty 404. Return these HTTP/1
            // sockets even when a caller handles the status without reading.
            let finished = matches!(conn.sender, Sender::H1(_))
                && matches!(&incoming, Incoming::Hyper(body) if body.is_end_stream());
            let download = Download {
                incoming,
                conn,
                origin,
                lease,
                _permit: permit,
                measure: measure && success,
                received: 0,
                elapsed: started.elapsed(),
            };
            let active = if finished {
                download.finish();
                None
            } else {
                Some(download)
            };
            Body {
                remaining: if success { limit } else { MAX_ERROR },
                active,
            }
        }))
    }

    async fn exchange(
        sender: &mut Sender,
        req: Request<Bytes>,
    ) -> Result<Response<hyper::body::Incoming>> {
        let mut req = req.map(Full::new);
        let response = match sender {
            Sender::H1(sender) => {
                let authority = req
                    .uri()
                    .authority()
                    .ok_or(InvalidConfig("missing XDrive authority"))?;
                let host = authority
                    .as_str()
                    .parse()
                    .map_err(|_| InvalidConfig("invalid XDrive Host"))?;
                req.headers_mut().insert(HOST, host);
                *req.uri_mut() = req
                    .uri()
                    .path_and_query()
                    .map_or("/", |p| p.as_str())
                    .parse()
                    .map_err(|_| InvalidConfig("invalid XDrive path"))?;
                sender.ready().await.map_err(io::Error::other)?;
                sender.send_request(req).await
            }
            Sender::H2(sender) => {
                *req.version_mut() = Version::HTTP_2;
                sender.ready().await.map_err(io::Error::other)?;
                sender.send_request(req).await
            }
            Sender::H3(_) => unreachable!("HTTP/3 handled before hyper"),
        };
        response.map_err(|err| TransportError::from(io::Error::other(err)))
    }
}
