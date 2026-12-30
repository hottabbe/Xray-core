//! Service connections belong to the store, never to the logical stream.
//! A configured front changes only the TCP destination, not Host or SNI.

use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use http::{
    HeaderMap, Request, Response, StatusCode, Uri, Version,
    header::{DATE, HOST, RETRY_AFTER},
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{
        splithttp::{RangeConfig, XmuxConfig},
        tls::Config,
    },
};
use xrustcore_session::CancellationToken;

use super::{InvalidConfig, Result, UnsupportedSetting, invalid_data};
use crate::{DialContext, MemoryStreamConfig, SecurityType, TransportError, raw, tls};

const TIMEOUT: Duration = Duration::from_secs(60);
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
        TransportError::Socket(_) | TransportError::TimedOut(_) => true,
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

pub(super) struct Pool {
    lifetime: Duration,
    requests: usize,
}

fn range(r: Option<RangeConfig>, default: usize) -> Result<usize> {
    let RangeConfig { from, to } = r.unwrap_or_default();
    if from < 0 || from > to {
        return Err(InvalidConfig("invalid XDrive xmux range"));
    }
    Ok(if to == 0 {
        default
    } else if from == to {
        to as usize
    } else {
        fastrand::i32(from..to).max(1) as usize
    })
}

impl Pool {
    pub(super) fn parse(xmux: Option<XmuxConfig>, default_connections: i32) -> Result<Self> {
        let x = xmux.unwrap_or_default();
        let connections = x.max_connections.unwrap_or_default();
        if (connections != RangeConfig::default()
            && connections
                != (RangeConfig {
                    from: default_connections,
                    to: default_connections,
                }))
            || x.max_concurrency.unwrap_or_default() != RangeConfig::default()
            || x.c_max_reuse_times.unwrap_or_default() != RangeConfig::default()
            || x.h_keep_alive_period != 0
        {
            return Err(UnsupportedSetting("XDrive xmux pool settings"));
        }
        Ok(Self {
            lifetime: Duration::from_secs(range(x.h_max_reusable_secs, 3000)? as u64),
            requests: range(x.h_max_request_times, usize::MAX)?,
        })
    }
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
}

struct Connection {
    origin: String,
    sender: Sender,
    task: JoinHandle<()>,
    opened: Instant,
    left: usize,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Client {
    config: Arc<MemoryStreamConfig>,
    idle: Mutex<Vec<Connection>>,
    permits: Semaphore,
    lifetime: Duration,
    requests: usize,
}

impl Client {
    pub(super) async fn new(
        mut config: Arc<MemoryStreamConfig>,
        concurrency: usize,
        pool: &Pool,
        urls: &[Uri],
    ) -> Result<Self> {
        if config.security_type == SecurityType::None {
            let cfg = Arc::make_mut(&mut config);
            cfg.security_type = SecurityType::Tls;
            cfg.security_settings = Some(TypedMessage::pack(&Config::default()));
        }
        let client = Self {
            config,
            idle: Mutex::new(Vec::new()),
            permits: Semaphore::new(concurrency),
            lifetime: pool.lifetime,
            requests: pool.requests,
        };
        for uri in urls {
            if uri.scheme_str() == Some("https") {
                tls::Client::prepare(&client.context(uri)?).await?;
            }
        }
        Ok(client)
    }

    fn context(&self, uri: &Uri) -> Result<DialContext> {
        let mut ctx = DialContext::new(
            endpoint(uri)?,
            self.config.clone(),
            CancellationToken::new(),
        );
        ctx.timeout = TIMEOUT;
        Ok(ctx)
    }

    async fn connect(&self, uri: &Uri) -> Result<Connection> {
        let origin = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority()
                .ok_or(InvalidConfig("missing XDrive URL authority"))?
        );
        {
            let mut idle = self.idle.lock().await;
            idle.retain(|c| !c.task.is_finished() && c.opened.elapsed() < self.lifetime);
            if let Some(i) = idle.iter().rposition(|c| c.origin == origin) {
                return Ok(idle.swap_remove(i));
            }
        }
        let mut ctx = self.context(uri)?;
        let tls = if uri.scheme_str() == Some("https") {
            Some(tls::Client::prepare(&ctx).await?)
        } else {
            None
        };
        if let Some(front) = self.config.destination()? {
            ctx.destination.address = front.address;
            if front.port.get() != 0 {
                ctx.destination.port = front.port;
            }
        }
        let mut socket = raw::dial_raw(&ctx, self.config.sockopt.as_ref()).await?;
        if let Some(tls) = tls {
            socket = tls.connect(socket).await?;
        }
        let (sender, task) = match socket.tls_info().and_then(|i| i.alpn) {
            Some(b"h2") => {
                let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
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
            origin,
            sender,
            task,
            opened: Instant::now(),
            left: self.requests,
        })
    }

    pub(super) async fn request(
        &self,
        req: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        let (response, interrupted) = self.download(req, limit).await?;
        if let Some(error) = interrupted {
            return Err(error.into());
        }
        Ok(response)
    }

    // Only Drive tagged media can resume at a verified block boundary. All
    // other callers use request(), which discards an interrupted body.
    pub(super) async fn download(
        &self,
        req: Request<Bytes>,
        limit: usize,
    ) -> Result<(Response<Bytes>, Option<io::Error>)> {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| TransportError::Cancelled)?;
        timeout(TIMEOUT, self.exchange(req.map(Full::new), limit))
            .await
            .map_err(|_| TransportError::TimedOut(TIMEOUT))?
    }

    async fn exchange(
        &self,
        mut req: Request<Full<Bytes>>,
        limit: usize,
    ) -> Result<(Response<Bytes>, Option<io::Error>)> {
        let mut conn = self.connect(req.uri()).await?;
        let response = match &mut conn.sender {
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
        }
        .map_err(io::Error::other)?;
        let status = response.status();
        let limit = if status.is_success() {
            limit
        } else {
            MAX_ERROR
        };
        let (parts, mut body) = response.into_parts();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(e) => {
                    return Ok((
                        Response::from_parts(parts, bytes.into()),
                        Some(io::Error::other(e)),
                    ));
                }
            };
            if let Ok(data) = frame.into_data() {
                if data.len() > limit - bytes.len() {
                    return Err(invalid_data("oversized XDrive HTTP response"));
                }
                bytes.extend_from_slice(&data);
            }
        }
        conn.left -= 1;
        if conn.left != 0 {
            let mut idle = self.idle.lock().await;
            if idle.len() < 64 {
                idle.push(conn);
            }
        }
        Ok((Response::from_parts(parts, bytes.into()), None))
    }
}
