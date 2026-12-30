//! Service connections belong to the store, never to the logical stream.
//! A configured front changes only the TCP destination, not Host or SNI.

use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, StatusCode, Uri, Version, header::HOST};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls::Config};
use xrustcore_session::CancellationToken;

use super::super::{InvalidConfig, Result, invalid_data};
use crate::{DialContext, MemoryStreamConfig, SecurityType, TransportError, raw, tls};

const TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ERROR: usize = 64 << 10;

pub(super) fn endpoint(uri: &Uri) -> Result<Destination> {
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") => 443,
        _ => return Err(InvalidConfig("XDrive template needs an HTTP(S) URL")),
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
        lifetime: Duration,
        requests: usize,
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
            lifetime,
            requests,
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
    ) -> Result<(StatusCode, Bytes)> {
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
    ) -> Result<(StatusCode, Bytes)> {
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
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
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
        Ok((status, bytes.into()))
    }
}
