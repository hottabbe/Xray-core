use std::{
    future::poll_fn,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use xrustcore_core::async_trait;
use xrustcore_proto::xray::transport::internet::{reality, tls};

use super::{
    Data, InvalidConfig, Mode, Settings, TransportError, Xhttp, Xmux, http3,
    stream::{Incoming, Outgoing, Source, Stream, Write},
    wire::RequestKind,
};
use crate::{
    BoxStream, DialContext, SecurityType, StreamDialer,
    http_common::{Metadata, authority, take_xff},
    quic, raw,
    stream::with_budget,
};

pub(super) type Reply =
    Pin<Box<dyn Future<Output = Result<Response<Incoming>, TransportError>> + Send>>;

fn hyper_reply(
    reply: impl Future<Output = Result<Response<hyper::body::Incoming>, hyper::Error>> + Send + 'static,
) -> Reply {
    Box::pin(async move { Ok(reply.await?.map(Incoming::Hyper)) })
}

struct Budget {
    requests: AtomicUsize,
    expires: Option<Instant>,
}

fn unlimited_if_zero(value: usize) -> usize {
    if value == 0 { usize::MAX } else { value }
}

impl Budget {
    fn new(cfg: &Xmux) -> Self {
        let secs = cfg.seconds.pick();
        Self {
            requests: AtomicUsize::new(unlimited_if_zero(cfg.requests.pick())),
            expires: (secs > 0).then(|| Instant::now() + Duration::from_secs(secs as u64)),
        }
    }

    fn available(&self) -> bool {
        self.requests.load(Ordering::Relaxed) != 0
            && self.expires.is_none_or(|t| t > Instant::now())
    }

    fn take(&self) -> bool {
        self.available()
            && self
                .requests
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
    }
}

#[derive(Clone)]
enum Multiplexed {
    H2(http2::SendRequest<Outgoing>),
    H3(http3::Channel),
}

impl Multiplexed {
    fn is_closed(&self) -> bool {
        match self {
            Self::H2(sender) => sender.is_closed(),
            Self::H3(channel) => channel.is_closed(),
        }
    }
}

struct Shared {
    sender: Multiplexed,
    metadata: Arc<Metadata>,
    budget: Arc<Budget>,
    uses: usize,
    idle: bool,
}

#[derive(Default)]
pub(super) struct Pool {
    channels: Vec<Shared>,
    limits: Option<(usize, usize)>,
    sweeper: Option<JoinHandle<()>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = &self.sweeper {
            task.abort();
        }
    }
}

impl Pool {
    // Drop idle pool handles after a full 300 s without logical streams.
    // The timer is per endpoint, never sends traffic and does not own the
    // endpoint or interrupt streams when an entry becomes unreusable.
    fn sweep(&mut self, slot: &Arc<Mutex<Self>>) {
        if self.sweeper.is_some() || self.channels.is_empty() {
            return;
        }
        let weak = Arc::downgrade(slot);
        self.sweeper = Some(tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(300)).await;
                let Some(slot) = weak.upgrade() else { return };
                let mut pool = slot.lock().await;
                pool.channels.retain_mut(|c| {
                    if c.sender.is_closed() || c.uses == 0 || !c.budget.available() {
                        return false;
                    }
                    let idle = Arc::strong_count(&c.metadata) == 1;
                    let expired = c.idle && idle;
                    c.idle = idle;
                    !expired
                });
                if pool.channels.is_empty() {
                    pool.sweeper = None;
                    return;
                }
            }
        }));
    }

    async fn checkout(
        &mut self,
        ctx: &DialContext,
        settings: &Settings,
    ) -> Result<(Client, Arc<Metadata>), TransportError> {
        let xmux = &settings.xmux;
        let (connections, concurrency) = *self.limits.get_or_insert_with(|| {
            (
                xmux.connections.pick(),
                unlimited_if_zero(xmux.concurrency.pick()),
            )
        });
        self.channels
            .retain(|c| !c.sender.is_closed() && c.uses > 0 && c.budget.available());
        const MAX_CACHED: usize = 32;
        if self.channels.len() >= connections.min(MAX_CACHED) {
            // Each logical stream holds one metadata reference for its lifetime.
            let candidates: Vec<_> = self
                .channels
                .iter_mut()
                .filter(|c| Arc::strong_count(&c.metadata) - 1 < concurrency)
                .collect();
            if let Some(channel) = fastrand::choice(candidates)
                && channel.budget.take()
            {
                channel.uses -= 1;
                channel.idle = false;
                let client = Client {
                    sender: Sender::Shared(channel.sender.clone()),
                    budget: channel.budget.clone(),
                };
                return Ok((client, channel.metadata.clone()));
            }
        }
        let (client, metadata) = Client::connect(ctx, settings).await?;
        if let Sender::Shared(sender) = &client.sender
            && self.channels.len() < MAX_CACHED
        {
            self.channels.push(Shared {
                sender: sender.clone(),
                metadata: metadata.clone(),
                budget: client.budget.clone(),
                uses: unlimited_if_zero(xmux.uses.pick()) - 1,
                idle: false,
            });
        }
        Ok((client, metadata))
    }
}

enum Sender {
    H1(http1::SendRequest<Outgoing>),
    Shared(Multiplexed),
}

struct Client {
    sender: Sender,
    budget: Arc<Budget>,
}

impl Client {
    async fn connect(
        ctx: &DialContext,
        cfg: &Settings,
    ) -> Result<(Self, Arc<Metadata>), TransportError> {
        let mut sockopt = ctx.stream_config.sockopt.clone();
        if let Some(opts) = &mut sockopt {
            take_xff(opts);
        }
        let budget = Arc::new(Budget::new(&cfg.xmux));
        budget.take(); // first request owns the first slot
        if cfg.h3 {
            raw::socket_options(sockopt.as_ref(), false)?;
            let link = cfg.quic(&ctx.stream_config)?.connect(ctx).await?;
            let metadata = Arc::new(Metadata::from_quic(&link));
            let sender = Sender::Shared(Multiplexed::H3(http3::Channel::open(link).await?));
            return Ok((Self { sender, budget }, metadata));
        }
        let client = if let Some(settings) = &cfg.tcp_tls {
            let mut tcp = ctx.clone();
            Arc::make_mut(&mut tcp.stream_config).security_settings = Some(settings.clone());
            raw::Client::prepare(&tcp).await?
        } else {
            raw::Client::prepare(ctx).await?
        };
        let socket = client.dial(ctx, sockopt.as_ref()).await?;
        let metadata = Arc::new(Metadata::from_socket(&*socket));
        // decideHTTPVersion uses h2 for REALITY even when Xray omits ALPN.
        let alpn = metadata.tls_info().and_then(|tls| tls.alpn);
        let sender = match (alpn, ctx.stream_config.security_type) {
            (Some(b"h2"), _) | (None, SecurityType::Reality) => {
                let mut builder = http2::Builder::new(TokioExecutor::new());
                builder
                    .timer(TokioTimer::new())
                    .initial_stream_window_size(256 * 1024)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .max_header_list_size(128 * 1024)
                    .keep_alive_interval(cfg.xmux.keep_alive)
                    .keep_alive_while_idle(cfg.xmux.keep_alive.is_some());
                let (sender, driver) = builder.handshake(TokioIo::new(socket)).await?;
                tokio::spawn(driver);
                Sender::Shared(Multiplexed::H2(sender))
            }
            (Some(b"http/1.1") | None, _) => {
                let (sender, driver) = http1::Builder::new()
                    .max_buf_size(128 * 1024)
                    .handshake(TokioIo::new(socket))
                    .await?;
                let cancel = ctx.cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = cancel.cancelled() => (),
                        _ = driver => (),
                    }
                });
                Sender::H1(sender)
            }
            _ => return Err(TransportError::UnsupportedSetting("XHTTP ALPN")),
        };
        Ok((Self { sender, budget }, metadata))
    }

    async fn start(
        &mut self,
        mut req: Request<Outgoing>,
        packet: bool,
    ) -> Result<Reply, TransportError> {
        match &mut self.sender {
            Sender::H1(sender) => {
                let host = req
                    .uri()
                    .authority()
                    .ok_or(InvalidConfig("missing XHTTP host"))?;
                let host = HeaderValue::from_str(host.as_str())
                    .map_err(|_| InvalidConfig("invalid XHTTP host"))?;
                req.headers_mut().insert(header::HOST, host);
                // Go disables HTTP/1 reuse for streamed requests, but pools
                // the independent packet-up POST socket.
                if !packet {
                    req.headers_mut()
                        .insert(header::CONNECTION, HeaderValue::from_static("close"));
                }
                *req.uri_mut() = req
                    .uri()
                    .path_and_query()
                    .ok_or(InvalidConfig("missing XHTTP path"))?
                    .as_str()
                    .parse()
                    .map_err(|_| InvalidConfig("invalid XHTTP path"))?;
                sender.ready().await?;
                Ok(hyper_reply(sender.send_request(req)))
            }
            Sender::Shared(Multiplexed::H2(sender)) => {
                *req.version_mut() = Version::HTTP_2;
                sender.ready().await?;
                Ok(hyper_reply(sender.send_request(req)))
            }
            Sender::Shared(Multiplexed::H3(channel)) => channel.start(req).await,
        }
    }
}

async fn response(reply: Reply) -> Result<Incoming, TransportError> {
    let response = reply.await?;
    if response.status() != StatusCode::OK {
        return Err(TransportError::HttpStatus(response.status().as_u16()));
    }
    Ok(response.into_body())
}

async fn discard(reply: Reply) -> Result<(), TransportError> {
    let mut body = response(reply).await?;
    while poll_fn(|cx| body.poll_data(cx)).await?.is_some() {}
    Ok(())
}

/// One stream-up POST, or a series of packet uploads. Never replay a
/// submitted packet: an interrupted response may follow a successful upload.
struct Uplink {
    ctx: DialContext,
    cfg: Settings,
    client: Option<Client>,
    origin: String,
    id: String,
}

impl Uplink {
    async fn start(
        &mut self,
        req: Request<Outgoing>,
        packet: bool,
    ) -> Result<Reply, TransportError> {
        if let Some(client) = &mut self.client {
            let ready = match &mut client.sender {
                Sender::H1(sender) => sender.ready().await.is_ok(),
                Sender::Shared(sender) => !sender.is_closed(),
            };
            if ready && client.budget.take() {
                return client.start(req, packet).await;
            }
        }
        let client = self
            .client
            .insert(Client::connect(&self.ctx, &self.cfg).await?.0);
        client.start(req, packet).await
    }

    async fn post(&mut self, seq: u64, bytes: Bytes) -> Result<(), TransportError> {
        let req = self
            .cfg
            .request(&self.origin, RequestKind::Packet(&self.id, seq, bytes))?;
        let reply = self.start(req.map(Outgoing::Fixed), true).await?;
        discard(reply).await
    }

    async fn packets(mut self, mut rx: mpsc::Receiver<Write>) {
        let cancel = self.ctx.cancel.clone();
        let mut last = None;
        for seq in 0..u64::MAX {
            let write = tokio::select! {
                () = cancel.cancelled() => return,
                item = rx.recv() => match item { Some(write) => write, None => return },
            };
            if let Some(last) = last
                && self.cfg.interval.0 > 0
            {
                let wait = Duration::from_millis(self.cfg.interval.pick() as u64);
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = sleep_until(last + wait) => {}
                }
            }
            last = Some(Instant::now());
            let result = with_budget(&cancel, self.ctx.timeout, self.post(seq, write.bytes)).await;
            let failed = result.is_err();
            let _ = write.done.send(result);
            if failed {
                cancel.cancel();
                return;
            }
        }
    }
}

fn origin(ctx: &DialContext, settings: &Settings) -> Result<String, TransportError> {
    let mut host = settings.host.clone();
    let scheme = if ctx.stream_config.security_type != SecurityType::None {
        if host.is_empty()
            && let Some(message) = &ctx.stream_config.security_settings
        {
            host = if ctx.stream_config.security_type == SecurityType::Reality {
                message.unpack::<reality::Config>()?.server_name
            } else {
                message.unpack::<tls::Config>()?.server_name
            };
        }
        "https"
    } else {
        "http"
    };
    if host.is_empty() {
        host = ctx.destination.address.to_string();
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        host = format!("[{host}]");
    }
    authority(&host).ok_or(InvalidConfig("invalid XHTTP host"))?;
    Ok(format!("{scheme}://{host}"))
}

#[async_trait]
impl StreamDialer for Xhttp {
    async fn dial(&self, mut ctx: DialContext) -> Result<BoxStream, TransportError> {
        let cancel = ctx.cancel.child_token();
        ctx.cancel = cancel.clone();
        let guard = cancel.clone().drop_guard();
        let result = with_budget(&cancel, ctx.timeout, self.open(ctx)).await?;
        guard.disarm();
        Ok(result)
    }
}

impl Xhttp {
    async fn open(&self, mut ctx: DialContext) -> Result<BoxStream, TransportError> {
        if let Some(tag) = ctx
            .dialer_proxy
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| ctx.stream_config.dialer_proxy())
        {
            return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
        }
        let mut cfg = Settings::parse(&ctx.stream_config)?;
        if cfg.h3 {
            ctx.destination = quic::udp(&ctx.destination)?;
        } else {
            raw::validate_base(&ctx.stream_config)?;
        }
        let origin = origin(&ctx, &cfg)?;
        // Go only selects stream-one automatically with REALITY.
        if cfg.mode == Mode::Auto && ctx.stream_config.security_type == SecurityType::Reality {
            cfg.mode = Mode::One;
        }
        let id = if cfg.mode == Mode::One {
            String::new()
        } else {
            cfg.session_id()?
        };
        let cancel = ctx.cancel.clone();
        let (tx, rx) = mpsc::channel(1);
        let (request, rx) = if cfg.mode == Mode::One {
            let body = Outgoing::channel(rx, None, cancel.clone());
            (
                cfg.request(&origin, RequestKind::Stream(""))?.map(|_| body),
                None,
            )
        } else {
            (
                cfg.request(&origin, RequestKind::Download(&id))?
                    .map(Outgoing::Fixed),
                Some(rx),
            )
        };
        let (mut client, metadata) = if ctx.stream_config.security_type != SecurityType::None {
            let slot = self.clients.slot(&ctx).await;
            let mut pool = slot.lock().await;
            let client = pool.checkout(&ctx, &cfg).await?;
            pool.sweep(&slot);
            client
        } else {
            Client::connect(&ctx, &cfg).await?
        };
        let body = response(client.start(request, false).await?).await?;
        let mut max_write = 64 * 1024;
        if let Some(rx) = rx {
            let client = matches!(client.sender, Sender::Shared(_)).then_some(client);
            let mut uplink = Uplink {
                ctx,
                cfg,
                client,
                origin,
                id,
            };
            if uplink.cfg.mode == Mode::Stream {
                let outgoing = Outgoing::channel(rx, None, cancel.clone());
                let req = uplink
                    .cfg
                    .request(&uplink.origin, RequestKind::Stream(&uplink.id))?
                    .map(|_| outgoing);
                let reply = uplink.start(req, false).await?;
                // An upload-only response can be delayed until the first
                // application write, or consist solely of periodic padding.
                let end = cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = end.cancelled() => (),
                        result = discard(reply) => if result.is_err() { end.cancel() },
                    }
                });
            } else {
                max_write = uplink.cfg.post.pick().min(1024 * 1024);
                if matches!(uplink.cfg.data, Data::Header | Data::Cookie) {
                    max_write = max_write.min((uplink.cfg.max_headers / 3).clamp(1, 4096));
                }
                tokio::spawn(uplink.packets(rx));
            }
        }
        Ok(Stream::open(
            metadata,
            None,
            Source::Http(body),
            tx,
            max_write,
            cancel,
            true,
        ))
    }
}
