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
    sync::{Mutex, Notify, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    Data, InvalidConfig, Mode, Settings, TransportError, Xhttp, Xmux, download, http3,
    stream::{Incoming, Outgoing, Source, Stream, Write},
    wire::RequestKind,
    write_timeout,
};
use crate::{
    BoxStream, DialContext, SecurityType, StreamDialer, browser_dialer,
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
    H2 {
        sender: http2::SendRequest<Outgoing>,
        first_response: Arc<Notify>,
        streams: watch::Receiver<Option<usize>>,
    },
    H3(http3::Channel),
}

impl Multiplexed {
    fn is_closed(&self) -> bool {
        match self {
            Self::H2 { sender, .. } => sender.is_closed(),
            Self::H3(channel) => channel.is_closed(),
        }
    }

    fn streams(&self) -> usize {
        match self {
            Self::H2 { streams, .. } => streams.borrow().unwrap_or(1),
            Self::H3(_) => usize::MAX,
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

const MAX_CACHED: usize = 32;
const IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Checkout {
    Single,
    GetWithUpload,
    Packet,
}

#[derive(Default)]
pub(super) struct Pool {
    channels: Vec<Shared>,
    // HTTP/1 packet sockets are exclusive while checked out. Streaming
    // requests always send Connection: close and never enter this list.
    uploads: Vec<(Client, Instant)>,
    limits: Option<(usize, usize)>,
    paired: bool,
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
    async fn acquire(
        slot: &Arc<Mutex<Self>>,
        ctx: &DialContext,
        settings: &Settings,
        usage: Checkout,
    ) -> Result<(Client, Arc<Metadata>), TransportError> {
        let packet = usage == Checkout::Packet;
        if ctx.stream_config.security_type == SecurityType::None {
            return Client::connect(ctx, settings, packet).await;
        }
        let mut pool = slot.lock().await;
        // A pool belongs to one profile. Reserve room for the POST even
        // before the application has written the first packet. An independent
        // downloadSettings profile only needs one HTTP stream per lease.
        pool.paired |= usage == Checkout::GetWithUpload;
        let result = pool.checkout(ctx, settings, packet).await?;
        pool.sweep(slot);
        Ok(result)
    }

    fn take_upload(&mut self) -> Option<Client> {
        while let Some((mut client, until)) = self.uploads.pop() {
            if let Sender::H1 { sender, uses, .. } = &mut client.sender
                && until > Instant::now()
                && *uses > 0
                && !sender.is_closed()
                && client.budget.take()
            {
                *uses -= 1;
                return Some(client);
            }
        }
        None
    }

    // Drop idle pool handles after a full 300 s without logical streams.
    // The timer is per endpoint, never sends traffic and does not own the
    // endpoint or interrupt streams when an entry becomes unreusable.
    fn sweep(&mut self, slot: &Arc<Mutex<Self>>) {
        if self.sweeper.is_some() || (self.channels.is_empty() && self.uploads.is_empty()) {
            return;
        }
        let weak = Arc::downgrade(slot);
        self.sweeper = Some(tokio::spawn(async move {
            loop {
                sleep(IDLE).await;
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
                pool.uploads.retain(|(client, until)| {
                    *until > Instant::now() && client.budget.available()
                        && matches!(&client.sender, Sender::H1 { sender, .. } if !sender.is_closed())
                });
                if pool.channels.is_empty() && pool.uploads.is_empty() {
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
        packet: bool,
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
        if self.channels.len() >= connections.min(MAX_CACHED) {
            // xmux counts logical streams, HTTP/2 counts requests. With a
            // limit of one, the POST will check out another connection.
            let requests = if self.paired { 2 } else { 1 };
            let strict = settings.h2.strict_max_concurrent_requests;
            let mut candidates = Vec::new();
            let mut saturated = Vec::new();
            for (index, channel) in self.channels.iter().enumerate() {
                let active = Arc::strong_count(&channel.metadata) - 1;
                if active >= concurrency {
                    continue;
                }
                if active < (channel.sender.streams() / requests).max(1) {
                    candidates.push(index);
                } else if strict && channel.budget.available() {
                    // Go's StrictMaxConcurrentRequests returns the same
                    // connection from the pool and blocks in RoundTrip until
                    // a stream slot opens instead of dialing another socket.
                    saturated.push(index);
                }
            }
            let chosen = fastrand::choice(&candidates).copied().or_else(|| {
                if strict {
                    fastrand::choice(&saturated).copied()
                } else {
                    None
                }
            });
            if let Some(index) = chosen {
                let channel = &mut self.channels[index];
                if channel.budget.take() {
                    channel.uses -= 1;
                    channel.idle = false;
                    let client = Client {
                        sender: Sender::Shared(channel.sender.clone()),
                        budget: channel.budget.clone(),
                    };
                    return Ok((client, channel.metadata.clone()));
                }
            }
        }
        let (client, metadata) = Client::connect(ctx, settings, packet).await?;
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
    H1 {
        sender: http1::SendRequest<Outgoing>,
        uses: usize,
        _packet_driver: Option<tokio_util::sync::DropGuard>,
    },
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
        packet: bool,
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
                let params = &cfg.h2;
                let ping = params.send_ping.or(cfg.xmux.keep_alive);
                builder
                    .timer(TokioTimer::new())
                    .initial_stream_window_size(params.stream_window.unwrap_or(256 * 1024))
                    .initial_connection_window_size(
                        params.connection_window.unwrap_or(2 * 1024 * 1024),
                    )
                    .max_frame_size(params.frame)
                    .header_table_size(params.decoder_table)
                    .max_header_list_size(128 * 1024)
                    .keep_alive_interval(ping)
                    .keep_alive_timeout(params.ping_timeout.unwrap_or(Duration::from_secs(15)))
                    .keep_alive_while_idle(ping.is_some());
                let socket = write_timeout::wrap(socket, params.write_byte_timeout);
                let (sender, mut driver) = builder.handshake(TokioIo::new(socket)).await?;
                // Only the driver exposes the peer's SETTINGS. Sample them
                // after the first response headers, before assigning the POST.
                let first_response = Arc::new(Notify::new());
                let signal = first_response.clone();
                let (publish, streams) = watch::channel(None);
                tokio::spawn(async move {
                    tokio::select! {
                        _ = &mut driver => return,
                        () = signal.notified() => {}
                    }
                    publish.send_replace(Some(driver.current_max_send_streams()));
                    let _ = driver.await;
                });
                Sender::Shared(Multiplexed::H2 {
                    sender,
                    first_response,
                    streams,
                })
            }
            (Some(b"http/1.1") | None, _) => {
                let (sender, driver) = http1::Builder::new()
                    .max_buf_size(128 * 1024)
                    .handshake(TokioIo::new(socket))
                    .await?;
                // A pooled POST may outlive its first session. Dropping the
                // last owner (including on a request timeout) stops the driver.
                let cancel = if packet {
                    CancellationToken::new()
                } else {
                    ctx.cancel.clone()
                };
                let guard = packet.then(|| cancel.clone().drop_guard());
                tokio::spawn(async move {
                    tokio::select! {
                        () = cancel.cancelled() => (),
                        _ = driver => (),
                    }
                });
                Sender::H1 {
                    sender,
                    uses: unlimited_if_zero(cfg.xmux.uses.pick()) - 1,
                    _packet_driver: guard,
                }
            }
            _ => return Err(TransportError::UnsupportedSetting("XHTTP ALPN")),
        };
        Ok((Self { sender, budget }, metadata))
    }

    fn prepare_h1(req: &mut Request<Outgoing>, packet: bool) -> Result<(), TransportError> {
        let host = req
            .uri()
            .authority()
            .ok_or(InvalidConfig("missing XHTTP host"))?;
        let host = HeaderValue::from_str(host.as_str())
            .map_err(|_| InvalidConfig("invalid XHTTP host"))?;
        req.headers_mut().insert(header::HOST, host);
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
        Ok(())
    }

    async fn start(
        &mut self,
        mut req: Request<Outgoing>,
        packet: bool,
    ) -> Result<Reply, TransportError> {
        match &mut self.sender {
            Sender::H1 { sender, .. } => {
                Self::prepare_h1(&mut req, packet)?;
                sender.ready().await?;
                Ok(hyper_reply(sender.send_request(req)))
            }
            Sender::Shared(Multiplexed::H2 {
                sender,
                first_response,
                streams,
            }) => {
                *req.version_mut() = Version::HTTP_2;
                sender.ready().await?;
                let reply = hyper_reply(sender.send_request(req));
                if streams.borrow().is_some() {
                    return Ok(reply);
                }
                let signal = first_response.clone();
                let mut limit = streams.clone();
                Ok(Box::pin(async move {
                    let response = reply.await?;
                    signal.notify_one();
                    let _ = limit.wait_for(Option::is_some).await;
                    Ok(response)
                }))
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
    pool: Option<Arc<Mutex<Pool>>>,
    browser: Option<Arc<browser_dialer::BrowserDialer>>,
    // A shared GET/POST pair counts as one running session. An independent
    // upload checks out and holds its own lease, including across rotation.
    lease: Option<Arc<Metadata>>,
    client: Option<Client>,
    origin: String,
    id: String,
}

impl Uplink {
    async fn acquire(&mut self, packet: bool) -> Result<&mut Client, TransportError> {
        let reuse = if let Some(client) = &mut self.client {
            client.budget.take()
                && match &client.sender {
                    Sender::H1 { sender, .. } => !sender.is_closed(),
                    Sender::Shared(sender) => !sender.is_closed(),
                }
        } else {
            false
        };
        if !reuse {
            let pool = self.pool.as_ref().ok_or(TransportError::Cancelled)?;
            self.client = None;
            self.lease = None;
            if packet && let Some(client) = pool.lock().await.take_upload() {
                return Ok(self.client.insert(client));
            }
            let usage = if packet {
                Checkout::Packet
            } else {
                Checkout::Single
            };
            let (client, lease) = Pool::acquire(pool, &self.ctx, &self.cfg, usage).await?;
            self.lease = Some(lease);
            return Ok(self.client.insert(client));
        }
        self.client.as_mut().ok_or(TransportError::Cancelled)
    }

    async fn release(self) {
        if let Some(client) = self.client
            && let Some(slot) = self.pool
            && matches!(&client.sender, Sender::H1 { sender, uses, .. } if !sender.is_closed() && *uses > 0)
            && client.budget.available()
        {
            let mut pool = slot.lock().await;
            if pool.uploads.len() < MAX_CACHED {
                pool.uploads.push((client, Instant::now() + IDLE));
                pool.sweep(&slot);
            }
        }
    }

    async fn post(&mut self, seq: u64, bytes: Bytes) -> Result<(), TransportError> {
        let req = self
            .cfg
            .request(&self.origin, RequestKind::Packet(&self.id, seq, bytes))?;
        if let Some(browser) = &self.browser {
            let client = browser.client().await.ok_or(TransportError::Cancelled)?;
            return client.packet(req).await;
        }
        let mut req = req.map(Outgoing::Fixed);
        let client = self.acquire(true).await?;
        let Sender::H1 { sender, .. } = &mut client.sender else {
            return discard(client.start(req, true).await?).await;
        };
        if sender.ready().await.is_ok() {
            let uri = req.uri().clone();
            Client::prepare_h1(&mut req, true)?;
            let mut error = match sender.try_send_request(req).await {
                Ok(response) => return discard(hyper_reply(async move { Ok(response) })).await,
                Err(error) => error,
            };
            // Hyper returns the request only if it was never serialized.
            let Some(unsent) = error.take_message() else {
                return Err(error.into_error().into());
            };
            req = unsent;
            *req.uri_mut() = uri;
            req.headers_mut().remove(header::HOST);
        }
        // One retry on a new socket, never after an ambiguous ACK.
        let (client, lease) = Client::connect(&self.ctx, &self.cfg, true).await?;
        self.lease = Some(lease);
        discard(self.client.insert(client).start(req, true).await?).await
    }

    async fn packets(mut self, mut rx: mpsc::Receiver<Write>) {
        let cancel = self.ctx.cancel.clone();
        let mut last = None;
        for seq in 0..u64::MAX {
            let write = tokio::select! {
                () = cancel.cancelled() => break,
                item = rx.recv() => match item { Some(write) => write, None => break },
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
        self.release().await;
    }
}

fn origin(ctx: &DialContext, settings: &Settings, browser: bool) -> Result<String, TransportError> {
    let mut host = settings.host.clone();
    let scheme = if ctx.stream_config.security_type != SecurityType::None {
        if host.is_empty() {
            host.clone_from(&settings.server_name);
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
    if browser {
        host = browser_dialer::authority(&host, ctx.destination.port.get(), scheme == "https");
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
        let browser = self.browser.client().await;
        let upload_browser = browser
            .clone()
            .filter(|_| ctx.stream_config.security_type != SecurityType::Reality);
        let mut cfg = Settings::parse_client(&ctx.stream_config, upload_browser.is_some())?;
        if upload_browser.is_none() {
            if cfg.download.is_some() {
                cfg.validate_client(&ctx.stream_config)?;
            } else if !cfg.h3 {
                raw::validate_base(&ctx.stream_config)?;
            }
            if cfg.h3 {
                let dialer_proxy = ctx
                    .dialer_proxy
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| ctx.stream_config.dialer_proxy());
                if let Some(tag) = dialer_proxy {
                    return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
                }
                ctx.destination = quic::udp(&ctx.destination)?;
            }
        }
        let upload_origin = origin(&ctx, &cfg, upload_browser.is_some())?;
        let download = match cfg.download.take() {
            Some(stream) => {
                let profile = self.download(&ctx, *stream, browser.is_some()).await?;
                let down = profile.context(&ctx).await?;
                Some((profile, down))
            }
            None => None,
        };
        download::restrict_proxy_source(&mut ctx);
        // Only the upload security and the presence of downloadSettings
        // participate in Go's automatic mode selection.
        if cfg.mode == Mode::Auto && ctx.stream_config.security_type == SecurityType::Reality {
            cfg.mode = if download.is_some() {
                Mode::Stream
            } else {
                Mode::One
            };
        }
        let id = if cfg.mode == Mode::One {
            String::new()
        } else {
            cfg.session_id()?
        };
        let cancel = ctx.cancel.clone();
        let (tx, rx) = mpsc::channel(1);
        let down_origin;
        let (get_ctx, get_cfg, get_origin, get_browser) = if let Some((profile, down)) = &download {
            down_origin = origin(down, &profile.settings, profile.browser)?;
            (
                down,
                &profile.settings,
                &down_origin,
                browser.as_ref().filter(|_| profile.browser),
            )
        } else {
            (&ctx, &cfg, &upload_origin, upload_browser.as_ref())
        };
        let (source, metadata, checked_out, rx) = if let Some(browser) = get_browser {
            if cfg.mode == Mode::One {
                return Err(browser_stream_error());
            }
            let request = get_cfg.request(get_origin, RequestKind::Download(&id))?;
            let stream = browser.get(request, cancel.clone()).await?;
            let metadata = Arc::new(Metadata::from_socket(&*stream));
            (Source::Browser(stream), metadata, None, Some(rx))
        } else {
            let (request, rx) = if cfg.mode == Mode::One {
                let body = Outgoing::channel(rx, None, cancel.clone());
                (
                    cfg.request(&upload_origin, RequestKind::Stream(""))?
                        .map(|_| body),
                    None,
                )
            } else {
                (
                    get_cfg
                        .request(get_origin, RequestKind::Download(&id))?
                        .map(Outgoing::Fixed),
                    Some(rx),
                )
            };
            let slot = self.clients.slot(get_ctx).await;
            let usage = if download.is_none() && rx.is_some() {
                Checkout::GetWithUpload
            } else {
                Checkout::Single
            };
            let (mut client, metadata) = Pool::acquire(&slot, get_ctx, get_cfg, usage).await?;
            let body = response(client.start(request, false).await?).await?;
            (Source::Http(body), metadata, Some((slot, client)), rx)
        };
        let mut max_write = 64 * 1024;
        if let Some(rx) = rx {
            if upload_browser.is_some() && cfg.mode == Mode::Stream {
                return Err(browser_stream_error());
            }
            let (pool, client) = if upload_browser.is_some() {
                (None, None)
            } else if download.is_some() {
                (Some(self.clients.slot(&ctx).await), None)
            } else {
                let (slot, client) = checked_out.ok_or(TransportError::Cancelled)?;
                let reuse = matches!(&client.sender, Sender::Shared(c) if c.streams() > 1);
                (Some(slot), reuse.then_some(client))
            };
            let mut uplink = Uplink {
                ctx,
                cfg,
                pool,
                browser: upload_browser.map(|_| self.browser.clone()),
                lease: None,
                client,
                origin: upload_origin,
                id,
            };
            if uplink.cfg.mode == Mode::Stream {
                let outgoing = Outgoing::channel(rx, None, cancel.clone());
                let req = uplink
                    .cfg
                    .request(&uplink.origin, RequestKind::Stream(&uplink.id))?
                    .map(|_| outgoing);
                let reply = uplink.acquire(false).await?.start(req, false).await?;
                // An upload-only response can be delayed until the first
                // application write, or consist solely of periodic padding.
                let end = cancel.clone();
                tokio::spawn(async move {
                    let _lease = uplink.lease;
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
            metadata, None, source, tx, max_write, cancel, true,
        ))
    }
}

fn browser_stream_error() -> TransportError {
    std::io::Error::other("bidirectional streaming for browser dialer not implemented yet").into()
}
