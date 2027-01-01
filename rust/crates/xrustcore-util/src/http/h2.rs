//! Shared HTTP/2 client for the endpoints that use Go's browser transport.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

pub use ::h2::client::Browser;
use ::h2::{Error, Ping, Reason, RecvStream, SendStream, client};
use async_compression::tokio::bufread::GzipDecoder;
use http::{HeaderValue, Method, Request, Response, Version, header};
use http_body_util::{BodyDataStream, BodyExt as _};
use hyper::body::{Body, Bytes, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
    time::{Instant, sleep},
};
use tokio_util::io::StreamReader;

pub const BROWSER_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const CHROMIUM_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-connection overrides of the selected Go browser profile.
pub struct Config {
    builder: client::Builder,
    pub idle_timeout: Duration,
    pub read_idle_timeout: Option<Duration>,
    pub ping_timeout: Duration,
}

impl Config {
    pub fn new(browser: Browser) -> Self {
        let mut builder = client::Builder::new();
        builder.browser(browser);
        Self {
            builder,
            idle_timeout: BROWSER_IDLE_TIMEOUT,
            read_idle_timeout: None,
            ping_timeout: DEFAULT_PING_TIMEOUT,
        }
    }

    pub fn chromium_doh() -> Self {
        Self::browser_doh(Browser::Chromium)
    }

    pub fn browser_doh(browser: Browser) -> Self {
        Self {
            read_idle_timeout: Some(match browser {
                Browser::Firefox => Duration::from_secs(58),
                _ => CHROMIUM_READ_IDLE_TIMEOUT,
            }),
            ..Self::new(browser)
        }
    }

    pub fn builder(&mut self) -> &mut client::Builder {
        &mut self.builder
    }

    pub async fn handshake(
        self,
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> Result<Sender, Error> {
        let (sender, connection) = self.builder.handshake(io).await?;
        tokio::spawn(self.drive(connection));
        Ok(Sender(sender))
    }

    async fn drive(self, mut connection: client::Connection<impl AsyncRead + AsyncWrite + Unpin>) {
        let mut ping = connection.ping_pong().expect("new HTTP/2 connection");
        let mut ping_deadline = None;
        let mut idle_since = None;
        let timer = sleep(self.idle_timeout);
        tokio::pin!(timer);
        poll_fn(|cx| {
            if Pin::new(&mut connection).poll(cx).is_ready() {
                return Poll::Ready(());
            }
            let now = Instant::now();
            let idle_deadline = if connection.has_streams() {
                idle_since = None;
                None
            } else {
                Some(*idle_since.get_or_insert(now) + self.idle_timeout)
            };
            if idle_deadline.is_some_and(|deadline| deadline <= now) {
                return Poll::Ready(());
            }
            if ping_deadline.is_some() && ping.poll_pong(cx).is_ready() {
                ping_deadline = None;
            }
            if let Some(interval) = self.read_idle_timeout {
                let last_read = connection.last_received_frame().unwrap_or(now);
                if ping_deadline.is_none() && last_read + interval <= now {
                    let mut payload = [0; 8];
                    let frame = if getrandom::fill(&mut payload).is_ok() {
                        Ping::with_payload(payload)
                    } else {
                        Ping::opaque()
                    };
                    if ping.send_ping(frame).is_err() {
                        return Poll::Ready(());
                    }
                    ping_deadline = Some(now + self.ping_timeout);
                }
                if ping_deadline.is_some_and(|deadline| deadline <= now) {
                    return Poll::Ready(());
                }
                let next_ping = ping_deadline.unwrap_or(last_read + interval);
                let next_wakeup = idle_deadline.map_or(next_ping, |idle| idle.min(next_ping));
                timer.as_mut().reset(next_wakeup);
                let _ = timer.as_mut().poll(cx);
            } else if let Some(deadline) = idle_deadline {
                timer.as_mut().reset(deadline);
                let _ = timer.as_mut().poll(cx);
            }
            Poll::Pending
        })
        .await;
    }
}

#[derive(Clone)]
pub struct Sender(client::SendRequest<Bytes>);

impl Sender {
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    pub fn max_send_streams(&self) -> usize {
        self.0.current_max_send_streams()
    }

    /// Wait for a stream slot and enqueue the request, allowing the caller to
    /// start its producer before it waits for response headers.
    pub async fn start<B>(
        &self,
        request: Request<B>,
    ) -> Result<impl Future<Output = Result<Response<Incoming>, Error>> + Send + use<B>, Error>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Send,
    {
        let (mut parts, body) = request.into_parts();
        let requested_gzip = super::resolver::request_gzip(&parts.method, &mut parts.headers);
        parts.version = Version::HTTP_2;
        for name in [
            "host",
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
        ] {
            parts.headers.remove(name);
        }
        if let Some(len) = body.size_hint().exact() {
            if len > 0 || matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) {
                parts
                    .headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            } else {
                parts.headers.remove(header::CONTENT_LENGTH);
            }
        }
        let head = parts.method == Method::HEAD;
        let end_stream = body.is_end_stream();
        let (response, stream) = self
            .0
            .clone()
            .ready()
            .await?
            .send_request(Request::from_parts(parts, ()), end_stream)?;
        let upload = (!end_stream).then(|| Upload(tokio::spawn(send(body, stream))));
        Ok(async move {
            let mut response = response.await?;
            let gzip = requested_gzip
                && response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
            let remaining = if head {
                Some(0)
            } else {
                response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok()?.parse().ok())
            };
            if gzip {
                response.headers_mut().remove(header::CONTENT_ENCODING);
                response.headers_mut().remove(header::CONTENT_LENGTH);
            }
            Ok(response.map(|stream| {
                let raw = RawBody {
                    stream,
                    remaining,
                    _upload: upload,
                };
                let inner = if gzip {
                    let mut decoder = GzipDecoder::new(StreamReader::new(raw.into_data_stream()));
                    decoder.multiple_members(true);
                    ResponseBody::Gzip(Box::new(decoder))
                } else {
                    ResponseBody::Raw(raw)
                };
                Incoming(inner)
            }))
        })
    }

    pub async fn exchange<B>(&self, request: Request<B>) -> Result<Response<Incoming>, Error>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Send,
    {
        self.start(request).await?.await
    }
}

struct Upload(JoinHandle<()>);

impl Drop for Upload {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn send<B>(mut body: B, mut stream: SendStream<Bytes>)
where
    B: Body<Data = Bytes> + Unpin,
{
    loop {
        let frame = tokio::select! {
            biased;
            _ = poll_fn(|cx| stream.poll_reset(cx)) => return,
            frame = body.frame() => frame,
        };
        let Some(frame) = frame else {
            let _ = stream.send_data(Bytes::new(), true);
            return;
        };
        let Ok(frame) = frame else {
            stream.send_reset(Reason::INTERNAL_ERROR);
            return;
        };
        match frame.into_data() {
            Ok(mut bytes) => {
                while !bytes.is_empty() {
                    stream.reserve_capacity(bytes.len());
                    let Some(Ok(capacity)) = poll_fn(|cx| stream.poll_capacity(cx)).await else {
                        return;
                    };
                    let chunk = bytes.split_to(bytes.len().min(capacity));
                    let end_stream = bytes.is_empty() && body.is_end_stream();
                    if stream.send_data(chunk, end_stream).is_err() || end_stream {
                        return;
                    }
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    let _ = stream.send_trailers(trailers);
                    return;
                }
            }
        }
    }
}

/// Backpressured response: return HTTP/2 receive credit as data is consumed.
pub struct Incoming(ResponseBody);

enum ResponseBody {
    Raw(RawBody),
    Gzip(Box<GzipDecoder<StreamReader<BodyDataStream<RawBody>, Bytes>>>),
}

impl Incoming {
    pub fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match &mut self.0 {
            ResponseBody::Raw(raw) => raw.poll_data(cx),
            ResponseBody::Gzip(decoder) => {
                let mut bytes = [0; 8192];
                let mut buf = ReadBuf::new(&mut bytes);
                ready!(Pin::new(decoder).poll_read(cx, &mut buf))?;
                let filled = buf.filled();
                Poll::Ready((!filled.is_empty()).then(|| Ok(Bytes::copy_from_slice(filled))))
            }
        }
    }
}

impl Body for Incoming {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match &mut self.0 {
            ResponseBody::Raw(raw) => Pin::new(raw).poll_frame(cx),
            ResponseBody::Gzip(_) => self
                .poll_data(cx)
                .map(|data| data.map(|chunk| chunk.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(&self.0, ResponseBody::Raw(raw) if raw.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            ResponseBody::Raw(raw) => raw.size_hint(),
            ResponseBody::Gzip(_) => SizeHint::default(),
        }
    }
}

struct RawBody {
    stream: RecvStream,
    remaining: Option<u64>,
    _upload: Option<Upload>,
}

impl RawBody {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match ready!(self.stream.poll_data(cx)) {
            Some(Ok(bytes)) => {
                self.stream
                    .flow_control()
                    .release_capacity(bytes.len())
                    .map_err(io::Error::other)?;
                if let Some(remaining) = &mut self.remaining {
                    *remaining = remaining.saturating_sub(bytes.len() as u64);
                }
                Poll::Ready(Some(Ok(bytes)))
            }
            result => Poll::Ready(result.map(|chunk| chunk.map_err(io::Error::other))),
        }
    }
}

impl Body for RawBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if let Some(data) = ready!(self.poll_data(cx)) {
            return Poll::Ready(Some(data.map(Frame::data)));
        }
        Poll::Ready(
            ready!(self.stream.poll_trailers(cx))
                .transpose()
                .map(|r| r.map(Frame::trailers).map_err(io::Error::other)),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.stream.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.remaining
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}
