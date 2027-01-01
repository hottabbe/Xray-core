use std::{
    convert::Infallible,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use hyper::{
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, Semaphore, mpsc},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    Data, Download, Padding, Settings, Xhttp, ciphers,
    session::{Binding, Packet, Sessions, Upload},
    stream::{Incoming, Outgoing, Source, Stream},
    wire::Route,
    write_timeout,
};
use crate::{
    AsyncStream, BoxStream, ListenContext, Listener, SecurityType, StreamAddr, StreamListener,
    TransportError,
    http_common::{Accepted, Metadata, forwarded, multiplex, take_xff},
    raw,
    tls::TlsInfo,
};

pub(super) const HEADER_TIMEOUT: Duration = Duration::from_secs(4);
const PACKET_BUDGET: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub(super) struct Server {
    pub(super) settings: Arc<Settings>,
    reality: bool,
    trusted: Arc<[String]>,
    streams: mpsc::Sender<Accepted>,
    sessions: Sessions,
    budget: Arc<Semaphore>,
    cancel: CancellationToken,
}

#[async_trait]
impl StreamListener for Xhttp {
    async fn listen(&self, mut ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let mut settings = Settings::parse(&ctx.stream_config)?;
        if let Some(stream) = settings.download.take() {
            // downloadSettings never creates a second listener or a global
            // session table. All requests must converge on this handler.
            Download::validate(&ctx.stream_config, *stream, false)?;
        }
        if let Some(tls) = settings.tcp_tls.take() {
            Arc::make_mut(&mut ctx.stream_config).security_settings = Some(tls);
        }
        let trusted = if ctx.stream_config.sockopt.is_some() {
            Arc::make_mut(&mut ctx.stream_config)
                .sockopt
                .as_mut()
                .map(take_xff)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        ctx.handshake_timeout = ctx.handshake_timeout.min(HEADER_TIMEOUT);
        let settings = Arc::new(settings);
        let reality = ctx.stream_config.security_type == SecurityType::Reality;
        let server = |streams, cancel: CancellationToken| {
            Arc::new(Server {
                sessions: Sessions::new(settings.buffered, cancel.clone()),
                settings: settings.clone(),
                reality,
                trusted: trusted.into(),
                streams,
                cancel,
                budget: Arc::new(Semaphore::new(PACKET_BUDGET)),
            })
        };
        if settings.h3 {
            let cancel = ctx.cancel.child_token();
            let setup = settings.quic(&ctx.stream_config)?;
            let bound = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(TransportError::Cancelled),
                bound = setup.bind(&ctx) => bound?,
            };
            let (tx, rx) = mpsc::channel(32);
            let server = server(tx, cancel.clone());
            return Ok(bound.listen(cancel, rx, move |link, deadline| {
                server.clone().serve_h3(link, deadline)
            }));
        }
        multiplex(ctx, |tx, cancel| server(tx, cancel)).await
    }
}

#[async_trait]
impl raw::Acceptor for Server {
    async fn accept(&self, mut socket: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let metadata = Arc::new(Metadata::from_socket(&*socket));
        let alpn = metadata
            .tls_info()
            .and_then(|tls| tls.alpn.map(<[u8]>::to_vec));
        if let Some(tls) = metadata.tls_info()
            && !matches!(tls.alpn, Some(b"h2") | Some(b"http/1.1") | None)
        {
            return Err(TransportError::UnsupportedSetting("XHTTP ALPN"));
        }
        // Decide HTTP/2 vs HTTP/1.1 before constructing the connection so
        // the server can configure h2's decoder header table size, which
        // hyper-util's auto builder does not expose. With no ALPN (h2c or
        // REALITY) both protocols share the socket; sniff the h2 client
        // preface and replay it to the selected server.
        let (h2, prefix) = match alpn.as_deref() {
            Some(b"h2") => (true, None),
            Some(b"http/1.1") => (false, None),
            None if metadata.tls_info().is_some() && !self.reality => (false, None),
            None => {
                const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                let mut prefix = vec![0u8; 3];
                if socket.read_exact(&mut prefix).await.is_err() {
                    return Ok(None);
                }
                if prefix == b"PRI" {
                    let mut rest = [0u8; 21];
                    if socket.read_exact(&mut rest).await.is_err() {
                        return Ok(None);
                    }
                    prefix.extend_from_slice(&rest);
                }
                (prefix == PREFACE, Some(prefix))
            }
            _ => unreachable!(),
        };
        let params = &self.settings.h2;
        if h2
            && !params.permit_prohibited_cipher_suites
            && let Some(suite) = metadata.tls_info().and_then(|tls| tls.cipher_suite)
            && ciphers::is_bad_cipher(suite)
        {
            let debug = format!("Prohibited TLS 1.2 Cipher Suite: {suite:x}");
            let mut frame = vec![0, 0, (8 + debug.len()) as u8, 7, 0, 0, 0, 0, 0];
            frame.extend_from_slice(&0u32.to_be_bytes()); // Last-Stream-ID
            frame.extend_from_slice(&u32::from(h2::Reason::INADEQUATE_SECURITY).to_be_bytes());
            frame.extend_from_slice(debug.as_bytes());
            // Go best-effort writes this frame before closing the rejected connection.
            let _ = socket.write_all(&frame).await;
            let _ = socket.flush().await;
            return Ok(None);
        }
        let socket: BoxStream = match prefix {
            Some(prefix) => Box::new(PrefixStream {
                prefix,
                offset: 0,
                inner: socket,
            }),
            None => socket,
        };
        let timeout = if h2 { params.write_byte_timeout } else { None };
        let socket = write_timeout::wrap(socket, timeout);
        // Keep the first request (including preface/handshake) under RAW's
        // handshake semaphore and deadline, then detach the connection driver.
        let started = Arc::new(Notify::new());
        let signal = started.clone();
        let server = self.clone();
        let service = service_fn(move |request: Request<hyper::body::Incoming>| {
            signal.notify_one();
            let server = server.clone();
            let metadata = metadata.clone();
            async move {
                let reply = server.handle(request.map(Incoming::Hyper), metadata).await;
                Ok::<_, Infallible>(reply)
            }
        });
        let connection: Pin<Box<dyn Future<Output = ()> + Send>> = if h2 {
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder
                .timer(TokioTimer::new())
                .max_concurrent_streams(params.streams.unwrap_or(128).min(128))
                .initial_stream_window_size(params.stream_window)
                .initial_connection_window_size(params.connection_window)
                .max_frame_size(params.frame)
                .header_table_size(params.decoder_table)
                .keep_alive_interval(params.send_ping)
                .keep_alive_timeout(params.ping_timeout.unwrap_or(Duration::from_secs(15)))
                .max_header_list_size(self.settings.max_headers as u32);
            let connection = builder.serve_connection(TokioIo::new(socket), service);
            Box::pin(async move {
                let _ = connection.await;
            })
        } else {
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(self.settings.max_headers.max(8192))
                .max_headers(256);
            let connection = builder.serve_connection(TokioIo::new(socket), service);
            Box::pin(async move {
                let _ = connection.await;
            })
        };
        let mut connection = connection;
        tokio::select! {
            () = &mut connection => return Ok(None),
            () = started.notified() => {}
        }
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => (),
                () = connection => (),
            }
        });
        Ok(None)
    }
}

struct PrefixStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: BoxStream,
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let n = (this.prefix.len() - this.offset).min(buf.remaining());
            buf.put_slice(&this.prefix[this.offset..this.offset + n]);
            this.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncStream for PrefixStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.inner.tls_info()
    }
}

impl Server {
    pub(super) async fn handle(
        &self,
        req: Request<Incoming>,
        metadata: Arc<Metadata>,
    ) -> Response<Outgoing> {
        let mut res = Response::new(Outgoing::Fixed(Bytes::new()));
        let route = self.settings.route(&req);
        if !matches!(
            route,
            Err(StatusCode::NOT_FOUND | StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        ) {
            match self.settings.response_headers(&req) {
                Ok(headers) => *res.headers_mut() = headers,
                Err(_) => {
                    *res.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    return res;
                }
            }
        }
        let result = match route {
            Ok(route) => self.dispatch(req, route, metadata, &mut res).await,
            Err(code) => Err(code),
        };
        if let Err(code) = result {
            *res.status_mut() = code;
        }
        res
    }

    async fn dispatch(
        &self,
        req: Request<Incoming>,
        route: Route,
        metadata: Arc<Metadata>,
        res: &mut Response<Outgoing>,
    ) -> Result<(), StatusCode> {
        let cfg = &self.settings;
        if self.cancel.is_cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        match route {
            Route::Preflight => return Ok(()),
            Route::Packet(id, seq) => {
                let packet = tokio::time::timeout(Duration::from_secs(30), self.packet(req))
                    .await
                    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
                self.sessions
                    .upload(&id, Upload::Packet(seq, packet))
                    .await?;
                res.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return Ok(());
            }
            Route::Stream(id) => {
                let padding = cfg.pad != Padding::Legacy
                    || req
                        .headers()
                        .get(header::REFERER)
                        .is_some_and(|v| !v.is_empty());
                let end = self
                    .sessions
                    .upload(&id, Upload::Stream(req.into_body()))
                    .await?;
                let secs = if padding { cfg.stream_secs.pick() } else { 0 };
                *res.body_mut() = Outgoing::padding(cfg.padding, secs, end);
            }
            Route::One | Route::Download(_) => {
                let permit = self
                    .streams
                    .try_reserve()
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                let peer = forwarded(req.headers(), &self.trusted);
                let (binding, source) = if let Route::Download(id) = route {
                    let (binding, queue) = self.sessions.bind(id)?;
                    (binding, Source::Split(queue))
                } else {
                    (
                        Binding::single(self.cancel.child_token()),
                        Source::Http(req.into_body()),
                    )
                };
                let (tx, rx) = mpsc::channel(1);
                let end = binding.end.clone();
                *res.body_mut() = Outgoing::channel(rx, Some(binding), end.clone());
                if !cfg.no_sse {
                    res.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                }
                permit.send(Ok(Box::new(Stream::new(
                    metadata,
                    peer,
                    source,
                    tx,
                    64 * 1024,
                    end,
                    false,
                ))));
            }
        }
        res.headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(())
    }

    async fn packet(&self, req: Request<Incoming>) -> Result<Packet, StatusCode> {
        let cfg = &self.settings;
        let mut payload = cfg.packet_prefix(req.headers())?;
        let length = req.body().length();
        if payload.len() > cfg.post.1
            || length.is_some_and(|n| n > (cfg.post.1 - payload.len()) as u64)
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // Reserve before collecting even when a chunked body omits its length.
        // A listener-wide budget also bounds orphaned and out-of-order POSTs.
        let reserve = length.map_or(cfg.post.1, |n| n as usize + payload.len());
        let budget = self
            .budget
            .clone()
            .try_acquire_many_owned(reserve.max(256) as u32)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let mut body = req.into_body();
        while let Some(bytes) = poll_fn(|cx| body.poll_data(cx))
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
        {
            if bytes.len() > reserve - payload.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            if matches!(cfg.data, Data::Auto | Data::Body) {
                payload.extend_from_slice(&bytes);
            } else if !bytes.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(Packet {
            bytes: Bytes::from(payload),
            budget,
        })
    }
}
