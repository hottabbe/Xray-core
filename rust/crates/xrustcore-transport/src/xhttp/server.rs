use std::{convert::Infallible, future::poll_fn, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::sync::{Notify, Semaphore, mpsc};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    Data, Download, Padding, Settings, Xhttp,
    session::{Binding, Packet, Sessions, Upload},
    stream::{Incoming, Outgoing, Source, Stream},
    wire::Route,
};
use crate::{
    BoxStream, ListenContext, Listener, SecurityType, StreamListener, TransportError,
    http_common::{Accepted, Metadata, forwarded, multiplex, take_xff},
    raw,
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
            Download::validate(&ctx.stream_config, *stream)?;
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
    async fn accept(&self, socket: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let metadata = Arc::new(Metadata::from_socket(&*socket));
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(self.settings.max_headers.max(8192))
            .max_headers(256);
        let params = &self.settings.h2;
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(params.streams.unwrap_or(128).min(128))
            .initial_stream_window_size(params.stream_window)
            .initial_connection_window_size(params.connection_window)
            .max_frame_size(params.frame)
            .keep_alive_interval(params.send_ping)
            .keep_alive_timeout(params.ping_timeout.unwrap_or(Duration::from_secs(15)))
            .max_header_list_size(self.settings.max_headers as u32);
        if let Some(tls) = metadata.tls_info() {
            builder = match tls.alpn {
                Some(b"h2") => builder.http2_only(),
                // Xray's REALITY listener accepts both HTTP/1.1 and the h2
                // prior-knowledge preface when no ALPN was negotiated.
                None if self.reality => builder,
                Some(b"http/1.1") | None => builder.http1_only(),
                _ => return Err(TransportError::UnsupportedSetting("XHTTP ALPN")),
            };
        }
        // Cleartext listeners also accept the h2c prior-knowledge preface.
        // Keep the first request (including preface) under RAW's handshake
        // semaphore and deadline, then detach the HTTP connection driver.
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
        let mut connection = Box::pin(
            builder
                .serve_connection(TokioIo::new(socket), service)
                .into_owned(),
        );
        tokio::select! {
            _ = &mut connection => return Ok(None),
            () = started.notified() => {}
        }
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => (),
                _ = connection => (),
            }
        });
        Ok(None)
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
                permit.send(Ok(Stream::open(
                    metadata,
                    peer,
                    source,
                    tx,
                    64 * 1024,
                    end,
                    false,
                )));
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
