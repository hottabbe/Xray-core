use std::{convert::Infallible, future::poll_fn, pin::Pin, sync::Arc};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode as Status, Version, header};
use hyper::{
    body::{Body, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, Semaphore, mpsc},
    time::timeout,
};
use tokio_util::io::InspectWriter;
use xrustcore_core::async_trait;
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

use super::{
    Chimera, ChimeraConfig,
    activity::Frames,
    breaker::{MAX_CHUNK, Operation, Sessions},
    companion::{self, HEADER, HEADER_TIMEOUT},
    connection::{self, Outgoing},
    probe::Probe,
    site::{self, Reply, Site},
    valid_http_host,
};
use crate::{
    BoxStream, ListenContext, Listener, SecurityType, StreamListener, TransportError,
    http_common::{Accepted, Metadata, forwarded, multiplex, take_xff},
    raw, tls,
};

struct Server {
    cfg: Arc<ChimeraConfig>,
    site: Site,
    tunnel: Option<Arc<rustls::ServerConfig>>,
    streams: mpsc::Sender<Accepted>,
    sessions: Sessions,
    sockets: Arc<Semaphore>,
    trusted: Vec<String>,
    cancel: CancellationToken,
}

#[async_trait]
impl StreamListener for Chimera {
    async fn listen(&self, mut ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let (cfg, tls) = ChimeraConfig::parse(&ctx.stream_config)?;
        if cfg.route12.is_some() {
            return Err(TransportError::InvalidConfig(
                "chimera: route12 is a client setting",
            ));
        }
        let cfg = Arc::new(cfg);
        let memory = Arc::make_mut(&mut ctx.stream_config);
        let trusted = memory.sockopt.as_mut().map(take_xff).unwrap_or_default();
        let mut tunnel = None;
        if let Some(mut settings) = tls {
            if cfg.tls13_tunnel {
                // RAW hands the socket to our lazy TLS acceptor: checking
                // negotiated ALPN alone would miss unrecognized offers.
                let require = memory.tls.require_client_certificate;
                let mut server =
                    tokio::task::spawn_blocking(move || tls::server_config(settings, require))
                        .await??;
                server.alpn_protocols.clear();
                tunnel = Some(Arc::new(server));
                memory.security_type = SecurityType::None;
                memory.security_settings = None;
            } else if settings.next_protocol.iter().any(|p| p == "h2")
                && !settings.next_protocol.iter().any(|p| p == "http/1.1")
            {
                settings.next_protocol = vec!["h2".into(), "http/1.1".into()];
                memory.security_settings = Some(TypedMessage::pack(&settings));
            }
        }
        ctx.handshake_timeout = ctx.handshake_timeout.min(HEADER_TIMEOUT);
        let site = Site::new(cfg.clone()).await?;
        multiplex(ctx, move |streams, cancel| {
            Arc::new(Endpoint(Arc::new(Server {
                sessions: Sessions::new(cancel.child_token(), streams.clone()),
                sockets: Arc::new(Semaphore::new(512)),
                cfg,
                site,
                tunnel,
                streams,
                trusted,
                cancel,
            })))
        })
        .await
    }
}

struct Endpoint(Arc<Server>);

#[async_trait]
impl raw::Acceptor for Endpoint {
    async fn accept(&self, socket: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let server = &self.0;
        let Ok(permit) = server.sockets.clone().try_acquire_owned() else {
            return Ok(None);
        };
        if let Some(tls) = &server.tunnel {
            if let Some((io, permit)) = companion::accept_tunnel(
                socket,
                tls.clone(),
                server.cfg.clone(),
                server.cancel.clone(),
                permit,
            )
            .await?
            {
                let meta = Metadata::from_socket(io.get_ref());
                server.http(io, meta, permit).await?;
            }
        } else {
            let meta = Metadata::from_socket(&*socket);
            server.http(socket, meta, permit).await?;
        }
        Ok(None)
    }
}

impl Server {
    async fn http(
        self: &Arc<Self>,
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        meta: Metadata,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(), TransportError> {
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(self.cfg.server_header_limit.max(8192) as usize)
            .max_headers(256);
        builder
            .http2()
            .max_concurrent_streams(128)
            .max_header_list_size(self.cfg.server_header_limit)
            .initial_stream_window_size(1 << 20)
            .initial_connection_window_size(2 << 20);
        if self.tunnel.is_some() {
            builder = builder.http2_only();
        } else if let Some(tls) = meta.tls_info() {
            builder = match tls.alpn {
                Some(b"h2") => builder.http2_only(),
                Some(b"http/1.1") | None => builder.http1_only(),
                _ => return Err(TransportError::Chimera("unexpected ALPN")),
            };
        }
        let meta = Arc::new(meta);
        let started = Arc::new(Notify::new());
        // A legacy control socket has no request headers. Let it out of
        // RAW's handshake queue when the H2 driver replies to its first PING.
        let ping = started.clone();
        let mut frames = Frames::default();
        let mut watching =
            self.tunnel.is_some() || meta.tls_info().is_some_and(|t| t.alpn == Some(b"h2"));
        let io = InspectWriter::new(io, move |bytes: &[u8]| {
            if watching {
                frames.inspect(bytes, |h| {
                    if *h == [0, 0, 8, 6, 1, 0, 0, 0, 0] {
                        ping.notify_one();
                    }
                    if matches!(h[3], 1 | 6) {
                        watching = false;
                    }
                });
            }
        });
        let signal = started.clone();
        let server = self.clone();
        let service = service_fn(move |request| {
            signal.notify_one();
            let server = server.clone();
            let meta = meta.clone();
            async move {
                let mut reply = server.handle(request, meta).await;
                if let Some(value) = &server.cfg.server_header {
                    reply.headers_mut().insert(header::SERVER, value.clone());
                }
                Ok::<_, Infallible>(reply)
            }
        });
        let mut driver = Box::pin(
            builder
                .serve_connection(TokioIo::new(io), service)
                .into_owned(),
        );
        // RAW limits concurrent first headers, not established streams.
        tokio::select! {
            _ = &mut driver => return Ok(()),
            () = started.notified() => (),
        }
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! { () = cancel.cancelled() => (), _ = driver => () }
        });
        Ok(())
    }

    async fn handle(&self, req: Request<Incoming>, meta: Arc<Metadata>) -> Reply {
        let head = req.method() == Method::HEAD;
        if req.method() == Method::TRACE {
            return site::nginx(Status::METHOD_NOT_ALLOWED, head);
        }
        let Some(path) = site::path(req.uri().path()) else {
            return site::nginx(Status::BAD_REQUEST, head);
        };
        let host = req
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| req.headers().get(header::HOST)?.to_str().ok())
            .unwrap_or_default();
        let auth = valid_http_host(host, &self.cfg.host) && self.cfg.authorized(req.headers());
        let h2 = req.version() == Version::HTTP_2;
        if auth && (req.method() == Method::GET || head) {
            for probe in [Probe::Control, Probe::Payload] {
                if path == self.cfg.subpath(probe.suffix()) {
                    return probe.respond(head);
                }
            }
        }
        let mut fallback = Some(path.clone());
        if path == self.cfg.breaker_path()
            && let Some(parsed) =
                Operation::parse(req.method(), req.uri().query().unwrap_or_default())
        {
            if h2 && auth {
                let Ok((id, op)) = parsed else {
                    return site::not_found(head);
                };
                let Ok(Ok(body)) = timeout(HEADER_TIMEOUT, breaker_body(req.into_body(), op)).await
                else {
                    return site::not_found(head);
                };
                return self
                    .sessions
                    .handle(id, op, body, meta)
                    .await
                    .unwrap_or_else(|_| site::not_found(head));
            }
            fallback = None;
        } else if h2 && req.method() == Method::POST && path == self.cfg.path {
            if auth {
                let Ok(permit) = self.streams.try_reserve() else {
                    let mut r = Response::new(Outgoing::Fixed(Bytes::new()));
                    *r.status_mut() = Status::SERVICE_UNAVAILABLE;
                    return r;
                };
                let companion =
                    self.cfg.tls13_tunnel && req.headers().get(HEADER).is_some_and(|v| v == "1");
                let peer = forwarded(req.headers(), &self.trusted);
                let (stream, body) =
                    connection::post(req.into_body(), meta, peer, self.cancel.child_token());
                let mut r = Response::new(body);
                let h = r.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                if companion {
                    h.insert(HEADER, HeaderValue::from_static("1"));
                }
                permit.send(Ok(stream));
                return r;
            }
            fallback = None;
        }
        let (parts, _) = req.into_parts();
        self.site
            .fallback(parts.method, fallback, parts.headers)
            .await
    }
}

async fn breaker_body(mut body: Incoming, op: Operation) -> Result<Bytes, ()> {
    if matches!(op, Operation::Down { .. }) {
        return Ok(Bytes::new());
    }
    let length = body.size_hint().exact().ok_or(())?;
    if length > MAX_CHUNK as u64 || (length != 0) != matches!(op, Operation::Up(_)) {
        return Err(());
    }
    let mut data = Vec::with_capacity(length as usize);
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let bytes = frame.map_err(|_| ())?.into_data().map_err(|_| ())?;
        if bytes.len() > length as usize - data.len() {
            return Err(());
        }
        data.extend_from_slice(&bytes);
    }
    if data.len() != length as usize {
        return Err(());
    }
    Ok(data.into())
}
