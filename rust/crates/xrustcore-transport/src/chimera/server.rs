use std::{convert::Infallible, sync::Arc};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode as Status, Version, header};
use hyper::{body::Body, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::{Notify, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::LazyConfigAcceptor;
use xrustcore_core::async_trait;
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

use super::{
    Chimera, ChimeraConfig,
    breaker::{MAX_CHUNK, Operation, Sessions},
    companion::{self, HEADER, HEADER_TIMEOUT},
    config::key_logging,
    connection::{self, Outgoing},
    h2::{self as wire, Incoming, Profile, Shared, Wire},
    probe::Probe,
    route12::{Bootstrap, Direct, Gate, Route12Config},
    site::{self, Reply, Site},
    valid_http_host,
};
use crate::{
    BoxStream, ListenContext, Listener, SecurityType, StreamListener, TransportError,
    http_common::{Accepted, Metadata, forwarded, multiplex, take_xff},
    raw,
    stream::PrefixedStream,
    tls,
};

struct Server {
    cfg: Arc<ChimeraConfig>,
    site: Site,
    private_tls: Option<Arc<rustls::ServerConfig>>,
    gate: Option<Gate>,
    streams: mpsc::Sender<Accepted>,
    sessions: Sessions,
    sockets: Arc<Semaphore>,
    trusted: Vec<String>,
    cancel: CancellationToken,
}

#[async_trait]
impl StreamListener for Chimera {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        Ok(listen(ctx, None).await?.0)
    }
}

/// Private endpoint with in-process Route12 admission instead of external
/// route12d. The key is passed explicitly, never taken from listener JSON.
/// Resume-only returns an issuer sharing the listener's rotating ticket keys.
pub async fn listen_guarded(
    ctx: ListenContext,
    route: Route12Config,
) -> Result<(Box<dyn Listener>, Option<Bootstrap>), TransportError> {
    listen(ctx, Some(route)).await
}

async fn listen(
    mut ctx: ListenContext,
    route: Option<Route12Config>,
) -> Result<(Box<dyn Listener>, Option<Bootstrap>), TransportError> {
    let (cfg, tls) = ChimeraConfig::parse(&ctx.stream_config)?;
    if cfg.route12.is_some() {
        return Err(TransportError::InvalidConfig(
            "chimera: route12 is a client setting",
        ));
    }
    let cfg = Arc::new(cfg);
    let memory = Arc::make_mut(&mut ctx.stream_config);
    let trusted = memory.sockopt.as_mut().map(take_xff).unwrap_or_default();
    let mut private_tls = None;
    let mut bootstrap = None;
    if let Some(r) = &route {
        let t = tls
            .as_ref()
            .ok_or(TransportError::InvalidConfig("Route12 requires TLS"))?;
        r.check_identity(&r.sni, &cfg.host, t.enable_session_resumption)?;
        if cfg.tls13_tunnel != (r.direct == Direct::Tls13Full)
            || (cfg.tls13_tunnel && !cfg.host.eq_ignore_ascii_case(&r.sni))
            || (!cfg.tls13_tunnel
                && (t.min_version != "1.2"
                    || t.max_version != "1.2"
                    || (!t.next_protocol.is_empty() && !t.next_protocol.iter().any(|p| p == "h2"))))
            || r.bootstrap_port == Some(ctx.bind.port.get())
            || key_logging(t)
            || !t.verify_peer_cert_by_name.is_empty()
            || !t.pinned_peer_cert_sha256.is_empty()
            || !t.ech_config_list.is_empty()
            || !t.ech_server_keys.is_empty()
        {
            return Err(TransportError::InvalidConfig(
                "incompatible Route12 listener policy",
            ));
        }
    }
    if let Some(mut settings) = tls {
        // Client ECH config and resolver socket settings have no listener
        // semantics. Only the server keys should reach the TLS acceptor.
        settings.ech_config_list.clear();
        settings.ech_socket_settings = None;
        if cfg.tls13_tunnel || route.is_some() {
            // RAW hands the socket to our lazy TLS acceptor: checking
            // negotiated ALPN alone would miss unrecognized offers.
            let require = memory.tls.require_client_certificate;
            let mut server =
                tokio::task::spawn_blocking(move || tls::server_config(settings, require))
                    .await??;
            if cfg.tls13_tunnel {
                server.alpn_protocols.clear();
            } else {
                server.alpn_protocols = vec![b"h2".to_vec()];
                server.require_ems = true;
            }
            let server = Arc::new(server);
            if let Some(r) = route.as_ref().filter(|r| r.direct == Direct::ResumeOnly) {
                bootstrap = Some(Bootstrap::new(r.sni.clone(), server.clone()));
            }
            private_tls = Some(server);
            memory.security_type = SecurityType::None;
            memory.security_settings = None;
        } else {
            if settings.next_protocol.iter().any(|p| p == "h2")
                && !settings.next_protocol.iter().any(|p| p == "http/1.1")
            {
                settings.next_protocol = vec!["h2".into(), "http/1.1".into()];
            }
            if !settings.ech_server_keys.is_empty() {
                if xrustcore_tls::ech::ServerKeys::parse(&settings.ech_server_keys).is_ok() {
                    // The shared RAW TLS acceptor negotiates ECH before
                    // dispatching the connection to the Chimera HTTP relay.
                    memory.protocol_name = "raw".into();
                } else {
                    tracing::warn!("ignoring invalid Chimera TLS ECH server keys");
                    settings.ech_server_keys.clear();
                }
            }
            memory.security_settings = Some(TypedMessage::pack(&settings));
        }
    }
    ctx.handshake_timeout = ctx.handshake_timeout.min(HEADER_TIMEOUT);
    let site = Site::new(cfg.clone()).await?;
    let listener = multiplex(ctx, move |streams, cancel| {
        Arc::new(Endpoint(Arc::new(Server {
            sessions: Sessions::new(cancel.child_token(), streams.clone()),
            sockets: Arc::new(Semaphore::new(512)),
            cfg,
            site,
            private_tls,
            gate: route.map(Gate::new),
            streams,
            trusted,
            cancel,
        })))
    })
    .await?;
    Ok((listener, bootstrap))
}

struct Endpoint(Arc<Server>);

#[async_trait]
impl raw::Acceptor for Endpoint {
    async fn accept(&self, socket: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let server = &self.0;
        let Ok(permit) = server.sockets.clone().try_acquire_owned() else {
            return Ok(None);
        };
        if let Some(tls) = &server.private_tls {
            let original = socket.original_destination();
            let start = if let Some(gate) = &server.gate {
                let start = gate.start(socket).await?;
                if !server.cfg.tls13_tunnel {
                    let socket = gate.accept12(start, tls.clone()).await?;
                    let mut meta = Metadata::from_socket(&*socket);
                    meta.original = original;
                    server.http(socket, meta, permit).await?;
                    return Ok(None);
                }
                start
            } else {
                LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket)
                    .await
                    .map_err(TransportError::TlsHandshake)?
            };
            if let Some((io, permit)) = companion::accept_tunnel(
                start,
                tls.clone(),
                server.cfg.clone(),
                server.cancel.clone(),
                permit,
            )
            .await?
            {
                let mut meta = Metadata::from_socket(io.get_ref());
                meta.original = original;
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
        mut io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        meta: Metadata,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(), TransportError> {
        let mut prefix = Vec::new();
        let h2 = if self.private_tls.is_some() {
            true
        } else if let Some(tls) = meta.tls_info() {
            match tls.alpn {
                Some(b"h2") => true,
                Some(b"http/1.1") | None => false,
                _ => return Err(TransportError::Chimera("unexpected ALPN")),
            }
        } else {
            // Unencrypted prior knowledge and HTTP/1 share the relay port.
            while prefix.len() < wire::PREFACE.len() && wire::PREFACE.starts_with(&prefix) {
                prefix.push(io.read_u8().await?);
            }
            prefix == wire::PREFACE
        };
        let io = PrefixedStream::new(prefix, io);
        let meta = Arc::new(meta);
        let started = Arc::new(Notify::new());
        let signal = started.clone();
        let server = self.clone();
        let mut driver = Box::pin(async move {
            if h2 {
                server.serve_h2(io, meta, signal).await;
            } else {
                let mut builder = auto::Builder::new(TokioExecutor::new()).http1_only();
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .max_buf_size(server.cfg.server_header_limit.max(8192) as usize)
                    .max_headers(256);
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    signal.notify_one();
                    let server = server.clone();
                    let meta = meta.clone();
                    async move {
                        let reply = server.respond(request.map(|_| None), meta).await;
                        Ok::<_, Infallible>(reply)
                    }
                });
                let _ = builder.serve_connection(TokioIo::new(io), service).await;
            }
        });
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

    async fn serve_h2(
        self: Arc<Self>,
        io: impl AsyncRead + AsyncWrite + Unpin,
        meta: Arc<Metadata>,
        started: Arc<Notify>,
    ) {
        let limit = self.cfg.server_header_limit + 320;
        let profile = Profile::Server;
        let shared = Shared::new(profile);
        let io = Wire::new(io, profile, limit, shared.clone(), Some(started.clone()));
        let Ok(mut conn) = h2::server::Builder::new()
            .max_frame_size(wire::MAX_FRAME)
            .max_concurrent_streams(wire::MAX_STREAMS)
            .max_header_list_size(limit + 1)
            .initial_window_size(2 * profile.stream() as u32)
            .initial_connection_window_size(2 * profile.connection() as u32)
            .max_send_buffer_size(16384)
            .handshake::<_, Bytes>(io)
            .await
        else {
            return;
        };
        let mut streams = JoinSet::new();
        loop {
            let (request, mut respond) = tokio::select! {
                next = conn.accept() => match next {
                    Some(Ok(pair)) => pair,
                    _ => return,
                },
                _ = streams.join_next(), if !streams.is_empty() => continue,
            };
            started.notify_one();
            let server = self.clone();
            let shared = shared.clone();
            let meta = meta.clone();
            let req = request.map(|body| Some(Incoming::request(body, shared.clone())));
            streams.spawn(async move {
                let id = respond.stream_id().as_u32();
                let head = req.method() == Method::HEAD;
                let res = tokio::select! {
                    _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return,
                    res = server.respond(req, meta) => res,
                };
                let end = res.body().is_end_stream();
                let length = if head {
                    None
                } else {
                    res.body().size_hint().exact()
                };
                if shared.response(id, &res, length).is_err() {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                    return;
                }
                let (parts, body) = res.into_parts();
                if let Ok(tx) = respond.send_response(Response::from_parts(parts, ()), end)
                    && !end
                {
                    let _ = wire::send_body(body, tx, true).await;
                }
            });
        }
    }

    async fn respond(&self, req: Request<Option<Incoming>>, meta: Arc<Metadata>) -> Reply {
        let mut reply = self.handle(req, meta).await;
        if let Some(value) = &self.cfg.server_header {
            reply.headers_mut().insert(header::SERVER, value.clone());
        }
        reply
    }

    async fn handle(&self, req: Request<Option<Incoming>>, meta: Arc<Metadata>) -> Reply {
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
                let Ok(Ok(body)) = timeout(HEADER_TIMEOUT, breaker_body(req, op)).await else {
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
                let Some(input) = req.into_body() else {
                    return site::not_found(head);
                };
                let (stream, body) = connection::post(input, meta, peer, self.cancel.child_token());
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

async fn breaker_body(req: Request<Option<Incoming>>, op: Operation) -> Result<Bytes, ()> {
    if matches!(op, Operation::Down { .. }) {
        return Ok(Bytes::new());
    }
    let length = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(())?;
    let mut body = req.into_body().ok_or(())?;
    if length > MAX_CHUNK as u64 || (length != 0) != matches!(op, Operation::Up(_)) {
        return Err(());
    }
    let mut data = Vec::with_capacity(length as usize);
    while let Some(bytes) = body.next().await.map_err(|_| ())? {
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
