use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{HeaderValue, Method, Request, Response};
use quinn::{
    Endpoint, Incoming, RecvStream, SendStream, ServerConfig, TokioRuntime,
    crypto::rustls::QuicServerConfig,
};
use quinn_proto::{VarInt, coding::Codec};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use xrustcore_core::async_trait;
use xrustcore_net::Address;
use xrustcore_session::CancellationToken;

use super::{
    AUTH, AUTH_OK, CLOSE_OK, Hysteria, MAX_HEADERS, PADDING, RX, Rate, Settings, TCP_REQUEST, UDP,
    datagram::Sessions, padding, parameters, socket::Socket, stream::Link, token, udp,
};
use crate::{
    BoxStream, HysteriaIdentity, HysteriaValidator, ListenContext, Listener, StreamAddr,
    StreamListener, TransportError, raw, tls,
};

pub(super) type RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Http3 = h3::server::Connection<h3_quinn::Connection, Bytes>;

struct Server {
    settings: Settings,
    config: ServerConfig,
    users: Option<Vec<HeaderValue>>,
    validator: Option<HysteriaValidator>,
    local: SocketAddr,
    cancel: CancellationToken,
    budget: Duration,
    out: mpsc::Sender<BoxStream>,
    covers: Semaphore,
}

struct HysteriaListener {
    addr: StreamAddr,
    cancel: CancellationToken,
    incoming: mpsc::Receiver<BoxStream>,
    task: JoinHandle<()>,
}

#[async_trait]
impl StreamListener for Hysteria {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let cancel = ctx.cancel.child_token();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(TransportError::Cancelled),
            result = Server::bind(ctx, cancel.clone()) => result,
        }
    }
}

impl Server {
    async fn bind(
        ctx: ListenContext,
        cancel: CancellationToken,
    ) -> Result<Box<dyn Listener>, TransportError> {
        let (mut settings, tls, masks) = Settings::parse(&ctx.stream_config)?;
        let options = raw::socket_options(ctx.stream_config.sockopt.as_ref(), true)?;
        let bind = udp(&ctx.bind)?;
        if matches!(bind.address, Address::Domain(_)) {
            return Err(TransportError::InvalidConfig(
                "Hysteria bind requires an IP",
            ));
        }
        let validator = ctx.hysteria_validator;
        let users = if validator.is_some() {
            None
        } else {
            ctx.hysteria_users
                .map(|values| {
                    values
                        .iter()
                        .map(|s| token(s))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
        };
        if validator.is_none()
            && (users
                .as_ref()
                .is_some_and(|v| v.iter().any(HeaderValue::is_empty))
                || (users.as_ref().is_none_or(Vec::is_empty) && settings.auth.is_empty()))
        {
            return Err(TransportError::InvalidConfig(
                "Hysteria server requires nonempty auth or users",
            ));
        }
        settings.masq.prepare().await?;
        let require = ctx.stream_config.tls.require_client_certificate;
        let tls = tokio::task::spawn_blocking(move || tls::h3_server(tls, require)).await??;
        let crypto = QuicServerConfig::try_from(tls)
            .map_err(|_| TransportError::InvalidConfig("invalid QUIC server TLS"))?;
        let mut config = ServerConfig::with_crypto(Arc::new(parameters::Server(Arc::new(crypto))));
        config.migration(false).max_incoming(64);
        let socket = options.listen_udp(&bind).await?;
        let local = socket.local_addr()?;
        let socket = Socket::new(super::socket::wrap(socket, masks, false)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(config.clone()),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;
        let (out, incoming) = mpsc::channel(32);
        let server = Arc::new(Self {
            settings,
            config,
            users,
            validator,
            local,
            cancel: cancel.clone(),
            budget: ctx.handshake_timeout,
            out,
            covers: Semaphore::new(16),
        });
        let task = tokio::spawn(async move {
            server.run(&endpoint).await;
            endpoint.close(CLOSE_OK, b"");
            let _ = timeout(Duration::from_millis(250), endpoint.wait_idle()).await;
            socket.close();
        });
        Ok(Box::new(HysteriaListener {
            addr: StreamAddr::Ip(local),
            cancel,
            incoming,
            task,
        }))
    }

    async fn run(self: Arc<Self>, endpoint: &Endpoint) {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
                conn = endpoint.accept() => {
                    let Some(conn) = conn else { break };
                    if tasks.len() >= 256 {
                        conn.refuse();
                        continue;
                    }
                    let server = self.clone();
                    tasks.spawn(async move {
                        // Authentication failures and broken peers are local
                        // to this connection, never fatal to the listener.
                        let _ = server.serve(conn).await;
                    });
                }
            }
        }
        tasks.shutdown().await;
    }

    async fn serve(&self, incoming: Incoming) -> Result<(), TransportError> {
        // A separate factory per connection isolates the negotiated rate.
        let rate = Arc::new(Rate::default());
        let mut config = self.config.clone();
        config.transport_config(self.settings.transport(true, &rate));
        let (link, h3) = timeout(self.budget, async {
            let conn = incoming.accept_with(Arc::new(config))?.await?;
            let mut link = Link::new(conn, rate, self.local, None)?;
            let mut http = h3::server::builder()
                .max_field_section_size(MAX_HEADERS)
                .send_grease(false)
                .build(h3_quinn::Connection::new(link.conn.clone()))
                .await?;
            link.identity = self.authenticate(&link, &mut http).await?;
            Ok::<_, TransportError>((Arc::new(link), http))
        })
        .await
        .map_err(|_| TransportError::TimedOut(self.budget))??;

        // Keep H3 control streams alive but hand subsequent bidirectional
        // streams to QUIC directly; 0x401 is not an HTTP/3 HEADERS frame.
        let sessions = Sessions::new();
        let context = (&link, &self.out, &self.cancel, self.settings.idle);
        tokio::select! {
            _ = link.conn.closed() => (),
            () = self.streams(&link) => (),
            () = sessions.run(&link.conn, Some(context)), if self.datagrams_enabled() => (),
        }
        drop(h3);
        Ok(())
    }

    fn datagrams_enabled(&self) -> bool {
        self.validator.is_some() || self.users.is_some()
    }

    // Shared-token authorization succeeds without a proxy identity.
    fn authorize(&self, req: &Request<()>) -> Option<Option<HysteriaIdentity>> {
        if req.method() != Method::POST
            || req.uri().path() != "/auth"
            || req.uri().authority().map(|v| v.as_str()) != Some("hysteria")
        {
            return None;
        }
        let mut values = req.headers().get_all(AUTH).iter();
        let value = values.next()?;
        if values.next().is_some() || value.is_empty() {
            return None;
        }
        if let Some(validator) = &self.validator {
            return validator(str::from_utf8(value.as_bytes()).ok()?).map(Some);
        }
        let matches = |v: &HeaderValue| bool::from(v.as_bytes().ct_eq(value.as_bytes()));
        let authorized = match &self.users {
            Some(users) if !users.is_empty() => users.iter().any(matches),
            _ => matches(&self.settings.auth),
        };
        authorized.then_some(None)
    }

    async fn authenticate(
        &self,
        link: &Link,
        http: &mut Http3,
    ) -> Result<Option<HysteriaIdentity>, TransportError> {
        let mut pending = FuturesUnordered::new();
        loop {
            tokio::select! {
                next = http.accept(), if pending.len() < 16 => {
                    let Some(resolver) = next? else { return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()) };
                    pending.push(async {
                        let (req, mut stream) = resolver.resolve_request().await?;
                        if let Some(identity) = self.authorize(&req) {
                            let response = Response::builder().status(AUTH_OK)
                                .header(UDP, if self.datagrams_enabled() {"true"} else {"false"})
                                .header(RX, self.settings.quic.brutal_down)
                                .header(PADDING, padding())
                                .body(()).map_err(io::Error::other)?;
                            stream.send_response(response).await?;
                            stream.finish().await?;
                            Ok::<_, TransportError>(Some((req, identity)))
                        } else {
                            if let Ok(_permit) = self.covers.try_acquire() {
                                self.settings.masq.serve(req, &mut stream, link.conn.remote_address().ip()).await?;
                            }
                            Ok(None)
                        }
                    });
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    if let Ok(Some((req, identity))) = result {
                        self.settings.authenticated(&link.conn, &link.rate, req.headers());
                        return Ok(identity);
                    }
                }
            }
        }
    }

    async fn streams(&self, link: &Arc<Link>) {
        let mut pending = FuturesUnordered::new();
        loop {
            tokio::select! {
                incoming = link.conn.accept_bi(), if pending.len() < 32 => {
                    let Ok((tx, rx)) = incoming else { break };
                    pending.push(timeout(self.budget, dispatch(tx,rx)));
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    if let Ok(Some((mut tx, rx))) = result {
                        if let Ok(permit) = self.out.try_reserve() {
                            permit.send(link.tcp(tx, rx, &self.cancel));
                        } else {
                            let _ = tx.reset(0x107u32.into());
                        }
                    }
                }
            }
        }
    }
}

async fn dispatch(mut tx: SendStream, mut rx: RecvStream) -> Option<(SendStream, RecvStream)> {
    let mut buf = [0; VarInt::MAX_SIZE];
    rx.read_exact(&mut buf[..1]).await.ok()?;
    let n = 1 << (buf[0] >> 6);
    rx.read_exact(&mut buf[1..n]).await.ok()?;
    if VarInt::decode(&mut &buf[..n]).ok()?.into_inner() != TCP_REQUEST {
        let _ = tx.reset(0x105u32.into());
        return None;
    }
    Some((tx, rx))
}

impl Drop for HysteriaListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl Listener for HysteriaListener {
    fn local_addr(&self) -> &StreamAddr {
        &self.addr
    }

    async fn accept(&mut self) -> Result<BoxStream, TransportError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            stream = self.incoming.recv() => stream.ok_or(TransportError::Cancelled),
        }
    }

    async fn close(mut self: Box<Self>) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}
