use std::{future::poll_fn, io, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use h3::{
    error::{Code, StreamError},
    ext::Protocol,
    proto::frame::Frame,
    qpack,
    server::RequestResolver,
};
use http::{HeaderName, HeaderValue, Method, Request, Response};
use quinn::{RecvStream, SendStream};
use quinn_proto::{VarInt, coding::Codec};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    AUTH, AUTH_OK, H3_CONNECTION_FIELDS, Hysteria, MAX_HEADERS, PADDING, RX, Settings, TCP_REQUEST,
    UDP, datagram::Sessions, masquerade::Masquerade, padding, remote_rx, stream::Link, token,
};
use crate::{
    HysteriaIdentity, HysteriaValidator, ListenContext, Listener, StreamListener, TransportError,
    http_common::Accepted,
    quic::{self, http3},
};

pub(super) type RequestStream = h3::server::RequestStream<http3::Bidi, Bytes>;
type Http3 = h3::server::Connection<http3::Connection, Bytes>;

struct Server {
    settings: Settings,
    users: Option<Vec<HeaderValue>>,
    validator: Option<HysteriaValidator>,
    cancel: CancellationToken,
    budget: Duration,
    out: mpsc::Sender<Accepted>,
    covers: Semaphore,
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
        mut ctx: ListenContext,
        cancel: CancellationToken,
    ) -> Result<Box<dyn Listener>, TransportError> {
        let (mut settings, setup) = Settings::parse(&ctx.stream_config, None)?;
        let validator = ctx.hysteria_validator.take();
        let users = if validator.is_some() {
            None
        } else {
            ctx.hysteria_users
                .take()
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
        settings
            .masq
            .prepare(ctx.hysteria_masquerade_error.take())
            .await?;
        let bound = setup.bind(&ctx).await?;
        let (out, incoming) = mpsc::channel(32);
        let server = Arc::new(Self {
            settings,
            users,
            validator,
            cancel: cancel.clone(),
            budget: ctx.handshake_timeout,
            out,
            covers: Semaphore::new(16),
        });
        Ok(bound.listen(cancel, incoming, move |link, deadline| {
            server.clone().serve(link, deadline)
        }))
    }

    async fn serve(
        self: Arc<Self>,
        quic: quic::Connected,
        deadline: Instant,
    ) -> Result<(), TransportError> {
        let cover_started = tokio::sync::Notify::new();
        let authenticate = async {
            let mut link = Link::new(quic, None);
            let (mut transport, mut stops) = http3::observe(link.quic.conn.clone());
            let authenticated = CancellationToken::new();
            let forward = transport.handoff(authenticated.clone().cancelled_owned());
            let mut http = h3::server::builder()
                .max_field_section_size(MAX_HEADERS)
                .enable_extended_connect(true)
                .send_grease(false)
                .build(transport)
                .await?;
            link.identity = self
                .requests(&link, &mut http, &mut stops, Some(&cover_started))
                .await?;
            authenticated.cancel();
            Ok::<_, TransportError>((Arc::new(link), http, stops, forward))
        };
        tokio::pin!(authenticate);
        // Once an HTTP request is being served, the handshake budget must
        // not cut off a large download or an origin awaiting response headers.
        // QUIC idle timeout, STOP_SENDING and listener shutdown still apply.
        let (link, mut h3, mut stops, forward) = tokio::select! {
            result = timeout_at(deadline, &mut authenticate) =>
                result.map_err(|_| TransportError::TimedOut(self.budget))??,
            () = cover_started.notified() => authenticate.await?,
        };

        // Go's StreamDispatcher handles only 0x401. Ordinary requests,
        // including a second POST /auth, still go through HTTP/3.
        let sessions = Sessions::new();
        let context = (&link, &self.out, &self.cancel, self.settings.idle);
        tokio::select! {
            _ = link.quic.conn.closed() => (),
            () = self.streams(&link, forward) => (),
            _ = self.requests(&link, &mut h3, &mut stops, None) => (),
            () = sessions.run(&link.quic.conn, Some(context)), if self.datagrams_enabled() => (),
        }
        drop(h3);
        Ok(())
    }

    fn datagrams_enabled(&self) -> bool {
        self.validator.is_some() || self.users.is_some()
    }

    // Shared-token authorization succeeds without a proxy identity.
    fn authorize(
        &self,
        req: &Request<()>,
        authenticated: bool,
    ) -> Option<Option<HysteriaIdentity>> {
        if req.method() != Method::POST
            || req.uri().path() != "/auth"
            || req.uri().authority().map(|v| v.as_str()) != Some("hysteria")
        {
            return None;
        }
        if authenticated {
            // Repeat auth reports the original connection's capabilities;
            // it cannot replace the identity or renegotiate congestion.
            return Some(None);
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

    async fn requests(
        &self,
        link: &Link,
        http: &mut Http3,
        stops: &mut mpsc::Receiver<http3::Stopped>,
        authenticating: Option<&tokio::sync::Notify>,
    ) -> Result<Option<HysteriaIdentity>, TransportError> {
        let mut pending = FuturesUnordered::new();
        loop {
            tokio::select! {
                next = http.accept(), if pending.len() < 16 => {
                    let Some(resolver) = next? else { return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()) };
                    let stopped = stops.try_recv().map_err(io::Error::other)?;
                    let request = self.request(link, resolver, authenticating);
                    pending.push(async {
                        tokio::select! {
                            () = stopped => Ok(None),
                            result = request => result,
                        }
                    });
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    if let Ok(Some(identity)) = result && authenticating.is_some() {
                        return Ok(identity);
                    }
                }
            }
        }
    }

    async fn request(
        &self,
        link: &Link,
        resolver: RequestResolver<http3::Connection, Bytes>,
        authenticating: Option<&tokio::sync::Notify>,
    ) -> Result<Option<Option<HysteriaIdentity>>, TransportError> {
        let (req, mut stream) = if matches!(&self.settings.masq, Masquerade::Proxy(_)) {
            resolve_proxy_request(resolver).await?
        } else {
            resolver.resolve_request().await?
        };
        // Reject connection-specific fields before auth or masquerade can
        // interpret them as an HTTP/1.1 Upgrade.
        if H3_CONNECTION_FIELDS
            .iter()
            .any(|name| req.headers().contains_key(name))
        {
            stream.stop_sending(Code::H3_MESSAGE_ERROR);
            stream.stop_stream(Code::H3_MESSAGE_ERROR);
            return Ok(None);
        }
        if let Some(identity) = self.authorize(&req, authenticating.is_none()) {
            if authenticating.is_some() {
                link.quic.authenticated(remote_rx(req.headers()));
            }
            let response = Response::builder()
                .status(AUTH_OK)
                .header(
                    UDP,
                    if self.datagrams_enabled() {
                        "true"
                    } else {
                        "false"
                    },
                )
                .header(RX, link.quic.brutal_down())
                .header(PADDING, padding())
                .body(())
                .map_err(io::Error::other)?;
            stream.send_response(response).await?;
            stream.finish().await?;
            return Ok(Some(identity));
        }
        if let Ok(_permit) = self.covers.try_acquire() {
            if let Some(notify) = authenticating
                && matches!(
                    self.settings.masq,
                    Masquerade::Files { .. } | Masquerade::Proxy(_)
                )
            {
                notify.notify_one();
            }
            self.settings
                .masq
                .serve(req, stream, link.quic.conn.remote_address().ip())
                .await?;
        }
        Ok(None)
    }

    async fn streams(&self, link: &Arc<Link>, forward: mpsc::Sender<http3::Bidi>) {
        let mut pending = FuturesUnordered::new();
        loop {
            tokio::select! {
                incoming = link.quic.conn.accept_bi(), if pending.len() < 32 => {
                    let Ok((tx, rx)) = incoming else { break };
                    pending.push(timeout(self.budget, dispatch(tx,rx)));
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    match result {
                        Ok(Some(Dispatch::Tcp(tx, rx))) => {
                            if self.out.send(Ok(link.tcp(tx, rx, &self.cancel))).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(Dispatch::Headers(tx, rx))) => {
                            let _ = forward.try_send(http3::Bidi::prefixed(tx, rx, Bytes::from_static(&[1])));
                        }
                        _ => (),
                    }
                }
            }
        }
    }
}

async fn resolve_proxy_request(
    mut resolver: RequestResolver<http3::Connection, Bytes>,
) -> Result<(Request<()>, RequestStream), StreamError> {
    let mut first = poll_fn(|cx| resolver.frame_stream.poll_next(cx)).await;
    if let Ok(Some(Frame::Headers(block))) = &mut first
        && let Some(normalized) = normalize_connect_protocol(block.clone())
    {
        *block = normalized;
    }
    resolver.accept_with_frame(first)?.resolve().await
}

fn normalize_connect_protocol(mut block: Bytes) -> Option<Bytes> {
    let mut fields = qpack::decode_stateless(&mut block, MAX_HEADERS)
        .ok()?
        .fields;
    let field = |name: &[u8]| fields.iter().find(|field| field.name.as_ref() == name);
    if field(b":method")?.value.as_ref() != b"CONNECT"
        || [b":authority".as_slice(), b":scheme", b":path"]
            .iter()
            .any(|name| field(name).is_none_or(|field| field.value.is_empty()))
    {
        return None;
    }
    let mut protocols = fields
        .iter_mut()
        .filter(|field| field.name.as_ref() == b":protocol");
    let protocol = protocols.next()?;
    if protocols.next().is_some()
        || HeaderName::from_bytes(&protocol.value).is_err()
        || str::from_utf8(&protocol.value)
            .ok()?
            .parse::<Protocol>()
            .is_ok()
    {
        return None;
    }

    // quic-go accepts any token, but h3 models a fixed set of protocols.
    // The proxy rejects every CONNECT regardless of protocol, so use a known
    // marker for otherwise valid extended CONNECT requests.
    protocol.value = b"websocket".as_slice().into();
    let mut normalized = BytesMut::new();
    qpack::encode_stateless(&mut normalized, fields).ok()?;
    Some(normalized.freeze())
}

enum Dispatch {
    Tcp(SendStream, RecvStream),
    Headers(SendStream, RecvStream),
}

async fn dispatch(mut tx: SendStream, mut rx: RecvStream) -> Option<Dispatch> {
    let mut buf = [0; VarInt::MAX_SIZE];
    rx.read_exact(&mut buf[..1]).await.ok()?;
    let n = 1 << (buf[0] >> 6);
    rx.read_exact(&mut buf[1..n]).await.ok()?;
    match VarInt::decode(&mut &buf[..n]).ok()?.into_inner() {
        TCP_REQUEST => Some(Dispatch::Tcp(tx, rx)),
        1 => Some(Dispatch::Headers(tx, rx)),
        _ => {
            let _ = tx.reset(0x105u32.into());
            None
        }
    }
}
