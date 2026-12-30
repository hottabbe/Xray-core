use std::sync::Arc;

use h2::{
    Reason, RecvStream,
    server::{self, SendResponse},
};
use http::{
    HeaderValue, Method, Request, Response, StatusCode, Version,
    header::{CONTENT_TYPE, TE},
};
use tokio::sync::mpsc;
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    CONNECTION_WINDOW, CONTENT, Grpc, MAX_HEADERS, MESSAGE, STATUS, Settings,
    connection::{Connection, Data, Keepalive, Socket},
    identity,
    stream::Stream,
    valid_content,
};
use crate::{
    BoxStream, ListenContext, Listener, SecurityType, StreamListener, TransportError,
    http_common::{Accepted, forwarded, multiplex, take_xff},
    raw,
};

type Channel = server::Connection<Socket, Data>;

#[derive(Clone)]
struct Server {
    settings: Arc<Settings>,
    security: SecurityType,
    trusted: Arc<[String]>,
    streams: mpsc::Sender<Accepted>,
    cancel: CancellationToken,
}

#[async_trait]
impl StreamListener for Grpc {
    async fn listen(&self, mut ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let settings = Arc::new(Settings::parse(&ctx.stream_config)?);
        let security = ctx.stream_config.security_type;
        let trusted = if ctx.stream_config.sockopt.is_some() {
            Arc::make_mut(&mut ctx.stream_config)
                .sockopt
                .as_mut()
                .map(take_xff)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        multiplex(ctx, |streams, cancel| {
            Arc::new(Server {
                settings,
                security,
                trusted: trusted.into(),
                streams,
                cancel,
            })
        })
        .await
    }
}

#[async_trait]
impl raw::Acceptor for Server {
    async fn accept(&self, socket: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let (shared, socket) = Connection::new(socket, self.security)?;
        let mut channel = server::Builder::new()
            .max_header_list_size(MAX_HEADERS)
            .max_concurrent_streams(128)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .handshake(socket)
            .await?;
        let Some(first) = channel.accept().await else {
            return Ok(None);
        };
        let (req, respond) = first?;
        self.route(&shared, req, respond);
        let server = self.clone();
        tokio::spawn(async move {
            let keepalive = Keepalive::new(&server.settings.config, true);
            let monitor = keepalive.monitor(channel.ping_pong(), shared.clone());
            tokio::select! {
                () = monitor => (),
                () = server.serve(channel, shared) => (),
            }
        });
        Ok(None)
    }
}

impl Server {
    async fn serve(&self, mut channel: Channel, shared: Arc<Connection>) {
        let mut draining = false;
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled(), if !draining => {
                    // Issued streams remain independent of Listener::drop.
                    channel.graceful_shutdown();
                    draining = true;
                }
                next = channel.accept() => match next {
                    Some(Ok((_, mut respond))) if draining => respond.send_reset(Reason::REFUSED_STREAM),
                    Some(Ok((req, respond))) => self.route(&shared, req, respond),
                    _ => return,
                }
            }
        }
    }

    fn route(
        &self,
        shared: &Arc<Connection>,
        req: Request<RecvStream>,
        mut respond: SendResponse<Data>,
    ) {
        if req.method() != Method::POST {
            return reject(
                respond,
                StatusCode::METHOD_NOT_ALLOWED,
                "12",
                "expected POST",
            );
        }
        let headers = req.headers();
        if !valid_content(headers) {
            return reject(
                respond,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "3",
                "invalid content-type",
            );
        }
        if headers
            .get(TE)
            .is_none_or(|v| !v.as_bytes().eq_ignore_ascii_case(b"trailers"))
            || headers.get_all(TE).iter().count() != 1
        {
            return reject(
                respond,
                StatusCode::BAD_REQUEST,
                "3",
                "expected te: trailers",
            );
        }
        if !identity(headers) {
            return reject(respond, StatusCode::OK, "12", "unsupported grpc-encoding");
        }
        let path = req.uri().path_and_query().map_or("", |v| v.as_str());
        let Some(mode) = self.settings.mode(path) else {
            return reject(respond, StatusCode::OK, "12", "unknown service or method");
        };
        // Never block the connection driver (including WINDOW_UPDATEs and
        // PINGs for existing streams) on a busy application.
        let Ok(permit) = self.streams.try_reserve() else {
            return reject(respond, StatusCode::OK, "8", "accept queue full");
        };
        let peer = forwarded(headers, &self.trusted);
        if let Ok(send) = respond.send_response(response(), false) {
            permit.send(Ok(Stream::server(
                shared.clone(),
                mode,
                req.into_body(),
                send,
                peer,
            )));
        }
    }
}

fn response() -> Response<()> {
    let mut res = Response::new(());
    *res.version_mut() = Version::HTTP_2;
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(CONTENT));
    res
}

fn reject(
    mut respond: SendResponse<Data>,
    status: StatusCode,
    code: &'static str,
    message: &'static str,
) {
    let mut res = response();
    *res.status_mut() = status;
    res.headers_mut()
        .insert(STATUS, HeaderValue::from_static(code));
    res.headers_mut()
        .insert(MESSAGE, HeaderValue::from_static(message));
    let _ = respond.send_response(res, true); // trailers-only; the next RPC is independent
}
