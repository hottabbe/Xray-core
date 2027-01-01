//! Minimal HTTP/2 CONNECT-IP transport built on the `h2` crate.

mod lifecycle;
#[cfg(test)]
mod tests;

use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream, client::SendRequest, ext::Protocol, server::SendResponse};
use http::{Method, Request, Response, StatusCode, Uri};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    MasqueConn, MasqueReject, MasqueRequest, MasqueRequestFilter, TransportShutdown,
    config::{
        self, H2_CONNECTION_WINDOW, H2_MAX_CONCURRENT_STREAMS, H2_MAX_HEADER_LIST_SIZE,
        H2_STREAM_WINDOW, Settings,
    },
    server::PendingTunnel,
};
use crate::{
    BoxStream, TransportError,
    connectip::{
        ConnectIpConn, HTTP3_EXCESSIVE_LOAD, HTTP3_NO_ERROR, HTTP3_REQUEST_CANCELLED, TunnelRead,
        TunnelWrite,
    },
    stream::StreamAddr,
};
use lifecycle::Activity;

pub(crate) struct H2Read {
    stream: RecvStream,
    pending: Bytes,
}

#[async_trait]
impl TunnelRead for H2Read {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // An empty DATA frame without END_STREAM does not signal EOF.
        while self.pending.is_empty() {
            match self.stream.data().await {
                Some(Ok(data)) => self.pending = data,
                Some(Err(error)) if error.is_reset() => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, error));
                }
                Some(Err(error)) => return Err(io::Error::other(error)),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.advance(n);
        self.stream
            .flow_control()
            .release_capacity(n)
            .map_err(io::Error::other)?;
        Ok(n)
    }
}

pub(crate) struct H2Write {
    stream: SendStream<Bytes>,
}

#[async_trait]
impl TunnelWrite for H2Write {
    async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let want = data.len().min(64 * 1024);
            self.stream.reserve_capacity(want);
            let capacity = std::future::poll_fn(|cx| self.stream.poll_capacity(cx))
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
                .map_err(io::Error::other)?;
            if capacity == 0 {
                tokio::task::yield_now().await;
                continue;
            }
            let n = capacity.min(want);
            self.stream
                .send_data(Bytes::copy_from_slice(&data[..n]), false)
                .map_err(io::Error::other)?;
            data = &data[n..];
        }
        Ok(())
    }

    async fn finish(&mut self) -> io::Result<()> {
        self.stream
            .send_data(Bytes::new(), true)
            .map_err(io::Error::other)
    }

    fn cancel_write(&mut self, code: u64) {
        let reason = if code == HTTP3_NO_ERROR {
            h2::Reason::NO_ERROR
        } else if code == HTTP3_EXCESSIVE_LOAD {
            h2::Reason::ENHANCE_YOUR_CALM
        } else if code == HTTP3_REQUEST_CANCELLED {
            h2::Reason::CANCEL
        } else {
            h2::Reason::PROTOCOL_ERROR
        };
        self.stream.send_reset(reason);
    }
}

pub(crate) struct H2Client {
    ready: Option<oneshot::Receiver<(SendRequest<Bytes>, bool)>>,
    driver: Option<JoinHandle<()>>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

impl H2Client {
    pub(crate) async fn handshake<S>(
        stream: S,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        settings: &Settings,
        cancel: CancellationToken,
    ) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut builder = h2::client::Builder::new();
        builder
            .header_table_size(64 << 10)
            .enable_push(false)
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .max_concurrent_reset_streams(64);
        let (activity, stream) = Activity::observe(stream, false);
        let (sender, mut connection): (SendRequest<Bytes>, _) = builder
            .handshake(stream)
            .await
            .map_err(TransportError::Http2)?;
        let (notify, ready) = oneshot::channel();
        let period = settings.h2_keep_alive;
        let driver = tokio::spawn(async move {
            let mut initial = Some((sender, notify));
            let drive = poll_fn(|cx| {
                let result = Pin::new(&mut connection).poll(cx);
                if result.is_pending()
                    && activity.settings_applied()
                    && let Some((sender, notify)) = initial.take()
                {
                    let enabled = sender.is_extended_connect_protocol_enabled();
                    let _ = notify.send((sender, enabled));
                }
                result
            });
            tokio::select! {
                biased;
                () = cancel.cancelled() => (),
                () = activity.client(period) => (),
                _ = drive => (),
            }
        });
        Ok(Self {
            ready: Some(ready),
            driver: Some(driver),
            local,
            remote,
        })
    }

    pub(crate) async fn connect(
        &mut self,
        settings: &Settings,
        server_name: &str,
        port: u16,
        cancel: CancellationToken,
    ) -> Result<MasqueConn, TransportError> {
        let built = config::client_request(settings, server_name, port)?;
        let warp = built.warp;
        let uri: Uri = if warp {
            format!("https://{}", built.authority)
                .parse()
                .map_err(|_| TransportError::InvalidConfig("invalid MASQUE authority"))?
        } else {
            format!("https://{}{}", built.authority, built.h3_path)
                .parse()
                .map_err(|_| TransportError::InvalidConfig("invalid MASQUE request URI"))?
        };
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(())
            .map_err(|_| TransportError::InvalidConfig("invalid MASQUE request"))?;
        if !warp {
            request
                .extensions_mut()
                .insert(Protocol::from("connect-ip"));
        }
        *request.headers_mut() = built.headers.clone();

        let ready = self
            .ready
            .take()
            .ok_or(TransportError::InvalidConfig("HTTP/2 client already used"))?;
        let (mut sender, enabled) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = ready => result.map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?,
        };
        if !warp && !enabled {
            return Err(TransportError::InvalidConfig(
                "HTTP/2 server did not enable extended CONNECT",
            ));
        }
        let (response_future, send_stream) = sender
            .send_request(request, false)
            .map_err(TransportError::Http2)?;
        let response = response_future.await.map_err(TransportError::Http2)?;
        let status = response.status();
        if !status.is_success() {
            return Err(TransportError::HttpStatus(status.as_u16()));
        }
        let recv_stream = response.into_body();
        let ip = ConnectIpConn::new(
            Box::new(H2Read {
                stream: recv_stream,
                pending: Bytes::new(),
            }),
            Box::new(H2Write {
                stream: send_stream,
            }),
            None,
            warp,
        );
        let request = MasqueRequest {
            method: "CONNECT".into(),
            protocol: if warp {
                "cf-connect-ip".into()
            } else {
                "connect-ip".into()
            },
            path: built.h3_path,
            authority: built.authority,
            headers: built.headers,
            warp,
        };
        let conn = MasqueConn::new(ip, self.local, self.remote, Vec::new(), Some(request));
        conn.set_shutdown(TransportShutdown::H2 {
            cancel,
            driver: self.driver.take(),
        });
        Ok(conn)
    }
}

impl Drop for H2Client {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
    }
}

fn socket_addr(addr: Option<StreamAddr>) -> Option<SocketAddr> {
    match addr {
        Some(StreamAddr::Ip(addr)) => Some(addr),
        _ => None,
    }
}

/// Serve one HTTP/2 connection, spawning a handler for each request.
pub(super) async fn serve_connection(
    stream: BoxStream,
    settings: Arc<Settings>,
    out: mpsc::Sender<PendingTunnel>,
    cancel: CancellationToken,
    budget: Duration,
    filter: Option<MasqueRequestFilter>,
) {
    let local = socket_addr(stream.local_addr().ok().flatten());
    let remote = socket_addr(stream.peer_addr().ok().flatten());
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    builder.enable_connect_protocol();
    let (activity, stream) = Activity::observe(stream, true);
    let handshake = builder.handshake::<_, Bytes>(stream);
    let mut connection = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = timeout(budget, handshake) => match result {
            Ok(Ok(connection)) => connection,
            _ => return,
        }
    };
    let cancel = cancel.child_token();
    let _guard = cancel.clone().drop_guard();
    let monitor = activity.server();
    tokio::pin!(monitor);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = &mut monitor => break,
            next = connection.accept() => {
                let Some(result) = next else { break };
                let Ok((request, respond)) = result else { break };
                let settings = settings.clone();
                let out = out.clone();
                let cancel = cancel.clone();
                let filter = filter.clone();
                tokio::spawn(async move {
                    handle_request(
                        request, respond, settings, out, local, remote, cancel, filter,
                    )
                    .await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_request(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    settings: Arc<Settings>,
    out: mpsc::Sender<PendingTunnel>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    cancel: CancellationToken,
    filter: Option<MasqueRequestFilter>,
) {
    let method = request.method().clone();
    let protocol = request
        .extensions()
        .get::<Protocol>()
        .map(|p| p.as_str().to_owned());
    let uri = request.uri().clone();
    let authority = uri
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            request
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let path = uri.path().to_owned();
    let query = uri.query().map(str::to_owned);
    let headers = request.headers().clone();
    let validated = match config::validate_request(
        &settings,
        config::RequestHead {
            method: &method,
            protocol: protocol.as_deref(),
            path: &path,
            query: query.as_deref(),
            authority: &authority,
            headers: &headers,
            h3: false,
        },
    ) {
        Ok(validated) => validated,
        Err(reject) => {
            reject_status(&mut respond, reject.status()).await;
            return;
        }
    };
    let request_meta = MasqueRequest {
        method: method.to_string(),
        protocol: validated.protocol,
        path: validated.path,
        authority: validated.authority,
        headers,
        warp: validated.warp,
    };
    if cancel.is_cancelled() {
        return;
    }
    let accept = match filter.map(|filter| filter(&request_meta)).transpose() {
        Ok(accept) => accept.unwrap_or_default(),
        Err(reject) => {
            reject_response(&mut respond, &reject).await;
            return;
        }
    };
    let permit = match out.try_reserve() {
        Ok(permit) => permit,
        Err(_) => {
            reject_status(&mut respond, StatusCode::SERVICE_UNAVAILABLE).await;
            return;
        }
    };
    if cancel.is_cancelled() {
        return;
    }
    let response = Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap_or_else(|_| Response::new(()));
    let send_stream = match respond.send_response(response, false) {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let body = request.into_body();
    let ip = ConnectIpConn::new(
        Box::new(H2Read {
            stream: body,
            pending: Bytes::new(),
        }),
        Box::new(H2Write {
            stream: send_stream,
        }),
        None,
        request_meta.warp,
    );
    let conn =
        MasqueConn::new(ip, local, remote, Vec::new(), Some(request_meta)).with_accept(accept);
    PendingTunnel::publish(permit, conn, cancel).await;
}

async fn reject_status(respond: &mut SendResponse<Bytes>, status: StatusCode) {
    let response = Response::builder()
        .status(status)
        .body(())
        .unwrap_or_else(|_| Response::new(()));
    let _ = respond.send_response(response, true);
}

async fn reject_response(respond: &mut SendResponse<Bytes>, reject: &MasqueReject) {
    let status = StatusCode::from_u16(reject.status).unwrap_or(StatusCode::BAD_REQUEST);
    let mut builder = Response::builder().status(status);
    for (name, value) in &reject.headers {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let response = builder.body(()).unwrap_or_else(|_| Response::new(()));
    let _ = respond.send_response(response, true);
}
