//! Multiplexed HTTP/2 CONNECT over an already negotiated proxy transport.

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use bytes::Bytes;
use h2::{
    RecvStream, SendStream,
    client::{Builder, SendRequest},
};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::timeout,
};
use xrustcore_net::{Destination, Network};

use super::{
    HttpError, HttpProxyClientConfig, HttpProxyError, encode_basic_authorization,
    request::format_authority,
};
use crate::{ProxyError, timed};

const DATA_CHUNK: usize = 16 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const HANDSHAKE: &str = "HTTP/2 proxy handshake";

/// Browser family selected by the proxy's TLS fingerprint.
#[derive(Clone, Copy, Debug, Default)]
pub enum Browser {
    #[default]
    Chromium,
    Firefox,
    Safari,
}

impl Browser {
    pub fn from_fingerprint(fingerprint: &str) -> Self {
        if fingerprint == "firefox" || fingerprint.starts_with("hellofirefox_") {
            Self::Firefox
        } else if fingerprint == "safari" || fingerprint.starts_with("hellosafari_") {
            Self::Safari
        } else {
            Self::Chromium
        }
    }

    pub fn user_agent_alias(self) -> &'static str {
        match self {
            Self::Chromium => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }

    fn builder(self) -> Builder {
        let mut builder = Builder::new();
        builder.enable_push(false);
        // Match the initial receive windows and settings the h2 API can
        // express. h2 uses its standard HPACK and frame ordering.
        match self {
            Self::Chromium => {
                builder
                    .header_table_size(64 * 1024)
                    .initial_window_size(6 << 20)
                    .initial_connection_window_size(15 << 20)
                    .max_header_list_size(256 << 10);
            }
            Self::Firefox => {
                builder
                    .header_table_size(64 * 1024)
                    .initial_window_size(128 << 10)
                    .initial_connection_window_size(12 << 20)
                    .max_frame_size(16 << 10);
            }
            Self::Safari => {
                builder
                    .initial_window_size(2 << 20)
                    .initial_connection_window_size(10 << 20)
                    .max_concurrent_streams(100);
            }
        }
        builder
    }
}

/// A request handle for a reusable HTTP/2 proxy connection.
///
/// The driver exits when the transport fails, the owner signals `closed`, or
/// the last request handle and tunnel stream are dropped.
pub struct Http2ProxyConnection {
    send: SendRequest<Bytes>,
    active: watch::Sender<usize>,
}

impl Http2ProxyConnection {
    pub async fn handshake<S>(
        stream: S,
        browser: Browser,
        budget: Duration,
        closed: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Self, ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send, connection) = timed(budget, HANDSHAKE, async {
            Ok(browser.builder().handshake(stream).await?)
        })
        .await?;
        let (active, activity) = watch::channel(0);
        tokio::spawn(async move {
            tokio::select! {
                _ = connection => {}
                () = closed => {}
                () = expire_idle(activity) => {}
            }
        });
        Ok(Self { send, active })
    }

    /// Whether the connection has room for another request and is not draining.
    pub fn accepts_requests(&self) -> bool {
        *self.active.borrow() < self.send.current_max_send_streams()
            && matches!(
                self.send
                    .clone()
                    .poll_ready(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(()))
            )
    }

    /// Reserve a slot while holding the caller's cache lock.
    pub fn request(&self) -> Http2ProxyRequest {
        self.active.send_modify(|count| *count += 1);
        Http2ProxyRequest {
            send: self.send.clone(),
            lease: Lease(self.active.clone()),
        }
    }

    pub async fn connect(
        &self,
        config: &HttpProxyClientConfig,
        target: &Destination,
        first_payload: &[u8],
    ) -> Result<Http2ProxyStream, ProxyError> {
        self.request().connect(config, target, first_payload).await
    }
}

async fn expire_idle(mut activity: watch::Receiver<usize>) {
    loop {
        let idle = *activity.borrow_and_update() == 0;
        let changed = if idle {
            match timeout(IDLE_TIMEOUT, activity.changed()).await {
                Err(_) => return,
                Ok(changed) => changed,
            }
        } else {
            activity.changed().await
        };
        if changed.is_err() {
            break;
        }
    }
    // On the last owner's drop, let h2 drive its own shutdown.
    std::future::pending().await
}

struct Lease(watch::Sender<usize>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// One reservation for a CONNECT request on an HTTP/2 carrier.
pub struct Http2ProxyRequest {
    send: SendRequest<Bytes>,
    lease: Lease,
}

impl Http2ProxyRequest {
    pub async fn connect(
        self,
        config: &HttpProxyClientConfig,
        target: &Destination,
        first_payload: &[u8],
    ) -> Result<Http2ProxyStream, ProxyError> {
        let request = connect_request(config, target)?;
        timed(config.timeout, HANDSHAKE, async {
            let mut handle = self.send.ready().await?;
            let (response, mut send) = handle.send_request(request, false)?;
            // Some proxies consume initial DATA while setting up the tunnel.
            // Check the response concurrently so a rejection cancels the send.
            let (recv, ()) = tokio::try_join!(
                async {
                    let response = response.await?;
                    let status = response.status();
                    if status != StatusCode::OK {
                        let reason = status.canonical_reason().unwrap_or_default().into();
                        return Err(HttpProxyError::from_status(status.as_u16(), reason).into());
                    }
                    Ok(response.into_body())
                },
                async {
                    let mut remaining = first_payload;
                    while !remaining.is_empty() {
                        let written =
                            poll_fn(|cx| poll_write_data(&mut send, cx, remaining)).await?;
                        remaining = &remaining[written..];
                    }
                    Ok::<(), ProxyError>(())
                },
            )?;
            Ok(Http2ProxyStream {
                send: Some(send),
                recv: Some(recv),
                buffered: Bytes::new(),
                _lease: self.lease,
            })
        })
        .await
    }
}

fn connect_request(
    config: &HttpProxyClientConfig,
    target: &Destination,
) -> Result<Request<()>, ProxyError> {
    if target.network != Network::Tcp {
        return Err(ProxyError::Unsupported("HTTP proxy non-TCP destination"));
    }
    let authority = format_authority(&target.address, Some(target.port))?;
    let mut request = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::CONNECT)
        .uri(authority)
        .body(())
        .map_err(|_| HttpError::InvalidRequestTarget)?;
    let headers = request.headers_mut();
    if let Some(auth) = &config.auth {
        let value = encode_basic_authorization(auth);
        headers.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_str(&value).map_err(|_| HttpError::InvalidHeaderValue)?,
        );
    }
    for header in config.headers.entries() {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| HttpError::InvalidHeaderName)?;
        match name.as_str() {
            "host" | "content-length" | "connection" | "proxy-connection" | "keep-alive"
            | "transfer-encoding" | "upgrade" => continue,
            "user-agent" if header.value.is_empty() => {
                headers.remove(&name);
                continue;
            }
            _ => {}
        }
        let value =
            HeaderValue::from_str(&header.value).map_err(|_| HttpError::InvalidHeaderValue)?;
        headers.insert(name, value);
    }
    if !config.headers.contains("user-agent") {
        headers.insert(
            http::header::USER_AGENT,
            HeaderValue::from_static("Go-http-client/2.0"),
        );
    }
    if let Some(auth) = headers.get_mut(http::header::PROXY_AUTHORIZATION) {
        auth.set_sensitive(true);
    }
    Ok(request)
}

/// Byte stream backed by one HTTP/2 CONNECT request and response.
pub struct Http2ProxyStream {
    send: Option<SendStream<Bytes>>,
    recv: Option<RecvStream>,
    buffered: Bytes,
    _lease: Lease,
}

impl AsyncRead for Http2ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        let Some(recv) = &mut this.recv else {
            return Poll::Ready(Ok(()));
        };
        while this.buffered.is_empty() {
            match ready!(recv.poll_data(cx)) {
                Some(Ok(bytes)) => this.buffered = bytes,
                Some(Err(error)) => return Poll::Ready(Err(h2_io(error))),
                None => {
                    this.recv = None;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let len = output.remaining().min(this.buffered.len());
        recv.flow_control().release_capacity(len).map_err(h2_io)?;
        output.put_slice(&this.buffered.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http2ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let send = self.send.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        poll_write_data(send, cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // As with a socket write, h2 owns accepted data; the driver sends it
        // independently of subsequent polls of this stream.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(mut send) = self.send.take() {
            send.send_data(Bytes::new(), true).map_err(h2_io)?;
        }
        Poll::Ready(Ok(()))
    }
}

fn poll_write_data(
    send: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    bytes: &[u8],
) -> Poll<io::Result<usize>> {
    let len = bytes.len().min(DATA_CHUNK);
    if len == 0 {
        return Poll::Ready(Ok(0));
    }
    send.reserve_capacity(len);
    while send.capacity() == 0 {
        ready!(send.poll_capacity(cx))
            .ok_or(io::ErrorKind::BrokenPipe)?
            .map_err(h2_io)?;
    }
    let len = len.min(send.capacity());
    send.send_data(Bytes::copy_from_slice(&bytes[..len]), false)
        .map_err(h2_io)?;
    Poll::Ready(Ok(len))
}

fn h2_io(error: h2::Error) -> io::Error {
    let kind = error
        .get_io()
        .map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
    io::Error::new(kind, error)
}
