//! VLESS Mux (`0x03`) integration helpers.
//!
//! A VLESS connection carrying the Mux command has no address on the wire:
//! the client sends a plain VLESS header with command `0x03` and the server
//! answers with the regular VLESS response header, after which the byte stream
//! carries `mux.cool` frames. The helpers here connect that stream to the
//! asynchronous mux layer in `xrustcore-mux`.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, join, split};
use xrustcore_mux::{
    BoxStream as MuxBoxStream, MuxClient, MuxConnector, MuxOptions, MuxSessionError,
};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION,
    client::{VlessClientConfig, read_response_header},
    encode_request_header,
};
use crate::{Connector, ProxyError, timed};

/// Client type for a multiplexed plain VLESS session.
///
/// Alias of [`xrustcore_mux::MuxClient`]: call
/// [`MuxClient::open_stream`] to open logical TCP streams over the carrier.
pub type VlessMuxClient<S> = MuxClient<S>;

/// Adapts an [`xrustcore_proxy::Connector`] to [`MuxConnector`].
///
/// The mux server calls [`Connector::connect`] for every accepted logical
/// `New` frame and wraps the returned stream as a mux target stream. Only TCP
/// destinations are accepted; UDP/XUDP targets are rejected before dialing.
pub struct ProxyMuxConnector<C: Connector + ?Sized> {
    connector: Arc<C>,
}

impl<C: Connector + ?Sized> ProxyMuxConnector<C> {
    /// Wraps an existing outbound connector.
    pub fn new(connector: Arc<C>) -> Self {
        Self { connector }
    }

    /// Returns the wrapped connector.
    pub fn get_ref(&self) -> &Arc<C> {
        &self.connector
    }
}

#[async_trait]
impl<C: Connector + ?Sized> MuxConnector for ProxyMuxConnector<C> {
    async fn connect(&self, dest: Destination) -> Result<MuxBoxStream, MuxSessionError> {
        if dest.network != Network::Tcp {
            return Err(MuxSessionError::UnsupportedNetwork(dest.network));
        }
        let stream = self
            .connector
            .connect(dest)
            .await
            .map_err(|error| MuxSessionError::Connect(error.to_string()))?;
        let boxed: MuxBoxStream = Box::new(stream);
        Ok(boxed)
    }
}

fn mux_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain("v1.mux.cool".to_owned()),
        port: Port::default(),
    }
}

/// Performs the plain VLESS Mux handshake with client-default mux options.
///
/// Sends a Mux (`0x03`) request header (no address field, matching Go), reads
/// and validates the VLESS response header, and wraps the stream in a
/// [`MuxClient`]. Any bytes after the response header stay in `stream` and are
/// consumed by the mux reader, so early frames are not lost.
///
/// The handshake timeout comes from [`VlessClientConfig::handshake_timeout`].
/// A non-empty user flow is rejected before writing anything. UDP/XUDP mux
/// streams are not implemented yet: [`MuxClient::open_stream`] rejects
/// non-TCP targets with [`MuxSessionError::UnsupportedNetwork`].
pub async fn connect_vless_mux<S>(
    stream: S,
    config: &VlessClientConfig,
) -> Result<MuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vless_mux_with_options(stream, config, MuxOptions::client_default()).await
}

/// Performs the plain VLESS Mux handshake with explicit [`MuxOptions`].
///
/// `options` configures the resulting [`MuxClient`] carrier (maximum logical
/// streams, idle timeout, keepalive interval, queue limits and cancellation).
pub async fn connect_vless_mux_with_options<S>(
    mut stream: S,
    config: &VlessClientConfig,
    options: MuxOptions,
) -> Result<MuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    write_mux_request(&mut stream, config).await?;
    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(MuxClient::new(stream, options))
}

/// An optimistic VLESS Mux carrier with a pending response header.
pub type OptimisticMuxClient = MuxClient<MuxBoxStream>;

/// Sends the Mux request before starting independent frame reads and writes.
///
/// Some VLESS servers (including Go Xray) prefix the first downlink frame
/// with the response header. Waiting for the header before sending `New`
/// would prevent those servers from ever dialing the target. Here the reader
/// validates the header under the handshake deadline before consuming any mux
/// frames. Rejection, malformed headers and timeouts fail the carrier and its
/// logical streams, possibly after the caller has started sending data.
pub async fn connect_vless_mux_optimistic<S>(
    mut stream: S,
    config: &VlessClientConfig,
    options: MuxOptions,
) -> Result<OptimisticMuxClient, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    write_mux_request(&mut stream, config).await?;
    let (mut reader, writer) = split(stream);
    let budget = config.handshake_timeout;
    let response = ResponseReader::Pending(Box::pin(async move {
        timed(budget, "VLESS response", read_response_header(&mut reader))
            .await
            .map_err(|error| io::Error::other(format!("VLESS Mux response: {error}")))?;
        Ok(reader)
    }));
    Ok(MuxClient::new(Box::new(join(response, writer)), options))
}

async fn write_mux_request<S>(stream: &mut S, config: &VlessClientConfig) -> Result<(), ProxyError>
where
    S: AsyncWrite + Unpin,
{
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }

    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons: Addons::default(),
        command: RequestCommand::Mux,
        destination: mux_destination(),
    };
    let mut request_wire = Vec::new();
    encode_request_header(&header, &mut request_wire)?;

    timed(config.handshake_timeout, "VLESS request", async {
        stream.write_all(&request_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

enum ResponseReader<R> {
    Pending(Pin<Box<dyn Future<Output = io::Result<R>> + Send>>),
    Ready(R),
    Failed,
}

impl<R: AsyncRead + Unpin> AsyncRead for ResponseReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Self::Pending(response) = this {
            match std::task::ready!(response.as_mut().poll(cx)) {
                Ok(reader) => *this = Self::Ready(reader),
                Err(error) => {
                    *this = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match this {
            Self::Ready(reader) => Pin::new(reader).poll_read(cx, buf),
            _ => Poll::Ready(Err(io::Error::other("VLESS Mux response failed"))),
        }
    }
}

/// Stream wrapper that serves bytes retained from the VLESS request read
/// before delegating to the inner stream.
///
/// The VLESS request header parser reads ahead; for a Mux connection those
/// bytes are the first `mux.cool` frames and must be fed to the mux server
/// before anything else.
pub(super) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(super) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let remaining = &this.prefix[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
