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
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, join, split},
    net::{UdpSocket, lookup_host},
};
use xrustcore_mux::{
    BoxStream as MuxBoxStream, BoxUdpSession, MuxClient, MuxConnector, MuxOptions, MuxSessionError,
    UdpConnector, UdpSession,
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

/// Direct (local OS socket) UDP connector for VLESS mux XUDP sessions.
///
/// Opens one IPv4 and, when available, one IPv6 wildcard UDP socket per XUDP
/// flow. `send_to` resolves domains with the system resolver and sends via
/// the matching address-family socket; `recv_from` reports the source address
/// so the mux server can put it into the reply frame metadata. This mirrors
/// the direct UDP path used by the plain VLESS UDP handler and is intended as
/// the default adapter for loopback and local direct UDP proxying; runtime
/// policy (firewall/routing/DNS strategy) can supply its own [`UdpConnector`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectUdpConnector;

impl DirectUdpConnector {
    /// Creates a direct UDP connector.
    pub const fn new() -> Self {
        Self
    }
}

struct DirectUdpSession {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
}

#[async_trait]
impl UdpConnector for DirectUdpConnector {
    async fn connect_udp(
        &self,
        initial_target: Destination,
    ) -> Result<BoxUdpSession, MuxSessionError> {
        if initial_target.network != Network::Udp {
            return Err(MuxSessionError::UnsupportedNetwork(initial_target.network));
        }
        let v4 = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(MuxSessionError::Io)?;
        let v6 = UdpSocket::bind("[::]:0").await.ok();
        Ok(Box::new(DirectUdpSession { v4, v6 }))
    }
}

fn udp_source_destination(address: SocketAddr) -> Result<Destination, MuxSessionError> {
    Destination::new(
        Network::Udp,
        Address::from(address.ip()),
        Port::new(address.port()),
    )
    .map_err(|error| MuxSessionError::Protocol(format!("invalid UDP source address: {error}")))
}

impl DirectUdpSession {
    async fn send_socket(&self, address: SocketAddr, payload: &[u8]) -> io::Result<usize> {
        match address {
            SocketAddr::V4(_) => self.v4.send_to(payload, address).await,
            SocketAddr::V6(_) => match &self.v6 {
                Some(v6) => v6.send_to(payload, address).await,
                None => Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 UDP socket is unavailable",
                )),
            },
        }
    }
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        if target.network != Network::Udp {
            return Err(MuxSessionError::UnsupportedNetwork(target.network));
        }
        let port = target.port.get();
        match &target.address {
            Address::Ipv4(ip) => {
                let address = SocketAddr::new((*ip).into(), port);
                self.v4
                    .send_to(payload, address)
                    .await
                    .map(|_| ())
                    .map_err(MuxSessionError::Io)
            }
            Address::Ipv6(ip) => {
                let address = SocketAddr::new((*ip).into(), port);
                self.send_socket(address, payload)
                    .await
                    .map(|_| ())
                    .map_err(MuxSessionError::Io)
            }
            Address::Domain(host) => {
                let mut addresses = lookup_host((host.as_str(), port))
                    .await
                    .map_err(MuxSessionError::Io)?;
                let mut last_error = None;
                for address in addresses.by_ref() {
                    match self.send_socket(address, payload).await {
                        Ok(_) => return Ok(()),
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(match last_error {
                    Some(error) => MuxSessionError::Io(error),
                    None => MuxSessionError::Connect(format!(
                        "UDP destination {host}:{port} resolved to no addresses"
                    )),
                })
            }
            Address::Unix(_) => Err(MuxSessionError::Connect(
                "Unix-domain UDP destination is not supported".into(),
            )),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        match &self.v6 {
            Some(v6) => loop {
                tokio::select! {
                    biased;
                    result = self.v4.readable() => {
                        result.map_err(MuxSessionError::Io)?;
                        match self.v4.try_recv_from(buf) {
                            Ok((length, source)) => {
                                return Ok((length, udp_source_destination(source)?));
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => return Err(MuxSessionError::Io(error)),
                        }
                    }
                    result = v6.readable() => {
                        result.map_err(MuxSessionError::Io)?;
                        match v6.try_recv_from(buf) {
                            Ok((length, source)) => {
                                return Ok((length, udp_source_destination(source)?));
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => return Err(MuxSessionError::Io(error)),
                        }
                    }
                }
            },
            None => loop {
                self.v4.readable().await.map_err(MuxSessionError::Io)?;
                match self.v4.try_recv_from(buf) {
                    Ok((length, source)) => {
                        return Ok((length, udp_source_destination(source)?));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => return Err(MuxSessionError::Io(error)),
                }
            },
        }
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
/// A non-empty user flow is rejected before writing anything. Use
/// [`MuxClient::open_stream`] for TCP and [`MuxClient::open_udp_session`] for UDP.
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
    Ok(MuxClient::new(
        Box::new(with_pending_response(stream, config.handshake_timeout)),
        options,
    ))
}

pub(super) fn with_pending_response<S>(
    stream: S,
    budget: Duration,
) -> impl AsyncRead + AsyncWrite + Unpin + Send
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = split(stream);
    let response = ResponseReader::Pending(Box::pin(async move {
        timed(budget, "VLESS response", read_response_header(&mut reader))
            .await
            .map_err(io::Error::other)?;
        Ok(reader)
    }));
    join(response, writer)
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
            _ => Poll::Ready(Err(io::Error::other("VLESS response failed"))),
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
