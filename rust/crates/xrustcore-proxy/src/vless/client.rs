//! Asynchronous plain VLESS client handshake helpers.
//!
//! [`connect_vless`] handles a TCP stream and [`connect_vless_udp`] wraps a
//! VLESS UDP session in [`VlessUdpStream`]. Both work on an already connected
//! stream (plain TCP, or TCP wrapped in TLS/REALITY outside this crate), write
//! one plain VLESS request header, verify the server response header and keep
//! any bytes following that header in the underlying stream.

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use xrustcore_net::{Destination, Network};

use super::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, VlessError, decode_response_header,
    encode_request_header, encode_udp_packet, server::VlessUser, uuid::Uuid,
};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, ProxyError, timed};

pub use super::mux::{VlessMuxClient, connect_vless_mux, connect_vless_mux_with_options};

/// Client configuration for a plain VLESS connection.
#[derive(Clone, Debug)]
pub struct VlessClientConfig {
    /// User credentials. Only an empty flow is supported by this helper.
    pub user: VlessUser,
    /// Budget for writing the request header and for reading the response
    /// header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
}

impl Default for VlessClientConfig {
    fn default() -> Self {
        Self {
            user: VlessUser::new(Uuid::from_bytes([0; 16])),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl VlessClientConfig {
    /// Creates a configuration for the given user ID with default timeout.
    pub fn new(id: Uuid) -> Self {
        Self {
            user: VlessUser::new(id),
            ..Self::default()
        }
    }

    /// Sets the handshake stage budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

/// Performs the plain VLESS handshake over an already connected stream.
///
/// Sends a TCP request header for `target` with the configured UUID and no
/// flow, then reads and validates the VLESS response version and Addons.
/// Partial reads are handled with exact-length reads, so bytes following the
/// response header remain in `stream` for the caller.
///
/// Only a TCP destination with an empty user flow is supported. Unsupported
/// targets or flows return an error before any bytes are written.
pub async fn connect_vless<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("VLESS UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("VLESS Unix destination")),
    }

    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons: Addons::default(),
        command: RequestCommand::Tcp,
        destination: target,
    };
    let mut request_wire = Vec::new();
    encode_request_header(&header, &mut request_wire)?;

    timed(config.handshake_timeout, "VLESS request", async {
        stream.write_all(&request_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;

    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(stream)
}

/// A VLESS UDP session over an already connected stream.
///
/// Created by [`connect_vless_udp`]. UDP payloads are exchanged as
/// length-prefixed packets (`u16` big-endian length followed by payload), one
/// packet per datagram. The wrapper deliberately does not implement
/// `AsyncRead`/`AsyncWrite`, because raw byte-stream semantics differ from
/// datagram framing.
#[derive(Debug)]
pub struct VlessUdpStream<S> {
    stream: S,
    pending: Vec<u8>,
}

impl<S> VlessUdpStream<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Consumes the wrapper and returns the underlying stream.
    ///
    /// Call at a packet boundary: partial framing retained by a cancelled
    /// receive is discarded.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + AsyncWrite> VlessUdpStream<S> {
    /// Splits the session into independently usable packet reader and writer.
    pub fn into_split(self) -> (VlessUdpStream<ReadHalf<S>>, VlessUdpStream<WriteHalf<S>>) {
        let (reader, writer) = split(self.stream);
        (
            VlessUdpStream {
                stream: reader,
                pending: self.pending,
            },
            VlessUdpStream::new(writer),
        )
    }
}

impl<S: AsyncWrite + Unpin> VlessUdpStream<S> {
    /// Encodes and sends one UDP payload as a VLESS length-prefixed packet.
    ///
    /// Matching [`encode_udp_packet`], empty payloads and payloads larger than
    /// 8190 bytes are rejected before writing anything to the stream.
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<(), ProxyError> {
        let mut wire = Vec::with_capacity(payload.len() + 2);
        encode_udp_packet(payload, &mut wire)?;
        self.stream.write_all(&wire).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Shuts down the write half of the underlying stream.
    ///
    /// VLESS UDP itself has no half-close: the server closes both relay
    /// directions when it observes stream EOF.
    pub async fn shutdown(&mut self) -> Result<(), ProxyError> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> VlessUdpStream<S> {
    /// Reads one VLESS length-prefixed UDP payload. If the future is cancelled,
    /// any partial packet is retained for the next call.
    pub async fn recv_packet(&mut self) -> Result<Vec<u8>, ProxyError> {
        let mut chunk = [0; 4096];
        loop {
            let total = if let [high, low, ..] = self.pending.as_slice() {
                2 + usize::from(u16::from_be_bytes([*high, *low]))
            } else {
                2
            };
            if self.pending.len() == total {
                let payload = self.pending.split_off(2);
                self.pending.clear();
                return Ok(payload);
            }
            let limit = (total - self.pending.len()).min(chunk.len());
            let read = self.stream.read(&mut chunk[..limit]).await?;
            if read == 0 {
                return Err(VlessError::Truncated.into());
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Performs the plain VLESS UDP handshake over an already connected stream.
///
/// Sends a UDP (`0x02`) request header for `target` with the configured UUID
/// and no flow, then reads and validates the VLESS response header. Bytes that
/// arrive after the response header remain in the stream and are read by the
/// returned [`VlessUdpStream`].
///
/// Only a UDP destination with an empty user flow is supported. Unsupported
/// targets or flows return an error before any bytes are written. The
/// handshake budget comes from [`VlessClientConfig::handshake_timeout`];
/// individual packet operations can be bounded by the caller with
/// `tokio::time::timeout`.
pub async fn connect_vless_udp<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<VlessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    write_udp_request(&mut stream, config, target).await?;
    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(VlessUdpStream::new(stream))
}

/// Opens standalone VLESS UDP without waiting for the response header.
/// The first receive validates the response under the handshake deadline;
/// this permits uplink to a Go server that waits for a reply before flushing.
pub async fn connect_vless_udp_optimistic<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<VlessUdpStream<xrustcore_mux::BoxStream>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    write_udp_request(&mut stream, config, target).await?;
    Ok(VlessUdpStream::new(Box::new(
        super::mux::with_pending_response(stream, config.handshake_timeout),
    )))
}

async fn write_udp_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<(), ProxyError> {
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    if target.network != Network::Udp {
        return Err(ProxyError::Unsupported("VLESS UDP destination"));
    }

    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons: Addons::default(),
        command: RequestCommand::Udp,
        destination: target,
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

pub(super) async fn read_response_header<S>(stream: &mut S) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut version = [0u8; 1];
    read_exact_vless(stream, &mut version).await?;
    if version[0] != VLESS_VERSION {
        return Err(VlessError::VersionMismatch {
            expected: VLESS_VERSION,
            actual: version[0],
        }
        .into());
    }

    let mut addons_len = [0u8; 1];
    read_exact_vless(stream, &mut addons_len).await?;
    let length = usize::from(addons_len[0]);
    let mut wire = Vec::with_capacity(2 + length);
    wire.push(version[0]);
    wire.push(addons_len[0]);
    if length > 0 {
        let start = wire.len();
        wire.resize(start + length, 0);
        read_exact_vless(stream, &mut wire[start..]).await?;
    }

    let (response, _) = decode_response_header(&wire, VLESS_VERSION)?;
    if length > 0 || !response.addons.flow.is_empty() || !response.addons.seed.is_empty() {
        return Err(ProxyError::Unsupported("VLESS response addons"));
    }
    Ok(())
}

async fn read_exact_vless<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(VlessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}
