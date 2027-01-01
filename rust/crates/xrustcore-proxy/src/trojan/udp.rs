//! Trojan UDP (`0x03`) packet framing, client session and packet reader.
//!
//! A Trojan UDP association rides on a TCP/TLS stream. The request header uses
//! command `0x03`; every subsequent frame is `SOCKS address/port || u16 len ||
//! CRLF || payload` (see [`super::encode_udp_packet`] and
//! [`super::decode_udp_packet`]). This module provides:
//!
//! - [`UdpFrameReader`], an incremental, cancellation-safe frame reader;
//! - [`TrojanUdpStream`], a client-side UDP session implementing
//!   [`crate::udp::UdpSession`];
//! - [`connect_trojan_udp`], which writes the UDP request header and returns a
//!   [`TrojanUdpStream`].

use async_trait::async_trait;
use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};
use xrustcore_net::{Destination, Network};

use super::{
    MAX_UDP_PAYLOAD, RequestHeader, TrojanClientConfig, TrojanCommand, TrojanError,
    decode_udp_packet, encode_request_header, encode_udp_packet,
};
use crate::{ProxyError, timed, udp::UdpSession};

/// Maximum encoded size of one Trojan UDP frame: IPv4/IPv6/domain address
/// (worst case 259 bytes), big-endian length (2), CRLF (2) and the 8192-byte
/// payload limit.
pub const MAX_UDP_FRAME_LEN: usize = 1 + 1 + 255 + 2 + 2 + 2 + MAX_UDP_PAYLOAD;

/// Incrementally decodes Trojan UDP frames from an asynchronous byte stream.
///
/// The reader keeps partial wire bytes inside `self`, so dropping a
/// [`Self::read_packet`] future while it waits for more bytes does not lose an
/// already framed datagram or corrupt the next frame.
pub struct UdpFrameReader<R> {
    inner: R,
    buffer: Vec<u8>,
}

impl<R> UdpFrameReader<R> {
    /// Wraps `inner` with an empty read buffer.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
        }
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Consumes the reader and returns the underlying stream.
    ///
    /// Any buffered partial frame is discarded; call at a frame boundary.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncRead + Unpin> UdpFrameReader<R> {
    /// Reads one complete Trojan UDP frame.
    ///
    /// Returns `Ok(None)` when the peer closes cleanly at a frame boundary. A
    /// truncated frame, an oversized length field, malformed address/CRLF and
    /// an I/O error are reported as errors. Empty payloads are valid frames.
    pub async fn read_packet(&mut self) -> Result<Option<(Destination, Vec<u8>)>, ProxyError> {
        loop {
            match decode_udp_packet(&self.buffer) {
                Ok((packet, consumed)) => {
                    let destination = packet.destination;
                    let payload = packet.payload.to_vec();
                    self.buffer.drain(..consumed);
                    return Ok(Some((destination, payload)));
                }
                Err(TrojanError::Truncated) => {
                    let remaining = MAX_UDP_FRAME_LEN - self.buffer.len();
                    if remaining == 0 {
                        return Err(ProxyError::InvalidMessage("Trojan UDP frame too large"));
                    }
                    self.buffer.reserve(remaining.min(4096));
                    // Bound the bytes read, not the combined size of a frame
                    // and any following frames already waiting on the stream.
                    let read = (&mut self.inner)
                        .take(remaining as u64)
                        .read_buf(&mut self.buffer)
                        .await?;
                    if read == 0 {
                        if self.buffer.is_empty() {
                            return Ok(None);
                        }
                        return Err(TrojanError::Truncated.into());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Client-side Trojan UDP session over an established stream.
///
/// `send` encodes one frame for the initial target; `send_to` encodes the
/// supplied per-packet target (Trojan carries an address in every frame).
/// `recv_from` returns the source address encoded by the server. The two
/// halves are independently synchronised so sends and receives can proceed
/// concurrently. The read state preserves partial frames across cancelled
/// `recv`/`recv_from` futures.
pub struct TrojanUdpStream<S> {
    reader: Mutex<UdpFrameReader<ReadHalf<S>>>,
    writer: Mutex<WriteHalf<S>>,
    default_target: Destination,
}

impl<S> TrojanUdpStream<S> {
    /// Returns the destination used by [`UdpSession::send`].
    pub fn default_target(&self) -> &Destination {
        &self.default_target
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &Destination,
    payload: &[u8],
) -> Result<(), ProxyError> {
    if target.network != Network::Udp {
        return Err(TrojanError::NetworkMismatch(target.network).into());
    }
    let mut wire = Vec::with_capacity(payload.len() + 300);
    encode_udp_packet(target, payload, &mut wire)?;
    writer.write_all(&wire).await?;
    writer.flush().await?;
    Ok(())
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TrojanUdpStream<S> {
    fn from_stream(stream: S, default_target: Destination) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(UdpFrameReader::new(read)),
            writer: Mutex::new(write),
            default_target,
        }
    }

    /// Sends one UDP datagram to `target` using a per-packet address field.
    pub async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        let mut writer = self.writer.lock().await;
        write_frame(&mut *writer, target, payload).await
    }

    /// Receives one UDP datagram and its encoded source destination.
    pub async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let mut reader = self.reader.lock().await;
        let (destination, payload) = reader
            .read_packet()
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let Some(offset) = buffer.get_mut(..payload.len()) else {
            return Err(ProxyError::InvalidMessage(
                "Trojan UDP response exceeds receive buffer",
            ));
        };
        offset.copy_from_slice(&payload);
        Ok((payload.len(), destination))
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send> UdpSession for TrojanUdpStream<S> {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.send_to(&self.default_target, payload).await
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        TrojanUdpStream::send_to(self, target, payload).await
    }

    fn supports_target_change(&self) -> bool {
        // Go's Trojan server uses one routing UDPDispatcher link per
        // association, keyed by the first packet destination, so changing the
        // frame destination does not switch the server-side target. Let the
        // runtime open a separate association for a different target.
        false
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, destination) = self.recv_from(buffer).await?;
        let ip = match destination.address {
            xrustcore_net::Address::Ipv4(ip) => ip.into(),
            xrustcore_net::Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "Trojan UDP source is not an IP address",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, destination.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        TrojanUdpStream::recv_from(self, buffer).await
    }
}

/// Performs the Trojan UDP handshake over an already connected stream.
///
/// Writes the request header for `target` (`command=0x03`) under
/// `config.handshake_timeout` and returns a [`TrojanUdpStream`] for framed UDP
/// datagrams. Only UDP destinations are accepted; TCP and Unix destinations
/// are rejected before any bytes are written.
pub async fn connect_trojan_udp<S>(
    mut stream: S,
    config: &TrojanClientConfig,
    target: Destination,
) -> Result<TrojanUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match target.network {
        Network::Udp => {}
        Network::Tcp => return Err(ProxyError::Unsupported("Trojan TCP destination")),
        Network::Unix => return Err(ProxyError::Unsupported("Trojan Unix destination")),
    }
    let header = RequestHeader {
        hash: config.user.hash,
        command: TrojanCommand::Udp,
        destination: target.clone(),
    };
    let mut wire = Vec::with_capacity(320);
    encode_request_header(&header, &mut wire)?;
    timed(config.handshake_timeout, "Trojan request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;
    Ok(TrojanUdpStream::from_stream(stream, target))
}

/// Writes one Trojan UDP frame to an arbitrary writer.
///
/// Exposed for the server-side UDP handler and tests that need packet framing
/// without a full [`UdpSession`].
pub async fn write_udp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &Destination,
    payload: &[u8],
) -> Result<(), ProxyError> {
    write_frame(writer, target, payload).await
}
