//! VMess UDP (`0x02`) packet framing and client helpers.
//!
//! Go's VMess UDP path (`proxy/vmess/outbound/outbound.go` for UDP port 53 or
//! 443, and `proxy/vmess/encoding` on both sides) does **not** use the VLESS
//! two-byte length prefix. Because `RequestCommandUDP` maps to
//! `protocol.TransferTypePacket`, `common/crypto.AuthenticationWriter.writePacket`
//! seals every UDP datagram as one VMess body chunk and the reader returns one
//! chunk per datagram. Chunk plaintext is therefore exactly the datagram
//! payload; the outer VMess chunk size/AEAD framing already provides packet
//! boundaries.
//!
//! VMess outbound also routes UDP to non-53/443 ports through `singleXUDP`
//! (`Command = Mux` plus mux.cool/XUDP frames, session ID 0 in Go); that path
//! is handled by the Mux server/client in [`super::mux`]/`super::server`, not
//! by the helpers in this module.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use xrustcore_mux::BoxStream as MuxBoxStream;
use xrustcore_net::{Destination, Network};

use super::body::{DecodedChunkSize, VmessBodyReader, VmessBodyWriter};
use super::client::{
    VmessClientConfig, VmessHandshakeInputs, prepare_request, read_response_header,
    with_pending_response, write_request_wire,
};
use super::{RequestCommand, VmessError};
use crate::ProxyError;

/// Async packet reader over a VMess response body stream.
///
/// Each non-final VMess body chunk is returned as one packet. A terminating
/// empty chunk or a clean transport EOF between chunks yields `Ok(None)`.
/// Partial chunks, truncated streams and AEAD/framing errors are reported as
/// errors without panicking. `recv_packet` is cancel-safe: partial wire bytes
/// stay buffered in `self` until the next call.
pub struct VmessPacketReader<R> {
    inner: R,
    decoder: VmessBodyReader,
    wire: Vec<u8>,
    stage: PacketReadStage,
    target: usize,
    padding_len: usize,
    done: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PacketReadStage {
    Size,
    Payload,
}

impl<R> VmessPacketReader<R> {
    /// Wraps `inner` with an initialized VMess chunk decoder.
    pub fn new(inner: R, decoder: VmessBodyReader) -> Self {
        let target = decoder.size_len();
        Self {
            inner,
            decoder,
            wire: Vec::with_capacity(target),
            stage: PacketReadStage::Size,
            target,
            padding_len: 0,
            done: false,
        }
    }

    /// Returns a reference to the underlying reader.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Consumes the packet reader and returns the underlying reader.
    ///
    /// Any partially buffered chunk is discarded; call at a packet boundary.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncRead + Unpin> VmessPacketReader<R> {
    async fn fill_to(&mut self, target: usize) -> Result<bool, ProxyError> {
        let mut scratch = [0u8; 4096];
        while self.wire.len() < target {
            let needed = target.saturating_sub(self.wire.len());
            let limit = needed.min(scratch.len());
            let Some(destination) = scratch.get_mut(..limit) else {
                return Err(VmessError::Truncated.into());
            };
            let read = self.inner.read(destination).await.map_err(ProxyError::Io)?;
            if read == 0 {
                if self.wire.is_empty() && self.stage == PacketReadStage::Size {
                    return Ok(false);
                }
                return Err(VmessError::Truncated.into());
            }
            let Some(bytes) = destination.get(..read) else {
                return Err(VmessError::Truncated.into());
            };
            self.wire.extend_from_slice(bytes);
        }
        Ok(true)
    }

    /// Reads one VMess UDP datagram.
    ///
    /// Returns `Ok(None)` on the terminating empty chunk or clean EOF at a
    /// chunk boundary. Empty datagrams cannot be represented on the wire (the
    /// empty chunk is the final marker, matching Go's `AuthenticationReader`).
    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>, ProxyError> {
        if self.done {
            return Ok(None);
        }
        loop {
            match self.stage {
                PacketReadStage::Size => {
                    if !self.fill_to(self.target).await? {
                        self.done = true;
                        return Ok(None);
                    }
                    let decoded: Result<DecodedChunkSize, VmessError> =
                        self.decoder.decode_size(&self.wire);
                    let info = match decoded {
                        Ok(info) => info,
                        Err(error) => {
                            self.done = true;
                            return Err(error.into());
                        }
                    };
                    self.wire.clear();
                    if info.is_final {
                        self.done = true;
                        return Ok(None);
                    }
                    self.padding_len = info.padding_len;
                    self.target = info.wire_payload_len;
                    self.stage = PacketReadStage::Payload;
                    if self.wire.capacity() < self.target {
                        self.wire
                            .reserve(self.target.saturating_sub(self.wire.len()));
                    }
                }
                PacketReadStage::Payload => {
                    if !self.fill_to(self.target).await? {
                        return Err(VmessError::Truncated.into());
                    }
                    let Some(ciphertext_len) = self.target.checked_sub(self.padding_len) else {
                        self.done = true;
                        return Err(VmessError::InvalidChunkSize(self.target).into());
                    };
                    let Some(ciphertext) = self.wire.get(..ciphertext_len) else {
                        self.done = true;
                        return Err(VmessError::Truncated.into());
                    };
                    let plain = match self.decoder.open_payload(ciphertext) {
                        Ok(plain) => plain,
                        Err(error) => {
                            self.done = true;
                            return Err(error.into());
                        }
                    };
                    self.wire.clear();
                    self.padding_len = 0;
                    self.stage = PacketReadStage::Size;
                    self.target = self.decoder.size_len();
                    return Ok(Some(plain));
                }
            }
        }
    }
}

/// Async packet writer over a VMess request/response body stream.
///
/// Every [`Self::send_packet`] seals exactly one VMess chunk and flushes it.
/// Empty payloads and payloads larger than the chunk payload limit are
/// rejected before writing, matching the limits of Go's `AuthenticationWriter`
/// packet writer (which silently drops them).
pub struct VmessPacketWriter<W> {
    inner: W,
    writer: VmessBodyWriter,
    send_final_chunk: bool,
    finished: bool,
}

impl<W> VmessPacketWriter<W> {
    /// Wraps `inner` with an initialized VMess chunk encoder.
    pub fn new(inner: W, writer: VmessBodyWriter, send_final_chunk: bool) -> Self {
        Self {
            inner,
            writer,
            send_final_chunk,
            finished: false,
        }
    }

    /// Largest plaintext payload accepted by [`Self::send_packet`].
    pub const fn max_payload_len(&self) -> usize {
        self.writer.max_payload_len()
    }

    /// Reports whether the final chunk was written or skipped.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Returns a reference to the underlying writer.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Consumes the packet writer and returns the underlying writer.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: AsyncWrite + Unpin> VmessPacketWriter<W> {
    /// Encodes and writes one UDP datagram as a single VMess body chunk.
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<(), ProxyError> {
        if self.finished {
            return Err(VmessError::InvalidChunk("write after final chunk").into());
        }
        if payload.is_empty() {
            return Err(VmessError::EmptyUdpPacket.into());
        }
        if payload.len() > self.writer.max_payload_len() {
            return Err(VmessError::UdpPacketTooLarge(payload.len()).into());
        }
        let mut wire = Vec::with_capacity(payload.len() + 128);
        self.writer.write_chunk(payload, &mut wire)?;
        self.inner.write_all(&wire).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Writes the terminating empty chunk when termination signals are enabled.
    ///
    /// Idempotent; does not shut down the underlying transport.
    pub async fn finish(&mut self) -> Result<(), ProxyError> {
        if self.finished {
            return Ok(());
        }
        let wire = if self.send_final_chunk {
            let mut wire = Vec::with_capacity(128);
            self.writer.write_final_chunk(&mut wire)?;
            Some(wire)
        } else {
            None
        };
        self.finished = true;
        if let Some(wire) = wire {
            self.inner.write_all(&wire).await?;
            self.inner.flush().await?;
        }
        Ok(())
    }

    /// Writes the final chunk (when enabled) and shuts down the write half.
    pub async fn shutdown(&mut self) -> Result<(), ProxyError> {
        self.finish().await?;
        self.inner.shutdown().await?;
        Ok(())
    }
}

/// Client-side VMess UDP session over an already connected stream.
///
/// Created by [`connect_vmess_udp`], [`connect_vmess_udp_with_early_data`] or
/// [`connect_vmess_udp_optimistic`]. Datagrams are exchanged as individual
/// VMess body chunks (there is no additional length prefix), matching Go's
/// `TransferTypePacket` VMess body path. The wrapper does not implement
/// `AsyncRead`/`AsyncWrite` because chunk boundaries are datagram boundaries.
pub struct VmessUdpStream<S> {
    reader: VmessPacketReader<ReadHalf<S>>,
    writer: VmessPacketWriter<WriteHalf<S>>,
}

impl<S> VmessUdpStream<S> {
    pub(super) fn from_client_parts(
        stream: S,
        decoder: VmessBodyReader,
        writer: VmessBodyWriter,
        send_final_chunk: bool,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (read_inner, write_inner) = split(stream);
        Self {
            reader: VmessPacketReader::new(read_inner, decoder),
            writer: VmessPacketWriter::new(write_inner, writer, send_final_chunk),
        }
    }

    /// Splits the session into an independently usable packet reader/writer.
    pub fn into_split(
        self,
    ) -> (
        VmessPacketReader<ReadHalf<S>>,
        VmessPacketWriter<WriteHalf<S>>,
    ) {
        (self.reader, self.writer)
    }
}

impl<S: AsyncWrite + Unpin> VmessUdpStream<S> {
    /// Encodes and sends one UDP datagram as one VMess body chunk.
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<(), ProxyError> {
        self.writer.send_packet(payload).await
    }

    /// Sends the terminating empty chunk (unless `NoTerminationSignal`) and
    /// shuts down the underlying write half.
    pub async fn shutdown(&mut self) -> Result<(), ProxyError> {
        self.writer.shutdown().await
    }
}

impl<S: AsyncRead + Unpin> VmessUdpStream<S> {
    /// Reads one UDP datagram; `Ok(None)` on the final empty chunk or clean EOF.
    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>, ProxyError> {
        self.reader.recv_packet().await
    }
}

fn validate_udp_target(target: &Destination) -> Result<(), ProxyError> {
    match target.network {
        Network::Udp => Ok(()),
        Network::Tcp => Err(ProxyError::Unsupported("VMess UDP destination")),
        Network::Unix => Err(ProxyError::Unsupported("VMess Unix destination")),
    }
}

fn prepare_udp_request(
    config: &VmessClientConfig,
    target: Destination,
    early_packets: &[&[u8]],
    inputs: &VmessHandshakeInputs,
) -> Result<super::client::PreparedRequest, ProxyError> {
    validate_udp_target(&target)?;
    prepare_request(
        config,
        RequestCommand::Udp,
        target,
        inputs,
        |writer, wire| {
            let max_payload = writer.max_payload_len();
            for packet in early_packets {
                if packet.is_empty() {
                    return Err(VmessError::EmptyUdpPacket.into());
                }
                if packet.len() > max_payload {
                    return Err(VmessError::UdpPacketTooLarge(packet.len()).into());
                }
                writer.write_chunk(packet, wire)?;
            }
            Ok(())
        },
    )
}

async fn connect_vmess_udp_eager<S>(
    mut stream: S,
    config: &VmessClientConfig,
    target: Destination,
    early_packets: &[&[u8]],
    inputs: &VmessHandshakeInputs,
) -> Result<VmessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let prepared = prepare_udp_request(config, target, early_packets, inputs)?;
    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;
    let _response = crate::timed(
        config.handshake_timeout,
        "VMess response",
        read_response_header(
            &mut stream,
            &prepared.response_keys,
            prepared.response_header,
            prepared.behavior_seed,
        ),
    )
    .await?;
    let decoder = VmessBodyReader::new(prepared.security, config.option, &prepared.response_keys)?;
    Ok(VmessUdpStream::from_client_parts(
        stream,
        decoder,
        prepared.writer,
        !config.no_termination_signal,
    ))
}

/// Performs the VMess UDP (`0x02`) handshake using default random inputs.
///
/// Sends the UDP request header for `target`, reads and validates the AEAD
/// response header, and returns a packet-oriented [`VmessUdpStream`]. Bytes
/// following the response header stay in the stream. The helper accepts any
/// UDP destination; Go's own outbound uses the UDP command for target ports 53
/// and 443 and the Mux/singleXUDP path for other UDP ports.
pub async fn connect_vmess_udp<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
) -> Result<VmessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_vmess_udp_eager(
        stream,
        config,
        target,
        &[],
        &VmessHandshakeInputs::default(),
    )
    .await
}

/// Like [`connect_vmess_udp`], but sends one early UDP datagram chunk in the
/// same write as the request header.
///
/// Useful against servers that flush their response header only with the first
/// target response (Go Xray). An empty `early_data` sends no early datagram;
/// oversized payloads are rejected before any bytes are written.
pub async fn connect_vmess_udp_with_early_data<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<VmessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let packets: [&[u8]; 1] = [early_data];
    let early_packets: &[&[u8]] = if early_data.is_empty() { &[] } else { &packets };
    connect_vmess_udp_eager(
        stream,
        config,
        target,
        early_packets,
        &VmessHandshakeInputs::default(),
    )
    .await
}

/// Like [`connect_vmess_udp`], but sends several early datagrams in the same
/// write as the request header (one chunk per packet).
pub async fn connect_vmess_udp_with_early_packets<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
    early_packets: &[&[u8]],
) -> Result<VmessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_vmess_udp_eager(
        stream,
        config,
        target,
        early_packets,
        &VmessHandshakeInputs::default(),
    )
    .await
}

/// Opens a VMess UDP session without waiting for the response header.
///
/// The response header is validated lazily under `config.handshake_timeout`
/// on the first receive, before decrypting any body bytes. Writes are passed
/// through immediately, so the caller can send a datagram to a Go Xray server
/// that only flushes the response header together with its first reply.
pub async fn connect_vmess_udp_optimistic<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
) -> Result<VmessUdpStream<MuxBoxStream>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vmess_udp_optimistic_with_response_timeout(stream, config, target, None).await
}

/// Opens an optimistic VMess UDP session with an optional separate deadline
/// for the first byte of the response, which may depend on the target's reply.
/// The request write and remaining response header use `config.handshake_timeout`.
pub async fn connect_vmess_udp_optimistic_with_response_timeout<S>(
    mut stream: S,
    config: &VmessClientConfig,
    target: Destination,
    response_start_timeout: Option<Duration>,
) -> Result<VmessUdpStream<MuxBoxStream>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_udp_request(config, target, &[], &VmessHandshakeInputs::default())?;
    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;
    let pending = with_pending_response(
        stream,
        prepared.response_keys,
        prepared.response_header,
        config.handshake_timeout,
        response_start_timeout,
        prepared.behavior_seed,
    );
    let boxed: MuxBoxStream = Box::new(pending);
    let decoder = VmessBodyReader::new(prepared.security, config.option, &prepared.response_keys)?;
    Ok(VmessUdpStream::from_client_parts(
        boxed,
        decoder,
        prepared.writer,
        !config.no_termination_signal,
    ))
}
