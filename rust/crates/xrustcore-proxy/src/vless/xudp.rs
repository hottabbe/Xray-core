//! Standalone VLESS UDP carried as one XUDP session (mux session ID zero).

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use xrustcore_mux::{
    BoxStream, MAX_FRAME_PAYLOAD_SIZE, MAX_METADATA_SIZE, MuxError, SessionStatus,
    xudp::{XUDP_SESSION_ID, XudpPacketWriter, decode_packet},
};
use xrustcore_net::{Destination, Network};

use super::{
    RequestCommand, VlessClientConfig,
    client::{request_wire, wrap_carrier_flow},
    mux::{mux_destination, with_pending_response},
    vision::Flow,
};
use crate::ProxyError;

/// Read and write halves of an established standalone XUDP carrier.
pub type XudpHalves = (
    XudpReader<ReadHalf<BoxStream>>,
    XudpWriter<WriteHalf<BoxStream>>,
);

/// Opens a dedicated XUDP carrier without waiting for its VLESS response.
///
/// The first datagram sends the VLESS Mux request and XUDP New frame. A Vision
/// flow (including its outbound UDP/443 alias) wraps the XUDP frames, not the
/// request and response headers. The caller supplies the source's GlobalID.
pub fn connect_vless_xudp<S>(
    stream: S,
    config: &VlessClientConfig,
    target: Destination,
    global_id: [u8; 8],
) -> Result<XudpHalves, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if target.network != Network::Udp {
        return Err(ProxyError::Unsupported("VLESS XUDP destination"));
    }
    let flow = Flow::parse_outbound(config.user.flow.as_deref().unwrap_or(""))
        .map_err(|_| ProxyError::Unsupported("VLESS flow"))?;
    if flow.drops_udp443() && target.port.get() == 443 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "XTLS rejected UDP/443 traffic",
        )
        .into());
    }
    let header = request_wire(config, flow, RequestCommand::Mux, mux_destination())?;
    let stream = with_pending_response(stream, config.handshake_timeout, None);
    let mut stream = wrap_carrier_flow(stream, config, flow);
    let header = if let super::VlessStream::Vision(vision) = &mut stream {
        vision.buffer_request_header(&header);
        Vec::new()
    } else {
        header
    };
    let (reader, writer) = split(Box::new(stream) as BoxStream);
    Ok((
        XudpReader {
            stream: reader,
            pending: Vec::new(),
            target: target.clone(),
        },
        XudpWriter {
            stream: writer,
            packets: XudpPacketWriter::new(target, global_id),
            header,
            pending: Vec::new(),
            offset: 0,
        },
    ))
}

/// Reads datagrams from a standalone XUDP carrier.
pub struct XudpReader<R> {
    stream: R,
    pending: Vec<u8>,
    target: Destination,
}

impl<R: AsyncRead + Unpin> XudpReader<R> {
    /// Reads the next datagram and its source; retains partial frames across
    /// cancellation of a receive.
    pub async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, Destination)> {
        loop {
            match decode_packet(&self.pending) {
                Ok(frame) => {
                    if frame.metadata.session_id != XUDP_SESSION_ID {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid XUDP session ID",
                        ));
                    }
                    let packet = match frame.metadata.status {
                        SessionStatus::Keep => frame
                            .payload
                            .filter(|payload| !payload.is_empty())
                            .map(|payload| {
                                let size = buf.len().min(payload.len());
                                buf[..size].copy_from_slice(&payload[..size]);
                                (
                                    size,
                                    frame.metadata.target.unwrap_or_else(|| self.target.clone()),
                                )
                            }),
                        SessionStatus::KeepAlive => None,
                        SessionStatus::End => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "XUDP session closed",
                            ));
                        }
                        SessionStatus::New => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected XUDP New response",
                            ));
                        }
                    };
                    self.pending.drain(..frame.consumed);
                    if let Some(packet) = packet {
                        return Ok(packet);
                    }
                }
                Err(MuxError::Truncated)
                    if self.pending.len() < MAX_METADATA_SIZE + MAX_FRAME_PAYLOAD_SIZE + 4 =>
                {
                    let mut chunk = [0; 8192];
                    let size = self.stream.read(&mut chunk).await?;
                    if size == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "XUDP carrier closed",
                        ));
                    }
                    self.pending.extend_from_slice(&chunk[..size]);
                }
                Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
            }
        }
    }
}

/// Writes datagrams to a standalone XUDP carrier.
pub struct XudpWriter<W> {
    stream: W,
    packets: XudpPacketWriter,
    header: Vec<u8>,
    pending: Vec<u8>,
    offset: usize,
}

impl<W: AsyncWrite + Unpin> XudpWriter<W> {
    /// Sends one UDP payload. After the first datagram, each packet can name
    /// a different destination on the same carrier.
    pub async fn send_to(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.flush_pending().await?;
        }
        self.packets
            .write_packet(Some(target), payload, &mut self.pending)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if !self.header.is_empty() {
            self.header.append(&mut self.pending);
            self.pending = std::mem::take(&mut self.header);
        }
        self.flush_pending().await
    }

    async fn flush_pending(&mut self) -> io::Result<()> {
        while self.offset < self.pending.len() {
            let size = self.stream.write(&self.pending[self.offset..]).await?;
            if size == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.offset += size;
        }
        self.stream.flush().await?;
        self.pending.clear();
        self.offset = 0;
        Ok(())
    }
}
