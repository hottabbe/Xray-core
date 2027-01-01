//! The split is needed only while the response future owns the read half.
//! Once the header passes validation, restore the original stream, including
//! its directional splice capabilities, policy and accounting.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_net::Destination;
use xrustcore_transport::{AsyncStream, BoxStream, StreamAddr};

use super::{VlessClientConfig, VlessStream, optimistic_tcp};
use crate::{ProxyError, connector::ResponseReader, vless::mux::ResponseIo};

/// Open an optimistic TCP outbound while preserving carrier addresses.
pub async fn connect_vless_outbound(
    stream: BoxStream,
    config: &VlessClientConfig,
    target: Destination,
    response_start_timeout: Duration,
    empty_padding: bool,
) -> Result<BoxStream, ProxyError> {
    let peer = stream.peer_addr().ok().flatten();
    let local = stream.local_addr().ok().flatten();
    let stream = optimistic_tcp(
        stream,
        config,
        target,
        response_start_timeout,
        empty_padding,
        |io| Response::Split(Some(io)),
    )
    .await?;
    Ok(Box::new(Outbound {
        stream,
        peer,
        local,
    }))
}

enum Response {
    Split(Option<ResponseIo<BoxStream>>),
    Open(BoxStream),
}

impl AsyncRead for Response {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Open(io) => Pin::new(io).poll_read(cx, buf),
            Self::Split(slot) => {
                let io = slot.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
                let result = Pin::new(&mut *io).poll_read(cx, buf);
                if matches!(io.reader(), ResponseReader::Ready(_)) {
                    // This includes Pending on the first *payload* read. The
                    // underlying registration and waker survive unsplit.
                    let (reader, writer) =
                        slot.take().ok_or(io::ErrorKind::BrokenPipe)?.into_inner();
                    let ResponseReader::Ready(reader) = reader else {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    };
                    *self = Self::Open(reader.unsplit(writer));
                }
                result
            }
        }
    }
}

impl Response {
    fn writer(&mut self) -> io::Result<Pin<&mut (dyn AsyncWrite + Unpin)>> {
        match self {
            Self::Split(Some(io)) => Ok(Pin::new(io)),
            Self::Split(None) => Err(io::ErrorKind::BrokenPipe.into()),
            Self::Open(io) => Ok(Pin::new(io)),
        }
    }
}

impl AsyncWrite for Response {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer()?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer()?.poll_shutdown(cx)
    }
}

struct Outbound {
    stream: VlessStream<Response>,
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
}

impl AsyncRead for Outbound {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Outbound {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for Outbound {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(
        &self,
        direction: xrustcore_transport::SpliceDirection,
    ) -> Option<&tokio::net::TcpStream> {
        let VlessStream::Vision(vision) = &self.stream else {
            return None;
        };
        let Response::Open(io) = vision.get_ref() else {
            return None;
        };
        if !vision.direct_drained() {
            return None;
        }
        io.splice_socket(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &xrustcore_transport::SplicePipe,
        direction: xrustcore_transport::SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        if let VlessStream::Vision(vision) = &mut self.stream
            && vision.direct_drained()
            && let Response::Open(io) = vision.get_mut()
        {
            return io.poll_splice(cx, pipe, direction, limit);
        }
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }
}
