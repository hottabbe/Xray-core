use std::{
    io::{self, IoSlice},
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{self as tokio_io, AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use crate::Pool;

/// One endpoint of a bounded, bidirectional in-memory byte stream.
///
/// Each direction has its own byte budget. `AsyncWrite::poll_shutdown`
/// half-closes the outgoing direction; the peer reads buffered bytes then EOF.
pub struct Link(Option<DuplexStream>);

impl Link {
    /// Connects two endpoints with the specified capacity per direction.
    pub fn pair(capacity: NonZeroUsize) -> (Self, Self) {
        let (left, right) = tokio_io::duplex(capacity.get());
        (Self(Some(left)), Self(Some(right)))
    }

    /// Closes both directions locally, like dropping the endpoint.
    /// Repeated calls are harmless. Subsequent local I/O fails with `BrokenPipe`;
    /// the peer can still drain bytes previously sent by this endpoint.
    pub fn close(&mut self) {
        self.0 = None;
    }

    /// Separates reading and writing into independently owned halves.
    /// Call `shutdown` on the write half to send EOF while keeping the read half.
    pub fn split(self) -> (tokio_io::ReadHalf<Self>, tokio_io::WriteHalf<Self>) {
        tokio_io::split(self)
    }
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => Pin::new(stream).poll_read(cx, buf),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.0.as_mut() {
            Some(stream) => Pin::new(stream).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.0.as_mut() {
            Some(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.0.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => Pin::new(stream).poll_flush(cx),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => Pin::new(stream).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Copies until EOF using one checked-out buffer, then flushes the writer.
/// Returns the number of bytes written, or the first I/O error. Leaves both
/// endpoints open so the caller can decide whether to half-close or reuse them.
pub async fn copy<R, W>(reader: &mut R, writer: &mut W, pool: &Pool) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buffer = pool.get()?;
    let mut copied = 0u64;
    loop {
        let n = buffer.read_from(reader).await?;
        if n == 0 {
            writer.flush().await?;
            return Ok(copied);
        }
        writer.write_all(buffer.as_slice()).await?;
        copied = copied.saturating_add(n as u64);
        buffer.reset();
    }
}
