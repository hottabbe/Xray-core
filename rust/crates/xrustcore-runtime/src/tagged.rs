use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::mpsc,
};
use xrustcore_proxy::AsyncStream;
use xrustcore_transport::StreamAddr;

/// One end of an in-memory stream between a routed outbound and a local app.
pub(crate) struct TaggedIo(DuplexStream);

impl TaggedIo {
    pub(crate) fn connect(send: &mpsc::Sender<Self>, tag: &str) -> io::Result<Self> {
        let permit = send.try_reserve().map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("tagged outbound {tag:?} is not accepting connections"),
            )
        })?;
        let (client, server) = tokio::io::duplex(16 * 1024);
        permit.send(Self(server));
        Ok(Self(client))
    }
}

impl AsyncStream for TaggedIo {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

impl AsyncRead for TaggedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TaggedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
