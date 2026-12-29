use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quinn::{RecvStream, SendStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};
use tokio_util::sync::{DropGuard, WaitForCancellationFutureOwned};
use xrustcore_session::CancellationToken;

use super::{HysteriaDatagram, datagram::Session};
use crate::{
    AsyncStream, BoxStream, HysteriaIdentity, StreamAddr,
    quic::Connected,
    tls::{TlsInfo, TlsVersion},
};

pub(super) struct Link {
    pub(super) quic: Connected,
    pub(super) identity: Option<HysteriaIdentity>,
    // Eviction from the client pool must not interrupt an active stream.
    _driver: Option<DropGuard>,
}

impl Link {
    pub(super) fn new(quic: Connected, driver: Option<DropGuard>) -> Self {
        Self {
            quic,
            identity: None,
            _driver: driver,
        }
    }

    pub(super) fn tcp(
        self: &Arc<Self>,
        send: SendStream,
        recv: RecvStream,
        cancel: &CancellationToken,
    ) -> BoxStream {
        self.stream(Io::Tcp(send, recv), cancel)
    }

    pub(super) fn datagram(
        self: &Arc<Self>,
        session: Session,
        cancel: &CancellationToken,
    ) -> BoxStream {
        self.stream(Io::Udp(session), cancel)
    }

    fn stream(self: &Arc<Self>, io: Io, cancel: &CancellationToken) -> BoxStream {
        let wait = || Box::pin(cancel.clone().cancelled_owned());
        Box::new(Stream {
            link: self.clone(),
            io,
            read_cancel: wait(),
            write_cancel: wait(),
            finished: false,
            delay: None,
        })
    }
}

enum Io {
    Tcp(SendStream, RecvStream),
    Udp(Session),
    Cancelled,
}

struct Stream {
    link: Arc<Link>,
    io: Io,
    read_cancel: Pin<Box<WaitForCancellationFutureOwned>>,
    write_cancel: Pin<Box<WaitForCancellationFutureOwned>>,
    finished: bool,
    delay: Option<Pin<Box<Sleep>>>,
}

impl Stream {
    fn check(&mut self, cx: &mut Context<'_>, read: bool) -> io::Result<()> {
        let cancel = if read {
            &mut self.read_cancel
        } else {
            &mut self.write_cancel
        };
        if matches!(self.io, Io::Cancelled) || cancel.as_mut().poll(cx).is_ready() {
            if let Io::Tcp(tx, rx) = &mut self.io {
                let _ = tx.reset(0u8.into());
                let _ = rx.stop(0u8.into());
            }
            self.io = Io::Cancelled;
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.link.quic.conn.remote_address())))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.link.quic.local)))
    }
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        Some(TlsInfo {
            version: TlsVersion::Tls13,
            alpn: Some(b"h3"),
            server_name: self.link.quic.sni.as_deref(),
            // Quinn's HandshakeData does not report resumption.
            resumed: false,
        })
    }
    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        match &self.io {
            Io::Udp(session) => Some(session.info(&self.link.quic.conn)),
            _ => None,
        }
    }
    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.link.identity.as_ref()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx, true)?;
        match &mut self.io {
            Io::Tcp(_, rx) => AsyncRead::poll_read(Pin::new(rx), cx, buf),
            Io::Udp(session) => session.read(cx, buf),
            Io::Cancelled => Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check(cx, false)?;
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.link
            .quic
            .rate
            .write(cx, &mut this.delay, buf.len(), |cx, n| match &mut this.io {
                Io::Tcp(tx, _) => AsyncWrite::poll_write(Pin::new(tx), cx, &buf[..n]),
                Io::Udp(session) => Poll::Ready(session.write(&this.link.quic.conn, buf)),
                Io::Cancelled => Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
            })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Quinn queues each write to the driver directly, without a local buffer.
        Poll::Ready(self.check(cx, false))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx, false)?;
        if !self.finished {
            if let Io::Tcp(tx, _) = &mut self.io {
                tx.finish()?;
            }
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}
