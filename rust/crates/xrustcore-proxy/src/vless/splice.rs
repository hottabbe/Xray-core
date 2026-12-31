//! Linux Vision inbound downlink. The uplink stays in the normal relay so
//! residual plaintext and socket read-ahead are never bypassed.

use std::{
    any::Any,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_mux::CancellationToken;
use xrustcore_transport::{AsyncStream, BoxStream, PrefixedStream, SpliceDirection, SplicePipe};

use super::{
    policy::{
        CopyStep, PolicyClock, PolicyTimeouts, copy_direction, relay_directions, relay_tcp_policy,
    },
    vision::AsyncVisionStream,
};
use crate::{Connector, ProxyError};

type Inbound<S> = PrefixedStream<AsyncVisionStream<PrefixedStream<S>>>;

/// Both directions are polled by one relay future. Each lock is held for
/// one synchronous poll, including when splice needs both streams.
struct SharedIo<T>(Arc<Mutex<T>>);

impl<T> SharedIo<T> {
    fn new(inner: T) -> Self {
        Self(Arc::new(Mutex::new(inner)))
    }

    fn share(&self) -> Self {
        Self(self.0.clone())
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SharedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SharedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.lock()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_shutdown(cx)
    }
}

pub(super) async fn relay<S, C>(
    inbound: Inbound<S>,
    outbound: BoxStream,
    timeouts: PolicyTimeouts,
    connector: &C,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized,
{
    if outbound.splice_socket(SpliceDirection::Read).is_none()
        || std::any::TypeId::of::<S>() != std::any::TypeId::of::<BoxStream>()
    {
        return relay_tcp_policy(inbound, outbound, timeouts, "relay").await;
    }

    let inbound = SharedIo::new(inbound);
    let outbound = SharedIo::new(outbound);
    let clock = PolicyClock::new(timeouts.connection_idle);
    let cancel = CancellationToken::new();
    let uplink = copy_direction(
        inbound.share(),
        outbound.share(),
        clock.clone(),
        cancel.clone(),
        |_, _| None,
    );
    let mut splice = Downlink::default();
    let splice_clock = clock.clone();
    let downlink = copy_direction(
        outbound.share(),
        inbound.share(),
        clock.clone(),
        cancel.clone(),
        |cx, buf| {
            if splice.disabled {
                return None;
            }
            let mut inbound = inbound.lock();
            let vision = inbound.get_mut();
            if !vision.is_writer_direct() || vision.pending_write_len() != 0 {
                return None;
            }
            let secured = vision.get_mut().get_mut() as &mut dyn Any;
            let secured = secured.downcast_mut::<BoxStream>()?;
            if secured.splice_socket(SpliceDirection::Write).is_none() {
                if splice.pending != 0 {
                    return Some(Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())));
                }
                splice.disabled = true;
                return None;
            }
            splice.poll(
                cx,
                &mut *outbound.lock(),
                secured,
                buf,
                &splice_clock,
                || {
                    connector.vision_splice_started();
                },
            )
        },
    );
    relay_directions(uplink, downlink, clock, cancel, timeouts, "relay").await
}

#[derive(Default)]
struct Downlink {
    pipe: Option<SplicePipe>,
    pending: usize,
    disabled: bool,
    started: bool,
}

impl Downlink {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut impl AsyncStream,
        sink: &mut impl AsyncStream,
        buf: &mut [u8],
        clock: &PolicyClock,
        started: impl FnOnce(),
    ) -> Option<Poll<io::Result<CopyStep>>> {
        if self.pipe.is_none() {
            match SplicePipe::new() {
                Ok(pipe) => self.pipe = Some(pipe),
                Err(_) => {
                    self.disabled = true;
                    return None;
                }
            }
        }
        let pipe = self.pipe.as_ref()?;
        if self.pending == 0 {
            match source.poll_splice(cx, pipe, SpliceDirection::Read, buf.len()) {
                Poll::Pending => return Some(Poll::Pending),
                Poll::Ready(Ok(0)) => return Some(Poll::Ready(Ok(CopyStep::Buffered(0)))),
                Poll::Ready(Ok(n)) => {
                    self.pending = n;
                    clock.touch();
                }
                Poll::Ready(Err(error)) if unsupported(&error) => {
                    self.pipe = None;
                    self.disabled = true;
                    return None;
                }
                Poll::Ready(Err(error)) => return Some(Poll::Ready(Err(error))),
            }
        }
        match sink.poll_splice(cx, pipe, SpliceDirection::Write, self.pending) {
            Poll::Pending => Some(Poll::Pending),
            Poll::Ready(Ok(0)) => Some(Poll::Ready(Err(io::ErrorKind::WriteZero.into()))),
            Poll::Ready(Ok(n)) => {
                if !self.started {
                    self.started = true;
                    started();
                }
                self.pending -= n;
                Some(Poll::Ready(Ok(CopyStep::Spliced)))
            }
            Poll::Ready(Err(error)) if unsupported(&error) => {
                let len = std::mem::take(&mut self.pending);
                let result = pipe
                    .drain(&mut buf[..len])
                    .map(|()| CopyStep::Buffered(len));
                self.pipe = None;
                self.disabled = true;
                Some(Poll::Ready(result))
            }
            Poll::Ready(Err(error)) => Some(Poll::Ready(Err(error))),
        }
    }
}

fn unsupported(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UnixStream},
    };

    #[tokio::test]
    async fn unsupported_sink_replays_pipe_bytes_before_buffered_copy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut source, _) = listener.accept().await.unwrap();
        let (mut sink, mut received) = UnixStream::pair().unwrap();
        peer.write_all(b"first").await.unwrap();
        let clock = PolicyClock::new(Duration::from_secs(2));
        let mut splice = Downlink::default();
        let mut buf = [0; 5];
        let CopyStep::Buffered(n) = poll_fn(|cx| {
            splice
                .poll(cx, &mut source, &mut sink, &mut buf, &clock, || {
                    panic!("unexpected splice to test sink")
                })
                .expect("recover previously spliced data")
        })
        .await
        .unwrap() else {
            panic!("expected buffered copy");
        };
        assert!(splice.disabled);
        assert!(n > 0);
        sink.write_all(&buf[..n]).await.unwrap();
        peer.shutdown().await.unwrap();
        tokio::io::copy(&mut source, &mut sink).await.unwrap();
        received.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"first");
    }
}
