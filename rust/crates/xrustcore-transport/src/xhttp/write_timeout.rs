//! Go's HTTP/2 WriteByteTimeout wraps every connection write with a timeout
//! that resets whenever bytes make progress. We apply the same policy around
//! the H2 connection byte stream; hyper and h2 perform all frame and body
//! writes through it.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

use crate::{AsyncStream, BoxStream, StreamAddr, tls::TlsInfo};

/// Wrap `socket` when `timeout` is configured.
pub(super) fn wrap(socket: BoxStream, timeout: Option<Duration>) -> BoxStream {
    match timeout {
        Some(timeout) if !timeout.is_zero() => Box::new(WriteTimeout {
            inner: socket,
            timeout,
            timer: None,
            broken: false,
        }),
        _ => socket,
    }
}

struct WriteTimeout {
    inner: BoxStream,
    timeout: Duration,
    timer: Option<Pin<Box<Sleep>>>,
    broken: bool,
}

impl WriteTimeout {
    fn timeout_error(&mut self) -> io::Error {
        self.broken = true;
        self.timer = None;
        io::Error::new(io::ErrorKind::TimedOut, "http2: write byte timeout")
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.timer.is_none() {
            self.timer = Some(Box::pin(tokio::time::sleep_until(
                Instant::now() + self.timeout,
            )));
        }
        let expired = self
            .timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(cx).is_ready());
        if expired {
            return Poll::Ready(Err(self.timeout_error()));
        }
        Poll::Pending
    }

    fn progress<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.timer = None;
        }
        result
    }

    fn broken(&self) -> Option<io::Error> {
        self.broken
            .then(|| io::Error::new(io::ErrorKind::TimedOut, "http2: write byte timeout"))
    }
}

impl AsyncStream for WriteTimeout {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.inner.tls_info()
    }
}

impl AsyncRead for WriteTimeout {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteTimeout {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.broken() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if result.is_pending() {
            return match this.poll_deadline(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            };
        }
        this.progress(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.broken() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if result.is_pending() {
            return match this.poll_deadline(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            };
        }
        this.progress(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.broken() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        if result.is_pending() {
            return match this.poll_deadline(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            };
        }
        this.progress(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestStream {
        write_delay: Duration,
        write_sleep: Option<Pin<Box<Sleep>>>,
        max_write: usize,
        stalled: bool,
    }

    impl TestStream {
        fn stalled() -> Box<Self> {
            Box::new(Self {
                write_delay: Duration::ZERO,
                write_sleep: None,
                max_write: usize::MAX,
                stalled: true,
            })
        }

        fn delayed(delay: Duration, max_write: usize) -> Box<Self> {
            Box::new(Self {
                write_delay: delay,
                write_sleep: None,
                max_write,
                stalled: false,
            })
        }
    }

    impl AsyncRead for TestStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TestStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.stalled {
                return Poll::Pending;
            }
            if !this.write_delay.is_zero() {
                let sleep = this
                    .write_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.write_delay)));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.write_sleep = None;
            }
            Poll::Ready(Ok(buf.len().min(this.max_write)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncStream for TestStream {
        fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
            Ok(None)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_write_times_out() {
        let socket = wrap(TestStream::stalled(), Some(Duration::from_millis(10)));
        let task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut socket = socket;
            socket.write_all(b"x").await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(9)).await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_time_does_not_start_the_timer() {
        use tokio::io::AsyncWriteExt;
        let mut socket = wrap(
            TestStream::delayed(Duration::ZERO, usize::MAX),
            Some(Duration::from_millis(10)),
        );
        tokio::time::advance(Duration::from_millis(100)).await;
        socket.write_all(b"ok").await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn byte_progress_extends_the_deadline() {
        use tokio::io::AsyncWriteExt;
        let mut socket = wrap(
            TestStream::delayed(Duration::from_millis(6), 1),
            Some(Duration::from_millis(10)),
        );
        let task = tokio::spawn(async move { socket.write_all(b"ab").await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(6)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_millis(4)).await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_millis(2)).await;
        task.await.unwrap().unwrap();
    }
}
