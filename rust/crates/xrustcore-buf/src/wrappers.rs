use std::{
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep_until},
};

/// Shareable byte counters. Each direction is sampled independently.
#[derive(Clone, Debug, Default)]
pub struct ByteCounters(Arc<Counters>);

#[derive(Debug, Default)]
struct Counters {
    read: AtomicU64,
    written: AtomicU64,
}

impl ByteCounters {
    /// Total successfully read bytes, modulo 2^64.
    pub fn read(&self) -> u64 {
        self.0.read.load(Ordering::Relaxed)
    }

    /// Total successfully written bytes, modulo 2^64.
    pub fn written(&self) -> u64 {
        self.0.written.load(Ordering::Relaxed)
    }
}

/// Counts successful byte transfers without changing I/O behavior.
pub struct Counted<T> {
    inner: T,
    counters: ByteCounters,
}

impl<T> Counted<T> {
    /// Wraps an I/O object with the supplied counters.
    pub fn new(inner: T, counters: ByteCounters) -> Self {
        Self { inner, counters }
    }

    /// Returns the underlying object.
    pub fn into_inner(self) -> T {
        self.inner
    }

    fn count_write(&self, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(n)) = result {
            self.counters
                .0
                .written
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.counters
                .0
                .read
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.count_write(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.count_write(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// An I/O wrapper whose read and write directions share one idle deadline.
/// Only successful nonempty reads and writes extend the deadline. After
/// expiry, I/O returns `TimedOut`; dropping the wrapper discards the timer.
pub struct IdleTimeout<T> {
    inner: T,
    idle: Duration,
    timer: Option<Pin<Box<Sleep>>>,
    waiters: Arc<Waiters>,
}

// Split halves may be driven by separate tasks, whereas Sleep stores one waker.
#[derive(Default)]
struct Waiters(Mutex<[Option<Waker>; 2]>);

impl Waiters {
    fn set(&self, writing: bool, waker: Option<&Waker>) {
        let mut waiters = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut waiters[usize::from(writing)];
        match (slot.as_mut(), waker) {
            (Some(current), Some(waker)) => current.clone_from(waker),
            _ => *slot = waker.cloned(),
        }
    }
}

impl Wake for Waiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

impl<T> IdleTimeout<T> {
    /// Starts an idle timeout in the current Tokio runtime.
    /// A zero duration expires immediately; an unrepresentable deadline is
    /// treated as unbounded.
    pub fn new(inner: T, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            timer: Instant::now()
                .checked_add(idle)
                .map(|d| Box::pin(sleep_until(d))),
            waiters: Arc::default(),
        }
    }

    /// Returns the underlying object, discarding the deadline.
    pub fn into_inner(self) -> T {
        self.inner
    }

    fn check(&self) -> io::Result<()> {
        if self
            .timer
            .as_ref()
            .is_some_and(|timer| Instant::now() >= timer.deadline())
        {
            self.waiters.wake_by_ref();
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            Ok(())
        }
    }

    fn record_activity(&mut self) {
        match (&mut self.timer, Instant::now().checked_add(self.idle)) {
            (Some(timer), Some(deadline)) => timer.as_mut().reset(deadline),
            (_, None) => self.timer = None,
            (None, Some(deadline)) => self.timer = Some(Box::pin(sleep_until(deadline))),
        }
    }

    fn finish<U>(
        &mut self,
        cx: &Context<'_>,
        writing: bool,
        result: Poll<io::Result<U>>,
    ) -> Poll<io::Result<U>> {
        if result.is_ready() {
            self.waiters.set(writing, None);
        } else if let Some(timer) = self.timer.as_mut() {
            self.waiters.set(writing, Some(cx.waker()));
            let waker = Waker::from(self.waiters.clone());
            if timer
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
            {
                self.waiters.set(writing, None);
                self.waiters.wake_by_ref();
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
            }
        }
        result
    }

    fn finish_write(
        &mut self,
        cx: &Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(1..)) = result {
            self.record_activity();
        }
        self.finish(cx, true, result)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTimeout<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check()?;
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result
            && buf.filled().len() > before
        {
            self.record_activity();
        }
        self.finish(cx, false, result)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTimeout<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.finish_write(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.finish_write(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.finish(cx, true, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.finish(cx, true, result)
    }
}
