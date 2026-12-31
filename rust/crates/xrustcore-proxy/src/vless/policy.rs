//! Go-compatible policy relay timers (`connectionIdle`, `uplinkOnly`,
//! `downlinkOnly`).
//!
//! Go's `signal.ActivityTimer` is one inactivity timer shared by both relay
//! directions. Traffic in either direction resets it; when the uplink copy
//! finishes the remaining downlink gets `downlinkOnly`, and when the downlink
//! finishes the remaining uplink gets `uplinkOnly`. The helpers in this module
//! implement that contract for proxy TCP relays and for outbound streams
//! wrapped by the runtime, and remain compatible with Tokio paused time.

use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Notify,
    time::{Instant, Sleep, sleep_until},
};
use xrustcore_mux::CancellationToken;
use xrustcore_transport::{
    AsyncStream, HysteriaDatagram, HysteriaIdentity, StreamAddr, tls::TlsInfo,
};

use crate::ProxyError;

/// Go policy timeout values for one connection or logical stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyTimeouts {
    /// `policy.timeouts.connectionIdle`: idle time while both directions are open.
    pub connection_idle: Duration,
    /// `policy.timeouts.uplinkOnly`: inactivity limit after the downlink closes.
    pub uplink_only: Duration,
    /// `policy.timeouts.downlinkOnly`: inactivity limit after the uplink closes.
    pub downlink_only: Duration,
}

impl Default for PolicyTimeouts {
    fn default() -> Self {
        Self {
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
        }
    }
}

impl PolicyTimeouts {
    /// Creates explicit timeout values.
    pub const fn new(
        connection_idle: Duration,
        uplink_only: Duration,
        downlink_only: Duration,
    ) -> Self {
        Self {
            connection_idle,
            uplink_only,
            downlink_only,
        }
    }
}

/// Shared inactivity deadline for a bidirectional relay.
pub(crate) struct PolicyClock {
    state: Mutex<ClockState>,
    notify: Notify,
}

struct ClockState {
    timeout: Duration,
    deadline: Option<Instant>,
}

impl PolicyClock {
    pub(crate) fn new(connection_idle: Duration) -> Arc<Self> {
        let state = ClockState {
            timeout: connection_idle,
            deadline: Instant::now().checked_add(connection_idle),
        };
        Arc::new(Self {
            state: Mutex::new(state),
            notify: Notify::new(),
        })
    }

    pub(crate) fn touch(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.deadline = Instant::now().checked_add(state.timeout);
    }

    pub(crate) fn arm(&self, timeout: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.timeout = timeout;
        state.deadline = Instant::now().checked_add(timeout);
        drop(state);
        self.notify.notify_waiters();
    }

    fn deadline(&self) -> Option<Instant> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .deadline
    }

    /// Resolves when the current shared deadline expires, adjusting itself
    /// when traffic in either direction resets the deadline.
    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let Some(deadline) = self.deadline() else {
                std::future::pending::<()>().await;
                return;
            };
            if Instant::now() >= deadline {
                return;
            }
            tokio::select! {
                biased;
                () = &mut notified => {}
                () = sleep_until(deadline) => {
                    if self.deadline() == Some(deadline) && Instant::now() >= deadline {
                        return;
                    }
                }
            }
        }
    }
}

pub(super) enum DirectionError {
    Timeout,
    Cancelled,
    Io(io::Error),
}

pub(super) enum CopyStep {
    Buffered(usize),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Spliced,
}

pub(super) async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    clock: Arc<PolicyClock>,
    cancel: CancellationToken,
    mut splice: impl FnMut(&mut Context<'_>, &mut [u8]) -> Option<Poll<io::Result<CopyStep>>>,
) -> Result<(), DirectionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(DirectionError::Cancelled),
            () = clock.wait() => return Err(DirectionError::Timeout),
            result = std::future::poll_fn(|cx| {
                if let Some(result) = splice(cx, &mut buffer) {
                    return result;
                }
                let mut buf = ReadBuf::new(&mut buffer);
                Pin::new(&mut reader).poll_read(cx, &mut buf)
                    .map_ok(|()| CopyStep::Buffered(buf.filled().len()))
            }) => result,
        };
        match read {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Ok(CopyStep::Spliced) => {
                clock.touch();
                tokio::task::consume_budget().await;
            }
            Ok(CopyStep::Buffered(0)) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(CopyStep::Buffered(size)) => {
                clock.touch();
                let write = writer.write_all(&buffer[..size]);
                tokio::pin!(write);
                let wrote = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(DirectionError::Cancelled),
                    () = clock.wait() => return Err(DirectionError::Timeout),
                    result = &mut write => result,
                };
                if let Err(error) = wrote {
                    return Err(DirectionError::Io(error));
                }
                let flush = writer.flush();
                tokio::pin!(flush);
                let flushed = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(DirectionError::Cancelled),
                    () = clock.wait() => return Err(DirectionError::Timeout),
                    result = &mut flush => result,
                };
                if let Err(error) = flushed {
                    return Err(DirectionError::Io(error));
                }
                clock.touch();
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(DirectionError::Io(error)),
        }
    }
}

/// Bidirectional TCP relay with Go sliding policy timers.
///
/// Both directions share one inactivity deadline starting at
/// `connection_idle`. When uplink finishes the remaining downlink receives
/// `downlink_only`; when downlink finishes uplink receives `uplink_only`.
/// Traffic in either direction resets the current deadline. Timeout returns
/// `ProxyError::Timeout(phase)`.
pub(crate) async fn relay_tcp_policy<I, O>(
    inbound: I,
    outbound: O,
    timeouts: PolicyTimeouts,
    phase: &'static str,
) -> Result<(), ProxyError>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let (inbound_reader, inbound_writer) = tokio::io::split(inbound);
    let (outbound_reader, outbound_writer) = tokio::io::split(outbound);
    let clock = PolicyClock::new(timeouts.connection_idle);
    let cancel = CancellationToken::new();
    let uplink = copy_direction(
        inbound_reader,
        outbound_writer,
        Arc::clone(&clock),
        cancel.clone(),
        |_, _| None,
    );
    let downlink = copy_direction(
        outbound_reader,
        inbound_writer,
        Arc::clone(&clock),
        cancel.clone(),
        |_, _| None,
    );
    relay_directions(uplink, downlink, clock, cancel, timeouts, phase).await
}

pub(super) async fn relay_directions(
    uplink: impl Future<Output = Result<(), DirectionError>>,
    downlink: impl Future<Output = Result<(), DirectionError>>,
    clock: Arc<PolicyClock>,
    cancel: CancellationToken,
    timeouts: PolicyTimeouts,
    phase: &'static str,
) -> Result<(), ProxyError> {
    tokio::pin!(uplink, downlink);
    let mut uplink_done = false;
    let mut downlink_done = false;
    let map_error = |error: DirectionError| -> ProxyError {
        match error {
            DirectionError::Timeout => ProxyError::Timeout(phase),
            DirectionError::Cancelled => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "relay direction cancelled",
            )
            .into(),
            DirectionError::Io(error) => error.into(),
        }
    };
    loop {
        if uplink_done && downlink_done {
            return Ok(());
        }
        tokio::select! {
            biased;
            result = &mut uplink, if !uplink_done => {
                uplink_done = true;
                match result {
                    Ok(()) => clock.arm(timeouts.downlink_only),
                    Err(error) => {
                        cancel.cancel();
                        return Err(map_error(error));
                    }
                }
            }
            result = &mut downlink, if !downlink_done => {
                downlink_done = true;
                match result {
                    Ok(()) => clock.arm(timeouts.uplink_only),
                    Err(error) => {
                        cancel.cancel();
                        return Err(map_error(error));
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct StreamWaiters(Mutex<[Option<Waker>; 2]>);

impl StreamWaiters {
    fn set(&self, writing: bool, waker: Option<&Waker>) {
        let mut waiters = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let slot: &mut Option<Waker> = &mut waiters[usize::from(writing)];
        match waker {
            Some(waker) => match slot {
                Some(current) if current.will_wake(waker) => {}
                Some(current) => current.clone_from(waker),
                None => *slot = Some(waker.clone()),
            },
            None => *slot = None,
        }
    }
}

impl Wake for StreamWaiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters =
            std::mem::take(&mut *self.0.lock().unwrap_or_else(|error| error.into_inner()));
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

struct StreamState {
    timeout: Duration,
    deadline: Option<Instant>,
    read_done: bool,
    write_done: bool,
    read_registered: bool,
    write_registered: bool,
}

/// Wraps an outbound byte stream with Go sliding policy timeouts.
///
/// Activity in either direction resets the current deadline. A remote EOF
/// (read returning zero bytes) arms `uplink_only` for the remaining write
/// direction; a completed local `shutdown` arms `downlink_only` for the
/// remaining read direction. Once both directions complete the timer is
/// disarmed. Expired I/O returns `TimedOut`.
pub struct PolicyTimeoutStream<S> {
    inner: S,
    timeout: PolicyTimeouts,
    state: StreamState,
    timer: Option<Pin<Box<Sleep>>>,
    timer_armed: bool,
    timer_waker: Waker,
    waiters: Arc<StreamWaiters>,
}

impl<S> PolicyTimeoutStream<S> {
    /// Wraps `inner`; the timer starts immediately with `connection_idle`.
    pub fn new(inner: S, timeout: PolicyTimeouts) -> Self {
        let deadline = Instant::now().checked_add(timeout.connection_idle);
        let waiters = Arc::new(StreamWaiters::default());
        let timer_waker = Waker::from(Arc::clone(&waiters));
        Self {
            inner,
            timeout,
            state: StreamState {
                timeout: timeout.connection_idle,
                deadline,
                read_done: false,
                write_done: false,
                read_registered: false,
                write_registered: false,
            },
            timer: None,
            timer_armed: false,
            timer_waker,
            waiters,
        }
    }

    /// Returns the wrapped stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn check(&self) -> io::Result<()> {
        let expired = self
            .state
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline);
        if expired {
            self.waiters.wake_by_ref();
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            Ok(())
        }
    }

    fn reset_timer_to(&mut self, deadline: Instant) {
        match self.timer.as_mut() {
            Some(timer) if timer.deadline() == deadline => {}
            Some(timer) => timer.as_mut().reset(deadline),
            None => self.timer = Some(Box::pin(sleep_until(deadline))),
        }
    }

    fn set_deadline(&mut self, timeout: Duration) {
        let deadline = Instant::now().checked_add(timeout);
        self.state.timeout = timeout;
        self.state.deadline = deadline;
        match deadline {
            Some(deadline) => {
                if self.timer_armed {
                    self.reset_timer_to(deadline);
                }
            }
            None => {
                self.timer = None;
                self.timer_armed = false;
            }
        }
    }

    fn touch(&mut self) {
        if self.state.read_done && self.state.write_done {
            self.state.deadline = None;
            self.timer = None;
            self.timer_armed = false;
            return;
        }
        let timeout = self.state.timeout;
        self.set_deadline(timeout);
    }

    fn clear_waiter(&mut self, writing: bool) {
        let registered = if writing {
            &mut self.state.write_registered
        } else {
            &mut self.state.read_registered
        };
        if *registered {
            *registered = false;
            self.waiters.set(writing, None);
        }
    }

    fn register_waiter(&mut self, writing: bool, waker: &Waker) {
        if writing {
            self.state.write_registered = true;
        } else {
            self.state.read_registered = true;
        }
        self.waiters.set(writing, Some(waker));
    }

    fn finish<U>(
        &mut self,
        cx: &Context<'_>,
        writing: bool,
        result: Poll<io::Result<U>>,
    ) -> Poll<io::Result<U>> {
        if result.is_ready() {
            self.clear_waiter(writing);
            return result;
        }
        self.register_waiter(writing, cx.waker());
        if let Some(deadline) = self.state.deadline {
            self.reset_timer_to(deadline);
            let timer = self.timer.as_mut();
            if let Some(timer) = timer {
                let mut timer_context = Context::from_waker(&self.timer_waker);
                let ready = timer.as_mut().poll(&mut timer_context).is_ready();
                self.timer_armed = true;
                if ready {
                    self.timer_armed = false;
                    if writing {
                        self.state.write_registered = false;
                    } else {
                        self.state.read_registered = false;
                    }
                    self.waiters.set(writing, None);
                    self.waiters.wake_by_ref();
                    self.state.read_registered = false;
                    self.state.write_registered = false;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
                }
            }
        }
        Poll::Pending
    }

    fn on_read(&mut self, read: usize) {
        if read > 0 {
            self.touch();
            return;
        }
        if self.state.read_done {
            return;
        }
        self.state.read_done = true;
        if self.state.write_done {
            self.state.deadline = None;
            self.timer = None;
            self.timer_armed = false;
        } else {
            let timeout = self.timeout.uplink_only;
            self.set_deadline(timeout);
        }
    }

    fn on_write_done(&mut self) {
        if self.state.write_done {
            return;
        }
        self.state.write_done = true;
        if self.state.read_done {
            self.state.deadline = None;
            self.timer = None;
            self.timer_armed = false;
        } else {
            let timeout = self.timeout.downlink_only;
            self.set_deadline(timeout);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PolicyTimeoutStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len() - before;
            this.on_read(read);
        }
        this.finish(cx, false, result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PolicyTimeoutStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            this.touch();
        }
        this.finish(cx, true, result)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            this.touch();
        }
        this.finish(cx, true, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.finish(cx, true, result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.on_write_done();
        }
        this.finish(cx, true, result)
    }
}

impl<S: AsyncStream> AsyncStream for PolicyTimeoutStream<S> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.inner.local_addr()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.inner.hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.inner.hysteria_identity()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.inner.tls_info()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(
        &self,
        direction: xrustcore_transport::SpliceDirection,
    ) -> Option<&tokio::net::TcpStream> {
        self.inner.splice_socket(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &xrustcore_transport::SplicePipe,
        direction: xrustcore_transport::SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        let writing = direction == xrustcore_transport::SpliceDirection::Write;
        let result = self.inner.poll_splice(cx, pipe, direction, limit);
        if let Poll::Ready(Ok(n)) = result {
            if !writing {
                self.on_read(n);
            } else if n != 0 {
                self.touch();
            }
        }
        self.finish(cx, writing, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn stream_activity_resets_idle_deadline_and_expires() {
        let (side, _peer) = tokio::io::duplex(64);
        let mut stream = PolicyTimeoutStream::new(
            side,
            PolicyTimeouts::new(
                Duration::from_millis(120),
                Duration::from_secs(1),
                Duration::from_secs(1),
            ),
        );
        tokio::time::sleep(Duration::from_millis(70)).await;
        stream.write_all(b"a").await.unwrap();
        tokio::time::sleep(Duration::from_millis(70)).await;
        stream.write_all(b"b").await.unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        let error = stream.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn stream_remote_eof_arms_uplink_only_and_shutdown_arms_downlink_only() {
        let (side, peer) = tokio::io::duplex(64);
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let mut stream = PolicyTimeoutStream::new(
            side,
            PolicyTimeouts::new(
                Duration::from_secs(2),
                Duration::from_millis(180),
                Duration::from_millis(180),
            ),
        );
        peer_write.shutdown().await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(70)).await;
        stream.write_all(b"x").await.unwrap();
        let mut received = [0u8; 1];
        peer_read.read_exact(&mut received).await.unwrap();
        tokio::time::sleep(Duration::from_millis(240)).await;
        let error = stream.write_all(b"y").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        let (side, peer) = tokio::io::duplex(64);
        let mut peer = peer;
        let mut stream = PolicyTimeoutStream::new(
            side,
            PolicyTimeouts::new(
                Duration::from_secs(2),
                Duration::from_millis(180),
                Duration::from_millis(180),
            ),
        );
        stream.shutdown().await.unwrap();
        let mut drained = Vec::new();
        peer.read_to_end(&mut drained).await.unwrap();
        tokio::time::sleep(Duration::from_millis(240)).await;
        let error = stream.read(&mut byte).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn relay_tcp_policy_idle_and_half_close_timeouts() {
        // Both directions idle: connectionIdle closes both sides.
        let (client, inbound) = tokio::io::duplex(256);
        let (outbound, peer) = tokio::io::duplex(256);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            relay_tcp_policy(
                inbound,
                outbound,
                PolicyTimeouts::new(
                    Duration::from_millis(120),
                    Duration::from_millis(150),
                    Duration::from_millis(150),
                ),
                "relay",
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(ProxyError::Timeout("relay"))));
        drop((client, peer));

        // Uplink EOF arms downlinkOnly, and traffic resets it.
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_policy(
            inbound,
            outbound,
            PolicyTimeouts::new(
                Duration::from_secs(2),
                Duration::from_secs(1),
                Duration::from_millis(250),
            ),
            "relay",
        ));
        client.write_all(b"req").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"req");
        tokio::time::sleep(Duration::from_millis(100)).await;
        peer.write_all(b"late").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"late");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!relay.is_finished());
        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(ProxyError::Timeout("relay"))));
    }

    #[tokio::test]
    async fn relay_tcp_policy_downlink_eof_arms_uplink_only() {
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let relay = tokio::spawn(relay_tcp_policy(
            inbound,
            outbound,
            PolicyTimeouts::new(
                Duration::from_secs(2),
                Duration::from_millis(250),
                Duration::from_secs(1),
            ),
            "relay",
        ));
        peer.write_all(b"hello").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hello");
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        peer.read_exact(&mut byte).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!relay.is_finished());
        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(ProxyError::Timeout("relay"))));
    }
}
