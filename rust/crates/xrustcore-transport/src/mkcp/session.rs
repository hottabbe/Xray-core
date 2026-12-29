//! One application stream and one timer future per conversation. Window
//! access is synchronous; no lock is held across socket I/O or a timer.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use futures_util::task::AtomicWaker;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{Instant, sleep_until},
};

use super::{
    Endpoint,
    arq::{Receiver, Rtt, Sender},
    wire::Segment,
};
use crate::{AsyncStream, BoxStream, StreamAddr};

const IDLE: Duration = Duration::from_secs(30);
const PING: Duration = Duration::from_secs(5);
const FIN_RETRY: Duration = Duration::from_secs(1);
const LINGER: Duration = Duration::from_secs(8);
const DRAIN: Duration = Duration::from_secs(15);

struct State {
    tx: Sender,
    rx: Receiver,
    rtt: Rtt,
    start: Instant,
    last_input: Instant,
    next_tick: Instant,
    next_ping: Instant,
    tti: Duration,
    shutdown: bool,
    fin_sent: bool,
    peer_eof: bool,
    terminated: bool,
    linger: Option<Instant>,
    drain_until: Option<Instant>,
    error: Option<io::ErrorKind>,
}

impl State {
    fn elapsed(&self, now: Instant) -> u32 {
        now.duration_since(self.start).as_millis() as u32
    }

    fn command(&self, terminate: bool, close: bool) -> Segment {
        Segment::Command {
            terminate,
            close,
            sending_next: self.tx.first,
            next: self.rx.next,
            rto: self.rtt.rto,
        }
    }

    fn input(&mut self, segments: Vec<Segment>) {
        let now = Instant::now();
        let elapsed = self.elapsed(now);
        self.last_input = now;
        let first = self.tx.first;
        for segment in segments {
            match segment {
                Segment::Data {
                    timestamp,
                    number,
                    payload,
                    ..
                } if !self.peer_eof => {
                    self.rx.insert(number, timestamp, payload);
                }
                Segment::Data { .. } => {}
                Segment::Ack {
                    window,
                    next,
                    timestamp,
                    numbers,
                } => {
                    self.tx
                        .ack(elapsed, &mut self.rtt, window, next, timestamp, &numbers);
                }
                Segment::Command {
                    terminate,
                    close,
                    next,
                    rto,
                    ..
                } => {
                    self.tx.cumulative(next);
                    self.rtt.peer(elapsed, rto);
                    if terminate {
                        self.peer_eof = true;
                        // Xray sends plain TERMINATE for a full close. Rust
                        // marks a write-half close with TERMINATE | CLOSE.
                        self.terminated |= !close;
                    } else {
                        self.rx.dirty = true;
                    }
                }
            }
        }
        if first != self.tx.first && self.tx.is_empty() && !self.fin_sent {
            // Go retains ACKs until our next DATA or PING advances SendingNext.
            self.next_ping = now;
        }
    }

    fn update(&mut self, now: Instant, batch: &mut Vec<Segment>) -> io::Result<Option<Instant>> {
        if self.terminated
            || self
                .drain_until
                .is_some_and(|end| self.tx.is_empty() || now >= end)
            || self.linger.is_some_and(|end| now >= end)
        {
            batch.push(self.command(true, false));
            return Ok(None);
        }
        let idle = self.last_input + IDLE;
        if now >= idle {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if now >= self.next_tick && (self.rx.dirty || !self.tx.is_empty()) {
            self.rx.flush(batch);
            self.tx.flush(now, self.elapsed(now), self.rtt.rto, batch);
            self.next_tick = now + self.tti;
        }
        // A terminal segment has no sequence number. Do not send it ahead
        // of any unacknowledged data, even if shutdown races a retransmit.
        if self.shutdown && self.tx.is_empty() {
            if !self.fin_sent || now >= self.next_ping {
                batch.push(self.command(true, true));
                self.next_ping = now + FIN_RETRY;
            }
            if self.peer_eof {
                self.linger.get_or_insert(now + LINGER);
            }
        } else if now >= self.next_ping {
            batch.push(self.command(false, false));
            self.next_ping = now + PING;
        }
        let mut deadline = idle.min(self.next_ping);
        if let Some(end) = self.drain_until {
            deadline = deadline.min(end);
        }
        if self.rx.dirty || !self.tx.is_empty() {
            deadline = deadline.min(self.next_tick);
        }
        Ok(Some(deadline))
    }
}

pub(super) struct Session {
    state: Mutex<State>,
    changed: Notify,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Session {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn input(&self, segments: Vec<Segment>) {
        let mut state = self.lock();
        let first = state.tx.first;
        state.input(segments);
        let wake_write = first != state.tx.first || state.terminated;
        let wake_read = state.rx.dirty || state.peer_eof;
        drop(state);
        if wake_write {
            self.writer.wake();
        }
        if wake_read {
            self.reader.wake();
        }
        self.changed.notify_one();
    }

    pub(super) fn fail(&self, kind: io::ErrorKind) {
        let mut state = self.lock();
        if !state.terminated {
            state.error = Some(kind);
            state.terminated = true;
        }
        drop(state);
        self.reader.wake();
        self.writer.wake();
    }
}

pub(super) struct Driver {
    pub session: Arc<Session>,
    peer: SocketAddr,
    conv: u16,
}

impl Driver {
    pub(super) fn open(endpoint: &Endpoint, peer: SocketAddr, conv: u16) -> (Self, BoxStream) {
        let now = Instant::now();
        let settings = endpoint.settings;
        let session = Arc::new(Session {
            state: Mutex::new(State {
                tx: Sender::new(settings),
                rx: Receiver::new(settings, endpoint.memory.clone()),
                rtt: Rtt::new(settings.tti),
                start: now,
                last_input: now,
                next_tick: now,
                next_ping: now + PING,
                tti: Duration::from_millis(u64::from(settings.tti)),
                shutdown: false,
                fin_sent: false,
                peer_eof: false,
                terminated: false,
                linger: None,
                drain_until: None,
                error: None,
            }),
            changed: Notify::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        });
        let stream = Stream {
            session: session.clone(),
            local: endpoint.local,
            peer,
        };
        (
            Self {
                session,
                peer,
                conv,
            },
            Box::new(stream),
        )
    }

    pub(super) async fn run(self, endpoint: &Endpoint) {
        if let Err(error) = self.pump(endpoint).await {
            self.session.fail(error.kind());
        }
    }

    async fn pump(&self, endpoint: &Endpoint) -> io::Result<()> {
        let mut batch = Vec::new();
        let mut buf = Vec::new();
        loop {
            let deadline = self.session.lock().update(Instant::now(), &mut batch)?;
            for (i, segment) in batch.drain(..).enumerate() {
                if i % 32 == 31 {
                    tokio::task::yield_now().await;
                }
                endpoint
                    .send(self.peer, self.conv, &segment, &mut buf)
                    .await?;
                if matches!(
                    segment,
                    Segment::Command {
                        terminate: true,
                        close: true,
                        ..
                    }
                ) {
                    self.session.lock().fin_sent = true;
                    self.session.writer.wake();
                }
            }
            let Some(deadline) = deadline else {
                self.session.lock().terminated = true;
                return Ok(());
            };
            tokio::select! {
                () = self.session.changed.notified() => {}
                () = sleep_until(deadline) => {}
            }
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // Also runs when a listener drops all futures, including ones which
        // were admitted but never polled.
        self.session.fail(io::ErrorKind::ConnectionAborted);
    }
}

struct Stream {
    session: Arc<Session>,
    peer: SocketAddr,
    local: SocketAddr,
}

impl Drop for Stream {
    fn drop(&mut self) {
        // A successful write may still be queued. Give the worker Xray's
        // ReadyToClose grace period; explicit cancellation bypasses it.
        self.session.lock().drain_until = Some(Instant::now() + DRAIN);
        self.session.changed.notify_one();
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.peer)))
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.local)))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.session.lock();
        let capacity = dst.remaining();
        let next = state.rx.next;
        state.rx.read(dst);
        if next != state.rx.next {
            self.session.changed.notify_one();
        }
        if capacity != dst.remaining() || capacity == 0 || state.peer_eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = state.error {
            return Poll::Ready(Err(kind.into()));
        }
        self.session.reader.register(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.session.lock();
        if let Some(kind) = state.error {
            return Poll::Ready(Err(kind.into()));
        }
        if state.shutdown || state.terminated {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let wake = state.tx.is_empty();
        let n = state.tx.push(src);
        if n == 0 && !src.is_empty() {
            self.session.writer.register(cx.waker());
            return Poll::Pending;
        }
        if wake && n != 0 {
            self.session.changed.notify_one();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = self.session.lock();
        if let Some(kind) = state.error {
            return Poll::Ready(Err(kind.into()));
        }
        if state.tx.is_empty() && (!state.shutdown || state.fin_sent || state.terminated) {
            return Poll::Ready(Ok(()));
        }
        if state.terminated {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.session.writer.register(cx.waker());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut state = self.session.lock();
            if !state.shutdown {
                state.shutdown = true;
                self.session.changed.notify_one();
            }
        }
        self.poll_flush(cx)
    }
}
