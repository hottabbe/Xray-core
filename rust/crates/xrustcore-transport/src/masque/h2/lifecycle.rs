//! h2 doesn't expose inbound frame notifications, and its PingPong permits
//! only one outstanding probe until a matching ACK. Go counts *any* inbound
//! frame and sends another server PING even if the previous one was lost.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, MissedTickBehavior, interval_at},
};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);
const SERVER_PERIOD: Duration = Duration::from_secs(10);
const SERVER_TIMEOUT: Duration = Duration::from_secs(30);
const PING: &[u8] = &[0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub(super) struct Activity {
    last_frame: Mutex<Instant>,
    ping: AtomicBool,
    settings_applied: AtomicBool,
}

impl Activity {
    pub(super) fn observe<S>(stream: S, server: bool) -> (Arc<Self>, FrameIo<S>) {
        let activity = Arc::new(Self {
            last_frame: Mutex::new(Instant::now()),
            ping: AtomicBool::new(false),
            settings_applied: AtomicBool::new(false),
        });
        let io = FrameIo {
            stream,
            activity: activity.clone(),
            header: [0; 9],
            filled: 0,
            remaining: if server { 24 } else { 0 }, // client preface
            phase: Phase::WindowUpdate { server },
            writing: &[],
        };
        (activity, io)
    }

    pub(super) fn settings_applied(&self) -> bool {
        self.settings_applied.load(Ordering::Relaxed)
    }

    pub(super) async fn client(&self, period: Option<Duration>) {
        let Some(period) = period.filter(|p| !p.is_zero()) else {
            return std::future::pending().await;
        };
        let tick = (period.min(CLIENT_TIMEOUT) / 3).max(Duration::from_secs(1));
        self.monitor(tick, period, false).await;
    }

    pub(super) async fn server(&self) {
        self.monitor(SERVER_PERIOD, SERVER_PERIOD, true).await;
    }

    // Polled before the h2 driver in the same task. Never block the timeout
    // on a write to an unresponsive peer.
    async fn monitor(&self, tick: Duration, period: Duration, server: bool) {
        let mut ticker = interval_at(Instant::now() + tick, tick);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut ping_at = None;
        loop {
            ticker.tick().await;
            let last = *self.last_frame.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if server {
                if now.duration_since(last) >= SERVER_TIMEOUT {
                    return;
                }
            } else if let Some(sent) = ping_at {
                if last < sent {
                    if now.duration_since(sent) >= CLIENT_TIMEOUT {
                        return;
                    }
                    continue;
                }
                ping_at = None;
            }
            if now.duration_since(last) >= period {
                ping_at = Some(now);
                self.ping.store(true, Ordering::Relaxed);
            }
        }
    }
}

#[derive(PartialEq)]
enum Phase {
    WindowUpdate { server: bool },
    AwaitingSettings,
    SettingsReceived,
    Open,
}

pub(super) struct FrameIo<S> {
    stream: S,
    activity: Arc<Activity>,
    header: [u8; 9],
    filled: usize,
    remaining: usize,
    phase: Phase,
    writing: &'static [u8],
}

impl<S> FrameIo<S> {
    // Observe boundaries only. h2 owns frame validation, HPACK, SETTINGS
    // application and all flow control. Never buffer payloads here.
    fn received(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.remaining == 0 {
                let n = bytes.len().min(9 - self.filled);
                self.header[self.filled..self.filled + n].copy_from_slice(&bytes[..n]);
                self.filled += n;
                bytes = &bytes[n..];
                if self.filled < 9 {
                    return;
                }
                let [a, b, c, ..] = self.header;
                self.remaining = u32::from_be_bytes([0, a, b, c]) as usize;
            }
            let n = self.remaining.min(bytes.len());
            self.remaining -= n;
            bytes = &bytes[n..];
            if self.remaining == 0 && self.filled == 9 {
                self.filled = 0;
                let kind = self.header[3];
                let flags = self.header[4];
                if self.phase == Phase::AwaitingSettings && kind == 4 && flags & 1 == 0 {
                    self.phase = Phase::SettingsReceived;
                }
                // Go's ReadMetaHeaders consumes a whole header block.
                if !matches!(kind, 1 | 9) || flags & 4 != 0 {
                    *self
                        .activity
                        .last_frame
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Instant::now();
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FrameIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Phase::WindowUpdate { server } = this.phase
            && this.remaining == 0
        {
            // After the preface let h2 flush the initial connection credit
            // before it can ACK even an already-buffered peer SETTINGS.
            this.phase = if server {
                Phase::Open
            } else {
                Phase::AwaitingSettings
            };
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if this.phase == Phase::SettingsReceived {
            // h2 applies SETTINGS before requesting another frame. Yield
            // once to snapshot ENABLE_CONNECT_PROTOCOL from the first one.
            this.phase = Phase::Open;
            this.activity
                .settings_applied
                .store(true, Ordering::Relaxed);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let before = buf.filled().len();
        if this.phase == Phase::AwaitingSettings {
            let limit = if this.remaining > 0 {
                this.remaining
            } else {
                9 - this.filled
            };
            let mut part = ReadBuf::new(buf.initialize_unfilled_to(limit.min(buf.remaining())));
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut part))?;
            let n = part.filled().len();
            buf.advance(n);
        } else {
            ready!(Pin::new(&mut this.stream).poll_read(cx, buf))?;
        }
        this.received(&buf.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> FrameIo<S> {
    fn write_ping(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.writing.is_empty() {
            let n = ready!(Pin::new(&mut self.stream).poll_write(cx, self.writing))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.writing = &self.writing[n..];
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FrameIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.write_ping(cx))?;
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 flushes the underlying stream only after draining complete
        // frames (including CONTINUATIONs). Finish short writes before
        // allowing any subsequent h2 output.
        if self.writing.is_empty() && self.activity.ping.swap(false, Ordering::Relaxed) {
            self.writing = PING;
        }
        ready!(self.write_ping(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.write_ping(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
