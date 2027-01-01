//! Bidirectional TCP relay used by SOCKS with adaptive copy buffers and
//! optional Linux splice on the downlink.

use std::{
    future::poll_fn,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_transport::BoxStream;
#[cfg(any(target_os = "linux", target_os = "android"))]
use xrustcore_transport::{AsyncStream, SpliceDirection, SplicePipe};

use crate::{PolicyTimeouts, ProxyError, timed, vless::policy::relay_tcp_policy};

pub(crate) async fn copy_with_policy(
    mut inbound: impl AsyncRead + AsyncWrite + Unpin,
    mut outbound: BoxStream,
    policy: Option<PolicyTimeouts>,
    standalone_timeout: std::time::Duration,
) -> Result<(), ProxyError> {
    if let Some(policy) = policy {
        relay_tcp_policy(inbound, outbound, policy, "relay").await
    } else {
        timed(standalone_timeout, "relay", async {
            tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await?;
            Ok(())
        })
        .await
    }
}

const INITIAL_BUFFER: usize = 8 * 1024;
pub(crate) const MAX_BUFFER: usize = 64 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SPLICE: usize = 1 << 20;
const IO_BUDGET: u32 = 64;

/// Inbound stream adapter with optional kernel splice support on writes.
pub(crate) trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn can_splice_write(&self) -> bool {
        false
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice_write(
        &mut self,
        _cx: &mut Context<'_>,
        _pipe: &SplicePipe,
        _limit: usize,
    ) -> Option<Poll<io::Result<usize>>> {
        None
    }
}

/// Wrapper for generic streams that cannot expose splice.
pub(crate) struct PlainIo<S>(pub(crate) S);

impl<S: AsyncRead + Unpin> AsyncRead for PlainIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PlainIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> RelayStream for PlainIo<S> {}

impl RelayStream for BoxStream {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn can_splice_write(&self) -> bool {
        self.splice_socket(SpliceDirection::Write).is_some()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice_write(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        limit: usize,
    ) -> Option<Poll<io::Result<usize>>> {
        self.splice_socket(SpliceDirection::Write)?;
        Some(self.poll_splice(cx, pipe, SpliceDirection::Write, limit))
    }
}

/// Read-prefix wrapper that keeps the inner stream's write-side splice.
pub(crate) struct RelayPrefixed<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R> RelayPrefixed<R> {
    pub(crate) fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RelayPrefixed<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for RelayPrefixed<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<R: RelayStream> RelayStream for RelayPrefixed<R> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn can_splice_write(&self) -> bool {
        self.inner.can_splice_write()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice_write(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        limit: usize,
    ) -> Option<Poll<io::Result<usize>>> {
        self.inner.poll_splice_write(cx, pipe, limit)
    }
}

enum BufferedState {
    Running {
        buffer: Vec<u8>,
        pos: usize,
        cap: usize,
        copied: u64,
    },
    Flush(u64),
    Shutdown(u64),
    Done(u64),
}

impl BufferedState {
    fn new() -> Self {
        Self::Running {
            buffer: vec![0u8; INITIAL_BUFFER],
            pos: 0,
            cap: 0,
            copied: 0,
        }
    }

    fn with_pending(mut buffer: Vec<u8>, cap: usize, copied: u64) -> Self {
        if buffer.len() < INITIAL_BUFFER {
            buffer.resize(INITIAL_BUFFER, 0);
        }
        Self::Running {
            buffer,
            pos: 0,
            cap,
            copied,
        }
    }
}

enum Downlink {
    Buffered(BufferedState),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Splice {
        pipe: Option<SplicePipe>,
        pending: usize,
        copied: u64,
    },
}

pub(crate) async fn copy_bidirectional<C>(
    client: &mut C,
    target: &mut BoxStream,
) -> io::Result<(u64, u64)>
where
    C: RelayStream,
{
    let mut uplink = BufferedState::new();
    let mut downlink = Downlink::Buffered(BufferedState::new());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if target.splice_socket(SpliceDirection::Read).is_some() && client.can_splice_write() {
        downlink = Downlink::Splice {
            pipe: None,
            pending: 0,
            copied: 0,
        };
    }
    poll_fn(|cx| {
        let mut budget = IO_BUDGET;
        let up = poll_buffered(cx, &mut uplink, client, target, &mut budget);
        let up = match up {
            Poll::Ready(Ok(n)) => Some(n),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => None,
        };
        let down = poll_downlink(cx, &mut downlink, target, client, &mut budget);
        let down = match down {
            Poll::Ready(Ok(n)) => Some(n),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => None,
        };
        match (up, down) {
            (Some(uplink), Some(downlink)) => Poll::Ready(Ok((uplink, downlink))),
            _ => Poll::Pending,
        }
    })
    .await
}

fn poll_buffered<R, W>(
    cx: &mut Context<'_>,
    state: &mut BufferedState,
    reader: &mut R,
    writer: &mut W,
    budget: &mut u32,
) -> Poll<io::Result<u64>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        match state {
            BufferedState::Running {
                buffer,
                pos,
                cap,
                copied,
            } => {
                if *cap == 0 {
                    if *budget == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let filled = {
                        let mut read_buf = ReadBuf::new(buffer);
                        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                            Poll::Ready(Err(error))
                                if error.kind() == io::ErrorKind::Interrupted =>
                            {
                                continue;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => read_buf.filled().len(),
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    *budget = budget.saturating_sub(1);
                    if filled == 0 {
                        *state = BufferedState::Flush(*copied);
                        continue;
                    }
                    *cap = filled;
                    *pos = 0;
                    if filled == buffer.len() && buffer.len() < MAX_BUFFER {
                        let new_len = (buffer.len() * 2).min(MAX_BUFFER);
                        buffer.resize(new_len, 0);
                    }
                    if *budget == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                if *budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                match Pin::new(&mut *writer).poll_write(cx, &buffer[*pos..*cap]) {
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => {
                        *budget = budget.saturating_sub(1);
                        *pos += n;
                        *copied = copied.saturating_add(n as u64);
                        if *pos >= *cap {
                            *pos = 0;
                            *cap = 0;
                        }
                        if *budget == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            BufferedState::Flush(copied) => match Pin::new(&mut *writer).poll_flush(cx) {
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    *state = BufferedState::Shutdown(*copied);
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            },
            BufferedState::Shutdown(copied) => match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    *state = BufferedState::Done(*copied);
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            },
            BufferedState::Done(copied) => return Poll::Ready(Ok(*copied)),
        }
    }
}

fn poll_downlink<C>(
    cx: &mut Context<'_>,
    state: &mut Downlink,
    source: &mut BoxStream,
    sink: &mut C,
    budget: &mut u32,
) -> Poll<io::Result<u64>>
where
    C: RelayStream,
{
    loop {
        match state {
            Downlink::Buffered(buffered) => {
                return poll_buffered(cx, buffered, source, sink, budget);
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Downlink::Splice {
                pipe,
                pending,
                copied,
            } => {
                if pipe.is_none() {
                    match SplicePipe::new() {
                        Ok(created) => *pipe = Some(created),
                        Err(_) => {
                            *state = Downlink::Buffered(BufferedState::new());
                            continue;
                        }
                    }
                }
                if *pending == 0 {
                    if *budget == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let Some(active) = pipe.as_ref() else {
                        *state = Downlink::Buffered(BufferedState::new());
                        continue;
                    };
                    match source.poll_splice(cx, active, SpliceDirection::Read, MAX_SPLICE) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) if splice_unsupported(&error) => {
                            *state = Downlink::Buffered(BufferedState::new());
                            continue;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(0)) => {
                            let done = *copied;
                            *state = Downlink::Buffered(BufferedState::Flush(done));
                            continue;
                        }
                        Poll::Ready(Ok(n)) => {
                            charge_budget(budget, n);
                            *pending = n;
                        }
                    }
                }
                if !sink.can_splice_write() {
                    let Some(active) = pipe.as_ref() else {
                        *state = Downlink::Buffered(BufferedState::new());
                        continue;
                    };
                    let amount = *pending;
                    let mut buffer = vec![0u8; amount.max(INITIAL_BUFFER)];
                    if let Err(error) = active.drain(&mut buffer[..amount]) {
                        return Poll::Ready(Err(error));
                    }
                    let done = *copied;
                    *pending = 0;
                    *state = Downlink::Buffered(BufferedState::with_pending(buffer, amount, done));
                    continue;
                }
                let Some(active) = pipe.as_ref() else {
                    *state = Downlink::Buffered(BufferedState::new());
                    continue;
                };
                match sink.poll_splice_write(cx, active, *pending) {
                    Some(Poll::Pending) => return Poll::Pending,
                    Some(Poll::Ready(Err(error))) if splice_unsupported(&error) => {
                        let amount = *pending;
                        let mut buffer = vec![0u8; amount.max(INITIAL_BUFFER)];
                        if let Err(error) = active.drain(&mut buffer[..amount]) {
                            return Poll::Ready(Err(error));
                        }
                        let done = *copied;
                        *pending = 0;
                        *state =
                            Downlink::Buffered(BufferedState::with_pending(buffer, amount, done));
                        continue;
                    }
                    Some(Poll::Ready(Err(error))) => return Poll::Ready(Err(error)),
                    Some(Poll::Ready(Ok(0))) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Some(Poll::Ready(Ok(n))) => {
                        charge_budget(budget, n);
                        *pending -= n;
                        *copied = copied.saturating_add(n as u64);
                        if *budget == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    None => {
                        let amount = *pending;
                        let mut buffer = vec![0u8; amount.max(INITIAL_BUFFER)];
                        if let Err(error) = active.drain(&mut buffer[..amount]) {
                            return Poll::Ready(Err(error));
                        }
                        let done = *copied;
                        *pending = 0;
                        *state =
                            Downlink::Buffered(BufferedState::with_pending(buffer, amount, done));
                        continue;
                    }
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn charge_budget(budget: &mut u32, bytes: usize) {
    let cost = (bytes / MAX_BUFFER).max(1) as u32;
    *budget = budget.saturating_sub(cost);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn splice_unsupported(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    )
}
