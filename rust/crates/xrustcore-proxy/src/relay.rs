//! Bidirectional TCP relay used by SOCKS with adaptive copy buffers and
//! optional Linux splice once a direction becomes a raw byte stream.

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

/// Stream adapter with optional directional kernel splice support.
pub(crate) trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn can_splice(&self, _direction: SpliceDirection) -> bool {
        false
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn transfer(
        &mut self,
        _cx: &mut Context<'_>,
        _pipe: &SplicePipe,
        _direction: SpliceDirection,
        _limit: usize,
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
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
    fn can_splice(&self, direction: SpliceDirection) -> bool {
        self.splice_socket(direction).is_some()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn transfer(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        direction: SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_splice(cx, pipe, direction, limit)
    }
}

/// Read-prefix wrapper. Never splice past bytes consumed by sniffing.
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
    fn can_splice(&self, direction: SpliceDirection) -> bool {
        (direction == SpliceDirection::Write || self.prefix.is_empty())
            && self.inner.can_splice(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn transfer(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        direction: SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        self.inner.transfer(cx, pipe, direction, limit)
    }
}

enum Transfer {
    Running {
        buffer: Vec<u8>,
        pos: usize,
        cap: usize,
        copied: u64,
        needs_flush: bool,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        allow_splice: bool,
    },
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Splice {
        pipe: SplicePipe,
        pending: usize,
        copied: u64,
    },
    Flush(u64),
    Shutdown(u64),
    Done(u64),
}

impl Transfer {
    fn new(initial: usize) -> Self {
        Self::Running {
            buffer: vec![0u8; initial],
            pos: 0,
            cap: 0,
            copied: 0,
            needs_flush: false,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            allow_splice: true,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn fallback(pipe: &SplicePipe, pending: usize, copied: u64) -> io::Result<Self> {
        // A failed destination transfer can leave data removed from the
        // source. Drain exactly that suffix before resuming ordinary reads.
        let mut buffer = vec![0; pending.max(INITIAL_BUFFER)];
        pipe.drain(&mut buffer[..pending])?;
        Ok(Self::Running {
            buffer,
            pos: 0,
            cap: pending,
            copied,
            needs_flush: false,
            allow_splice: false,
        })
    }
}

pub(crate) async fn copy_bidirectional<C>(
    client: &mut C,
    target: &mut BoxStream,
) -> io::Result<(u64, u64)>
where
    C: RelayStream,
{
    // Keep the first uplink block intact for protocol detection. Short
    // replies usually fit in 2 KiB; the downlink grows on full reads.
    let mut uplink = Transfer::new(INITIAL_BUFFER);
    let mut downlink = Transfer::new(2048);
    poll_fn(|cx| {
        let mut budget = IO_BUDGET;
        let up = poll_direction(cx, &mut uplink, client, target, &mut budget);
        let up = match up {
            Poll::Ready(Ok(n)) => Some(n),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => None,
        };
        let down = poll_direction(cx, &mut downlink, target, client, &mut budget);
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

fn poll_flush<W: AsyncWrite + Unpin>(cx: &mut Context<'_>, writer: &mut W) -> Poll<io::Result<()>> {
    loop {
        match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn poll_direction<R, W>(
    cx: &mut Context<'_>,
    state: &mut Transfer,
    reader: &mut R,
    writer: &mut W,
    budget: &mut u32,
) -> Poll<io::Result<u64>>
where
    R: RelayStream,
    W: RelayStream,
{
    loop {
        match state {
            Transfer::Running {
                buffer,
                pos,
                cap,
                copied,
                needs_flush,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                allow_splice,
            } => {
                if *cap == 0 {
                    if *budget == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    // A long-lived relay can become eligible *after* the
                    // handshake. Promote only at a drained boundary and avoid
                    // allocating pipes for short or idle connections.
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if *allow_splice
                        && *copied >= MAX_BUFFER as u64
                        && reader.can_splice(SpliceDirection::Read)
                        && writer.can_splice(SpliceDirection::Write)
                    {
                        if let Ok(pipe) = SplicePipe::new() {
                            *state = Transfer::Splice {
                                pipe,
                                pending: 0,
                                copied: *copied,
                            };
                            continue;
                        }
                        *allow_splice = false;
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
                            Poll::Pending => {
                                // A TLS writer can accept plaintext while the
                                // socket is blocked. The sender may now be
                                // waiting for a reply, not sending more data.
                                if *needs_flush {
                                    std::task::ready!(poll_flush(cx, writer))?;
                                    *needs_flush = false;
                                }
                                return Poll::Pending;
                            }
                        }
                    };
                    *budget = budget.saturating_sub(1);
                    if filled == 0 {
                        *state = Transfer::Flush(*copied);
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
                            *needs_flush = true;
                        }
                        if *budget == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            Transfer::Flush(copied) => {
                std::task::ready!(poll_flush(cx, writer))?;
                *state = Transfer::Shutdown(*copied);
            }
            Transfer::Shutdown(copied) => match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    *state = Transfer::Done(*copied);
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            },
            Transfer::Done(copied) => return Poll::Ready(Ok(*copied)),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Transfer::Splice {
                pipe,
                pending,
                copied,
            } => {
                if *pending == 0 {
                    if *budget == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if !reader.can_splice(SpliceDirection::Read) {
                        *state = Transfer::fallback(pipe, 0, *copied)?;
                        continue;
                    }
                    match reader.transfer(cx, pipe, SpliceDirection::Read, MAX_SPLICE) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) if splice_unsupported(&error) => {
                            *state = Transfer::fallback(pipe, 0, *copied)?;
                            continue;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(0)) => {
                            *state = Transfer::Flush(*copied);
                            continue;
                        }
                        Poll::Ready(Ok(n)) => {
                            charge_budget(budget, n);
                            *pending = n;
                        }
                    }
                }
                if !writer.can_splice(SpliceDirection::Write) {
                    *state = Transfer::fallback(pipe, *pending, *copied)?;
                    continue;
                }
                match writer.transfer(cx, pipe, SpliceDirection::Write, *pending) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) if splice_unsupported(&error) => {
                        *state = Transfer::fallback(pipe, *pending, *copied)?;
                        continue;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => {
                        charge_budget(budget, n);
                        *pending -= n;
                        *copied = copied.saturating_add(n as u64);
                        if *budget == 0 {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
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

#[cfg(test)]
#[tokio::test]
async fn relay_flushes_buffered_requests_before_source_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex};

    let (mut client, source) = duplex(64);
    // Like a protected record writer, accept the entire request even
    // though its last bytes cannot reach the peer until the next flush.
    let (sink, mut peer) = duplex(3);
    let mut reader = PlainIo(source);
    let mut writer = PlainIo(BufWriter::with_capacity(64, sink));
    let mut state = Transfer::new(INITIAL_BUFFER);
    let relay = poll_fn(|cx| {
        let mut budget = IO_BUDGET;
        poll_direction(cx, &mut state, &mut reader, &mut writer, &mut budget)
    });
    let exchange = async {
        for request in [b"request1", b"request2"] {
            client.write_all(request).await.unwrap();
            let mut received = [0; 8];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, request);
        }
        client.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(relay, exchange)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), 16);
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::vless::policy::PolicyTimeoutStream;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (b, _) = listener.accept().await.unwrap();
        (a, b)
    }

    struct Endpoint {
        io: TcpStream,
        spliced: [usize; 2],
        refused: bool,
    }

    impl AsyncRead for Endpoint {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Endpoint {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    impl RelayStream for Endpoint {
        fn can_splice(&self, _: SpliceDirection) -> bool {
            true
        }

        fn transfer(
            &mut self,
            cx: &mut Context<'_>,
            pipe: &SplicePipe,
            direction: SpliceDirection,
            limit: usize,
        ) -> Poll<io::Result<usize>> {
            let writing = direction == SpliceDirection::Write;
            if writing && self.spliced[1] > 0 {
                self.refused = true;
                return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
            }
            let limit = if writing { 1 } else { limit };
            let n = std::task::ready!(self.io.poll_splice(cx, pipe, direction, limit))?;
            self.spliced[usize::from(writing)] += n;
            Poll::Ready(Ok(n))
        }
    }

    #[tokio::test]
    async fn late_splice_preserves_prefix_half_close_and_partial_pipe_fallback() {
        let (mut client, io) = pair().await;
        let (socket, mut peer) = pair().await;
        let prefix = vec![37; 2 * MAX_BUFFER + 3];
        let mut source = RelayPrefixed::new(
            prefix.clone(),
            Endpoint {
                io,
                spliced: [0; 2],
                refused: false,
            },
        );
        let mut target: BoxStream =
            Box::new(PolicyTimeoutStream::new(socket, PolicyTimeouts::default()));
        let payload: Vec<_> = (0..5 * MAX_BUFFER).map(|i| (i % 251) as u8).collect();
        let request = [&prefix[..], &payload].concat();
        let exchange = async {
            let mut response = Vec::new();
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
        };
        let reply = async {
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            peer.write_all(&payload).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                copy_bidirectional(&mut source, &mut target),
                exchange,
                reply
            )
        })
        .await
        .unwrap();
        assert_eq!(
            result.unwrap(),
            (request.len() as u64, payload.len() as u64)
        );
        assert_eq!(source.inner.spliced, [payload.len(), 1]);
        assert!(source.inner.refused);
    }
}
