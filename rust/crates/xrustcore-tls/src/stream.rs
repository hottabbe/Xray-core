use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    Error, Negotiated, Result,
    crypto::Traffic,
    direct::Handoff,
    messages::KEY_UPDATE,
    record::{self, ALERT, APP, HANDSHAKE, Incoming, MAX_PLAIN},
};

#[cfg(test)]
mod tests;

/// One application record of buffering per direction. Flush before waiting
/// for a response. `shutdown()` sends close_notify and closes only the
/// write half; authenticated reads may continue. A bare transport EOF is
/// reported as UnexpectedEof.
pub struct Stream<S, N> {
    io: S,
    negotiated: N,
    rx: Traffic,
    input: Incoming,
    available: usize,
    post: Vec<u8>,
    pub(crate) accept_tickets: bool,
    ignored: usize,
    eof: bool,
    vision_direct: bool,
    raw_read: bool,
    output: Outgoing,
    failed: bool,
}

pub type RealityStream<S> = Stream<S, Negotiated>;

struct Outgoing {
    tx: Traffic,
    bytes: Vec<u8>,
    sent: usize,
    reply: bool,
    flush_control: bool,
    writer_waiting: bool,
    raw: bool,
    closing: bool,
    notified: bool,
    closed: bool,
}

impl Outgoing {
    fn update(&mut self, request: bool) -> Result<()> {
        let msg = [KEY_UPDATE, 0, 0, 1, u8::from(request)];
        record::seal(&mut self.tx, HANDSHAKE, &msg, &mut self.bytes)?;
        self.tx.update()?;
        self.flush_control = true;
        Ok(())
    }

    fn drain<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            while self.sent < self.bytes.len() {
                let n = ready!(Pin::new(&mut *io).poll_write(cx, &self.bytes[self.sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.sent += n;
            }
            self.bytes.clear();
            self.sent = 0;
            if !self.reply {
                break;
            }
            // A response always precedes the next application write, but
            // must follow any partially written record under the old key.
            self.update(false)?;
            self.reply = false;
        }
        if self.flush_control {
            ready!(Pin::new(io).poll_flush(cx))?;
            self.flush_control = false;
        }
        Poll::Ready(Ok(()))
    }

    fn write<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(io, cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.tx.is_tls12() && self.tx.needs_update() {
            self.update(false)?;
            ready!(self.drain(io, cx))?;
        }
        let n = data.len().min(MAX_PLAIN);
        record::seal(&mut self.tx, APP, &data[..n], &mut self.bytes)?;
        // Once sealed we own these bytes, even if the socket only accepted
        // a header. Returning Pending here could duplicate plaintext on retry.
        if let Poll::Ready(result) = self.drain(io, cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn shutdown<S: AsyncWrite + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closing = true;
            ready!(self.drain(io, cx))?;
            if !self.notified {
                record::seal(&mut self.tx, ALERT, &[1, 0], &mut self.bytes)?;
                self.notified = true;
                self.flush_control = true;
                ready!(self.drain(io, cx))?;
            }
            ready!(Pin::new(io).poll_shutdown(cx))?;
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn broken_pipe() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

impl<S, N> Stream<S, N> {
    pub(crate) fn new(io: S, negotiated: N, tx: Traffic, rx: Traffic) -> Self {
        Self {
            io,
            negotiated,
            rx,
            input: Incoming::default(),
            available: 0,
            post: Vec::new(),
            accept_tickets: false,
            ignored: 0,
            eof: false,
            vision_direct: false,
            raw_read: false,
            output: Outgoing {
                tx,
                bytes: Vec::new(),
                sent: 0,
                reply: false,
                flush_control: false,
                writer_waiting: false,
                raw: false,
                closing: false,
                notified: false,
                closed: false,
            },
            failed: false,
        }
    }

    pub fn negotiated(&self) -> &N {
        &self.negotiated
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// True after the last protected write was flushed and the write half
    /// is still open. The read half can remain protected independently.
    pub fn is_raw_writer(&self) -> bool {
        self.output.raw && !self.output.closing && !self.failed
    }

    /// Direct has crossed the record boundary and all authenticated
    /// plaintext has been returned. Incoming never buffers raw read-ahead.
    pub fn is_raw_reader(&self) -> bool {
        self.raw_read && self.available == 0 && !self.eof && !self.failed
    }

    /// Only expose the full carrier after *both* directions have switched.
    /// The transport can then forward I/O through its usual accounting layer.
    pub fn direct_io_mut(&mut self) -> Option<&mut S> {
        (self.is_raw_reader() && self.is_raw_writer()).then_some(&mut self.io)
    }

    /// Opt in only on the TLS 1.3 layer immediately below VLESS Vision.
    /// `Incoming` reads exact record sizes, so the only read-ahead to drain
    /// on a handoff is the remaining authenticated application plaintext.
    pub fn with_vision_direct(mut self, enabled: bool) -> Self {
        self.vision_direct = enabled && !self.rx.is_tls12();
        self
    }

    pub(crate) fn into_inner(self) -> S {
        self.io
    }
}

impl<S> RealityStream<S> {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.negotiated.alpn.as_deref()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.negotiated.server_name.as_deref()
    }
}

impl<S, N> Stream<S, N> {
    fn key_update_fragment(&mut self) -> Result<()> {
        // KeyUpdate must end at a record boundary, but can span records.
        if self.post.len() > 5 {
            return Err(Error::Protocol("invalid post-handshake message"));
        }
        if ![KEY_UPDATE, 0, 0, 1].starts_with(&self.post[..self.post.len().min(4)]) {
            return Err(Error::Protocol("expected KeyUpdate"));
        }
        if self.post.len() == 5 {
            match self.post[4] {
                0 => {}
                1 => self.output.reply = !self.output.closing && !self.output.raw,
                _ => return Err(Error::Protocol("invalid KeyUpdate request")),
            }
            self.rx.update()?;
            self.post.clear();
        }
        Ok(())
    }

    fn write_result<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        self.output.writer_waiting = result.is_pending();
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> RealityStream<S> {
    /// Rotate outbound keys; optionally request a reciprocal KeyUpdate.
    /// The peer's response is processed by the next reads. Use `false`
    /// towards xtls/reality 4bb46b2afd8b: its server padding code cannot
    /// encode a KeyUpdate response. uTLS clients can answer `true`.
    pub async fn key_update(&mut self, request: bool) -> io::Result<()> {
        if self.output.closing || self.output.raw {
            return Err(broken_pipe());
        }
        self.flush().await?;
        if let Err(e) = self.output.update(request) {
            self.failed = true;
            return Err(e.into());
        }
        self.flush().await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, N> Stream<S, N> {
    fn control(&mut self) -> Result<()> {
        if self.rx.is_tls12() {
            return Err(Error::Protocol("TLS renegotiation is disabled"));
        }
        self.post.extend_from_slice(&self.input.payload);
        while !self.post.is_empty() {
            if self.post[0] == KEY_UPDATE {
                return self.key_update_fragment();
            }
            if !self.accept_tickets || self.post[0] != 4 {
                return Err(Error::Protocol("invalid post-handshake message"));
            }
            if self.post.len() < 4 {
                break;
            }
            let n = crate::messages::size(&self.post)?;
            if self.post.len() < n {
                break;
            }
            crate::browser::check_ticket13(&self.post[4..n])?;
            self.post.drain(..n);
        }
        Ok(())
    }

    fn read_plain(&mut self, cx: &mut Context<'_>, dst: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 || self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            // Do not replace a split writer's registered waker. That writer
            // will drain any pending KeyUpdate response itself.
            if !self.output.writer_waiting
                && !self.output.closed
                && !self.output.raw
                && let Poll::Ready(result) = self.output.drain(&mut self.io, cx)
            {
                result?;
            }
            if self.available != 0 {
                let start = self.input.payload.len() - self.available;
                let n = dst.remaining().min(self.available);
                dst.put_slice(&self.input.payload[start..start + n]);
                self.available -= n;
                return Poll::Ready(Ok(()));
            }
            if self.raw_read {
                return Pin::new(&mut self.io).poll_read(cx, dst);
            }
            match ready!(
                self.input
                    .poll_record(&mut self.io, cx, Some(&mut self.rx), false)
            ) {
                Ok(APP) if self.post.is_empty() => {
                    self.available = self.input.payload.len();
                    if self.available != 0 {
                        self.ignored = 0;
                        continue;
                    }
                }
                Ok(HANDSHAKE) => self.control()?,
                Err(Error::Alert(0)) if self.post.is_empty() => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Err(e) => return Poll::Ready(Err(e.into())),
                _ => return Poll::Ready(Err(Error::Protocol("interleaved TLS record").into())),
            }
            self.ignored += 1;
            if self.ignored > 32 {
                return Poll::Ready(Err(
                    Error::Protocol("too many empty or control records").into()
                ));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, N: Unpin> AsyncRead for Stream<S, N> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(broken_pipe()));
        }
        if this.vision_direct && Handoff::Read.take() {
            if !this.input.at_boundary() || !this.post.is_empty() || this.eof {
                this.failed = true;
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            this.raw_read = true;
        }
        let result = this.read_plain(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin, N: Unpin> AsyncWrite for Stream<S, N> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.failed || this.output.closing {
            return Poll::Ready(Err(broken_pipe()));
        }
        if this.output.raw {
            return Pin::new(&mut this.io).poll_write(cx, data);
        }
        let result = this.output.write(&mut this.io, cx, data);
        this.write_result(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(broken_pipe()));
        }
        let switch = this.vision_direct && Handoff::Write.take();
        if this.output.raw {
            return Pin::new(&mut this.io).poll_flush(cx);
        }
        let result = match this.output.drain(&mut this.io, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            other => other,
        };
        if switch && matches!(result, Poll::Ready(Ok(()))) {
            this.output.raw = true;
        }
        this.write_result(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(broken_pipe()));
        }
        // Never append an outer alert to an inner TLS byte stream.
        if this.output.raw || this.raw_read {
            this.output.notified = true;
        }
        let result = this.output.shutdown(&mut this.io, cx);
        this.write_result(result)
    }
}
