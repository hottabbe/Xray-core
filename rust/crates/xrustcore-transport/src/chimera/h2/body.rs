use bytes::{Buf, Bytes};
use hyper::body::Body;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    task::JoinHandle,
};

use super::{Outgoing, Shared, Slot};

pub(super) struct Guard {
    shared: Arc<Shared>,
    id: u32,
    _slot: Option<Slot>,
    upload: Option<JoinHandle<()>>,
}

impl Guard {
    pub(super) fn new(shared: Arc<Shared>, id: u32, slot: Option<Slot>) -> Self {
        Self {
            shared,
            id,
            _slot: slot,
            upload: None,
        }
    }

    pub(super) fn start(&mut self, body: Outgoing, tx: h2::SendStream<Bytes>) {
        self.upload = Some(tokio::spawn(async move {
            let _ = send_body(body, tx, false).await;
        }));
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(task) = self.upload.take() {
            task.abort();
        }
        self.shared.lock().flow.close(self.id);
        self.shared.driver.wake();
    }
}

pub(in crate::chimera) struct Incoming {
    rx: h2::RecvStream,
    guard: Guard,
    pending: Bytes,
    done: bool,
}

impl Incoming {
    pub(super) fn new(rx: h2::RecvStream, guard: Guard) -> Self {
        Self {
            rx,
            guard,
            pending: Bytes::new(),
            done: false,
        }
    }

    pub(in crate::chimera) fn request(rx: h2::RecvStream, shared: Arc<Shared>) -> Self {
        let id = rx.stream_id().as_u32();
        Self::new(rx, Guard::new(shared, id, None))
    }

    fn release(&mut self, n: usize) -> io::Result<()> {
        self.rx
            .flow_control()
            .release_capacity(n)
            .map_err(io::Error::other)?;
        let mut state = self.guard.shared.lock();
        state.flow.consume(self.guard.id, n);
        if !state.flow.updates.is_empty() {
            drop(state);
            self.guard.shared.driver.wake();
        }
        Ok(())
    }

    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if self.done {
            return Poll::Ready(Ok(None));
        }
        while let Some(data) = ready!(self.rx.poll_data(cx)) {
            let data = data.map_err(io::Error::other)?;
            if !data.is_empty() {
                return Poll::Ready(Ok(Some(data)));
            }
        }
        let trailers = ready!(self.rx.poll_trailers(cx)).map_err(io::Error::other)?;
        if self.guard.shared.lock().flow.failed(self.guard.id)
            || trailers.is_some_and(|h| h.contains_key(http::header::TE))
        {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        self.done = true;
        Poll::Ready(Ok(None))
    }

    pub(in crate::chimera) async fn next(&mut self) -> io::Result<Option<Bytes>> {
        let bytes = poll_fn(|cx| self.poll_chunk(cx)).await?;
        if let Some(data) = &bytes {
            self.release(data.len())?;
        }
        Ok(bytes)
    }
}

impl AsyncRead for Incoming {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            let Some(data) = ready!(self.poll_chunk(cx))? else {
                return Poll::Ready(Ok(()));
            };
            self.pending = data;
        }
        let n = self.pending.len().min(buf.remaining());
        self.release(n)?;
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

/// One application batch at a time. Do not enqueue an unbounded body in
/// SendStream, or hold the socket lock while waiting for stream credit.
pub(in crate::chimera) async fn send_body(
    mut body: Outgoing,
    mut tx: h2::SendStream<Bytes>,
    response: bool,
) -> io::Result<()> {
    // Go flushes a large response before handlerDone. END_STREAM is a
    // separate empty DATA in that case. Stream-one is already batched
    // into 16375-byte chunks in connection::pipe in both directions.
    let flushed = response
        && body
            .size_hint()
            .exact()
            .is_some_and(|n| n > super::RESPONSE_BUFFER);
    if let Outgoing::Stream(frames) = &mut body {
        frames.managed_by_h2();
    }
    let max = if response { 16384 } else { 16375 };
    loop {
        let next = tokio::select! {
            _ = poll_fn(|cx| tx.poll_reset(cx)) => return Err(io::ErrorKind::BrokenPipe.into()),
            next = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)) => next,
        };
        let Some(next) = next else {
            return tx.send_data(Bytes::new(), true).map_err(io::Error::other);
        };
        let mut bytes = next?.into_data().map_err(|_| io::ErrorKind::InvalidData)?;
        let end = body.is_end_stream() && !flushed;
        while !bytes.is_empty() {
            tx.reserve_capacity(bytes.len());
            if tx.capacity() == 0 {
                // The writer's close watchdog must interrupt even a peer
                // advertising a zero window. Keep neighboring streams alive.
                poll_fn(|cx| {
                    if let Outgoing::Stream(frames) = &mut body
                        && frames.cancelled(cx)
                    {
                        tx.send_reset(h2::Reason::CANCEL);
                        return Poll::Ready(None);
                    }
                    tx.poll_capacity(cx)
                })
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
                continue;
            }
            let n = bytes.len().min(tx.capacity()).min(max);
            let data = bytes.split_to(n);
            tx.send_data(data, end && bytes.is_empty())
                .map_err(io::Error::other)?;
        }
        if end {
            return Ok(());
        }
    }
}
