//! One-shot, directional handoff from Vision to its nearest record layer.
//!
//! The VLESS header reader, prefix replay, counters, policy timers and Tokio
//! split halves all forward ordinary I/O. They must stay in the data path.
//! Carry a request for exactly one synchronous poll through those adapters;
//! the first participating layer consumes it **before** polling its own I/O.
//! No task, pointer to a socket, or lookup by peer address survives the poll.
//! As with `AsyncRead`/`AsyncWrite`, only the stream owns the resulting state.

use std::{
    cell::Cell,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy, PartialEq)]
pub enum Handoff {
    Read,
    Write,
}

tokio::task_local! {
    static REQUEST: Cell<Option<Handoff>>;
}

impl Handoff {
    /// Called only by record layers that support a Vision transition. In
    /// particular, an Encryption stream must consume this before nested TLS.
    pub fn take(self) -> bool {
        REQUEST
            .try_with(|slot| slot.get() == Some(self) && slot.take().is_some())
            .unwrap_or(false)
    }
}

/// First read after the complete, authenticated Direct block and its padding.
pub fn poll_read<S: AsyncRead + Unpin>(
    io: &mut S,
    cx: &mut Context<'_>,
    dst: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    REQUEST.sync_scope(Cell::new(Some(Handoff::Read)), || {
        Pin::new(io).poll_read(cx, dst)
    })
}

/// Flush the last protected bytes, committing the write transition only when
/// the flush succeeds. A pending flush is always polled again before raw I/O.
pub fn poll_flush<S: AsyncWrite + Unpin>(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    REQUEST.sync_scope(Cell::new(Some(Handoff::Write)), || {
        Pin::new(io).poll_flush(cx)
    })
}
