//! A record-aware adapter, not a byte-pattern filter. Never edit a frame
//! until all of it is present; never interleave updates into a header block.
use bytes::{Buf, Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
};
use tokio_util::io::poll_read_buf;
use xrustcore_util::fill_random;

use super::{
    ACK, DATA, END_STREAM, GOAWAY, HEADERS, MAX_FRAME, PADDED, PING, PREFACE, PRIORITY_UPDATE,
    Profile, RESET, SETTINGS, Shared, WINDOW_UPDATE, frame,
    hpack::{Encoder, Inspector},
};

fn length(raw: &[u8]) -> usize {
    9 + u32::from_be_bytes([0, raw[0], raw[1], raw[2]]) as usize
}

fn word(raw: &[u8]) -> u32 {
    u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
}

struct Codec {
    profile: Profile,
    limit: u32,
    shared: Arc<Shared>,
    encoder: Encoder,
    inspector: Inspector,
    max_frame: usize,
    no_priority: bool,
    seen_settings: bool,
    started: Option<Arc<Notify>>,
    last: u32,
    read_since: u32,
    block_pings: bool,
    ping: Option<([u8; 8], [u8; 8])>,
}

impl Codec {
    fn client(&self) -> bool {
        self.profile != Profile::Server
    }

    fn settings(&mut self, data: &mut [u8]) -> Result<(), u32> {
        let client = self.client();
        let mut state = self.shared.lock();
        if !self.seen_settings {
            state.max = 1000;
        }
        let mut seen = Vec::new();
        for item in data.as_chunks_mut::<6>().0 {
            let k = u16::from_be_bytes([item[0], item[1]]);
            let value = word(&item[2..]);
            if !client {
                if seen.len() >= 100 || seen.contains(&k) {
                    return Err(1);
                }
                seen.push(k);
            }
            match k {
                1 => {
                    self.encoder.resize(value);
                    // Bound h2's private (discarded) send table as well.
                    item[2..].copy_from_slice(&value.min(4096).to_be_bytes());
                }
                2 | 8 | 9 if value > 1 => return Err(1),
                3 => state.max = value as usize,
                4 if value > 0x7fff_ffff => return Err(3),
                5 if !(16384..=0xff_ffff).contains(&value) => return Err(1),
                5 => self.max_frame = value as usize,
                6 => state.peer_limit = value as usize,
                9 => {
                    if client && self.seen_settings && self.no_priority != (value == 1) {
                        return Err(1);
                    }
                    self.no_priority = value == 1;
                }
                _ => {} // GREASE and unknown settings are ignored, then ACKed by h2.
            }
        }
        self.seen_settings = true;
        drop(state);
        self.shared.changed.notify_waiters();
        Ok(())
    }

    fn receive(&mut self, raw: &mut BytesMut) -> Result<(), u32> {
        let kind = raw[3];
        let flags = raw[4];
        let id = word(&raw[5..]) & 0x7fff_ffff;
        let client = self.client();
        if !self.seen_settings && kind != SETTINGS {
            return Err(1);
        }
        if (kind == DATA
            || (client && (matches!(kind, HEADERS | RESET) || (kind == WINDOW_UPDATE && id != 0))))
            && (id > self.last || id.is_multiple_of(2))
        {
            return Err(1);
        }
        if client {
            if kind == PRIORITY_UPDATE {
                return Err(1);
            }
            // xnet advances readBeforeStreamID only in streamByIDLocked.
            // A connection WU advances the reuse timer but not that ID.
            // HEADERS only count after the last CONTINUATION.
            if kind != HEADERS {
                self.shared.progress.received(kind);
            }
            if matches!(kind, DATA | RESET | WINDOW_UPDATE) && id != 0 {
                self.read_since = self.last;
            }
            if kind == DATA {
                self.block_pings = false;
            }
        }
        let data = &mut raw[9..];
        match kind {
            SETTINGS if id != 0 => return Err(1),
            SETTINGS if !data.len().is_multiple_of(6) || (flags & ACK != 0 && !data.is_empty()) => {
                return Err(6);
            }
            SETTINGS if flags & ACK == 0 => self.settings(data)?,
            HEADERS | 9 if client => {
                if let Some(block) = self.inspector.fragment(kind, flags, data, self.limit)? {
                    self.shared.progress.received(HEADERS);
                    self.read_since = self.last;
                    self.block_pings = false;
                    self.shared.lock().flow.headers(id, block, self.limit);
                }
            }
            HEADERS => {
                let mut state = self.shared.lock();
                if id > self.last {
                    self.last = id;
                    if !state.flow.open(id, false) {
                        return Err(11);
                    }
                }
                if flags & END_STREAM != 0 {
                    state.flow.end(id);
                }
            }
            DATA => {
                let padding = if flags & PADDED == 0 {
                    0
                } else {
                    1 + usize::from(*data.first().ok_or(1u32)?)
                };
                if padding > data.len() {
                    return Err(1);
                }
                let mut state = self.shared.lock();
                let mut reset = state.flow.check_data(id, data.len() - padding);
                if !state
                    .flow
                    .data(id, data.len(), padding, flags & END_STREAM != 0)
                {
                    // xnet closes the connection; net/http.Server resets
                    // only this request (processData: flow_on_data_length).
                    if client {
                        return Err(3);
                    }
                    reset = Some(3);
                }
                if let Some(code) = reset {
                    // Deliver the same reset to h2 and to the peer. Neither
                    // must see the rejected bytes as application data.
                    let mut rst = Vec::new();
                    frame(&mut rst, RESET, 0, id, &code.to_be_bytes());
                    state.flow.updates.extend_from_slice(&rst);
                    if !client {
                        state.flow.close(id);
                    }
                    raw.clear();
                    raw.extend_from_slice(&rst);
                }
            }
            RESET if data.len() == 4 => {
                if client && word(data) == 1 {
                    self.shared.drain();
                }
                self.close(id);
            }
            PING if client && flags & ACK != 0 && data.len() == 8 => {
                let mut state = self.shared.lock();
                if state.pending_resets > 0 {
                    state.pending_resets = 0;
                    self.block_pings = true;
                    self.shared.changed.notify_waiters();
                }
                if let Some((random, opaque)) = self.ping {
                    if data == random {
                        data.copy_from_slice(&opaque);
                        self.ping = None;
                    } else if data == opaque {
                        data[0] ^= 1;
                    }
                }
            }
            GOAWAY => self.shared.drain(),
            _ => {}
        }
        Ok(())
    }

    fn close(&self, id: u32) {
        let mut state = self.shared.lock();
        state.headers.remove(&id);
        state.flow.close(id);
    }

    fn send(&mut self, raw: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let id = word(&raw[5..]) & 0x7fff_ffff;
        let flags = raw[4];
        match raw[3] {
            SETTINGS if flags & ACK == 0 => {
                if !self.client() {
                    self.profile.prelude(out, self.limit);
                }
            }
            WINDOW_UPDATE => {} // private h2 accounting, never emit twice
            // xnet closes an idle client socket directly. h2 also
            // synthesizes a NO_ERROR GOAWAY on drop of its last handle.
            GOAWAY if self.client() && word(&raw[13..]) == 0 => {}
            HEADERS => {
                let block = {
                    let mut state = self.shared.lock();
                    if self.client() {
                        self.last = id;
                        state.headers.retain(|&key, _| key >= id);
                    }
                    match state.headers.remove(&id) {
                        Some(block) if self.client() && !state.flow.open(id, block.head) => {
                            return Err(io::Error::other("too many HTTP/2 streams"));
                        }
                        Some(block) => block,
                        // h2 generates a 431 itself for an oversized request,
                        // before the application can accept this stream.
                        None if !self.client() => {
                            state.flow.close(id);
                            super::Block::response(
                                &http::Response::builder()
                                    .status(431)
                                    .body(())
                                    .map_err(io::Error::other)?,
                                Some(0),
                                None,
                            )
                        }
                        None => return Err(io::Error::other("missing HTTP/2 headers")),
                    }
                };
                let priority = self.profile == Profile::Client { route: true } && !self.no_priority;
                self.encoder.write(
                    out,
                    id,
                    flags & END_STREAM != 0,
                    block,
                    priority,
                    self.max_frame,
                );
            }
            9 => {} // already fragmented by the profile encoder
            RESET => {
                self.close(id);
                out.extend(raw);
                let mut state = self.shared.lock();
                if self.client()
                    && !self.block_pings
                    && !state.draining
                    && self.read_since < id
                    && raw[9..] == 8u32.to_be_bytes()
                {
                    if state.pending_resets == 0 {
                        let mut random = [0; 8];
                        fill_random(&mut random)?;
                        frame(out, PING, 0, 0, &random);
                    }
                    state.pending_resets += 1;
                }
            }
            PING if flags & ACK == 0 => {
                let mut random = [0; 8];
                fill_random(&mut random)?;
                let opaque = raw[9..]
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                self.ping = Some((random, opaque));
                frame(out, PING, 0, 0, &random);
            }
            PING => {
                if let Some(notify) = self.started.take() {
                    notify.notify_one();
                }
                out.extend(raw);
            }
            _ => out.extend(raw),
        }
        Ok(())
    }
}

pub(in crate::chimera) struct Wire<S> {
    io: S,
    codec: Codec,
    read_preface: bool,
    write_preface: usize,
    input: BytesMut,
    deliver: Bytes,
    written: BytesMut,
    send: Vec<u8>,
    sent: usize,
    flushing: bool,
    failed: bool,
}

impl<S> Wire<S> {
    pub(in crate::chimera) fn new(
        io: S,
        profile: Profile,
        limit: u32,
        shared: Arc<Shared>,
        started: Option<Arc<Notify>>,
    ) -> Self {
        Self {
            io,
            codec: Codec {
                profile,
                limit,
                shared,
                started,
                encoder: Encoder::default(),
                inspector: Inspector::default(),
                max_frame: 16384,
                no_priority: false,
                seen_settings: false,
                last: 0,
                read_since: 0,
                block_pings: false,
                ping: None,
            },
            read_preface: profile == Profile::Server,
            write_preface: if profile == Profile::Server {
                0
            } else {
                PREFACE.len()
            },
            input: BytesMut::new(),
            deliver: Bytes::new(),
            written: BytesMut::new(),
            send: Vec::new(),
            sent: 0,
            flushing: false,
            failed: false,
        }
    }
}

impl<S: AsyncWrite + Unpin> Wire<S> {
    fn stage_frames(&mut self, mut data: &[u8]) -> io::Result<()> {
        // h2 passes large DATA frames as a header followed by the payload.
        // Once the frame is complete, append both parts to the same write
        // batch without staging the payload in `written` first.
        if self.written.len() >= 9
            && self.written[3] == DATA
            && let Some(n) = length(&self.written).checked_sub(self.written.len())
            && let Some((tail, rest)) = data.split_at_checked(n)
        {
            self.send.reserve(self.written.len() + n);
            self.send.extend_from_slice(&self.written);
            self.send.extend_from_slice(tail);
            self.written.clear();
            data = rest;
        }

        if self.written.is_empty() {
            while data.len() >= 9 {
                let Some((raw, rest)) = data.split_at_checked(length(data)) else {
                    break;
                };
                if let Err(error) = self.codec.send(raw, &mut self.send) {
                    self.written.extend_from_slice(data);
                    return Err(error);
                }
                data = rest;
            }
            self.written.extend_from_slice(data);
        } else {
            // A split header or a split control frame needs contiguous bytes
            // before the codec can handle it.
            self.written.extend_from_slice(data);
            while self.written.len() >= 9 {
                let size = length(&self.written);
                if size > self.written.len() {
                    break;
                }
                self.codec.send(&self.written[..size], &mut self.send)?;
                self.written.advance(size);
            }
        }
        Ok(())
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.send.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.send[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.send.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn control(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        {
            let mut state = self.codec.shared.lock();
            if !state.flow.updates.is_empty() {
                std::mem::swap(&mut state.flow.updates, &mut self.send);
                self.flushing = true;
            }
        }
        if self.flushing {
            ready!(self.drain(cx))?;
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.flushing = false;
        }
        Poll::Ready(Ok(()))
    }

    fn fail(&mut self, cx: &mut Context<'_>, code: u32) -> Poll<io::Result<()>> {
        if !self.failed {
            self.failed = true;
            self.codec.shared.drain();
            let last = if self.codec.client() {
                0
            } else {
                self.codec.last
            };
            frame(
                &mut self.send,
                GOAWAY,
                0,
                0,
                &[last.to_be_bytes(), code.to_be_bytes()].concat(),
            );
        }
        ready!(self.drain(cx))?;
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        Poll::Ready(Err(io::Error::other("invalid Chimera HTTP/2 frame")))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Wire<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return this.fail(cx, 1);
        }
        this.codec.shared.driver.register(cx.waker());
        // A body read can wake an otherwise idle connection. Keep reading
        // across TCP backpressure, but bound queued credit and RSTs if a
        // peer continues sending frames without reading any replies.
        if this.control(cx)?.is_pending() && this.codec.shared.lock().flow.updates.len() >= 65536 {
            return Poll::Pending;
        }
        while this.deliver.is_empty() {
            let want = if this.read_preface {
                PREFACE.len()
            } else if this.input.len() < 9 {
                9
            } else {
                length(&this.input)
            };
            let max = if this.codec.client() {
                16384
            } else {
                MAX_FRAME as usize
            };
            if want > max + 9 {
                return this.fail(cx, 6);
            }
            if this.input.len() < want {
                this.input.reserve((want - this.input.len()).max(8192));
                if ready!(poll_read_buf(Pin::new(&mut this.io), cx, &mut this.input))? == 0 {
                    return Poll::Ready(if this.input.is_empty() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                continue;
            }
            let mut packet = this.input.split_to(want);
            if this.read_preface {
                this.read_preface = false;
            } else if let Err(code) = this.codec.receive(&mut packet) {
                return this.fail(cx, code);
            }
            this.deliver = packet.freeze();
        }
        let n = buf.remaining().min(this.deliver.len());
        buf.put_slice(&this.deliver[..n]);
        if n == this.deliver.len() {
            // An empty Bytes can still hold the input allocation. Release
            // it now so the next reserve can reclaim consumed capacity.
            this.deliver = Bytes::new();
        } else {
            this.deliver.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Wire<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if this.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = data.len().min(64 << 10);
        data = &data[..n];
        let skip = data.len().min(this.write_preface);
        this.write_preface -= skip;
        this.stage_frames(&data[skip..])?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.control(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
