//! Drive slot scheduler. Publication and verification can complete out of
//! order; delivery is ordered. Reuse requires both a receipt and completion
//! of the last mutation of that particular slot.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    sync::{Notify, mpsc},
    time::{Instant, sleep, sleep_until, timeout},
};

use super::{
    Binding, DriveStorage, Result, Ring, Table, TransportError, invalid_data,
    media::{CHUNK, MAX_FRAME as MAX_MEDIA},
    service::{RESCUE, Rescue},
    slots::{BLOCK, Body, Credit, Frame, INLINE},
};
use crate::xdrive::{Params, stream::Command};

const STALL: Duration = Duration::from_secs(60);
const MAX_UPLOAD: usize = 6 * (1 << 20) / 5 - 5 * 8;
const MAX_HELD: usize = 4;

enum ReadChunk {
    Data(Bytes),
    Done(Result<bool>),
}

struct Lane {
    prefix: String,
    table: Table,
}

impl Lane {
    fn depth(&self) -> i64 {
        self.table.slots.len() as i64
    }

    fn slot<'a>(&'a self, seq: i64, parent: Option<&'a str>) -> Binding<'a> {
        let index = (seq % self.depth()) as usize;
        Binding {
            id: &self.table.slots[index],
            name: format!("{}~s{index}", self.prefix),
            parent,
        }
    }

    fn watermark<'a>(&'a self, parent: Option<&'a str>) -> Binding<'a> {
        Binding {
            id: &self.table.watermark,
            name: format!("{}~w", self.prefix),
            parent,
        }
    }
}

pub(in crate::xdrive) struct Session {
    store: Arc<DriveStorage>,
    parent: Option<String>,
    outgoing: Lane,
    incoming: Lane,
    first: Bytes,
    local_credit: Mutex<Credit>,
    peer_credit: Mutex<Credit>,
    carried: Mutex<Option<CarriedCredit>>,
    sent: AtomicI64,
    first_held: AtomicI64,
    frontier: AtomicI64,
    verified: AtomicI64,
    media_hints: Vec<AtomicI64>,
    active: Mutex<Instant>,
    demand: AtomicI64,
    receipt: Notify,
    receipt_watch: Notify,
    credit_poll: tokio::sync::Mutex<()>,
    progress: Notify,
    ack: Notify,
    close_progress: Notify,
}

struct CarriedCredit {
    first: i64,
    last: i64,
    credit: Credit,
}

impl CarriedCredit {
    fn received(&self, peer: Credit) -> bool {
        peer.confirms(self.first) || peer.confirms(self.last)
    }
}

#[derive(Deserialize)]
struct Watermark {
    s: i64,
    r: i64,
    #[serde(default)]
    m: u32,
    #[serde(default)]
    x: Vec<u32>,
}

impl Watermark {
    fn credit(&self) -> Result<Credit> {
        let mut mask = [0; 8];
        if self.x.len() >= mask.len() {
            return Err(invalid_data("oversized Drive credit mask"));
        }
        mask[0] = self.m;
        mask[1..1 + self.x.len()].copy_from_slice(&self.x);
        Ok(Credit {
            seq: self.s,
            rate: self.r,
            mask,
        })
    }
}

impl Session {
    pub(super) fn new(
        store: Arc<DriveStorage>,
        id: &str,
        ring: Ring,
        parent: Option<String>,
    ) -> Self {
        let up = Lane {
            prefix: format!("streams~{id}~c2s"),
            table: ring.up,
        };
        let down = Lane {
            prefix: format!("streams~{id}~s2c"),
            table: ring.down,
        };
        let (outgoing, incoming) = if parent.is_some() {
            (down, up)
        } else {
            (up, down)
        };
        let media_hints = (0..incoming.depth()).map(|_| AtomicI64::new(-1)).collect();
        Self {
            store,
            parent,
            outgoing,
            incoming,
            first: ring.first.into(),
            local_credit: Mutex::default(),
            peer_credit: Mutex::default(),
            carried: Mutex::default(),
            sent: AtomicI64::new(-1),
            first_held: AtomicI64::new(i64::MAX),
            frontier: AtomicI64::new(-1),
            verified: AtomicI64::new(-1),
            media_hints,
            active: Mutex::new(Instant::now()),
            demand: AtomicI64::new(-1),
            receipt: Notify::new(),
            receipt_watch: Notify::new(),
            credit_poll: tokio::sync::Mutex::new(()),
            progress: Notify::new(),
            ack: Notify::new(),
            close_progress: Notify::new(),
        }
    }

    fn offer(&self, credit: Credit) -> bool {
        let depth = self.outgoing.table.slots.len();
        let last = self
            .sent
            .load(Relaxed)
            .min(self.first_held.load(Relaxed) - 1);
        let Some(mut ack) = credit.bounded(last, depth) else {
            // W1 may race a reservation release. Ignore credit beyond the
            // current publication fence just as for an in-band receipt.
            return false;
        };
        let mut current = self.peer_credit.lock().unwrap();
        let old = *current;
        if ack.seq >= old.seq {
            if ack.seq == old.seq || ack.rate == 0 {
                ack.rate = old.rate;
            }
            *current = ack;
            ack = old;
        }
        // A stale watermark may still contain a verified successor.
        for (i, mut word) in ack.mask.into_iter().enumerate() {
            while word != 0 {
                let offset = i * 32 + word.trailing_zeros() as usize + 1;
                if let Some(seq) = ack.seq.checked_add(offset as i64) {
                    current.confirm(seq, depth);
                }
                word &= word - 1;
            }
        }
        if *current != old {
            self.receipt.notify_one();
            self.receipt_watch.notify_waiters();
            self.close_progress.notify_one();
        }
        true
    }

    async fn poll_credit(&self, priority: bool) -> Result<()> {
        let _poll = self.credit_poll.lock().await;
        let binding = self.outgoing.watermark(self.parent.as_deref());
        match self.store.read_slot(&binding, priority).await {
            Ok(f) if !f.description.is_empty() => {
                let credit: Watermark = super::decode(f.description.as_bytes())?;
                let credit = credit.credit()?;
                let depth = self.outgoing.table.slots.len();
                if credit.bounded(self.sent.load(Relaxed), depth).is_none() {
                    return Err(invalid_data("invalid Drive watermark"));
                }
                self.offer(credit);
            }
            Ok(_) | Err(TransportError::HttpStatus(404)) => (),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub(super) async fn confirm_write(&self, seq: i64) {
        let confirms = || {
            let credit = *self.peer_credit.lock().unwrap();
            credit.confirms(seq) && credit.seq - seq < self.outgoing.depth()
        };
        let cached = async {
            loop {
                let changed = self.receipt_watch.notified();
                // Register before reading the cache to catch a racing ACK.
                tokio::pin!(changed);
                changed.as_mut().enable();
                if confirms() {
                    return;
                }
                changed.await;
            }
        };
        let probe = async {
            let mut delay = Duration::from_millis(200);
            loop {
                sleep(delay).await;
                let _ = timeout(Duration::from_secs(15), self.poll_credit(false)).await;
                if confirms() {
                    return;
                }
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        };
        tokio::select! {
            () = cached => (),
            () = probe => (),
        }
    }

    async fn publish(
        &self,
        mut frame: Frame,
        data: Bytes,
        previous: Option<String>,
    ) -> Result<usize> {
        let seq = frame.seq;
        frame.ack = *self.local_credit.lock().unwrap();
        if seq > 0 && !data.is_empty() && frame.ack.seq >= 0 {
            self.remember_carrier(seq, frame.ack);
        }
        let lane = &self.outgoing;
        let binding = lane.slot(seq, self.parent.as_deref());
        let claimed = self.parent.is_some() && seq == lane.depth() - 1;
        let create = seq < lane.depth() && !claimed;
        let media = matches!(frame.body, Body::Stream(_)).then_some((data.as_ref(), Some(seq)));
        let description = frame
            .encode()
            .ok_or_else(|| invalid_data("invalid Drive frame"))?;
        let mut metadata = json!({"description":description});
        if let Some(previous) = previous {
            metadata["properties"] = json!({"xdrivePrev":previous});
        }
        self.sent.fetch_max(seq, Relaxed);
        // A generated local ID or an already written slot is bound. An ACK
        // alone cannot bind a peer-chosen ID on its first mutation.
        let receipt = (seq > 0 && !data.is_empty() && (!create || self.parent.is_none()))
            .then_some((self, seq));
        let result = self
            .store
            .write_with_receipt(&binding, create, metadata, media, receipt)
            .await;
        // Only a definitive payload rejection permits a replacement ERR.
        if matches!(result, Err(TransportError::HttpStatus(400 | 413))) {
            frame.body = Body::Error;
            if let Some(description) = frame.encode() {
                let _ = timeout(
                    Duration::from_secs(2),
                    self.store
                        .write(&binding, create, json!({"description":description}), None),
                )
                .await;
            }
        }
        result.map(|()| {
            self.close_progress.notify_one();
            (seq % lane.depth()) as usize
        })
    }

    pub(in crate::xdrive) async fn drain_stalled(&self) {
        while timeout(STALL, self.close_progress.notified()).await.is_ok() {}
    }

    fn remember_carrier(&self, seq: i64, credit: Credit) {
        let mut last = self.carried.lock().unwrap();
        if let Some(prior) = last.as_mut() {
            if prior.credit.seq > credit.seq {
                return;
            }
            if prior.credit.seq == credit.seq {
                if prior.credit.rate == credit.rate {
                    if !prior.received(*self.peer_credit.lock().unwrap()) {
                        prior.first = prior.first.min(seq);
                        prior.last = prior.last.max(seq);
                    }
                    return;
                }
                if seq <= prior.last {
                    return;
                }
            }
        }
        *last = Some(CarriedCredit {
            first: seq,
            last: seq,
            credit,
        });
    }

    pub(in crate::xdrive) async fn send(
        &self,
        p: Params,
        rx: &mut mpsc::Receiver<Command>,
        wake: &Notify,
    ) -> Result<()> {
        let mut writer = Writer::new(self, p);
        let mut buf = BytesMut::new();
        let mut due = Instant::now();
        let mut submitted = None;
        let mut load = InputLoad::default();
        let mut tail = None;
        loop {
            writer.refresh_rate().await;
            let limit = writer.target();
            if buf.len() >= limit {
                let data = buf.split_to(limit).freeze();
                if buf.is_empty() && tail.is_none() {
                    tail = rx.try_recv().ok();
                }
                writer
                    .submit(
                        data,
                        !buf.is_empty() || matches!(&tail, Some(Command::Data(_))),
                    )
                    .await?;
                submitted = Some(Instant::now());
                continue;
            }
            let (flush, closing) = tokio::select! {
                result = writer.step(), if writer.has_work() => {
                    result?;
                    continue;
                }
                () = tokio::time::sleep_until(due), if !buf.is_empty() => (None, false),
                item = async {
                    match tail.take() {
                        Some(item) => Some(item),
                        None => rx.recv().await,
                    }
                } => match item {
                    Some(Command::Data(data)) => {
                        let now = Instant::now();
                        if buf.is_empty() {
                            due = now + Duration::from_millis(2);
                            *self.active.lock().unwrap() = now;
                            wake.notify_one();
                        }
                        let busy = load.add(now, data.len()) || writer.has_unconfirmed_media();
                        buf.extend_from_slice(&data);
                        if busy && buf.len() > INLINE && let Some(last) = submitted {
                            due = due.max(last + writer.bulk_interval());
                        }
                        continue;
                    }
                    Some(Command::Flush(done)) => (Some(done), false),
                    None => (None, true),
                }
            };
            while !buf.is_empty() {
                let n = buf.len().min(writer.target());
                writer
                    .submit(buf.split_to(n).freeze(), !buf.is_empty())
                    .await?;
                submitted = Some(Instant::now());
            }
            if flush.is_some() || closing {
                writer.drain().await?;
            }
            if let Some(done) = flush {
                let _ = done.send(());
            }
            if closing {
                writer.submit(Bytes::new(), false).await?;
                return writer.drain().await;
            }
        }
    }

    fn head(&self) -> i64 {
        self.local_credit.lock().unwrap().seq + 1
    }

    fn rescue(&self, eligible: impl Fn() -> bool + Sync) -> impl Fn() -> bool + Sync {
        move || eligible() && !self.store.api.cooling()
    }

    pub(super) fn media_eligible(&self, seq: i64) -> impl Fn() -> bool + Sync {
        self.rescue(move || self.head() == seq && self.verified.load(Relaxed) > seq)
    }

    pub(super) fn watchdog<'a>(&'a self, eligible: &'a (dyn Fn() -> bool + Sync)) -> Rescue<'a> {
        Rescue {
            eligible,
            changed: &self.progress,
        }
    }

    async fn hole_timeout(&self, seq: i64, hint: &AtomicI64, gap: &mut Option<Instant>) {
        while gap.is_none() {
            let changed = self.progress.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.head() == seq
                && (self.frontier.load(Relaxed) > seq || hint.load(Relaxed) == seq)
            {
                *gap = Some(Instant::now());
                break;
            }
            changed.await;
        }
        sleep_until(gap.unwrap() + STALL).await;
    }

    fn observe(&self, frame: &Frame, target: i64, previous: Option<&str>, wake: &Notify) {
        if frame.seq == target {
            self.offer(frame.ack);
            if frame.request_watermark {
                self.demand.fetch_max(frame.seq, Relaxed);
                self.ack.notify_one();
            }
        }
        if let Some(hint) = previous
            && let Some((seq, demand)) = Frame::previous_hint(hint, frame.seq)
        {
            if demand {
                self.demand.fetch_max(seq, Relaxed);
                self.ack.notify_one();
            }
            // The hint schedules discovery only. It cannot authorize media.
            if super::BASE64
                .decode(hint.as_bytes())
                .is_ok_and(|bytes| bytes[8] & 0x7f == 5)
            {
                self.media_hints[(seq % self.incoming.depth()) as usize].fetch_max(seq, Relaxed);
                self.progress.notify_waiters();
                if seq == self.head() {
                    wake.notify_one();
                }
            }
        }
        *self.active.lock().unwrap() = Instant::now();
        let verified = matches!(frame.body, Body::Inline(_))
            && self.verified.fetch_max(frame.seq, Relaxed) < frame.seq;
        if self.frontier.fetch_max(frame.seq, Relaxed) < frame.seq || verified {
            self.progress.notify_waiters();
        }
    }

    async fn next(&self, seq: i64, p: Params, wake: &Notify) -> Result<Frame> {
        let lane = &self.incoming;
        let parent = self.parent.as_deref();
        let hint = &self.media_hints[(seq % lane.depth()) as usize];
        let mut gap = None;
        let initial_interval = p.max_poll.max(Duration::from_millis(250));
        let mut initial_probe = Instant::now() + initial_interval;
        let mut idle_probe = Instant::now() + STALL;
        let mut probe_offset = 0;
        let mut rescued = false;
        let mut misses = 0;
        loop {
            let head = self.head();
            let frontier = self.frontier.load(Relaxed);
            let active = self.active.lock().unwrap().elapsed() < p.eager;
            let now = Instant::now();
            let target = if seq == head {
                Some(seq)
            } else if seq == head + 1
                && frontier < head
                && now >= idle_probe
                && lane.depth() > 1
                && !self.store.api.cooling()
            {
                idle_probe = now + STALL / 12;
                let target = seq + probe_offset % (lane.depth() - 1);
                probe_offset += 1;
                Some(target)
            } else if active
                && seq == head + 1
                && frontier < 0
                && now >= initial_probe
                && lane.depth() > 1
                && !self.store.api.cooling()
            {
                initial_probe = now + initial_interval;
                let target = seq + probe_offset % (lane.depth() - 1).min(4);
                probe_offset += 1;
                Some(target)
            } else if active && frontier >= 0 && seq <= frontier.max(head).saturating_add(4) {
                Some(seq)
            } else {
                None
            };
            if let Some(target) = target {
                let binding = lane.slot(target, parent);
                if target == seq && seq == head && (frontier > seq || hint.load(Relaxed) == seq) {
                    gap.get_or_insert(now);
                }
                let lookup = async {
                    if rescued || target != seq {
                        return self.store.read_slot(&binding, seq == head).await;
                    }
                    let eligible = self.rescue(|| self.head() == seq && hint.load(Relaxed) == seq);
                    match self
                        .store
                        .lookup_slot(
                            &binding,
                            seq == head,
                            Some(self.watchdog(&eligible)),
                            super::service::ATTEMPTS,
                        )
                        .await
                    {
                        Err(TransportError::TimedOut(d)) if d == RESCUE => {
                            rescued = true;
                            // Keep the retry on the other metadata lane.
                            self.store.lookup_slot(&binding, seq != head, None, 1).await
                        }
                        result => result,
                    }
                };
                let result = tokio::select! {
                    biased;
                    result = lookup => result,
                    () = self.hole_timeout(seq, hint, &mut gap) => {
                        return Err(TransportError::TimedOut(STALL));
                    }
                };
                let suspect = match result {
                    Ok(f) if f.description.is_empty() => false,
                    Ok(f) => match Frame::decode(&f.description) {
                        Some(frame)
                            if frame.seq % lane.depth() == target % lane.depth()
                                && frame.seq >= target =>
                        {
                            self.observe(&frame, target, f.properties.previous.as_deref(), wake);
                            if target == seq {
                                return if frame.seq == seq {
                                    Ok(frame)
                                } else {
                                    Err(invalid_data("Drive slot overwritten"))
                                };
                            }
                            false
                        }
                        Some(frame) => frame.seq % lane.depth() != target % lane.depth(),
                        None => true,
                    },
                    Err(TransportError::HttpStatus(404)) => target >= lane.depth(),
                    Err(e) if super::retry_probe(&e) => true,
                    Err(e) => return Err(e),
                };
                if target == seq && seq == self.head() {
                    if suspect || self.frontier.load(Relaxed) > seq || hint.load(Relaxed) == seq {
                        gap.get_or_insert_with(Instant::now);
                    } else {
                        // A healthy idle poll clears a gap started only by
                        // an outage. Evidence of a successor still fences it.
                        gap = None;
                    }
                }
                misses = if seq > frontier && seq != head {
                    (misses + 1).min(3)
                } else {
                    0
                };
            }
            if gap.is_some_and(|start| start.elapsed() >= STALL) {
                return Err(TransportError::TimedOut(STALL));
            }
            let delay = if active && target.is_some() {
                Duration::from_millis(if seq == head { 25 } else { 40 }) * misses.max(1)
            } else {
                p.max_poll
            };
            if seq == head {
                tokio::select! {
                    () = wake.notified() => (),
                    () = sleep(delay) => (),
                }
            } else {
                tokio::select! {
                    () = self.progress.notified() => (),
                    () = sleep(delay) => (),
                }
            }
        }
    }

    pub(in crate::xdrive) async fn receive(
        &self,
        p: Params,
        tx: &mpsc::Sender<Bytes>,
        wake: &Notify,
    ) -> Result<()> {
        tokio::select! {
            result = self.read_ordered(p, tx, wake) => result,
            result = self.watermarks() => result,
        }
    }

    async fn fetch(
        &self,
        seq: i64,
        p: Params,
        wake: &Notify,
        chunks: &mpsc::Sender<ReadChunk>,
        drained: &Notify,
    ) -> Result<usize> {
        let emit = |data| async move {
            // Prefetch may fill a frame, but an active head should follow
            // consumer demand. Don't run the network watchdog while parked.
            while self.head() == seq && chunks.capacity() < chunks.max_capacity() {
                drained.notified().await;
            }
            chunks
                .send(ReadChunk::Data(data))
                .await
                .map_err(|_| TransportError::Cancelled)
        };
        let frame = self.next(seq, p, wake).await?;
        match frame.body {
            Body::End => Ok(0),
            Body::Error => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Drive peer write failed",
            )
            .into()),
            Body::Inline(data) => {
                let size = data.len();
                emit(data.into()).await?;
                Ok(size)
            }
            Body::Stream(n) => {
                let slot = self.incoming.slot(seq, self.parent.as_deref());
                let eligible = self.media_eligible(seq);
                self.store
                    .stream_media(slot.id, seq, n, Some(self.watchdog(&eligible)), emit)
                    .await?;
                if self.verified.fetch_max(seq, Relaxed) < seq {
                    self.progress.notify_waiters();
                }
                Ok(n)
            }
        }
    }

    async fn read_ordered(&self, p: Params, tx: &mpsc::Sender<Bytes>, wake: &Notify) -> Result<()> {
        // A peer can choose a 4 MiB frame. Bound completed and in-flight
        // frames together so a stalled head cannot grow the reorder buffer.
        let depth = self.incoming.table.slots.len();
        let width = depth.min(self.store.media_connections.clamp(2, 8)) as i64;
        let rate = Mutex::new(DeliveryRate::default());
        let mut downloads = FuturesUnordered::new();
        let mut ordered = VecDeque::new();
        let mut next = 0i64;
        if !self.first.is_empty() {
            self.frontier.store(0, Relaxed);
            self.demand.store(0, Relaxed);
            rate.lock().unwrap().observe(self.first.len());
            let _ = tx.send(self.first.clone()).await;
            self.advance_read(&rate)?;
            next = 1;
        }
        loop {
            while ordered.len() < width as usize {
                let seq = next;
                // A successor must have space to finish even while the head
                // stalls. The window bounds the aggregate byte cost.
                let (send, receive) = mpsc::channel(MAX_MEDIA / CHUNK + 3);
                let drained = Arc::new(Notify::new());
                ordered.push_back((receive, drained.clone()));
                let rate = &rate;
                downloads.push(async move {
                    let result = self.fetch(seq, p, wake, &send, &drained).await.map(|size| {
                        if size != 0 {
                            rate.lock().unwrap().observe(size);
                            if self.local_credit.lock().unwrap().confirm(seq, depth) {
                                self.ack.notify_one();
                            }
                        }
                        size == 0
                    });
                    let _ = send.send(ReadChunk::Done(result)).await;
                });
                next = next
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
            }
            let (mut chunks, drained) = ordered.pop_front().unwrap();
            let deliver = async {
                while let Some(chunk) = chunks.recv().await {
                    match chunk {
                        ReadChunk::Data(bytes) => {
                            drained.notify_one();
                            // During graceful drop keep issuing credit until END.
                            let _ = tx.send(bytes).await;
                            self.close_progress.notify_one();
                        }
                        ReadChunk::Done(result) => return result,
                    }
                }
                Err(TransportError::Cancelled)
            };
            let end = tokio::select! {
                result = deliver => result?,
                // Keep downloading successors while the current head is
                // being forwarded. A completed producer closes its queue.
                _ = async {
                    while downloads.next().await.is_some() {}
                    std::future::pending::<()>().await;
                } => unreachable!(),
            };
            if end {
                let _ = tx.send(Bytes::new()).await;
                return Ok(());
            }
            self.advance_read(&rate)?;
        }
    }

    fn advance_read(&self, rate: &Mutex<DeliveryRate>) -> Result<()> {
        let current_rate = rate.lock().unwrap().observe(0);
        let mut credit = self.local_credit.lock().unwrap();
        credit
            .advance()
            .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
        credit.rate = current_rate;
        self.ack.notify_one();
        self.progress.notify_waiters();
        Ok(())
    }

    async fn watermarks(&self) -> Result<()> {
        let lane = &self.incoming;
        let binding = lane.watermark(self.parent.as_deref());
        let mut sent = Credit::default();
        let mut create = true;
        loop {
            self.ack.notified().await;
            let current = *self.local_credit.lock().unwrap();
            if current == sent
                || (self.demand.load(Relaxed) <= sent.seq && current.seq - sent.seq < lane.depth())
            {
                continue;
            }
            if current.mask == [0; 8]
                && self
                    .carried
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|carrier| {
                        carrier.credit.seq >= current.seq
                            && (current.rate == 0 || current.rate == carrier.credit.rate)
                            && carrier.received(*self.peer_credit.lock().unwrap())
                    })
            {
                continue;
            }
            let last = current.mask.iter().rposition(|&w| w != 0).unwrap_or(0);
            let mark = json!({"m":current.mask[0], "s":current.seq, "r":current.rate,
                "x":&current.mask[1..last + 1]})
            .to_string();
            self.store
                .write(&binding, create, json!({"description":mark}), None)
                .await?;
            create = false;
            sent = current;
        }
    }
}

struct Writer<'a> {
    session: &'a Session,
    params: Params,
    next: i64,
    previous: Option<String>,
    slots: Vec<Option<(i64, usize)>>,
    busy: Vec<usize>,
    held: VecDeque<Publication>,
    uploads: FuturesUnordered<BoxFuture<'a, Result<usize>>>,
    flight: usize,
    limit: usize,
    progress: Instant,
    retry_at: Instant,
    seen: Credit,
    rate: i64,
    last_service: Option<Instant>,
    service_spacing: Duration,
}

struct Publication {
    frame: Frame,
    data: Bytes,
    charge: usize,
    previous: Option<String>,
}

impl<'a> Writer<'a> {
    fn new(session: &'a Session, params: Params) -> Self {
        let depth = session.outgoing.table.slots.len();
        Self {
            session,
            params,
            next: 0,
            previous: None,
            slots: vec![None; depth],
            busy: vec![0; depth],
            held: VecDeque::new(),
            uploads: FuturesUnordered::new(),
            flight: 0,
            limit: session.store.media_connections.clamp(1, 8) * MAX_MEDIA,
            progress: Instant::now(),
            retry_at: Instant::now(),
            seen: Credit::default(),
            rate: 0,
            last_service: None,
            service_spacing: Duration::ZERO,
        }
    }

    async fn refresh_rate(&mut self) {
        let rate = self.session.peer_credit.lock().unwrap().rate;
        if self.rate != rate && !self.session.store.api.cooling() {
            self.rate = rate;
        }
    }

    fn window(&self) -> usize {
        (4 * self.rate as u64 + MAX_UPLOAD as u64).clamp(4 << 20, 24 << 20) as usize
    }

    fn target(&self) -> usize {
        let rate = self.rate as usize;
        if rate == 0 {
            self.params.segment.clamp(BLOCK, 1 << 20)
        } else {
            rate.clamp(BLOCK, MAX_UPLOAD)
        }
    }

    fn bulk_interval(&self) -> Duration {
        let rate = self.rate.clamp(340_000, 820_000);
        let frames_per_second = 6.0 - 2.0 * (rate - 340_000) as f64 / 480_000.0;
        Duration::from_secs_f64(1.0 / frames_per_second)
    }

    fn has_unconfirmed_media(&self) -> bool {
        let peer = *self.session.peer_credit.lock().unwrap();
        self.slots
            .iter()
            .flatten()
            .any(|&(seq, size)| size != 0 && !peer.confirms(seq))
            || self.held.iter().any(|held| held.data.len() > INLINE)
    }

    fn has_work(&self) -> bool {
        !self.uploads.is_empty() || !self.held.is_empty()
    }

    fn position(&self, seq: i64) -> usize {
        (seq % self.slots.len() as i64) as usize
    }

    fn start(&mut self, item: Publication) {
        let pos = self.position(item.frame.seq);
        let media = if item.data.len() > INLINE {
            item.data.len()
        } else {
            0
        };
        self.slots[pos] = Some((item.frame.seq, media));
        self.busy[pos] = item.charge;
        self.uploads.push(Box::pin(self.session.publish(
            item.frame,
            item.data,
            item.previous,
        )));
    }

    fn release(&mut self, peer: Credit) {
        let mut i = 0;
        while let Some(item) = self.held.get(i) {
            let pos = self.position(item.frame.seq);
            if self.busy[pos] == 0 && self.slots[pos].is_some_and(|(prior, _)| peer.confirms(prior))
            {
                let item = self.held.remove(i).unwrap();
                self.start(item);
            } else {
                i += 1;
            }
        }
        let first = self.held.front().map_or(i64::MAX, |item| item.frame.seq);
        self.session.first_held.store(first, Relaxed);
    }

    async fn step(&mut self) -> Result<()> {
        self.wait(!self.held.is_empty()).await
    }

    fn service_pause(&mut self, changed: bool) -> Duration {
        if !changed {
            return Duration::from_millis(200);
        }
        let now = Instant::now();
        if let Some(last) = self.last_service.replace(now) {
            let gap = now - last;
            self.service_spacing = if gap >= Duration::from_millis(1500) {
                Duration::ZERO
            } else if self.service_spacing.is_zero() {
                gap
            } else {
                (self.service_spacing * 3 + gap) / 4
            };
        }
        self.service_spacing
            .saturating_sub(Duration::from_millis(300))
            .clamp(Duration::from_millis(100), Duration::from_millis(425))
    }

    async fn wait(&mut self, poll: bool) -> Result<()> {
        let current = *self.session.peer_credit.lock().unwrap();
        if current != self.seen {
            self.seen = current;
            self.progress = Instant::now();
        }
        self.release(current);
        tokio::select! {
            result = self.uploads.next(), if !self.uploads.is_empty() => {
                if let Some(result) = result {
                    self.flight -= std::mem::take(&mut self.busy[result?]);
                    self.progress = Instant::now();
                }
            }
            () = self.session.receipt.notified() => (),
            result = async {
                sleep_until(self.retry_at).await;
                timeout(Duration::from_secs(15), self.session.poll_credit(true)).await
            }, if poll => {
                if let Ok(Err(err)) = result && !super::retry_probe(&err) {
                    return Err(err);
                }
                let changed = *self.session.peer_credit.lock().unwrap() != current;
                self.retry_at = Instant::now() + self.service_pause(changed);
            }
            () = sleep_until(self.progress + STALL), if poll => {
                return Err(TransportError::TimedOut(STALL));
            }
        }
        Ok(())
    }

    async fn drain(&mut self) -> Result<()> {
        while self.has_work() {
            self.step().await?;
        }
        Ok(())
    }

    fn can_hold(&self, peer: Credit, prior: i64) -> bool {
        let charge = MAX_UPLOAD.max(self.limit / self.slots.len().min(32));
        let available = MAX_HELD - self.held.len();
        (1..=available).any(|holes| {
            peer.confirms(prior + holes as i64) && self.flight + (holes + 1) * charge <= self.limit
        })
    }

    async fn submit(&mut self, data: Bytes, has_tail: bool) -> Result<()> {
        let seq = self.next;
        let depth = self.slots.len();
        let pos = self.position(seq);
        let media = if data.len() > INLINE { data.len() } else { 0 };
        let charge = data.len().max(self.limit / depth.min(32));
        let entry_window = self.window();
        self.retry_at = Instant::now();
        if !self.has_work() {
            self.progress = Instant::now();
        }
        let (queued, window, peer, hold) = loop {
            let peer = *self.session.peer_credit.lock().unwrap();
            self.release(peer);
            let queued = self
                .slots
                .iter()
                .flatten()
                .filter(|(seq, _)| !peer.confirms(*seq))
                .map(|(_, size)| size)
                .sum::<usize>()
                + self
                    .held
                    .iter()
                    .map(|item| {
                        if item.data.len() > INLINE {
                            item.data.len()
                        } else {
                            0
                        }
                    })
                    .sum::<usize>();
            self.refresh_rate().await;
            let window = self.window();
            let room = queued + media <= window.max(entry_window);
            let eligible = self.slots[pos].is_none_or(|(prior, _)| {
                prior <= peer.seq || (depth >= 32 && !data.is_empty() && peer.confirms(prior))
            });
            let hold = !eligible
                && depth >= 32
                && has_tail
                && self.slots[pos].is_some_and(|(prior, _)| self.can_hold(peer, prior));
            let lap_free = self
                .held
                .front()
                .is_none_or(|item| seq - item.frame.seq < depth as i64);
            if self.flight + charge <= self.limit
                && lap_free
                && (hold || eligible && self.busy[pos] == 0)
                && room
            {
                break (queued, window, peer, hold);
            }
            self.wait(!eligible || !lap_free || !room || !self.held.is_empty())
                .await?;
        };
        let body = match data.len() {
            0 => Body::End,
            n if n <= INLINE => Body::Inline(data.to_vec()),
            n => Body::Stream(n),
        };
        let frame = Frame {
            seq,
            body,
            ack: *self.session.local_credit.lock().unwrap(),
            request_watermark: !data.is_empty()
                && (seq.saturating_sub(peer.seq) >= (depth as i64 * 5 / 8).max(1)
                    || (queued + media) * 2 >= window),
        };
        self.next = seq
            .checked_add(1)
            .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
        self.flight += charge;
        let previous = std::mem::replace(&mut self.previous, frame.hint());
        let item = Publication {
            frame,
            data,
            charge,
            previous,
        };
        if hold {
            if self.held.is_empty() {
                self.session.first_held.store(seq, Relaxed);
            }
            self.held.push_back(item);
        } else {
            self.start(item);
        }
        Ok(())
    }
}

#[derive(Default)]
struct DeliveryRate {
    sample: Option<(Instant, Instant, f64, f64)>,
}

#[derive(Default)]
struct InputLoad {
    drain: Option<Instant>,
    busy_until: Option<Instant>,
}

impl InputLoad {
    fn add(&mut self, now: Instant, bytes: usize) -> bool {
        const INTERVAL: Duration = Duration::from_millis(112);
        let drain = self.drain.unwrap_or(now).max(now) + INTERVAL * bytes as u32 / INLINE as u32;
        let limit = now + INTERVAL * 4;
        if drain > limit {
            self.busy_until = Some(now + Duration::from_millis(600));
        }
        self.drain = Some(drain.min(limit));
        self.busy_until.is_some_and(|at| at > now)
    }
}

impl DeliveryRate {
    fn observe(&mut self, bytes: usize) -> i64 {
        const TAU: f64 = 2.0;
        let now = Instant::now();
        let Some((first, last, fast, slow)) = self
            .sample
            .filter(|(_, last, _, _)| now.duration_since(*last) < Duration::from_secs(10))
        else {
            if bytes != 0 {
                self.sample = Some((now, now, bytes as f64 / TAU, 0.0));
            }
            return 0;
        };
        let x = now.duration_since(last).as_secs_f64() / TAU;
        let decay = (-x).exp();
        let slow = decay * (slow + x * fast);
        if bytes != 0 {
            self.sample = Some((first, now, decay * fast + bytes as f64 / TAU, slow));
        }
        if now.duration_since(first).as_secs_f64() < TAU {
            0
        } else {
            slow.min((MAX_MEDIA * 256) as f64) as i64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{config, setup_with_delay};
    use super::*;
    use crate::xdrive::tests::cloud::param;

    #[test]
    fn go_watermark_with_selective_words() {
        let m: Watermark = super::super::decode(br#"{"m":10,"s":42,"r":100,"x":[0,1]}"#).unwrap();
        let credit = m.credit().unwrap().bounded(200, 128).unwrap();
        assert!(credit.confirms(42) && credit.confirms(44) && credit.confirms(107));
        assert!(!credit.confirms(43));
        assert!(Watermark { x: vec![0; 8], ..m }.credit().is_err());
    }

    #[tokio::test]
    async fn drive_graceful_drain_extends_only_while_progress_continues() {
        let (store, _) = setup_with_delay(config(), |_| Duration::ZERO).await;
        let session = store.announce("test", "sessions/test", 4).await.unwrap();
        tokio::time::pause();
        session.sent.store(1, Relaxed);
        let start = Instant::now();
        let receipt = async {
            sleep(STALL - Duration::from_secs(5)).await;
            assert!(session.offer(Credit {
                seq: 0,
                ..Credit::default()
            }));
        };
        tokio::join!(session.drain_stalled(), receipt);
        let expected = STALL * 2 - Duration::from_secs(5);
        assert!((expected..expected + Duration::from_secs(1)).contains(&start.elapsed()));
    }

    #[tokio::test]
    async fn reservations_keep_the_original_slot_and_wait_for_both_fences() {
        let mut cfg = config();
        cfg.concurrency = 32;
        let p = Params::new(&cfg);
        let (store, _) = setup_with_delay(cfg, |_| Duration::ZERO).await;
        let session = store.announce("test", "sessions/test", 32).await.unwrap();
        let mut writer = Writer::new(&session, p);
        writer.next = 32;
        for (i, slot) in writer.slots.iter_mut().enumerate() {
            *slot = Some((i as i64, 0));
        }
        session.sent.store(31, Relaxed);
        let mut selective = Credit::default();
        selective.confirm(1, 32);
        assert!(session.offer(selective));
        writer.busy[0] = 1;
        writer
            .submit(Bytes::from_static(b"held"), true)
            .await
            .unwrap();
        writer
            .submit(Bytes::from_static(b"successor"), false)
            .await
            .unwrap();
        assert_eq!(writer.held.len(), 1);
        assert_eq!(writer.uploads.len(), 1);
        assert_eq!(writer.slots[0], Some((0, 0)));
        assert_eq!(writer.slots[1], Some((33, 0)));

        session.sent.store(33, Relaxed);
        assert!(!session.offer(Credit {
            seq: 32,
            ..Credit::default()
        }));
        let cumulative = Credit {
            seq: 0,
            ..Credit::default()
        };
        assert!(session.offer(cumulative));
        writer.release(cumulative);
        assert_eq!(writer.held.len(), 1);
        writer.busy[0] = 0;
        writer.release(cumulative);
        assert!(writer.held.is_empty());
        assert_eq!(writer.slots[0], Some((32, 0)));
        assert_eq!(writer.slots[1], Some((33, 0)));
    }

    #[tokio::test]
    async fn in_band_selective_receipt_recovers_lost_patch_while_exact_get_is_stalled() {
        let (store, mock) = setup_with_delay(config(), |req| {
            if req.method() == http::Method::GET && req.uri().path().ends_with("/lost-patch") {
                Duration::from_secs(30)
            } else {
                Duration::ZERO
            }
        })
        .await;
        let session = store.announce("test", "sessions/test", 2).await.unwrap();
        let binding = Binding {
            id: "lost-patch",
            name: "streams~test~c2s~s1".into(),
            parent: Some("folder"),
        };
        store
            .write(&binding, true, json!({"description":"initial"}), None)
            .await
            .unwrap();
        mock.lock().unwrap().lost_patch = true;
        session.sent.store(3, Relaxed);
        let write = store.write_with_receipt(
            &binding,
            false,
            json!({"description":"next"}),
            None,
            Some((&session, 1)),
        );
        let offer = async {
            while mock.lock().unwrap().patches == 0 {
                sleep(Duration::from_millis(5)).await;
            }
            let mut receipt = Credit::default();
            receipt.confirm(1, 2);
            assert!(session.offer(receipt));
        };
        let (result, ()) = timeout(Duration::from_secs(2), async { tokio::join!(write, offer) })
            .await
            .unwrap();
        result.unwrap();
        assert_eq!(mock.lock().unwrap().patches, 1);
    }

    #[tokio::test]
    async fn stalled_head_media_uses_one_alternate_get_after_a_verified_successor() {
        use std::sync::atomic::AtomicUsize;
        static GETS: AtomicUsize = AtomicUsize::new(0);
        let (store, _) = setup_with_delay(config(), |req| {
            if param(req, "alt").as_deref() == Some("media") && GETS.fetch_add(1, Relaxed) == 0 {
                Duration::from_secs(30)
            } else {
                Duration::ZERO
            }
        })
        .await;
        let session = store.announce("test", "sessions/test", 2).await.unwrap();
        let binding = session.incoming.slot(0, None);
        let data = vec![b'x'; BLOCK + 37];
        let frame = Frame {
            seq: 0,
            body: Body::Stream(data.len()),
            ack: Credit::default(),
            request_watermark: false,
        };
        store
            .write(
                &binding,
                true,
                json!({"description":frame.encode().unwrap()}),
                Some((&data, Some(0))),
            )
            .await
            .unwrap();
        session.verified.store(1, Relaxed);
        let result = timeout(
            RESCUE + Duration::from_secs(3),
            store.frame_media(binding.id, &frame, data.len(), Some(&session)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, data);
        assert_eq!(GETS.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn session_delivers_before_eof_and_owner_cancellation_stops_get() {
        use futures_util::stream;
        use http_body_util::{BodyExt, StreamBody};
        use tokio::io::AsyncReadExt;
        use xrustcore_session::CancellationToken;

        struct OnDrop(Arc<Notify>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        timeout(Duration::from_secs(8), async {
            let cfg = config();
            let p = Params::new(&cfg);
            let (store, state) = setup_with_delay(cfg, |_| Duration::ZERO).await;
            let session = store.announce("test", "sessions/test", 2).await.unwrap();
            let binding = session.incoming.slot(0, None);
            let data = vec![b'X'; BLOCK];
            let frame = Frame {
                seq: 0,
                body: Body::Stream(data.len()),
                ack: Credit::default(),
                request_watermark: false,
            };
            store
                .write(
                    &binding,
                    true,
                    json!({"description":frame.encode().unwrap()}),
                    Some((&data, Some(0))),
                )
                .await
                .unwrap();

            let stopped = Arc::new(Notify::new());
            let mut prefix = vec![0; 8];
            prefix.extend_from_slice(&data[..4096]);
            let source = stream::unfold(
                (Some(Bytes::from(prefix)), OnDrop(stopped.clone())),
                async |(first, guard)| {
                    if let Some(first) = first {
                        Some((Ok(hyper::body::Frame::data(first)), (None, guard)))
                    } else {
                        std::future::pending().await
                    }
                },
            );
            state.lock().unwrap().media_override = Some(
                http::Response::builder()
                    .header(http::header::CONTENT_LENGTH, data.len() + 8)
                    .body(StreamBody::new(source).boxed_unsync())
                    .unwrap(),
            );

            let cancel = CancellationToken::new();
            let mut stream = crate::xdrive::stream::slots(session, p, cancel.clone(), None);
            let mut received = [0; 4096];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, data[..4096]);
            cancel.cancel();
            stopped.notified().await;
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        })
        .await
        .unwrap();
    }
}
