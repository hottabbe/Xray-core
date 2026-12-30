//! Drive slot scheduler. Publication and verification can complete out of
//! order; delivery is ordered. Reuse requires both a receipt and completion
//! of the last mutation of that particular slot.

use std::{
    collections::BTreeMap,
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
    slots::{BLOCK, Body, Credit, Frame, INLINE},
};
use crate::xdrive::{Params, stream::Command};

const STALL: Duration = Duration::from_secs(60);
const MAX_UPLOAD: usize = 6 * (1 << 20) / 5 - 5 * 8;
const MAX_MEDIA: usize = 4 << 20;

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
    sent: AtomicI64,
    frontier: AtomicI64,
    demand: AtomicI64,
    receipt: Notify,
    progress: Notify,
    ack: Notify,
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
        Self {
            store,
            parent,
            outgoing,
            incoming,
            first: ring.first.into(),
            local_credit: Mutex::default(),
            peer_credit: Mutex::default(),
            sent: AtomicI64::new(-1),
            frontier: AtomicI64::new(-1),
            demand: AtomicI64::new(-1),
            receipt: Notify::new(),
            progress: Notify::new(),
            ack: Notify::new(),
        }
    }

    fn offer(&self, credit: Credit) -> bool {
        let depth = self.outgoing.table.slots.len();
        let Some(mut ack) = credit.bounded(self.sent.load(Relaxed), depth) else {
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
        }
        true
    }

    async fn poll_credit(&self) -> Result<()> {
        let binding = self.outgoing.watermark(self.parent.as_deref());
        match self.store.read_slot(&binding, true).await {
            Ok(f) if !f.description.is_empty() => {
                let credit: Watermark = super::decode(f.description.as_bytes())?;
                if !self.offer(credit.credit()?) {
                    return Err(invalid_data("invalid Drive watermark"));
                }
            }
            Ok(_) | Err(TransportError::HttpStatus(404)) => (),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    async fn publish(
        &self,
        mut frame: Frame,
        data: Bytes,
        previous: Option<String>,
    ) -> Result<usize> {
        let seq = frame.seq;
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
        let result = self.store.write(&binding, create, metadata, media).await;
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
        result.map(|()| (seq % lane.depth()) as usize)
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
        loop {
            let limit = writer.target();
            if buf.len() >= limit {
                writer.submit(buf.split_to(limit).freeze()).await?;
                submitted = Some(Instant::now());
                continue;
            }
            let (flush, closing) = tokio::select! {
                result = writer.uploads.next(), if !writer.uploads.is_empty() => {
                    writer.complete(result)?;
                    continue;
                }
                () = tokio::time::sleep_until(due), if !buf.is_empty() => (None, false),
                item = rx.recv() => match item {
                    Some(Command::Data(data)) => {
                        let now = Instant::now();
                        if buf.is_empty() {
                            due = now + Duration::from_millis(2);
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
                writer.submit(buf.split_to(n).freeze()).await?;
                submitted = Some(Instant::now());
            }
            if flush.is_some() || closing {
                writer.drain().await?;
            }
            if let Some(done) = flush {
                let _ = done.send(());
            }
            if closing {
                writer.submit(Bytes::new()).await?;
                return writer.drain().await;
            }
        }
    }

    async fn next(&self, seq: i64, p: Params, wake: &Notify) -> Result<Frame> {
        let lane = &self.incoming;
        let parent = self.parent.as_deref();
        let binding = lane.slot(seq, parent);
        let mut gap = None;
        let mut poll = p.poller();
        loop {
            let head = self.local_credit.lock().unwrap().seq + 1;
            let frontier = self.frontier.load(Relaxed);
            // Bound speculative polling to nearby positions; probes slow
            // down further while no newer descriptor is visible.
            if seq > (head + 1).max(frontier.saturating_add(4)) {
                tokio::select! {
                    () = self.progress.notified() => (),
                    () = sleep(p.max_poll) => (),
                }
                continue;
            }
            let suspect = match self.store.read_slot(&binding, seq == head).await {
                Ok(f) if f.description.is_empty() => false,
                Ok(f) => match Frame::decode(&f.description) {
                    Some(frame) if frame.seq == seq => {
                        self.offer(frame.ack);
                        if frame.request_watermark {
                            self.demand.fetch_max(seq, Relaxed);
                            self.ack.notify_one();
                        } else if let Some((previous, true)) = f
                            .properties
                            .previous
                            .as_deref()
                            .and_then(|hint| Frame::previous_hint(hint, seq))
                        {
                            // A hint can request W1, but cannot supply
                            // payload or grant any peer credit.
                            self.demand.fetch_max(previous, Relaxed);
                            self.ack.notify_one();
                        }
                        if self.frontier.fetch_max(seq, Relaxed) < seq {
                            self.progress.notify_waiters();
                        }
                        return Ok(frame);
                    }
                    Some(frame) if frame.seq > seq => {
                        return Err(invalid_data("Drive slot overwritten"));
                    }
                    Some(frame) => frame.seq % lane.depth() != seq % lane.depth(),
                    None => true,
                },
                Err(TransportError::HttpStatus(404)) => seq >= lane.depth(),
                Err(e) => return Err(e),
            };
            // Only a missing head is a hole. Later workers never expire
            // while the head is still being delivered to a slow consumer.
            if seq == head && (suspect || self.frontier.load(Relaxed) > seq) {
                gap.get_or_insert_with(Instant::now);
            }
            if gap.is_some_and(|start| start.elapsed() >= STALL) {
                return Err(TransportError::TimedOut(STALL));
            }
            let delay = poll.next(false);
            let delay = if seq != head && self.frontier.load(Relaxed) < seq {
                delay.max(Duration::from_millis(250))
            } else {
                delay
            };
            tokio::select! {
                () = wake.notified(), if seq == head => {
                    poll.next(true);
                }
                () = self.progress.notified() => (),
                () = sleep(delay) => (),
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

    async fn fetch(&self, seq: i64, p: Params, wake: &Notify) -> Result<Bytes> {
        let frame = self.next(seq, p, wake).await?;
        match frame.body {
            Body::End => Ok(Bytes::new()),
            Body::Error => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Drive peer write failed",
            )
            .into()),
            Body::Inline(data) => Ok(data.into()),
            Body::Stream(n) => {
                let slot = self.incoming.slot(seq, self.parent.as_deref());
                self.store.frame_media(slot.id, &frame, n).await
            }
        }
    }

    async fn read_ordered(&self, p: Params, tx: &mpsc::Sender<Bytes>, wake: &Notify) -> Result<()> {
        // A peer can choose a 4 MiB frame. Bound completed and in-flight
        // frames together so a stalled head cannot grow the reorder buffer.
        let depth = self.incoming.table.slots.len();
        let width = depth.min(self.store.media_connections.clamp(2, 8)) as i64;
        let mut downloads = FuturesUnordered::new();
        let mut ready = BTreeMap::new();
        let mut head = 0i64;
        let mut next = 0i64;
        let mut rate = DeliveryRate::default();
        if !self.first.is_empty() {
            ready.insert(0, Ok(self.first.clone()));
            self.frontier.store(0, Relaxed);
            self.demand.store(0, Relaxed);
            rate.observe(self.first.len());
            next = 1;
        }
        loop {
            while next - head < width {
                let seq = next;
                downloads.push(async move { (seq, self.fetch(seq, p, wake).await) });
                next = next
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
            }
            if let Some(data) = ready.remove(&head) {
                let data = data?;
                let end = data.is_empty();
                // After local drop keep verifying and issuing credit until END.
                let _ = tx.send(data).await;
                if end {
                    return Ok(());
                }
                let mut credit = self.local_credit.lock().unwrap();
                credit
                    .advance()
                    .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
                credit.rate = rate.observe(0);
                head += 1;
                self.ack.notify_one();
                self.progress.notify_waiters();
            } else if let Some((seq, data)) = downloads.next().await {
                if let Ok(data) = &data
                    && !data.is_empty()
                {
                    rate.observe(data.len());
                    if self.local_credit.lock().unwrap().confirm(seq, depth) {
                        self.ack.notify_one();
                    }
                }
                ready.insert(seq, data);
            }
        }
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
    busy: Vec<bool>,
    uploads: FuturesUnordered<BoxFuture<'a, Result<usize>>>,
    parallelism: usize,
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
            busy: vec![false; depth],
            uploads: FuturesUnordered::new(),
            parallelism: (session.store.media_connections * 3)
                .clamp(2, 16)
                .min(depth),
        }
    }

    fn target(&self) -> usize {
        let rate = self.session.peer_credit.lock().unwrap().rate as usize;
        if rate == 0 {
            self.params.segment.clamp(BLOCK, 1 << 20)
        } else {
            rate.clamp(BLOCK, MAX_UPLOAD)
        }
    }

    fn bulk_interval(&self) -> Duration {
        let rate = self
            .session
            .peer_credit
            .lock()
            .unwrap()
            .rate
            .clamp(340_000, 820_000);
        let frames_per_second = 6.0 - 2.0 * (rate - 340_000) as f64 / 480_000.0;
        Duration::from_secs_f64(1.0 / frames_per_second)
    }

    fn has_unconfirmed_media(&self) -> bool {
        let peer = *self.session.peer_credit.lock().unwrap();
        self.slots
            .iter()
            .flatten()
            .any(|&(seq, size)| size != 0 && !peer.confirms(seq))
    }

    fn complete(&mut self, result: Option<Result<usize>>) -> Result<()> {
        if let Some(result) = result {
            self.busy[result?] = false;
        }
        Ok(())
    }

    async fn drain(&mut self) -> Result<()> {
        while let Some(result) = self.uploads.next().await {
            self.complete(Some(result))?;
        }
        Ok(())
    }

    async fn submit(&mut self, data: Bytes) -> Result<()> {
        let seq = self.next;
        let depth = self.slots.len();
        let pos = (seq % depth as i64) as usize;
        let media = if data.len() > INLINE { data.len() } else { 0 };
        let mut progress = Instant::now();
        let mut seen = Credit::default();
        let mut next_credit_poll = Instant::now();
        let (queued, peer) = loop {
            let peer = *self.session.peer_credit.lock().unwrap();
            let queued = self
                .slots
                .iter()
                .flatten()
                .filter(|(seq, _)| !peer.confirms(*seq))
                .map(|(_, size)| size)
                .sum::<usize>();
            let window =
                (4 * peer.rate as u64 + MAX_UPLOAD as u64).clamp(4 << 20, 24 << 20) as usize;
            let eligible = self.slots[pos].is_none_or(|(prior, _)| {
                prior <= peer.seq || (depth >= 32 && !data.is_empty() && peer.confirms(prior))
            });
            if self.uploads.len() < self.parallelism
                && !self.busy[pos]
                && eligible
                && queued + media <= window
            {
                break (queued, peer);
            }
            if peer != seen {
                seen = peer;
                progress = Instant::now();
            }
            tokio::select! {
                result = self.uploads.next(), if !self.uploads.is_empty() => {
                    self.complete(result)?;
                    progress = Instant::now();
                }
                () = self.session.receipt.notified() => (),
                result = async {
                    sleep_until(next_credit_poll).await;
                    timeout(Duration::from_secs(15), self.session.poll_credit()).await
                }, if !eligible || queued + media > window => {
                    if let Ok(Err(err)) = result
                        && !super::service::transient(&err)
                    {
                        return Err(err);
                    }
                    next_credit_poll = Instant::now() + Duration::from_millis(200);
                }
                () = tokio::time::sleep_until(progress + STALL) => {
                    return Err(TransportError::TimedOut(STALL));
                }
            }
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
                    || queued + media >= 2 << 20),
        };
        self.next = seq
            .checked_add(1)
            .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
        self.slots[pos] = Some((seq, media));
        self.busy[pos] = true;
        let previous = std::mem::replace(&mut self.previous, frame.hint());
        self.uploads
            .push(Box::pin(self.session.publish(frame, data, previous)));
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
    use super::*;

    #[test]
    fn go_watermark_with_selective_words() {
        let m: Watermark = super::super::decode(br#"{"m":10,"s":42,"r":100,"x":[0,1]}"#).unwrap();
        let credit = m.credit().unwrap().bounded(200, 128).unwrap();
        assert!(credit.confirms(42) && credit.confirms(44) && credit.confirms(107));
        assert!(!credit.confirms(43));
        assert!(Watermark { x: vec![0; 8], ..m }.credit().is_err());
    }
}
