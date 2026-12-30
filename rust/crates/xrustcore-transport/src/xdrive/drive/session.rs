//! Ordered Drive slot driver. A writer may reuse a slot only after both
//! its last mutation completed and the peer acknowledged that generation.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
    time::Duration,
};

use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use tokio::{
    sync::{Notify, mpsc},
    time::{Instant, sleep, timeout},
};

use super::{
    Binding, DriveStorage, Result, Ring, Table, TransportError, invalid_data,
    slots::{Body, Credit, Frame, INLINE},
};
use crate::xdrive::{Params, stream::Command};

const STALL: Duration = Duration::from_secs(60);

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
    delivered: AtomicI64,
    sent: AtomicI64,
    acknowledged: AtomicI64,
    receipt: Notify,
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
            delivered: AtomicI64::new(-1),
            sent: AtomicI64::new(-1),
            acknowledged: AtomicI64::new(-1),
            receipt: Notify::new(),
        }
    }

    fn offer(&self, credit: Credit) -> bool {
        // Selective receipts never release a slot ahead of the ordered head.
        let Some(ack) = credit.bounded(self.sent.load(Relaxed), self.outgoing.table.slots.len())
        else {
            return false;
        };
        if self.acknowledged.fetch_max(ack.seq, Relaxed) < ack.seq {
            self.receipt.notify_one();
        }
        true
    }

    async fn wait_credit(&self, seq: i64, p: Params) -> Result<()> {
        let previous = seq - self.outgoing.depth();
        let binding = self.outgoing.watermark(self.parent.as_deref());
        while self.acknowledged.load(Relaxed) < previous {
            tokio::select! {
                () = self.receipt.notified() => continue,
                result = self.store.read(&binding) => match result {
                    Ok(f) if !f.description.is_empty() => {
                        let credit: Watermark = super::decode(f.description.as_bytes())?;
                        if !self.offer(credit.credit()?) {
                            return Err(invalid_data("invalid Drive watermark"));
                        }
                    }
                    Ok(_) | Err(TransportError::HttpStatus(404)) => (),
                    Err(e) => return Err(e),
                }
            }
            if self.acknowledged.load(Relaxed) < previous {
                tokio::select! {
                    () = self.receipt.notified() => (),
                    () = sleep(p.min_poll) => (),
                }
            }
        }
        Ok(())
    }

    async fn publish(&self, seq: i64, data: &[u8], p: Params) -> Result<()> {
        timeout(STALL, self.wait_credit(seq, p))
            .await
            .map_err(|_| TransportError::TimedOut(STALL))??;
        let lane = &self.outgoing;
        let binding = lane.slot(seq, self.parent.as_deref());
        let claimed = self.parent.is_some() && seq == lane.depth() - 1;
        let create = seq < lane.depth() && !claimed;
        let (body, media) = match data.len() {
            0 => (Body::End, None),
            1..=INLINE => (Body::Inline(data.to_vec()), None),
            n => (Body::Stream(n), Some((data, Some(seq)))),
        };
        let used = seq.saturating_sub(self.acknowledged.load(Relaxed));
        let mut frame = Frame {
            seq,
            body,
            ack: Credit {
                seq: self.delivered.load(Relaxed),
                ..Credit::default()
            },
            request_watermark: !data.is_empty()
                && (used >= (lane.depth() * 5 / 8).max(1) || media.is_some()),
        };
        let description = frame
            .encode()
            .ok_or_else(|| invalid_data("invalid Drive frame"))?;
        self.sent.store(seq, Relaxed);
        let result = self
            .store
            .write(&binding, create, json!({"description":description}), media)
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
        result
    }

    pub(in crate::xdrive) async fn send(
        &self,
        p: Params,
        rx: &mut mpsc::Receiver<Command>,
        wake: &Notify,
    ) -> Result<()> {
        let limit = p.segment.clamp(256 << 10, 1 << 20);
        let mut buf = Vec::new();
        let mut seq = 0i64;
        let mut due = Instant::now();
        loop {
            let (flush, closing) = tokio::select! {
                () = tokio::time::sleep_until(due), if !buf.is_empty() => (None, false),
                item = rx.recv() => match item {
                    Some(Command::Data(data)) => {
                        if buf.is_empty() {
                            due = Instant::now() + Duration::from_millis(2);
                            wake.notify_one();
                        }
                        buf.extend_from_slice(&data);
                        if buf.len() < limit { continue; }
                        (None, false)
                    }
                    Some(Command::Flush(done)) => (Some(done), false),
                    None => (None, true),
                }
            };
            if !buf.is_empty() {
                let n = buf.len().min(limit);
                self.publish(seq, &buf[..n], p).await?;
                seq = seq
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
                buf.drain(..n);
            }
            if let Some(done) = flush {
                let _ = done.send(());
            }
            if closing {
                return self.publish(seq, &[], p).await;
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
            let suspect = match self.store.read(&binding).await {
                Ok(f) if f.description.is_empty() => false,
                Ok(f) => match Frame::decode(&f.description) {
                    Some(frame) if frame.seq == seq => {
                        self.offer(frame.ack);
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
            // Idle slots are normal. A verified successor is evidence of a
            // hole; it may carry credit, but cannot supply the missing bytes.
            if suspect {
                gap.get_or_insert_with(Instant::now);
            } else if gap.is_none()
                && lane.depth() > 1
                && let Some(n) = seq.checked_add(1)
                && let Ok(f) = self.store.read(&lane.slot(n, parent)).await
                && let Some(frame) = Frame::decode(&f.description)
                && frame.seq == n
            {
                self.offer(frame.ack);
                gap = Some(Instant::now());
            }
            if gap.is_some_and(|start| start.elapsed() >= STALL) {
                return Err(TransportError::TimedOut(STALL));
            }
            tokio::select! {
                () = wake.notified() => (),
                () = sleep(poll.next(false)) => (),
            }
        }
    }

    pub(in crate::xdrive) async fn receive(
        &self,
        p: Params,
        tx: &mpsc::Sender<Bytes>,
        wake: &Notify,
    ) -> Result<()> {
        let lane = &self.incoming;
        let parent = self.parent.as_deref();
        let mut watermark = -1;
        let mut seq = 0i64;
        loop {
            let (data, requested) = if seq == 0 && !self.first.is_empty() {
                (self.first.clone(), true)
            } else {
                let frame = self.next(seq, p, wake).await?;
                let body = match frame.body {
                    Body::End => {
                        let _ = tx.send(Bytes::new()).await;
                        return Ok(());
                    }
                    Body::Error => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "Drive peer write failed",
                        )
                        .into());
                    }
                    Body::Inline(data) => data.into(),
                    Body::Stream(n) => {
                        self.store
                            .frame_media(lane.slot(seq, parent).id, &frame, n)
                            .await?
                    }
                };
                (body, frame.request_watermark)
            };
            // After local drop keep verifying and issuing credit while both
            // writers drain to END. The stream driver bounds this by STALL.
            let _ = tx.send(data).await;
            self.delivered.store(seq, Relaxed);
            if requested || seq.saturating_sub(watermark) >= lane.depth() {
                let mark = json!({"m":0, "s":seq, "r":0}).to_string();
                self.store
                    .write(
                        &lane.watermark(parent),
                        watermark < 0,
                        json!({"description":mark}),
                        None,
                    )
                    .await?;
                watermark = seq;
            }
            seq = seq
                .checked_add(1)
                .ok_or_else(|| invalid_data("Drive sequence overflow"))?;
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
