//! Sliding windows, selective ACKs and retransmission timers. Sequence numbers
//! and the wire timestamp wrap at 32 bits; timer deadlines use monotonic time.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::ReadBuf,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use super::{
    Settings,
    wire::{self, Segment},
};

pub(super) struct Rtt {
    srtt: u32,
    variation: u32,
    min: u32,
    pub rto: u32,
    updated: u32,
}

impl Rtt {
    pub(super) fn new(tti: u32) -> Self {
        Self {
            srtt: 0,
            variation: 0,
            min: tti,
            rto: 100,
            updated: 0,
        }
    }

    fn sample(&mut self, now: u32, timestamp: u32) {
        let rtt = now.wrapping_sub(timestamp);
        if rtt >= 10_000 {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt.max(self.min);
            self.variation = rtt / 2;
        } else {
            self.variation = (3 * self.variation + self.srtt.abs_diff(rtt)) / 4;
            self.srtt = ((7 * self.srtt + rtt) / 8).max(self.min);
        }
        let margin = if 4 * self.variation > self.min {
            4 * self.variation
        } else {
            self.variation
        };
        self.rto = (self.srtt + margin).min(10_000) * 5 / 4;
        self.updated = now;
    }

    pub(super) fn peer(&mut self, now: u32, rto: u32) {
        if now.wrapping_sub(self.updated) >= 3000 {
            self.rto = rto.clamp(self.min, 12_500);
            self.updated = now;
        }
    }
}

struct Slot {
    // Empty after selective ACK. Retain the hole for O(1) lookup by number.
    payload: Bytes,
    due: Option<Instant>,
}

pub(super) struct Sender {
    queue: VecDeque<Slot>,
    pub first: u32,
    // Length of the transmitted prefix, including any holes.
    sent: usize,
    remote_end: Option<u32>,
    control: usize,
    settings: Settings,
}

impl Sender {
    pub(super) fn new(settings: Settings) -> Self {
        Self {
            queue: VecDeque::new(),
            first: 0,
            sent: 0,
            remote_end: None,
            control: settings.uplink,
            settings,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn push(&mut self, input: &[u8]) -> usize {
        let available = self.settings.send_buffer - self.queue.len();
        let mut written = 0;
        for chunk in input
            .chunks(self.settings.mtu - wire::DATA_HEADER)
            .take(available)
        {
            self.queue.push_back(Slot {
                payload: Bytes::copy_from_slice(chunk),
                due: None,
            });
            written += chunk.len();
        }
        written
    }

    fn advance(&mut self, count: usize) {
        self.queue.drain(..count);
        self.first = self.first.wrapping_add(count as u32);
        self.sent -= count;
    }

    pub(super) fn cumulative(&mut self, next: u32) -> bool {
        let count = next.wrapping_sub(self.first) as usize;
        if count == 0 || count > self.sent {
            return false;
        }
        self.advance(count);
        self.trim();
        true
    }

    fn trim(&mut self) {
        let holes = self
            .queue
            .iter()
            .take_while(|slot| slot.payload.is_empty())
            .count();
        self.advance(holes);
    }

    pub(super) fn ack(
        &mut self,
        now: u32,
        rtt: &mut Rtt,
        window: u32,
        next: u32,
        timestamp: u32,
        numbers: &[u32],
    ) {
        // Never allow an ACK for unsent data to consume the local write buffer.
        let distance = next.wrapping_sub(self.first);
        if distance < 1 << 31 && distance as usize > self.sent {
            return;
        }
        if window.wrapping_sub(next) < 1 << 31
            && window.wrapping_sub(self.first) < 1 << 31
            && self
                .remote_end
                .is_none_or(|end| window.wrapping_sub(end) < 1 << 31)
        {
            self.remote_end = Some(window);
        }
        let mut progress = self.cumulative(next);
        let mut highest = 0;
        for &number in numbers {
            let i = number.wrapping_sub(self.first) as usize;
            if i < self.sent && !self.queue[i].payload.is_empty() {
                self.queue[i].payload = Bytes::new();
                highest = highest.max(i);
                progress = true;
            }
        }
        // As in Xray HandleFastAck, each newly reported gap brings the
        // retransmission forward by a third of the current timeout.
        let step = Duration::from_millis(u64::from(rtt.rto / 3));
        for slot in self.queue.iter_mut().take(highest) {
            if !slot.payload.is_empty()
                && let Some(due) = slot.due
            {
                slot.due = Some(due.checked_sub(step).unwrap_or(due));
            }
        }
        self.trim();
        if progress && !numbers.is_empty() {
            rtt.sample(now, timestamp);
        }
    }

    pub(super) fn flush(
        &mut self,
        now: Instant,
        timestamp: u32,
        rto: u32,
        output: &mut Vec<Segment>,
    ) {
        let distance = self.remote_end.unwrap_or(32).wrapping_sub(self.first);
        // Probe with one segment if the last window update was lost.
        let remote = if distance < 1 << 31 {
            distance.max(1) as usize
        } else {
            1
        };
        let budget = self
            .control
            .saturating_mul(self.settings.multiplier)
            .min(remote);
        let mut transmitted = 0;
        let mut lost = 0;
        for (i, slot) in self.queue.iter_mut().take(remote).enumerate() {
            if slot.payload.is_empty() || slot.due.is_some_and(|due| now < due) {
                continue;
            }
            if slot.due.is_some() {
                lost += 1;
            } else {
                self.sent = i + 1;
            }
            slot.due = Some(now + Duration::from_millis(u64::from(rto)));
            output.push(Segment::Data {
                timestamp,
                number: self.first.wrapping_add(i as u32),
                sending_next: self.first,
                payload: slot.payload.clone(),
            });
            transmitted += 1;
            if transmitted >= budget {
                break;
            }
        }
        if transmitted != 0 {
            let loss_rate = lost * 100 / self.sent;
            if loss_rate >= 15 {
                self.control = self.control * 3 / 4;
            } else if loss_rate <= 5 {
                self.control += self.control / 4;
            }
            self.control = self.control.max(16).min(self.settings.uplink);
        }
    }
}

struct Chunk {
    data: Bytes,
    _memory: OwnedSemaphorePermit,
}

pub(super) struct Receiver {
    chunks: HashMap<u32, Chunk>,
    budget: Arc<Semaphore>,
    pub next: u32,
    window: u32,
    pending: HashMap<u32, u32>,
    pub dirty: bool,
    ack_limit: usize,
}

impl Receiver {
    pub(super) fn new(settings: Settings, budget: Arc<Semaphore>) -> Self {
        Self {
            chunks: HashMap::new(),
            budget,
            next: 0,
            window: settings.downlink,
            pending: HashMap::new(),
            dirty: false,
            ack_limit: wire::ack_limit(settings.mtu),
        }
    }

    pub(super) fn insert(&mut self, number: u32, timestamp: u32, data: Bytes) {
        let index = number.wrapping_sub(self.next);
        if index >= self.window {
            // Repeat the cumulative ACK for retransmissions or a full window.
            self.dirty = true;
            return;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = self.chunks.entry(number) {
            // Charge metadata too, so very small segments cannot bypass the cap.
            let Ok(memory) = self
                .budget
                .clone()
                .try_acquire_many_owned(data.len() as u32 + 96)
            else {
                return;
            };
            slot.insert(Chunk {
                data,
                _memory: memory,
            });
        }
        if self.pending.len() < self.window as usize {
            self.pending.insert(number, timestamp);
        }
        self.dirty = true;
    }

    pub(super) fn read(&mut self, dst: &mut ReadBuf<'_>) {
        while dst.remaining() > 0 {
            let Some(chunk) = self.chunks.get_mut(&self.next) else {
                break;
            };
            let n = dst.remaining().min(chunk.data.len());
            dst.put_slice(&chunk.data[..n]);
            chunk.data.advance(n);
            if chunk.data.is_empty() {
                self.chunks.remove(&self.next);
                self.next = self.next.wrapping_add(1);
                self.dirty = true;
            }
        }
    }

    pub(super) fn flush(&mut self, output: &mut Vec<Segment>) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let mut pending = self.pending.drain();
        // An empty ACK advertises space freed by the application. Missing
        // selective ACKs are regenerated when the sender retransmits.
        loop {
            let mut numbers = Vec::with_capacity(self.ack_limit.min(pending.len()));
            let mut timestamp = 0;
            for (number, stamp) in pending.by_ref().take(self.ack_limit) {
                if numbers.is_empty() || stamp.wrapping_sub(timestamp) < 1 << 31 {
                    timestamp = stamp;
                }
                numbers.push(number);
            }
            output.push(Segment::Ack {
                window: self.next.wrapping_add(self.window),
                next: self.next,
                timestamp,
                numbers,
            });
            if pending.len() == 0 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Settings {
        Settings {
            mtu: 21,
            tti: 10,
            uplink: 32,
            downlink: 8,
            multiplier: 1,
            send_buffer: 64,
        }
    }

    #[test]
    fn selective_acks_across_sequence_wrap_fast_retransmit_and_rtt() {
        let mut tx = Sender::new(limits());
        tx.first = u32::MAX - 1;
        let mut rtt = Rtt::new(10);
        let mut out = Vec::new();
        let start = Instant::now();
        assert_eq!(tx.push(b"000111222333"), 12);
        tx.flush(start, u32::MAX - 6, 100, &mut out);
        assert_eq!(out.len(), 4);
        out.clear();
        tx.ack(
            13,
            &mut rtt,
            6,
            u32::MAX - 1,
            u32::MAX - 6,
            &[1, 0, u32::MAX, 0, 1],
        );
        assert_eq!(rtt.srtt, 20);
        assert_eq!(rtt.rto, 75);
        tx.flush(start + Duration::from_millis(66), 59, rtt.rto, &mut out);
        assert!(out.is_empty());
        tx.flush(start + Duration::from_millis(67), 60, rtt.rto, &mut out);
        assert!(
            matches!(&out[..], [Segment::Data { number, payload, .. }] if *number == u32::MAX - 1 && payload == b"000".as_slice())
        );
        tx.ack(62, &mut rtt, 6, u32::MAX - 1, 60, &[u32::MAX - 1]);
        assert!(tx.is_empty());
        assert_eq!(tx.first, 2);
        rtt.peer(100, u32::MAX);
        assert!(rtt.rto < 100);
        rtt.peer(3100, u32::MAX);
        assert_eq!(rtt.rto, 12_500);
    }

    #[test]
    fn congestion_budget_flow_control_and_invalid_ack_of_unsent_data() {
        let mut tx = Sender::new(limits());
        let mut rtt = Rtt::new(10);
        let start = Instant::now();
        let mut out = Vec::new();
        assert_eq!(tx.push(&[1; 300]), 192);
        tx.flush(start, 0, 100, &mut out);
        assert_eq!(out.len(), 32);
        tx.ack(1, &mut rtt, 99, 64, 0, &[33, 63]);
        assert_eq!(tx.first, 0);
        assert_eq!(tx.push(b"x"), 0);
        out.clear();
        tx.flush(start + Duration::from_millis(100), 100, 100, &mut out);
        assert_eq!(out.len(), 32);
        assert_eq!(tx.control, 24);
        tx.ack(101, &mut rtt, 96, 32, 100, &[31]);
        out.clear();
        tx.flush(start + Duration::from_millis(110), 110, 100, &mut out);
        assert_eq!(out.len(), 24);

        let mut tx = Sender::new(Settings {
            multiplier: 2,
            uplink: 8,
            ..limits()
        });
        tx.push(&[1; 192]);
        out.clear();
        tx.flush(start, 0, 100, &mut out);
        assert_eq!(out.len(), 16);
        tx.ack(5, &mut rtt, 19, 16, 0, &[15]);
        out.clear();
        tx.flush(start + Duration::from_millis(10), 10, 100, &mut out);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn receive_budget_and_duplicates_do_not_ack_missing_data() {
        let budget = Arc::new(Semaphore::new(2 * (96 + 1)));
        let mut rx = Receiver::new(limits(), budget.clone());
        for (number, data) in [(1, b"b"), (1, b"x"), (999, b"x"), (0, b"a"), (2, b"c")] {
            rx.insert(number, 10, Bytes::from_static(data));
        }
        let mut out = Vec::new();
        rx.flush(&mut out);
        assert_eq!(out.len(), 2);
        for ack in out {
            assert!(
                matches!(&ack, Segment::Ack { numbers, .. } if numbers.len()==1 && numbers[0] < 2)
            );
            let mut wire = Vec::new();
            ack.encode(1, &mut wire);
            assert_eq!(wire.len(), 21);
        }
        let mut data = [0; 3];
        rx.read(&mut ReadBuf::new(&mut data));
        assert_eq!(&data, b"ab\0");
        assert_eq!(budget.available_permits(), 194);
        rx.insert(2, 20, Bytes::from_static(b"c"));
        rx.read(&mut ReadBuf::new(&mut data[2..]));
        assert_eq!(&data, b"abc");
        assert_eq!(rx.next, 3);
    }
}
