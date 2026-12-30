//! Port of `transport/internet/hysteria/congestion/common/pacer.go`.
//!
//! The Go implementation keeps the bandwidth getter in the pacer. Rust passes
//! the current bandwidth (bytes/s) to each method instead so the pacer does not
//! need a self-referential closure into the congestion controller.

use std::time::Duration;

use super::{ByteCount, Time};

const MAX_BURST_PACKETS: i64 = 10;
const MAX_BURST_PACING_DELAY_MULTIPLIER: i128 = 4;
pub(super) const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
pub(super) const INITIAL_PACKET_SIZE: i64 = 1280;

#[derive(Clone, Debug)]
pub(super) struct Pacer {
    budget_at_last_sent: ByteCount,
    max_datagram_size: ByteCount,
    last_sent_time: Option<Time>,
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pacer {
    pub(super) fn new() -> Self {
        Self {
            budget_at_last_sent: MAX_BURST_PACKETS * INITIAL_PACKET_SIZE,
            max_datagram_size: INITIAL_PACKET_SIZE,
            last_sent_time: None,
        }
    }

    pub(super) fn sent_packet(&mut self, send_time: Time, size: ByteCount, bandwidth: ByteCount) {
        let budget = self.budget(send_time, bandwidth);
        if size > budget {
            self.budget_at_last_sent = 0;
        } else {
            self.budget_at_last_sent = budget - size;
        }
        self.last_sent_time = Some(send_time);
    }

    pub(super) fn budget(&self, now: Time, bandwidth: ByteCount) -> ByteCount {
        let Some(last_sent) = self.last_sent_time else {
            return self.max_burst_size(bandwidth);
        };
        let elapsed_ns = now.saturating_sub(last_sent).as_nanos();
        let added = (bandwidth.max(0) as i128) * (elapsed_ns as i128) / 1_000_000_000;
        let mut budget = self.budget_at_last_sent as i128 + added;
        if budget < 0 {
            budget = (1i128 << 62) - 1;
        }
        budget
            .min(self.max_burst_size(bandwidth) as i128)
            .clamp(0, i64::MAX as i128) as ByteCount
    }

    fn max_burst_size(&self, bandwidth: ByteCount) -> ByteCount {
        let burst_delay_ns =
            MAX_BURST_PACING_DELAY_MULTIPLIER * (MIN_PACING_DELAY.as_nanos() as i128);
        let by_rate = burst_delay_ns * bandwidth.max(0) as i128 / 1_000_000_000;
        let by_packets = MAX_BURST_PACKETS as i128 * self.max_datagram_size as i128;
        by_rate.max(by_packets).clamp(0, i64::MAX as i128) as ByteCount
    }

    /// Returns when the next packet may be sent, or `None` if immediately.
    pub(super) fn time_until_send(&self, bandwidth: ByteCount) -> Option<Time> {
        if self.budget_at_last_sent >= self.max_datagram_size {
            return None;
        }
        let last_sent = self.last_sent_time?;
        let bandwidth = bandwidth.max(0) as u128;
        if bandwidth == 0 {
            return Some(last_sent.saturating_add(MIN_PACING_DELAY));
        }
        let diff =
            1_000_000_000u128 * (self.max_datagram_size - self.budget_at_last_sent).max(0) as u128;
        let mut delay_ns = diff / bandwidth;
        if !diff.is_multiple_of(bandwidth) {
            delay_ns += 1;
        }
        let delay = Duration::from_nanos(delay_ns.min(u64::MAX as u128) as u64);
        Some(last_sent.saturating_add(delay.max(MIN_PACING_DELAY)))
    }

    pub(super) fn set_max_datagram_size(&mut self, size: ByteCount) {
        self.max_datagram_size = size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_token_bucket_budget_and_delay() {
        let mut pacer = Pacer::new();
        // 1 MiB/s, 1200-byte packets.
        let bw = 1_000_000;
        let t0 = Duration::from_secs(1);
        // max(4ms * 1_000_000/1e9 = 4000, 10 * 1280 = 12800)
        assert_eq!(pacer.budget(t0, bw), 12_800);
        pacer.sent_packet(t0, 1280, bw);
        assert_eq!(pacer.budget(t0, bw), 12_800 - 1280);
        // 1ms later adds 1000 bytes.
        let t1 = t0 + Duration::from_millis(1);
        assert_eq!(pacer.budget(t1, bw), 12_800 - 1280 + 1000);
        // Budget is capped at burst.
        assert_eq!(pacer.budget(t0 + Duration::from_secs(1), bw), 12_800);
        // Empty bucket: time until a full datagram is paced.
        let mut empty = Pacer::new();
        empty.sent_packet(t0, 1280 * 100, bw);
        assert_eq!(empty.budget(t0, bw), 0);
        // 1280 bytes at 1 MB/s = 1.28ms, rounded up to 1_280_000ns.
        assert_eq!(
            empty.time_until_send(bw),
            Some(t0 + Duration::from_micros(1280))
        );
        assert_eq!(empty.time_until_send(0), Some(t0 + MIN_PACING_DELAY));
    }
}
