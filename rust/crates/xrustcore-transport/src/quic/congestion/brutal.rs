//! Port of `transport/internet/hysteria/congestion/brutal/brutal.go`.
//! Hysteria uses the sender's pacing budget and congestion window for every
//! QUIC datagram; the aggregate callbacks serve other transport profiles.

use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

use quinn::congestion::{Controller, ControllerMetrics, PacketController, PacketInfo, SendStatus};
use quinn_proto::RttEstimator;

use super::pacer::{INITIAL_PACKET_SIZE, Pacer};
use super::{ByteCount, PacketNumber, Rate, RttStats, Time};

const PKT_INFO_SLOT_COUNT: i64 = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const CONGESTION_WINDOW_MULTIPLIER: f64 = 2.0;

#[derive(Clone, Copy, Debug, Default)]
struct PktInfo {
    timestamp: i64,
    ack_count: u64,
    loss_count: u64,
}

#[derive(Clone, Debug)]
pub(super) struct BrutalSender {
    last_debug: Option<i64>,
    rtt_stats: RttStats,
    bps: ByteCount,
    max_datagram_size: ByteCount,
    pacer: Pacer,
    pkt_info_slots: [PktInfo; PKT_INFO_SLOT_COUNT as usize],
    ack_rate: f64,
    disable_loss_compensation: bool,
}

impl BrutalSender {
    pub(super) fn new(bps: u64, disable_loss_compensation: bool) -> Self {
        Self {
            last_debug: None,
            rtt_stats: RttStats::default(),
            bps: bps.min(i64::MAX as u64) as ByteCount,
            max_datagram_size: INITIAL_PACKET_SIZE,
            pacer: Pacer::new(),
            pkt_info_slots: [PktInfo::default(); PKT_INFO_SLOT_COUNT as usize],
            ack_rate: 1.0,
            disable_loss_compensation,
        }
    }

    fn bandwidth(&self) -> ByteCount {
        if self.ack_rate <= 0.0 {
            return self.bps;
        }
        (self.bps as f64 / self.ack_rate) as ByteCount
    }

    pub(super) fn time_until_send(&self) -> Option<Time> {
        self.pacer.time_until_send(self.bandwidth())
    }

    pub(super) fn has_pacing_budget(&self, now: Time) -> bool {
        self.pacer.budget(now, self.bandwidth()) >= self.max_datagram_size
    }

    pub(super) fn can_send(&self, bytes_in_flight: ByteCount) -> bool {
        bytes_in_flight <= self.get_congestion_window()
    }

    pub(super) fn get_congestion_window(&self) -> ByteCount {
        let rtt = self.rtt_stats.smoothed_rtt;
        if rtt.is_zero() {
            return 10240;
        }
        let mut cwnd = (self.bps as f64 * rtt.as_secs_f64() * CONGESTION_WINDOW_MULTIPLIER
            / self.ack_rate.max(f64::MIN_POSITIVE)) as ByteCount;
        if cwnd < self.max_datagram_size {
            cwnd = self.max_datagram_size;
        }
        cwnd
    }

    pub(super) fn on_packet_sent(
        &mut self,
        sent_time: Time,
        _bytes_in_flight: ByteCount,
        _packet_number: PacketNumber,
        bytes: ByteCount,
        _is_retransmittable: bool,
    ) {
        let bandwidth = self.bandwidth();
        self.pacer.sent_packet(sent_time, bytes, bandwidth);
    }

    #[allow(dead_code)]
    pub(super) fn on_packet_acked(
        &mut self,
        _number: PacketNumber,
        _acked_bytes: ByteCount,
        _prior_in_flight: ByteCount,
        _event_time: Time,
    ) {
    }

    #[allow(dead_code)]
    pub(super) fn on_congestion_event(
        &mut self,
        _number: PacketNumber,
        _lost_bytes: ByteCount,
        _prior_in_flight: ByteCount,
    ) {
    }

    pub(super) fn on_congestion_event_ex(
        &mut self,
        _prior_in_flight: ByteCount,
        event_time: Time,
        acked_count: usize,
        lost_count: usize,
    ) {
        let current_timestamp = event_time.as_secs() as i64;
        let slot = current_timestamp.rem_euclid(PKT_INFO_SLOT_COUNT) as usize;
        if self.pkt_info_slots[slot].timestamp == current_timestamp {
            self.pkt_info_slots[slot].loss_count += lost_count as u64;
            self.pkt_info_slots[slot].ack_count += acked_count as u64;
        } else {
            self.pkt_info_slots[slot] = PktInfo {
                timestamp: current_timestamp,
                ack_count: acked_count as u64,
                loss_count: lost_count as u64,
            };
        }
        self.update_ack_rate(current_timestamp);
    }

    pub(super) fn update_ack_rate(&mut self, current_timestamp: i64) {
        if self.disable_loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        let min_timestamp = current_timestamp - PKT_INFO_SLOT_COUNT;
        let mut ack_count = 0u64;
        let mut loss_count = 0u64;
        for info in self.pkt_info_slots {
            if info.timestamp < min_timestamp {
                continue;
            }
            ack_count += info.ack_count;
            loss_count += info.loss_count;
        }
        let total = ack_count + loss_count;
        let rate = if total >= MIN_SAMPLE_COUNT {
            Some(ack_count as f64 / total as f64)
        } else {
            None
        };
        self.ack_rate = rate.unwrap_or(1.0).max(MIN_ACK_RATE);
        if let Some(last) = &mut self.last_debug
            && current_timestamp - *last >= 2
        {
            *last = current_timestamp;
            let report = |status: std::fmt::Arguments<'_>| {
                let rtt = self.rtt_stats.smoothed_rtt.as_millis();
                super::diagnostic(
                    "BrutalSender",
                    format_args!(
                        "{status} (total={total}, ack={ack_count}, loss={loss_count}, rtt={rtt})"
                    ),
                );
            };
            match rate {
                None => report(format_args!("Not enough samples")),
                Some(r) if r < MIN_ACK_RATE => report(format_args!(
                    "ACK rate too low: {r:.2}, clamped to {MIN_ACK_RATE:.2}"
                )),
                Some(r) => report(format_args!("ACK rate: {r:.2}")),
            }
        }
    }

    pub(super) fn set_max_datagram_size(&mut self, size: ByteCount) {
        if self.last_debug.is_some() {
            super::diagnostic("BrutalSender", format_args!("SetMaxDatagramSize: {size}"));
        }
        self.max_datagram_size = size.max(1);
        self.pacer.set_max_datagram_size(self.max_datagram_size);
    }

    #[allow(dead_code)]
    pub(super) fn in_slow_start(&self) -> bool {
        false
    }

    #[allow(dead_code)]
    pub(super) fn in_recovery(&self) -> bool {
        false
    }

    #[allow(dead_code)]
    pub(super) fn on_retransmission_timeout(&mut self, _packets_retransmitted: bool) {}

    pub(super) fn ack_rate(&self) -> f64 {
        self.ack_rate
    }

    pub(super) fn rtt_stats_mut(&mut self) -> &mut RttStats {
        &mut self.rtt_stats
    }
}

#[derive(Clone)]
pub(super) struct BrutalController {
    sender: BrutalSender,
    rate: Arc<Rate>,
    base: Instant,
    packet_mode: bool,
    batch_acked: usize,
    in_flight: ByteCount,
}

impl std::fmt::Debug for BrutalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrutalController").finish_non_exhaustive()
    }
}

const TIME_BASE: Time = Duration::from_secs(3600);

impl BrutalController {
    pub(super) fn new(
        bps: u64,
        disable_loss_compensation: bool,
        rate: Arc<Rate>,
        now: Instant,
        packet_mode: bool,
    ) -> Self {
        let mut sender = BrutalSender::new(bps, disable_loss_compensation);
        sender.last_debug = rate.debug.brutal.then_some(0);
        Self {
            sender,
            rate,
            base: now,
            packet_mode,
            batch_acked: 0,
            in_flight: 0,
        }
    }

    fn now(&self, now: Instant) -> Time {
        TIME_BASE + now.saturating_duration_since(self.base)
    }
}

impl PacketController for BrutalController {
    fn send_status(&mut self, now: Instant, in_flight: u64, rtt: &RttEstimator) -> SendStatus {
        self.sender.rtt_stats_mut().sample(rtt);
        let elapsed = self.now(now);
        super::send_status(
            now,
            elapsed,
            self.sender.can_send(in_flight as i64),
            self.sender.has_pacing_budget(elapsed),
            self.sender.time_until_send(),
        )
    }

    fn on_packet_sent(
        &mut self,
        now: Instant,
        in_flight: u64,
        packet: PacketInfo,
        ack_eliciting: bool,
    ) {
        self.sender.on_packet_sent(
            self.now(now),
            in_flight as i64,
            packet.number as i64,
            packet.bytes.into(),
            ack_eliciting,
        );
    }

    fn on_feedback(
        &mut self,
        now: Instant,
        prior: u64,
        rtt: Option<&RttEstimator>,
        lost: &[PacketInfo],
        _spurious: &[u64],
        acked: &[PacketInfo],
    ) {
        if let Some(rtt) = rtt {
            self.sender.rtt_stats_mut().sample(rtt);
        }
        self.sender
            .on_congestion_event_ex(prior as i64, self.now(now), acked.len(), lost.len());
        self.rate.set_ack_rate(self.sender.ack_rate());
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let rel_now = self.now(now);
        let bytes_i = bytes.min(i64::MAX as u64) as ByteCount;
        let prior = self.in_flight;
        self.sender
            .on_packet_sent(rel_now, prior, last_packet_number as i64, bytes_i, true);
        self.in_flight = self.in_flight.saturating_add(bytes_i);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.sender
            .rtt_stats_mut()
            .update_from_estimator(rtt, sent, now);
        self.batch_acked += 1;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        if self.batch_acked > 0 {
            let rel_now = self.now(now);
            let acked = std::mem::take(&mut self.batch_acked);
            self.sender
                .on_congestion_event_ex(self.in_flight, rel_now, acked, 0);
            self.rate.set_ack_rate(self.sender.ack_rate());
        }
        self.in_flight = in_flight.min(i64::MAX as u64) as ByteCount;
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return;
        }
        let lost = lost_bytes.min(i64::MAX as u64) as ByteCount;
        // Quinn reports lost bytes per batch; approximate Go's packet count.
        let mtu = self.sender.max_datagram_size.max(1);
        let lost_packets = ((lost + mtu - 1) / mtu).max(1) as usize;
        let rel_now = self.now(now);
        self.sender
            .on_congestion_event_ex(self.in_flight, rel_now, 0, lost_packets);
        self.rate.set_ack_rate(self.sender.ack_rate());
        self.in_flight = self.in_flight.saturating_sub(lost);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.sender.set_max_datagram_size(new_mtu as ByteCount);
    }

    fn window(&self) -> u64 {
        let cwnd = self.sender.get_congestion_window();
        if self.packet_mode {
            cwnd as u64
        } else {
            // Stock Quinn checks in_flight + next_datagram < cwnd.
            cwnd.max(2 * self.sender.max_datagram_size) as u64
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let bandwidth = self.sender.bandwidth().max(0) as u64;
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.ssthresh = None;
        metrics.pacing_rate = Some(bandwidth.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10240
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_ack_rate(disable: bool, ack: usize, loss: usize) -> f64 {
        let mut b = BrutalSender::new(1_000_000, disable);
        b.on_congestion_event_ex(0, Duration::from_secs(5), ack, loss);
        b.ack_rate()
    }

    #[test]
    fn loss_compensation_matches_go_table() {
        for (name, ack, loss, want) in [
            ("no loss", 100, 0, 1.0),
            ("20% loss", 80, 20, 0.8),
            ("50% loss clamps to floor", 50, 50, MIN_ACK_RATE),
            ("few samples stays 1", 10, 5, 1.0),
        ] {
            let _ = name;
            assert_eq!(feed_ack_rate(false, ack, loss), want);
            assert_eq!(feed_ack_rate(true, ack, loss), 1.0);
        }
    }

    #[test]
    fn cwnd_uses_rtt_bps_ack_rate_and_minimum_packet() {
        let mut b = BrutalSender::new(1_000_000, false);
        // No RTT yet: Go returns the fixed 10240-byte fallback.
        assert_eq!(b.get_congestion_window(), 10240);
        b.rtt_stats_mut().smoothed_rtt = Duration::from_millis(50);
        // 1 MB/s * 0.05 s * 2 = 100000 bytes.
        assert_eq!(b.get_congestion_window(), 100_000);
        // 50% loss clamps ackRate to 0.8: cwnd = 100000 / 0.8 = 125000.
        b.on_congestion_event_ex(0, Duration::from_secs(1), 50, 50);
        assert_eq!(b.ack_rate(), 0.8);
        assert_eq!(b.get_congestion_window(), 125_000);
        // Tiny bps with a tiny RTT is clamped to max_datagram_size.
        b.rtt_stats_mut().smoothed_rtt = Duration::from_micros(1);
        assert_eq!(b.get_congestion_window(), 1280);
        // Still the Go formula once past the minimum.
        b.rtt_stats_mut().smoothed_rtt = Duration::from_millis(50);
        b.set_max_datagram_size(1400);
        assert_eq!(b.get_congestion_window(), 125_000);
        assert!(b.can_send(125_000));
        assert!(!b.can_send(125_001));
    }

    #[test]
    fn packet_window_allows_one_mtu_in_flight() {
        use quinn::congestion::Controller;
        let rate = Arc::new(Rate::default());
        let test_now = Instant::now();
        let mut cc = BrutalController::new(400_000, false, rate, test_now, true);
        cc.sender.rtt_stats_mut().smoothed_rtt = Duration::from_micros(1);
        assert_eq!(cc.window(), 1280);
        assert!(cc.sender.can_send(1280));
        assert!(!cc.sender.can_send(1281));
        cc.packet_mode = false;
        assert_eq!(cc.window(), 2560);
    }

    #[test]
    fn pacer_uses_compensated_bandwidth_and_slots_expire() {
        let mut b = BrutalSender::new(1_000_000, false);
        b.rtt_stats_mut().smoothed_rtt = Duration::from_millis(20);
        let t0 = Duration::from_secs(10);
        assert!(b.has_pacing_budget(t0));
        b.on_packet_sent(t0, 0, 1, 1200, true);
        assert!(b.has_pacing_budget(t0));
        assert_eq!(
            b.time_until_send(),
            None,
            "12800-byte burst leaves budget for more than one packet"
        );
        // Drain the burst.
        for i in 0..20 {
            b.on_packet_sent(t0, 0, 2 + i, 1280, true);
        }
        assert!(b.time_until_send().is_some());
        // Loss compensation increases pacing bandwidth, reducing the delay.
        let delay_before = b.time_until_send().unwrap();
        b.on_congestion_event_ex(0, Duration::from_secs(11), 50, 50);
        let delay_after = b.time_until_send().unwrap();
        assert!(delay_after <= delay_before);
        // Five seconds later the samples expire and ackRate returns to 1.
        b.on_congestion_event_ex(0, Duration::from_secs(17), 0, 0);
        assert_eq!(b.ack_rate(), 1.0);
    }
}
