//! Port of the Go quic-go default `reno` controller (`cubicSender` with
//! `reno=true`, including HybridSlowStart, 0.7 backoff, 32-packet initial
//! window and its pacer), plus a Quinn `Controller` adapter.

use std::{
    any::Any,
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use quinn::congestion::{Controller, ControllerMetrics, PacketController, PacketInfo, SendStatus};
use quinn_proto::RttEstimator;

use super::{
    AckedPacketInfo, Bandwidth, ByteCount, INVALID_PACKET_NUMBER, PacketNumber, RttStats, Time,
};

const RENO_BETA: f64 = 0.7;
const MIN_CONGESTION_WINDOW_PACKETS: i64 = 2;
const INITIAL_CONGESTION_WINDOW_PACKETS: i64 = 32;
const MAX_CONGESTION_WINDOW_PACKETS: i64 = 20000;
const MAX_BURST_PACKETS: i64 = 3;

const HYBRID_START_LOW_WINDOW: i64 = 16;
const HYBRID_START_MIN_SAMPLES: u32 = 8;
const HYBRID_START_DELAY_FACTOR_EXP: i64 = 3;
const HYBRID_START_DELAY_MIN_THRESHOLD_US: i64 = 4000;
const HYBRID_START_DELAY_MAX_THRESHOLD_US: i64 = 16000;

const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Clone, Debug, Default)]
pub(super) struct HybridSlowStart {
    end_packet_number: PacketNumber,
    last_sent_packet_number: PacketNumber,
    started: bool,
    current_min_rtt: Duration,
    rtt_sample_count: u32,
    hystart_found: bool,
}

impl HybridSlowStart {
    fn start_receive_round(&mut self, last_sent: PacketNumber) {
        self.end_packet_number = last_sent;
        self.current_min_rtt = Duration::ZERO;
        self.rtt_sample_count = 0;
        self.started = true;
    }

    fn is_end_of_round(&self, ack: PacketNumber) -> bool {
        self.end_packet_number < ack
    }

    pub(super) fn should_exit_slow_start(
        &mut self,
        latest_rtt: Duration,
        min_rtt: Duration,
        congestion_window_packets: i64,
    ) -> bool {
        if !self.started {
            self.start_receive_round(self.last_sent_packet_number);
        }
        if self.hystart_found {
            return true;
        }
        self.rtt_sample_count += 1;
        if self.rtt_sample_count <= HYBRID_START_MIN_SAMPLES
            && (self.current_min_rtt.is_zero() || self.current_min_rtt > latest_rtt)
        {
            self.current_min_rtt = latest_rtt;
        }
        if self.rtt_sample_count == HYBRID_START_MIN_SAMPLES {
            let threshold_us = ((min_rtt.as_micros() as i64) >> HYBRID_START_DELAY_FACTOR_EXP)
                .clamp(
                    HYBRID_START_DELAY_MIN_THRESHOLD_US,
                    HYBRID_START_DELAY_MAX_THRESHOLD_US,
                );
            let threshold = Duration::from_micros(threshold_us as u64);
            if self.current_min_rtt > min_rtt.saturating_add(threshold) {
                self.hystart_found = true;
            }
        }
        congestion_window_packets >= HYBRID_START_LOW_WINDOW && self.hystart_found
    }

    fn on_packet_sent(&mut self, packet_number: PacketNumber) {
        self.last_sent_packet_number = packet_number;
    }

    fn on_packet_acked(&mut self, acked_packet_number: PacketNumber) {
        if self.is_end_of_round(acked_packet_number) {
            self.started = false;
        }
    }

    #[allow(dead_code)]
    fn restart(&mut self) {
        self.started = false;
        self.hystart_found = false;
    }
}

#[derive(Clone, Debug)]
struct RenoPacer {
    budget_at_last_sent: ByteCount,
    max_datagram_size: ByteCount,
    last_sent_time: Option<Time>,
}

impl RenoPacer {
    fn new() -> Self {
        Self {
            budget_at_last_sent: 0,
            max_datagram_size: 1280,
            last_sent_time: None,
        }
    }

    fn sent_packet(&mut self, send_time: Time, size: ByteCount, rate_bits: Bandwidth) {
        let budget = self.budget(send_time, rate_bits);
        if size >= budget {
            self.budget_at_last_sent = 0;
        } else {
            self.budget_at_last_sent = budget - size;
        }
        self.last_sent_time = Some(send_time);
    }

    fn budget(&self, now: Time, rate_bits: Bandwidth) -> ByteCount {
        let Some(last_sent) = self.last_sent_time else {
            return self.max_burst_size(rate_bits);
        };
        let delta = now.saturating_sub(last_sent);
        let added = self.time_scaled_bandwidth(delta, rate_bits);
        let mut budget = self.budget_at_last_sent.saturating_add(added);
        if added > 0 && budget < self.budget_at_last_sent {
            budget = i64::MAX;
        }
        budget.min(self.max_burst_size(rate_bits))
    }

    fn max_burst_size(&self, rate_bits: Bandwidth) -> ByteCount {
        let by_rate =
            self.time_scaled_bandwidth(TIMER_GRANULARITY + Duration::from_millis(1), rate_bits);
        by_rate.max(10 * self.max_datagram_size)
    }

    fn time_scaled_bandwidth(&self, delta: Duration, rate_bits: Bandwidth) -> ByteCount {
        let bw = rate_bits / 8;
        if bw == 0 {
            return 0;
        }
        let ns = delta.as_nanos();
        let max_burst = 10i128 * self.max_datagram_size as i128;
        if ns > (u64::MAX as u128) / bw as u128 {
            max_burst as ByteCount
        } else {
            let scaled = (bw as u128) * ns / 1_000_000_000u128;
            // quic-go caps only on overflow. The normal burst may exceed
            // ten packets at rates above 10*MTU per two milliseconds.
            scaled.min(i64::MAX as u128) as ByteCount
        }
    }

    fn time_until_send(&self, rate_bits: Bandwidth) -> Option<Time> {
        let last_sent = self.last_sent_time?;
        if self.budget_at_last_sent >= self.max_datagram_size {
            return None;
        }
        let bw = rate_bits / 8;
        if bw == 0 {
            return Some(last_sent + TIMER_GRANULARITY);
        }
        let diff =
            1_000_000_000u128 * (self.max_datagram_size - self.budget_at_last_sent).max(0) as u128;
        let mut d = diff / bw as u128;
        if !diff.is_multiple_of(bw as u128) {
            d += 1;
        }
        let delay = Duration::from_nanos(d.min(u64::MAX as u128) as u64).max(TIMER_GRANULARITY);
        Some(last_sent.saturating_add(delay))
    }

    fn set_max_datagram_size(&mut self, size: ByteCount) {
        self.max_datagram_size = size;
    }
}

#[derive(Clone, Debug)]
struct Undo {
    window: ByteCount,
    threshold: ByteCount,
    acked: u64,
    previous_cutback: PacketNumber,
    events: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Reno {
    undo: Option<Undo>,
    rtt_stats: RttStats,
    largest_sent_packet_number: PacketNumber,
    largest_acked_packet_number: PacketNumber,
    largest_sent_at_last_cutback: PacketNumber,
    congestion_window: ByteCount,
    slow_start_threshold: ByteCount,
    num_acked_packets: u64,
    initial_congestion_window: ByteCount,
    max_datagram_size: ByteCount,
    hybrid_slow_start: HybridSlowStart,
    pacer: RenoPacer,
}

impl Reno {
    pub(super) fn new(max_datagram_size: ByteCount) -> Self {
        let max_ds = max_datagram_size.max(1);
        let initial_congestion_window = INITIAL_CONGESTION_WINDOW_PACKETS * max_ds;
        Self {
            undo: None,
            rtt_stats: RttStats::default(),
            largest_sent_packet_number: INVALID_PACKET_NUMBER,
            largest_acked_packet_number: INVALID_PACKET_NUMBER,
            largest_sent_at_last_cutback: INVALID_PACKET_NUMBER,
            congestion_window: initial_congestion_window,
            slow_start_threshold: i64::MAX,
            num_acked_packets: 0,
            initial_congestion_window,
            max_datagram_size: max_ds,
            hybrid_slow_start: HybridSlowStart::default(),
            pacer: RenoPacer::new(),
        }
    }

    fn min_congestion_window(&self) -> ByteCount {
        self.max_datagram_size * MIN_CONGESTION_WINDOW_PACKETS
    }

    fn max_congestion_window(&self) -> ByteCount {
        self.max_datagram_size * MAX_CONGESTION_WINDOW_PACKETS
    }

    pub(super) fn time_until_send(&self) -> Option<Time> {
        self.pacer.time_until_send(self.pacing_rate())
    }

    pub(super) fn has_pacing_budget(&self, now: Time) -> bool {
        self.pacer.budget(now, self.pacing_rate()) >= self.max_datagram_size
    }

    pub(super) fn on_packet_sent(
        &mut self,
        sent_time: Time,
        _bytes_in_flight: ByteCount,
        packet_number: PacketNumber,
        bytes: ByteCount,
        is_retransmittable: bool,
    ) {
        let rate = self.pacing_rate();
        self.pacer.sent_packet(sent_time, bytes, rate);
        if !is_retransmittable {
            return;
        }
        self.largest_sent_packet_number = packet_number;
        self.hybrid_slow_start.on_packet_sent(packet_number);
    }

    pub(super) fn can_send(&self, bytes_in_flight: ByteCount) -> bool {
        bytes_in_flight < self.get_congestion_window()
    }

    pub(super) fn in_recovery(&self) -> bool {
        self.largest_acked_packet_number != INVALID_PACKET_NUMBER
            && self.largest_acked_packet_number <= self.largest_sent_at_last_cutback
    }

    pub(super) fn in_slow_start(&self) -> bool {
        self.get_congestion_window() < self.slow_start_threshold
    }

    pub(super) fn get_congestion_window(&self) -> ByteCount {
        self.congestion_window
    }

    pub(super) fn maybe_exit_slow_start(&mut self) {
        if self.in_slow_start() {
            let cwnd_packets = self.get_congestion_window() / self.max_datagram_size.max(1);
            if self.hybrid_slow_start.should_exit_slow_start(
                self.rtt_stats.latest_rtt,
                self.rtt_stats.min_rtt,
                cwnd_packets,
            ) {
                self.slow_start_threshold = self.congestion_window;
            }
        }
    }

    pub(super) fn on_packet_acked(
        &mut self,
        acked_packet_number: PacketNumber,
        acked_bytes: ByteCount,
        prior_in_flight: ByteCount,
        _event_time: Time,
    ) {
        self.largest_acked_packet_number =
            self.largest_acked_packet_number.max(acked_packet_number);
        if self.in_recovery() {
            return;
        }
        self.maybe_increase_cwnd(acked_packet_number, acked_bytes, prior_in_flight);
        if self.in_slow_start() {
            self.hybrid_slow_start.on_packet_acked(acked_packet_number);
        }
    }

    fn maybe_increase_cwnd(
        &mut self,
        _acked_packet_number: PacketNumber,
        _acked_bytes: ByteCount,
        prior_in_flight: ByteCount,
    ) {
        if !self.is_cwnd_limited(prior_in_flight) {
            return;
        }
        if self.congestion_window >= self.max_congestion_window() {
            return;
        }
        if self.in_slow_start() {
            self.congestion_window += self.max_datagram_size;
            return;
        }
        self.num_acked_packets += 1;
        let packets_in_window = (self.congestion_window / self.max_datagram_size.max(1)).max(1);
        if self.num_acked_packets >= packets_in_window as u64 {
            self.congestion_window += self.max_datagram_size;
            self.num_acked_packets = 0;
        }
    }

    fn is_cwnd_limited(&self, bytes_in_flight: ByteCount) -> bool {
        let congestion_window = self.get_congestion_window();
        if bytes_in_flight >= congestion_window {
            return true;
        }
        let available_bytes = congestion_window - bytes_in_flight;
        let slow_start_limited = self.in_slow_start() && bytes_in_flight > congestion_window / 2;
        slow_start_limited || available_bytes <= MAX_BURST_PACKETS * self.max_datagram_size
    }

    pub(super) fn bandwidth_estimate(&self) -> Bandwidth {
        let srtt = if self.rtt_stats.smoothed_rtt.is_zero() {
            TIMER_GRANULARITY
        } else {
            self.rtt_stats.smoothed_rtt
        };
        bandwidth_from_delta(self.get_congestion_window(), srtt)
    }

    pub(super) fn pacing_rate(&self) -> Bandwidth {
        if self.in_slow_start() {
            self.bandwidth_estimate().saturating_mul(2)
        } else {
            self.bandwidth_estimate()
                .saturating_mul(5)
                .saturating_div(4)
        }
    }

    pub(super) fn on_congestion_event(
        &mut self,
        packet_number: PacketNumber,
        _lost_bytes: ByteCount,
        _prior_in_flight: ByteCount,
    ) {
        if packet_number <= self.largest_sent_at_last_cutback {
            if let Some(undo) = self.undo.as_mut()
                && packet_number > undo.previous_cutback
            {
                undo.events += 1;
            }
            return;
        }
        self.undo = Some(Undo {
            window: self.congestion_window,
            threshold: self.slow_start_threshold,
            acked: self.num_acked_packets,
            previous_cutback: self.largest_sent_at_last_cutback,
            events: 1,
        });
        self.congestion_window = ((self.congestion_window as f64) * RENO_BETA) as ByteCount;
        let min = self.min_congestion_window();
        if self.congestion_window < min {
            self.congestion_window = min;
        }
        self.slow_start_threshold = self.congestion_window;
        self.largest_sent_at_last_cutback = self.largest_sent_packet_number;
        self.num_acked_packets = 0;
    }

    // quic-go cubicSender.OnSpuriousLoss: undo only the newest reduction,
    // and only once all the losses in that recovery epoch have been ACKed.
    fn on_spurious_loss(&mut self, pn: PacketNumber) {
        let Some(undo) = &mut self.undo else { return };
        if pn <= undo.previous_cutback || pn > self.largest_sent_at_last_cutback {
            return;
        }
        undo.events -= 1;
        if undo.events != 0 {
            return;
        }
        if self.congestion_window <= undo.window {
            self.congestion_window = undo.window;
            self.slow_start_threshold = undo.threshold;
            self.num_acked_packets = undo.acked;
            self.largest_sent_at_last_cutback = undo.previous_cutback;
        }
        self.undo = None;
    }

    #[allow(dead_code)]
    pub(super) fn on_retransmission_timeout(&mut self, packets_retransmitted: bool) {
        self.undo = None;
        self.largest_sent_at_last_cutback = INVALID_PACKET_NUMBER;
        if !packets_retransmitted {
            return;
        }
        self.hybrid_slow_start.restart();
        self.slow_start_threshold = self.congestion_window / 2;
        self.congestion_window = self.min_congestion_window();
    }

    pub(super) fn set_max_datagram_size(&mut self, size: ByteCount) {
        let old_min = self.min_congestion_window();
        let cwnd_is_min = self.congestion_window == old_min;
        self.max_datagram_size = size.max(1);
        if cwnd_is_min {
            self.congestion_window = self.min_congestion_window();
        }
        self.pacer.set_max_datagram_size(self.max_datagram_size);
    }

    pub(super) fn rtt_stats_mut(&mut self) -> &mut RttStats {
        &mut self.rtt_stats
    }

    fn largest_sent_packet(&self) -> PacketNumber {
        self.largest_sent_packet_number
    }
}

fn bandwidth_from_delta(bytes: ByteCount, delta: Duration) -> Bandwidth {
    if bytes <= 0 || delta.is_zero() {
        return 0;
    }
    let value = (bytes as u128) * 1_000_000_000u128 / delta.as_nanos() * 8u128;
    value.min(u64::MAX as u128) as Bandwidth
}

#[derive(Clone, Debug)]
struct SendEntry {
    pn: PacketNumber,
    remaining: ByteCount,
}

#[derive(Clone)]
pub(super) struct RenoController {
    reno: Reno,
    base: Instant,
    mtu: u16,
    in_flight: ByteCount,
    next_pn: PacketNumber,
    batches: HashMap<Instant, VecDeque<SendEntry>>,
    acked: Vec<AckedPacketInfo>,
    acked_bytes: ByteCount,
    batch_prior_in_flight: Option<ByteCount>,
}

impl std::fmt::Debug for RenoController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenoController").finish_non_exhaustive()
    }
}

const TIME_BASE: Time = Duration::from_secs(3600);

impl RenoController {
    pub(super) fn new(max_datagram_size: u16, now: Instant) -> Self {
        Self {
            reno: Reno::new(max_datagram_size as ByteCount),
            base: now,
            mtu: max_datagram_size,
            in_flight: 0,
            next_pn: 1,
            batches: HashMap::new(),
            acked: Vec::new(),
            acked_bytes: 0,
            batch_prior_in_flight: None,
        }
    }

    fn now(&self, now: Instant) -> Time {
        TIME_BASE + now.saturating_duration_since(self.base)
    }

    fn prune(&mut self, now: Instant) {
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(120)) {
            self.batches.retain(|instant, _| *instant >= cutoff);
        }
    }

    fn flush_batch(&mut self, event_time: Time, post_flight: ByteCount) {
        if self.acked.is_empty() {
            self.batch_prior_in_flight = None;
            self.in_flight = post_flight;
            return;
        }
        let prior = post_flight + self.acked_bytes;
        if self.batch_prior_in_flight.is_none() {
            self.batch_prior_in_flight = Some(prior);
        }
        let prior = self.batch_prior_in_flight.unwrap_or(prior);
        self.reno.maybe_exit_slow_start();
        let acked = std::mem::take(&mut self.acked);
        for p in acked {
            self.reno
                .on_packet_acked(p.packet_number, p.bytes_acked, prior, event_time);
        }
        self.acked_bytes = 0;
        self.batch_prior_in_flight = None;
        self.in_flight = post_flight;
    }
}

impl PacketController for RenoController {
    fn send_status(&mut self, now: Instant, in_flight: u64, rtt: &RttEstimator) -> SendStatus {
        if rtt.smoothed().is_none() {
            self.reno.rtt_stats_mut().smoothed_rtt = rtt.get();
        } else {
            self.reno.rtt_stats_mut().sample(rtt);
        }
        let elapsed = self.now(now);
        super::send_status(
            now,
            elapsed,
            self.reno.can_send(in_flight as i64),
            self.reno.has_pacing_budget(elapsed),
            self.reno.time_until_send(),
        )
    }

    fn on_packet_sent(
        &mut self,
        now: Instant,
        in_flight: u64,
        packet: PacketInfo,
        ack_eliciting: bool,
    ) {
        self.reno.on_packet_sent(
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
        spurious: &[u64],
        acked: &[PacketInfo],
    ) {
        if let Some(rtt) = rtt {
            self.reno.rtt_stats_mut().sample(rtt);
            self.reno.maybe_exit_slow_start();
        }
        // quic-go detects losses (entering recovery) before growing cwnd
        // for deliveries reported by this same ACK.
        for packet in lost.iter().filter(|p| !p.is_mtu_probe) {
            self.reno
                .on_congestion_event(packet.number as i64, packet.bytes.into(), prior as i64);
        }
        for &pn in spurious {
            self.reno.on_spurious_loss(pn as i64);
        }
        let time = self.now(now);
        for packet in acked {
            self.reno.on_packet_acked(
                packet.number as i64,
                packet.bytes.into(),
                prior as i64,
                time,
            );
        }
    }
}

impl Controller for RenoController {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        let rel_now = self.now(now);
        let prior = self.in_flight;
        let pn = self.next_pn;
        self.next_pn += 1;
        let bytes_i = bytes.min(i64::MAX as u64) as ByteCount;
        self.reno.on_packet_sent(rel_now, prior, pn, bytes_i, true);
        self.in_flight = self.in_flight.saturating_add(bytes_i);
        self.batches.entry(now).or_default().push_back(SendEntry {
            pn,
            remaining: bytes_i,
        });
        self.prune(now);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let bytes_i = bytes.min(i64::MAX as u64) as ByteCount;
        self.reno
            .rtt_stats_mut()
            .update_from_estimator(rtt, sent, now);
        let mut matched = None;
        if let Some(queue) = self.batches.get_mut(&sent) {
            for entry in queue.iter_mut() {
                if entry.remaining <= 0 {
                    continue;
                }
                let take = entry.remaining.min(bytes_i).max(0);
                entry.remaining -= take;
                matched = Some((entry.pn, take));
                break;
            }
            queue.retain(|entry| entry.remaining > 0);
            if queue.is_empty() {
                self.batches.remove(&sent);
            }
        }
        let (pn, take) = matched.unwrap_or_else(|| {
            // Packet sent before the controller existed: still account for
            // the ack against the latest logical packet number.
            let pn = if self.reno.largest_sent_packet() == INVALID_PACKET_NUMBER {
                1
            } else {
                self.reno.largest_sent_packet()
            };
            (pn, bytes_i)
        });
        self.acked.push(AckedPacketInfo {
            packet_number: pn,
            bytes_acked: take,
        });
        self.acked_bytes += take;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let post = in_flight.min(i64::MAX as u64) as ByteCount;
        let event_time = self.now(now);
        self.flush_batch(event_time, post);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let rel_now = self.now(now);
        let lost_i = lost_bytes.min(i64::MAX as u64) as ByteCount;
        if lost_i == 0 {
            let pn = if self.reno.largest_acked_packet_number != INVALID_PACKET_NUMBER {
                self.reno.largest_acked_packet_number
            } else {
                self.reno.largest_sent_packet()
            };
            self.reno.on_congestion_event(pn, 0, self.in_flight);
            return;
        }

        let prior = self.in_flight;
        let mut remaining = lost_i;
        let mut keys: Vec<Instant> = self
            .batches
            .keys()
            .copied()
            .filter(|instant| *instant <= sent)
            .collect();
        keys.sort_unstable();
        for key in keys {
            if remaining == 0 {
                break;
            }
            let Some(queue) = self.batches.get_mut(&key) else {
                continue;
            };
            let mut idx = 0;
            while idx < queue.len() && remaining > 0 {
                if queue[idx].remaining <= 0 {
                    queue.remove(idx);
                    continue;
                }
                let take = queue[idx].remaining.min(remaining);
                queue[idx].remaining -= take;
                remaining -= take;
                let pn = queue[idx].pn;
                self.reno.on_congestion_event(pn, take, prior);
                if queue[idx].remaining == 0 {
                    queue.remove(idx);
                } else {
                    idx += 1;
                }
            }
            if queue.is_empty() {
                self.batches.remove(&key);
            }
        }
        if remaining > 0 {
            let pn = if self.reno.largest_sent_packet() == INVALID_PACKET_NUMBER {
                0
            } else {
                self.reno.largest_sent_packet()
            };
            self.reno.on_congestion_event(pn, remaining, prior);
        }
        self.in_flight = prior.saturating_sub(lost_i);
        let _ = rel_now;
        self.prune(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.reno.set_max_datagram_size(new_mtu as ByteCount);
    }

    fn window(&self) -> u64 {
        self.reno.get_congestion_window().max(1) as u64
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.reno.get_congestion_window().max(0) as u64;
        metrics.ssthresh = Some(self.reno.slow_start_threshold.max(0) as u64);
        metrics.pacing_rate = Some(self.reno.pacing_rate());
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.reno.initial_congestion_window.max(0) as u64
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_window_backoff_and_congestion_avoidance() {
        let mut r = Reno::new(1200);
        assert_eq!(r.get_congestion_window(), 32 * 1200);
        assert!(r.in_slow_start());
        r.rtt_stats_mut().latest_rtt = Duration::from_millis(50);
        r.rtt_stats_mut().min_rtt = Duration::from_millis(50);
        r.rtt_stats_mut().smoothed_rtt = Duration::from_millis(50);

        // Send and ack in slow start; cwnd grows by one packet per ACK.
        r.on_packet_sent(Duration::from_secs(1), 0, 1, 1200, true);
        r.on_packet_acked(1, 1200, 32 * 1200, Duration::from_secs(1));
        assert_eq!(r.get_congestion_window(), 33 * 1200);

        // Loss cuts by 0.7 and floors at 2 packets; one loss per RTT.
        let before = r.get_congestion_window();
        r.on_congestion_event(1, 1200, before);
        assert_eq!(r.get_congestion_window(), (before as f64 * 0.7) as i64);
        let cut = r.get_congestion_window();
        r.on_congestion_event(1, 1200, cut);
        assert_eq!(r.get_congestion_window(), cut);
        assert!(!r.in_slow_start());

        // After loss, outside recovery, congestion avoidance adds one packet
        // per window of ACKs.
        r.on_packet_sent(Duration::from_secs(2), 0, 2, 1200, true);
        r.rtt_stats_mut().smoothed_rtt = Duration::from_millis(50);
        r.largest_sent_at_last_cutback = 0;
        r.largest_acked_packet_number = 2;
        let cwnd = r.get_congestion_window();
        let need = (cwnd / 1200).max(1) as usize;
        for i in 0..need {
            r.on_packet_sent(Duration::from_secs(2), 0, 10 + i as i64, 1200, true);
            r.on_packet_acked(10 + i as i64, 1200, cwnd, Duration::from_secs(2));
        }
        assert_eq!(r.get_congestion_window(), cwnd + 1200);
    }

    #[test]
    fn retransmission_timeout_resets_to_minimum_window() {
        let mut r = Reno::new(1200);
        r.rtt_stats_mut().smoothed_rtt = Duration::from_millis(50);
        r.on_packet_sent(Duration::from_secs(1), 0, 5, 1200, true);
        let before = r.get_congestion_window();
        r.on_retransmission_timeout(true);
        assert_eq!(r.slow_start_threshold, before / 2);
        assert_eq!(r.get_congestion_window(), 2 * 1200);
    }

    #[test]
    fn hybrid_slow_start_detects_delay_increase() {
        let mut h = HybridSlowStart::default();
        h.on_packet_sent(100);
        let min = Duration::from_millis(20);
        // 8 samples with a sudden increase trigger hystart once cwnd >= 16.
        for i in 0..8 {
            let latest = Duration::from_millis(30);
            let result = h.should_exit_slow_start(latest, min, 32);
            if i == 7 {
                assert!(result);
            } else {
                assert!(!result);
            }
        }
        // Once hystartFound is latched, Go returns true immediately.
        assert!(h.should_exit_slow_start(Duration::from_millis(30), min, 16));
        assert!(h.should_exit_slow_start(Duration::from_millis(20), min, 8));
    }
}
