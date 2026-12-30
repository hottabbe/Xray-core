//! Port of `congestion/bbr/bandwidth_sampler.go` and its filters.
//!
//! The algorithm, state and constants mirror the Go sources. Two structural
//! adaptations exist for Quinn's `Controller` callbacks:
//! - sent packets are stored in a map keyed by our synthetic packet numbers;
//! - `on_packet_acknowledged` takes the acknowledged byte count from
//!   `AckedPacketInfo` because Quinn reports `on_sent` once per (possibly GSO
//!   batched) transmit, while `on_ack` is called per QUIC packet.

use std::{collections::VecDeque, time::Duration};

use super::super::{ByteCount, PacketNumber, Time};
use super::{Bandwidth, INF_BANDWIDTH, INF_RTT};

pub(super) type RoundTripCount = u64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SendTimeState {
    pub(super) is_valid: bool,
    pub(super) is_app_limited: bool,
    pub(super) total_bytes_sent: ByteCount,
    pub(super) total_bytes_acked: ByteCount,
    pub(super) total_bytes_lost: ByteCount,
    pub(super) bytes_in_flight: ByteCount,
}

impl SendTimeState {
    fn new(
        is_app_limited: bool,
        total_bytes_sent: ByteCount,
        total_bytes_acked: ByteCount,
        total_bytes_lost: ByteCount,
        bytes_in_flight: ByteCount,
    ) -> Self {
        Self {
            is_valid: true,
            is_app_limited,
            total_bytes_sent,
            total_bytes_acked,
            total_bytes_lost,
            bytes_in_flight,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ExtraAckedEvent {
    pub(super) extra_acked: ByteCount,
    pub(super) bytes_acked: ByteCount,
    pub(super) time_delta: Duration,
    pub(super) round: RoundTripCount,
}

fn max_extra_acked_event_cmp(a: &ExtraAckedEvent, b: &ExtraAckedEvent) -> i32 {
    if a.extra_acked > b.extra_acked {
        1
    } else if a.extra_acked < b.extra_acked {
        -1
    } else {
        0
    }
}

fn max_bandwidth_cmp(a: &Bandwidth, b: &Bandwidth) -> i32 {
    if a > b {
        1
    } else if a < b {
        -1
    } else {
        0
    }
}

#[derive(Clone, Debug)]
pub(super) struct WindowedFilter<V: Clone> {
    window_length: RoundTripCount,
    estimates: [Entry<V>; 3],
    comparator: fn(&V, &V) -> i32,
}

#[derive(Clone, Debug)]
struct Entry<V> {
    sample: V,
    time: RoundTripCount,
}

impl<V: Clone + Default> WindowedFilter<V> {
    pub(super) fn new(window_length: RoundTripCount, comparator: fn(&V, &V) -> i32) -> Self {
        Self {
            window_length,
            estimates: [
                Entry {
                    sample: V::default(),
                    time: 0,
                },
                Entry {
                    sample: V::default(),
                    time: 0,
                },
                Entry {
                    sample: V::default(),
                    time: 0,
                },
            ],
            comparator,
        }
    }

    pub(super) fn best(&self) -> V {
        self.estimates[0].sample.clone()
    }

    pub(super) fn second_best(&self) -> V {
        self.estimates[1].sample.clone()
    }

    pub(super) fn third_best(&self) -> V {
        self.estimates[2].sample.clone()
    }

    pub(super) fn update(&mut self, new_sample: V, new_time: RoundTripCount) {
        let zero = V::default();
        if (self.comparator)(&self.estimates[0].sample, &zero) == 0
            || (self.comparator)(&new_sample, &self.estimates[0].sample) >= 0
            || new_time.saturating_sub(self.estimates[2].time) > self.window_length
        {
            self.reset(new_sample, new_time);
            return;
        }

        if (self.comparator)(&new_sample, &self.estimates[1].sample) >= 0 {
            self.estimates[1] = Entry {
                sample: new_sample.clone(),
                time: new_time,
            };
            self.estimates[2] = self.estimates[1].clone();
        } else if (self.comparator)(&new_sample, &self.estimates[2].sample) >= 0 {
            self.estimates[2] = Entry {
                sample: new_sample.clone(),
                time: new_time,
            };
        }

        if new_time.saturating_sub(self.estimates[0].time) > self.window_length {
            self.estimates[0] = self.estimates[1].clone();
            self.estimates[1] = self.estimates[2].clone();
            self.estimates[2] = Entry {
                sample: new_sample,
                time: new_time,
            };
            if new_time.saturating_sub(self.estimates[0].time) > self.window_length {
                self.estimates[0] = self.estimates[1].clone();
                self.estimates[1] = self.estimates[2].clone();
            }
            return;
        }
        if (self.comparator)(&self.estimates[1].sample, &self.estimates[0].sample) == 0
            && new_time.saturating_sub(self.estimates[1].time) > self.window_length / 4
        {
            self.estimates[1] = Entry {
                sample: new_sample.clone(),
                time: new_time,
            };
            self.estimates[2] = self.estimates[1].clone();
            return;
        }

        if (self.comparator)(&self.estimates[2].sample, &self.estimates[1].sample) == 0
            && new_time.saturating_sub(self.estimates[2].time) > self.window_length / 2
        {
            self.estimates[2] = Entry {
                sample: new_sample,
                time: new_time,
            };
        }
    }

    pub(super) fn reset(&mut self, new_sample: V, new_time: RoundTripCount) {
        self.estimates[2] = Entry {
            sample: new_sample.clone(),
            time: new_time,
        };
        self.estimates[1] = self.estimates[2].clone();
        self.estimates[0] = self.estimates[1].clone();
    }

    pub(super) fn clear(&mut self) {
        let zero = V::default();
        self.estimates = [
            Entry {
                sample: zero.clone(),
                time: 0,
            },
            Entry {
                sample: zero.clone(),
                time: 0,
            },
            Entry {
                sample: zero,
                time: 0,
            },
        ];
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AckPoint {
    pub(super) ack_time: Time,
    pub(super) total_bytes_acked: ByteCount,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecentAckPoints {
    ack_points: [AckPoint; 2],
}

impl RecentAckPoints {
    pub(super) fn update(&mut self, ack_time: Time, total_bytes_acked: ByteCount) {
        if ack_time < self.ack_points[1].ack_time {
            self.ack_points[1].ack_time = ack_time;
        } else if ack_time > self.ack_points[1].ack_time {
            self.ack_points[0] = self.ack_points[1];
            self.ack_points[1].ack_time = ack_time;
        }
        self.ack_points[1].total_bytes_acked = total_bytes_acked;
    }

    pub(super) fn clear(&mut self) {
        self.ack_points = [AckPoint::default(); 2];
    }

    pub(super) fn most_recent_point(&self) -> AckPoint {
        self.ack_points[1]
    }

    pub(super) fn less_recent_point(&self) -> AckPoint {
        if self.ack_points[0].total_bytes_acked != 0 {
            self.ack_points[0]
        } else {
            self.ack_points[1]
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ConnectionStateOnSentPacket {
    pub(super) sent_time: Time,
    pub(super) total_bytes_sent_at_last_acked_packet: ByteCount,
    pub(super) last_acked_packet_sent_time: Time,
    pub(super) last_acked_packet_ack_time: Time,
    pub(super) send_time_state: SendTimeState,
}

impl Default for ConnectionStateOnSentPacket {
    fn default() -> Self {
        Self {
            sent_time: Duration::ZERO,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: Duration::ZERO,
            last_acked_packet_ack_time: Duration::ZERO,
            send_time_state: SendTimeState::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct BandwidthSample {
    pub(super) bandwidth: Bandwidth,
    pub(super) rtt: Duration,
    pub(super) send_rate: Bandwidth,
    pub(super) state_at_send: SendTimeState,
}

impl BandwidthSample {
    fn new() -> Self {
        Self {
            bandwidth: 0,
            rtt: Duration::ZERO,
            send_rate: INF_BANDWIDTH,
            state_at_send: SendTimeState::default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CongestionEventSample {
    pub(super) sample_max_bandwidth: Bandwidth,
    pub(super) sample_is_app_limited: bool,
    pub(super) sample_rtt: Duration,
    pub(super) sample_max_inflight: ByteCount,
    pub(super) last_packet_send_state: SendTimeState,
    pub(super) extra_acked: ByteCount,
}

impl CongestionEventSample {
    fn new() -> Self {
        Self {
            sample_rtt: INF_RTT,
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct MaxAckHeightTracker {
    max_ack_height_filter: WindowedFilter<ExtraAckedEvent>,
    aggregation_epoch_start_time: Time,
    aggregation_epoch_bytes: ByteCount,
    last_sent_packet_number_before_epoch: PacketNumber,
    num_ack_aggregation_epochs: u64,
    pub(super) ack_aggregation_bandwidth_threshold: f64,
    pub(super) start_new_aggregation_epoch_after_full_round: bool,
    pub(super) reduce_extra_acked_on_bandwidth_increase: bool,
}

impl MaxAckHeightTracker {
    fn new(window_length: RoundTripCount) -> Self {
        Self {
            max_ack_height_filter: WindowedFilter::new(window_length, max_extra_acked_event_cmp),
            aggregation_epoch_start_time: Duration::ZERO,
            aggregation_epoch_bytes: 0,
            last_sent_packet_number_before_epoch: super::super::INVALID_PACKET_NUMBER,
            num_ack_aggregation_epochs: 0,
            ack_aggregation_bandwidth_threshold: 1.0,
            start_new_aggregation_epoch_after_full_round: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        }
    }

    pub(super) fn get(&self) -> ByteCount {
        self.max_ack_height_filter.best().extra_acked
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn update(
        &mut self,
        bandwidth_estimate: Bandwidth,
        is_new_max_bandwidth: bool,
        round_trip_count: RoundTripCount,
        last_sent_packet_number: PacketNumber,
        last_acked_packet_number: PacketNumber,
        ack_time: Time,
        bytes_acked: ByteCount,
    ) -> ByteCount {
        let mut force_new_epoch = false;

        if self.reduce_extra_acked_on_bandwidth_increase && is_new_max_bandwidth {
            let best = self.max_ack_height_filter.best();
            let second_best = self.max_ack_height_filter.second_best();
            let third_best = self.max_ack_height_filter.third_best();
            self.max_ack_height_filter.clear();

            let expected_bytes_acked =
                bytes_from_bandwidth_and_time_delta(bandwidth_estimate, best.time_delta);
            if expected_bytes_acked < best.bytes_acked {
                let mut best = best;
                best.extra_acked = best.bytes_acked - expected_bytes_acked;
                self.max_ack_height_filter.update(best, best.round);
            }
            let expected_bytes_acked =
                bytes_from_bandwidth_and_time_delta(bandwidth_estimate, second_best.time_delta);
            if expected_bytes_acked < second_best.bytes_acked {
                let mut second_best = second_best;
                second_best.extra_acked = second_best.bytes_acked - expected_bytes_acked;
                self.max_ack_height_filter
                    .update(second_best, second_best.round);
            }
            let expected_bytes_acked =
                bytes_from_bandwidth_and_time_delta(bandwidth_estimate, third_best.time_delta);
            if expected_bytes_acked < third_best.bytes_acked {
                let mut third_best = third_best;
                third_best.extra_acked = third_best.bytes_acked - expected_bytes_acked;
                self.max_ack_height_filter
                    .update(third_best, third_best.round);
            }
        }

        if self.start_new_aggregation_epoch_after_full_round
            && self.last_sent_packet_number_before_epoch != super::super::INVALID_PACKET_NUMBER
            && last_acked_packet_number != super::super::INVALID_PACKET_NUMBER
            && last_acked_packet_number > self.last_sent_packet_number_before_epoch
        {
            force_new_epoch = true;
        }
        if self.aggregation_epoch_start_time.is_zero() || force_new_epoch {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = ack_time;
            self.last_sent_packet_number_before_epoch = last_sent_packet_number;
            self.num_ack_aggregation_epochs += 1;
            return 0;
        }

        let aggregation_delta = ack_time.saturating_sub(self.aggregation_epoch_start_time);
        let expected_bytes_acked =
            bytes_from_bandwidth_and_time_delta(bandwidth_estimate, aggregation_delta);
        if self.aggregation_epoch_bytes
            <= (self.ack_aggregation_bandwidth_threshold * expected_bytes_acked as f64) as ByteCount
        {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = ack_time;
            self.last_sent_packet_number_before_epoch = last_sent_packet_number;
            self.num_ack_aggregation_epochs += 1;
            return 0;
        }

        self.aggregation_epoch_bytes += bytes_acked;
        let extra_bytes_acked = self.aggregation_epoch_bytes - expected_bytes_acked;
        let new_event = ExtraAckedEvent {
            extra_acked: extra_bytes_acked,
            bytes_acked: self.aggregation_epoch_bytes,
            time_delta: aggregation_delta,
            round: round_trip_count,
        };
        self.max_ack_height_filter
            .update(new_event, round_trip_count);
        extra_bytes_acked
    }

    pub(super) fn reset(&mut self, new_height: ByteCount, new_time: RoundTripCount) {
        let new_event = ExtraAckedEvent {
            extra_acked: new_height,
            bytes_acked: 0,
            time_delta: Duration::ZERO,
            round: new_time,
        };
        self.max_ack_height_filter.reset(new_event, new_time);
    }

    pub(super) fn set_ack_aggregation_bandwidth_threshold(&mut self, threshold: f64) {
        self.ack_aggregation_bandwidth_threshold = threshold;
    }

    pub(super) fn set_reduce_extra_acked_on_bandwidth_increase(&mut self, value: bool) {
        self.reduce_extra_acked_on_bandwidth_increase = value;
    }

    #[cfg(test)]
    pub(super) fn ack_aggregation_bandwidth_threshold_value(&self) -> f64 {
        self.ack_aggregation_bandwidth_threshold
    }
}

#[derive(Clone, Debug)]
pub(super) struct BandwidthSampler {
    pub(super) total_bytes_sent: ByteCount,
    pub(super) total_bytes_acked: ByteCount,
    pub(super) total_bytes_lost: ByteCount,
    pub(super) total_bytes_sent_at_last_acked_packet: ByteCount,
    pub(super) last_acked_packet_sent_time: Time,
    pub(super) last_acked_packet_ack_time: Time,
    pub(super) last_sent_packet: PacketNumber,
    pub(super) last_acked_packet: PacketNumber,
    pub(super) is_app_limited: bool,
    pub(super) end_of_app_limited_phase: PacketNumber,
    connection_state_map: std::collections::BTreeMap<PacketNumber, ConnectionStateOnSentPacket>,
    pub(super) recent_ack_points: RecentAckPoints,
    pub(super) a0_candidates: VecDeque<AckPoint>,
    pub(super) max_ack_height_tracker: MaxAckHeightTracker,
    pub(super) total_bytes_acked_after_last_ack_event: ByteCount,
    pub(super) overestimate_avoidance: bool,
    pub(super) limit_max_ack_height_tracker_by_send_rate: bool,
}

impl BandwidthSampler {
    pub(super) fn new(max_ack_height_tracker_window_length: RoundTripCount) -> Self {
        Self {
            total_bytes_sent: 0,
            total_bytes_acked: 0,
            total_bytes_lost: 0,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: Duration::ZERO,
            last_acked_packet_ack_time: Duration::ZERO,
            last_sent_packet: super::super::INVALID_PACKET_NUMBER,
            last_acked_packet: super::super::INVALID_PACKET_NUMBER,
            is_app_limited: false,
            end_of_app_limited_phase: super::super::INVALID_PACKET_NUMBER,
            connection_state_map: std::collections::BTreeMap::new(),
            recent_ack_points: RecentAckPoints::default(),
            a0_candidates: VecDeque::new(),
            max_ack_height_tracker: MaxAckHeightTracker::new(max_ack_height_tracker_window_length),
            total_bytes_acked_after_last_ack_event: 0,
            overestimate_avoidance: false,
            limit_max_ack_height_tracker_by_send_rate: false,
        }
    }

    pub(super) fn max_ack_height(&self) -> ByteCount {
        self.max_ack_height_tracker.get()
    }

    pub(super) fn reset_max_ack_height_tracker(
        &mut self,
        new_height: ByteCount,
        new_time: RoundTripCount,
    ) {
        self.max_ack_height_tracker.reset(new_height, new_time);
    }

    pub(super) fn set_reduce_extra_acked_on_bandwidth_increase(&mut self, value: bool) {
        self.max_ack_height_tracker
            .set_reduce_extra_acked_on_bandwidth_increase(value);
    }

    pub(super) fn enable_overestimate_avoidance(&mut self) {
        if self.overestimate_avoidance {
            return;
        }
        self.overestimate_avoidance = true;
        self.max_ack_height_tracker
            .set_ack_aggregation_bandwidth_threshold(2.0);
    }

    #[allow(dead_code)]
    pub(super) fn is_overestimate_avoidance_enabled(&self) -> bool {
        self.overestimate_avoidance
    }

    pub(super) fn on_packet_sent(
        &mut self,
        sent_time: Time,
        packet_number: PacketNumber,
        bytes: ByteCount,
        bytes_in_flight: ByteCount,
        is_retransmittable: bool,
    ) {
        self.last_sent_packet = packet_number;
        if !is_retransmittable {
            return;
        }

        self.total_bytes_sent += bytes;

        if bytes_in_flight == 0 {
            self.last_acked_packet_ack_time = sent_time;
            if self.overestimate_avoidance {
                self.recent_ack_points.clear();
                self.recent_ack_points
                    .update(sent_time, self.total_bytes_acked);
                self.a0_candidates.clear();
                self.a0_candidates
                    .push_back(self.recent_ack_points.most_recent_point());
            }
            self.total_bytes_sent_at_last_acked_packet = self.total_bytes_sent;
            self.last_acked_packet_sent_time = sent_time;
        }

        let state = ConnectionStateOnSentPacket {
            sent_time,
            total_bytes_sent_at_last_acked_packet: self.total_bytes_sent_at_last_acked_packet,
            last_acked_packet_sent_time: self.last_acked_packet_sent_time,
            last_acked_packet_ack_time: self.last_acked_packet_ack_time,
            send_time_state: SendTimeState::new(
                self.is_app_limited,
                self.total_bytes_sent,
                self.total_bytes_acked,
                self.total_bytes_lost,
                bytes_in_flight + bytes,
            ),
        };
        self.connection_state_map.insert(packet_number, state);
    }

    pub(super) fn on_congestion_event(
        &mut self,
        ack_time: Time,
        acked_packets: &[super::AckedPacketInfo],
        lost_packets: &[super::LostPacketInfo],
        max_bandwidth: Bandwidth,
        est_bandwidth_upper_bound: Bandwidth,
        round_trip_count: RoundTripCount,
    ) -> CongestionEventSample {
        let mut event_sample = CongestionEventSample::new();
        let mut last_lost_packet_send_state = SendTimeState::default();

        for p in lost_packets {
            let send_state = self.on_packet_lost(p.packet_number, p.bytes_lost);
            if send_state.is_valid {
                last_lost_packet_send_state = send_state;
            }
        }

        if acked_packets.is_empty() {
            event_sample.last_packet_send_state = last_lost_packet_send_state;
            return event_sample;
        }

        let mut last_acked_packet_send_state = SendTimeState::default();
        let mut max_send_rate = 0;

        for p in acked_packets {
            let sample = self.on_packet_acknowledged(ack_time, p.packet_number, p.bytes_acked);
            if !sample.state_at_send.is_valid {
                continue;
            }
            last_acked_packet_send_state = sample.state_at_send;

            if sample.rtt != Duration::ZERO {
                event_sample.sample_rtt = event_sample.sample_rtt.min(sample.rtt);
            }
            if sample.bandwidth > event_sample.sample_max_bandwidth {
                event_sample.sample_max_bandwidth = sample.bandwidth;
                event_sample.sample_is_app_limited = sample.state_at_send.is_app_limited;
            }
            if sample.send_rate != INF_BANDWIDTH {
                max_send_rate = max_send_rate.max(sample.send_rate);
            }
            let inflight_sample =
                self.total_bytes_acked - last_acked_packet_send_state.total_bytes_acked;
            if inflight_sample > event_sample.sample_max_inflight {
                event_sample.sample_max_inflight = inflight_sample;
            }
        }

        if !last_lost_packet_send_state.is_valid {
            event_sample.last_packet_send_state = last_acked_packet_send_state;
        } else if !last_acked_packet_send_state.is_valid {
            event_sample.last_packet_send_state = last_lost_packet_send_state;
        } else {
            let last_lost_pn = lost_packets
                .last()
                .map_or(super::super::INVALID_PACKET_NUMBER, |p| p.packet_number);
            let last_acked_pn = acked_packets
                .last()
                .map_or(super::super::INVALID_PACKET_NUMBER, |p| p.packet_number);
            if last_lost_pn > last_acked_pn {
                event_sample.last_packet_send_state = last_lost_packet_send_state;
            } else {
                event_sample.last_packet_send_state = last_acked_packet_send_state;
            }
        }

        let is_new_max_bandwidth = event_sample.sample_max_bandwidth > max_bandwidth;
        let mut max_bandwidth = max_bandwidth.max(event_sample.sample_max_bandwidth);
        if self.limit_max_ack_height_tracker_by_send_rate {
            max_bandwidth = max_bandwidth.max(max_send_rate);
        }

        event_sample.extra_acked = self.on_ack_event_end(
            est_bandwidth_upper_bound.min(max_bandwidth),
            is_new_max_bandwidth,
            round_trip_count,
        );
        event_sample
    }

    pub(super) fn on_packet_lost(
        &mut self,
        packet_number: PacketNumber,
        bytes_lost: ByteCount,
    ) -> SendTimeState {
        self.total_bytes_lost += bytes_lost;
        if let Some(entry) = self.connection_state_map.get(&packet_number) {
            let mut state = entry.send_time_state;
            state.is_valid = true;
            state
        } else {
            SendTimeState::default()
        }
    }

    pub(super) fn on_app_limited(&mut self) {
        self.is_app_limited = true;
        self.end_of_app_limited_phase = self.last_sent_packet;
    }

    pub(super) fn remove_packet(&mut self, packet_number: PacketNumber) {
        self.connection_state_map.remove(&packet_number);
    }

    pub(super) fn prune_before(&mut self, cutoff: Time) {
        self.connection_state_map
            .retain(|_, entry| entry.sent_time >= cutoff);
    }

    pub(super) fn total_bytes_lost(&self) -> ByteCount {
        self.total_bytes_lost
    }

    pub(super) fn total_bytes_acked(&self) -> ByteCount {
        self.total_bytes_acked
    }

    fn choose_a0_point(&mut self, total_bytes_acked: ByteCount) -> Option<AckPoint> {
        if self.a0_candidates.is_empty() {
            return None;
        }
        if self.a0_candidates.len() == 1 {
            return self.a0_candidates.front().copied();
        }

        for i in 1..self.a0_candidates.len() {
            if self.a0_candidates[i].total_bytes_acked > total_bytes_acked {
                let a0 = self.a0_candidates[i - 1];
                for _ in 0..i.saturating_sub(1) {
                    self.a0_candidates.pop_front();
                }
                return Some(a0);
            }
        }

        let a0 = *self.a0_candidates.back().unwrap_or(&AckPoint::default());
        for _ in 0..self.a0_candidates.len().saturating_sub(1) {
            self.a0_candidates.pop_front();
        }
        Some(a0)
    }

    fn on_packet_acknowledged(
        &mut self,
        ack_time: Time,
        packet_number: PacketNumber,
        bytes_acked: ByteCount,
    ) -> BandwidthSample {
        let mut sample = BandwidthSample::new();
        self.last_acked_packet = packet_number;
        let Some(sent_packet) = self.connection_state_map.get(&packet_number).copied() else {
            return sample;
        };

        self.total_bytes_acked += bytes_acked;
        self.total_bytes_sent_at_last_acked_packet = sent_packet.send_time_state.total_bytes_sent;
        self.last_acked_packet_sent_time = sent_packet.sent_time;
        self.last_acked_packet_ack_time = ack_time;
        if self.overestimate_avoidance {
            self.recent_ack_points
                .update(ack_time, self.total_bytes_acked);
        }

        if self.is_app_limited
            && (self.end_of_app_limited_phase == super::super::INVALID_PACKET_NUMBER
                || packet_number > self.end_of_app_limited_phase)
        {
            self.is_app_limited = false;
        }

        if sent_packet.last_acked_packet_sent_time.is_zero() {
            return sample;
        }

        let send_rate = if sent_packet.sent_time > sent_packet.last_acked_packet_sent_time {
            bandwidth_from_delta(
                sent_packet.send_time_state.total_bytes_sent
                    - sent_packet.total_bytes_sent_at_last_acked_packet,
                sent_packet
                    .sent_time
                    .saturating_sub(sent_packet.last_acked_packet_sent_time),
            )
        } else {
            INF_BANDWIDTH
        };

        let a0 = if self.overestimate_avoidance
            && let Some(a0) = self.choose_a0_point(sent_packet.send_time_state.total_bytes_acked)
        {
            a0
        } else {
            AckPoint {
                ack_time: sent_packet.last_acked_packet_ack_time,
                total_bytes_acked: sent_packet.send_time_state.total_bytes_acked,
            }
        };

        if ack_time <= a0.ack_time {
            return sample;
        }

        let ack_rate = bandwidth_from_delta(
            self.total_bytes_acked - a0.total_bytes_acked,
            ack_time.saturating_sub(a0.ack_time),
        );

        sample.bandwidth = send_rate.min(ack_rate);
        sample.rtt = ack_time.saturating_sub(sent_packet.sent_time);
        sample.send_rate = send_rate;
        sample.state_at_send = sent_packet.send_time_state;
        sample.state_at_send.is_valid = true;
        sample
    }

    fn on_ack_event_end(
        &mut self,
        bandwidth_estimate: Bandwidth,
        is_new_max_bandwidth: bool,
        round_trip_count: RoundTripCount,
    ) -> ByteCount {
        let newly_acked_bytes =
            self.total_bytes_acked - self.total_bytes_acked_after_last_ack_event;
        if newly_acked_bytes == 0 {
            return 0;
        }
        self.total_bytes_acked_after_last_ack_event = self.total_bytes_acked;
        let last_sent_packet = self.last_sent_packet;
        let last_acked_packet = self.last_acked_packet;
        let last_acked_ack_time = self.last_acked_packet_ack_time;
        let extra_acked = self.max_ack_height_tracker.update(
            bandwidth_estimate,
            is_new_max_bandwidth,
            round_trip_count,
            last_sent_packet,
            last_acked_packet,
            last_acked_ack_time,
            newly_acked_bytes,
        );
        if self.overestimate_avoidance && extra_acked == 0 {
            self.a0_candidates
                .push_back(self.recent_ack_points.less_recent_point());
        }
        extra_acked
    }
}

/// Bandwidth in bits per second from bytes and a time delta.
pub(super) fn bandwidth_from_delta(bytes: ByteCount, delta: Duration) -> Bandwidth {
    if bytes <= 0 || delta.is_zero() {
        return 0;
    }
    let nanos = delta.as_nanos();
    let value = (bytes as u128) * 1_000_000_000u128 / nanos * 8u128;
    value.min(u64::MAX as u128) as Bandwidth
}

pub(super) fn bytes_from_bandwidth_and_time_delta(
    bandwidth: Bandwidth,
    delta: Duration,
) -> ByteCount {
    let value = (bandwidth as u128) * (delta.as_nanos()) / (1_000_000_000u128 * 8u128);
    value.min(i64::MAX as u128) as ByteCount
}

/// BDP in bytes from RTT and bandwidth in bits per second.
pub(super) fn bdp_from_rtt_and_bandwidth(rtt: Duration, bandwidth: Bandwidth) -> ByteCount {
    let value = (rtt.as_nanos()) * (bandwidth as u128) / 8u128 / 1_000_000_000u128;
    value.min(i64::MAX as u128) as ByteCount
}

pub(super) fn max_bandwidth_filter(window_length: RoundTripCount) -> WindowedFilter<Bandwidth> {
    WindowedFilter::new(window_length, max_bandwidth_cmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windowed_filter_tracks_best_over_window() {
        let mut filter = max_bandwidth_filter(10);
        assert_eq!(filter.best(), 0);
        filter.update(100, 1);
        assert_eq!(filter.best(), 100);
        filter.update(50, 2);
        assert_eq!(filter.best(), 100);
        filter.update(80, 4);
        assert_eq!(filter.best(), 100);
        // The best expires after the window; second best is promoted.
        filter.update(60, 12);
        assert_eq!(filter.best(), 80);
        filter.update(40, 20);
        assert_eq!(filter.best(), 60);
        filter.update(35, 30);
        assert_eq!(filter.best(), 40);
        // A stale update resets everything.
        filter.update(30, 50);
        assert_eq!(filter.best(), 30);
    }

    #[test]
    fn bandwidth_helpers_match_go_integer_formula() {
        assert_eq!(
            bandwidth_from_delta(1200, Duration::from_millis(10)),
            960_000
        );
        assert_eq!(
            bytes_from_bandwidth_and_time_delta(960_000, Duration::from_millis(10)),
            1200
        );
        // 1000 bytes over 100ms = 80_000 bit/s; BDP over 100ms = 1000 bytes.
        assert_eq!(
            bandwidth_from_delta(1000, Duration::from_millis(100)),
            80_000
        );
        assert_eq!(
            bdp_from_rtt_and_bandwidth(Duration::from_millis(100), 80_000),
            1000
        );
    }
}
