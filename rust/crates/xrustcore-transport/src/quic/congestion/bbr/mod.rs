//! Port of `transport/internet/hysteria/congestion/bbr` (the Hysteria v2 BBR
//! sender, profiles and bandwidth sampler).
//!
//! The state machine, constants and profiles match the Go implementation.
//! Hysteria sends wire PNs and exact per-packet events directly to BBR.
//! Other profiles keep the batch adapter in [`BbrController`]: Quinn reports
//! `on_sent` once per UDP transmit (possibly a GSO batch) and `on_ack` per QUIC
//! packet, and losses after `on_end_acks`. Sent batches are tracked separately
//! and acked/lost byte counts are fed to the sampler; pending ACK batches are
//! deferred until the loss callback of the same ACK processing so losses and
//! acknowledgements of one event are delivered together like Go's
//! `OnCongestionEventEx`.

mod sampler;

use std::{
    any::Any,
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use quinn::congestion::{Controller, ControllerMetrics, PacketController, PacketInfo, SendStatus};
use quinn_proto::RttEstimator;
use xrustcore_proto::xray::transport::internet::QuicParams;

use super::pacer::Pacer;
pub(super) use super::{AckedPacketInfo, LostPacketInfo};
use super::{Bandwidth, ByteCount, INVALID_PACKET_NUMBER, PacketNumber, RttStats, Time};
use sampler::{
    BandwidthSampler, RoundTripCount, SendTimeState, bandwidth_from_delta,
    bdp_from_rtt_and_bandwidth, max_bandwidth_filter,
};

const MIN_BPS: ByteCount = 65536;
pub(super) const INF_BANDWIDTH: Bandwidth = u64::MAX;
pub(super) const INF_RTT: Duration = Duration::from_nanos(i64::MAX as u64);

const INITIAL_CONGESTION_WINDOW_PACKETS: i64 = 32;
const MIN_CONGESTION_WINDOW_PACKETS: i64 = 4;
const MAX_CONGESTION_WINDOW_PACKETS: i64 = 20000;
const MAX_PACKET_BUFFER_SIZE: ByteCount = 1452;

const DEFAULT_HIGH_GAIN: f64 = 2.885;
const DERIVED_HIGH_CWND_GAIN: f64 = 2.0;
const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const GAIN_CYCLE_LENGTH: usize = PACING_GAIN.len();
const BANDWIDTH_WINDOW_SIZE: RoundTripCount = GAIN_CYCLE_LENGTH as u64 + 2;

const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: i64 = 3;
const DEFAULT_STARTUP_FULL_LOSS_COUNT: u64 = 8;
const QUIC_BBR2_DEFAULT_LOSS_THRESHOLD: f64 = 0.02;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum BbrProfile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

impl BbrProfile {
    pub(crate) fn parse(profile: &str) -> Result<Self, &'static str> {
        match profile.to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "conservative" => Ok(Self::Conservative),
            "aggressive" => Ok(Self::Aggressive),
            _ => Err("unknown QUIC BBR profile"),
        }
    }

    pub(crate) fn from_params(q: &QuicParams) -> Self {
        Self::parse(&q.bbr_profile).unwrap_or(Self::Standard)
    }
}

#[derive(Clone, Copy, Debug)]
struct ProfileConfig {
    high_gain: f64,
    high_cwnd_gain: f64,
    congestion_window_gain_constant: f64,
    num_startup_rtts: i64,
    drain_to_target: bool,
    detect_overshooting: bool,
    bytes_lost_multiplier: u8,
    enable_ack_aggregation_startup: bool,
    expire_ack_aggregation_startup: bool,
    enable_overestimate_avoidance: bool,
    reduce_extra_acked_on_bandwidth_increase: bool,
}

impl ProfileConfig {
    fn for_profile(profile: BbrProfile) -> Self {
        match profile {
            BbrProfile::Conservative => Self {
                high_gain: 2.25,
                high_cwnd_gain: 1.75,
                congestion_window_gain_constant: 1.75,
                num_startup_rtts: 2,
                drain_to_target: true,
                detect_overshooting: true,
                bytes_lost_multiplier: 1,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: true,
                reduce_extra_acked_on_bandwidth_increase: true,
            },
            BbrProfile::Aggressive => Self {
                high_gain: 3.0,
                high_cwnd_gain: 2.25,
                congestion_window_gain_constant: 2.5,
                num_startup_rtts: 4,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: true,
                expire_ack_aggregation_startup: true,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            },
            BbrProfile::Standard => Self {
                high_gain: DEFAULT_HIGH_GAIN,
                high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
                congestion_window_gain_constant: 2.0,
                num_startup_rtts: ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
                drain_to_target: false,
                detect_overshooting: false,
                bytes_lost_multiplier: 2,
                enable_ack_aggregation_startup: false,
                expire_ack_aggregation_startup: false,
                enable_overestimate_avoidance: false,
                reduce_extra_acked_on_bandwidth_increase: false,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BbrRecoveryState {
    NotInRecovery,
    Conservation,
    Growth,
}

#[derive(Clone, Debug)]
pub(crate) struct BbrSender {
    debug: bool,
    rtt_stats: RttStats,
    pacer: Pacer,
    mode: BbrMode,
    sampler: BandwidthSampler,
    round_trip_count: RoundTripCount,
    last_sent_packet: PacketNumber,
    current_round_trip_end: PacketNumber,
    num_loss_events_in_round: u64,
    bytes_lost_in_round: ByteCount,
    max_bandwidth: sampler::WindowedFilter<Bandwidth>,
    min_rtt: Duration,
    min_rtt_timestamp: Time,
    congestion_window: ByteCount,
    initial_congestion_window: ByteCount,
    max_congestion_window: ByteCount,
    min_congestion_window: ByteCount,
    profile: BbrProfile,
    high_gain: f64,
    high_cwnd_gain: f64,
    drain_gain: f64,
    pacing_rate: Bandwidth,
    pacing_gain: f64,
    congestion_window_gain: f64,
    congestion_window_gain_constant: f64,
    num_startup_rtts: i64,
    cycle_current_offset: usize,
    last_cycle_start: Time,
    is_at_full_bandwidth: bool,
    rounds_without_bandwidth_gain: i64,
    bandwidth_at_last_round: Bandwidth,
    exiting_quiescence: bool,
    exit_probe_rtt_at: Time,
    probe_rtt_round_passed: bool,
    last_sample_is_app_limited: bool,
    has_no_app_limited_sample: bool,
    recovery_state: BbrRecoveryState,
    end_recovery_at: PacketNumber,
    recovery_window: ByteCount,
    enable_ack_aggregation_during_startup: bool,
    expire_ack_aggregation_in_startup: bool,
    drain_to_target: bool,
    detect_overshooting: bool,
    bytes_lost_while_detecting_overshooting: ByteCount,
    bytes_lost_multiplier_while_detecting_overshooting: u8,
    cwnd_to_calculate_min_pacing_rate: ByteCount,
    max_congestion_window_with_network_parameters_adjusted: ByteCount,
    max_datagram_size: ByteCount,
    bytes_in_flight: ByteCount,
}

impl BbrSender {
    pub(super) fn new(initial_max_datagram_size: ByteCount, profile: BbrProfile) -> Self {
        Self::new_with_windows(
            initial_max_datagram_size,
            INITIAL_CONGESTION_WINDOW_PACKETS * initial_max_datagram_size,
            MAX_CONGESTION_WINDOW_PACKETS * initial_max_datagram_size,
            profile,
        )
    }

    pub(super) fn new_with_windows(
        initial_max_datagram_size: ByteCount,
        initial_congestion_window: ByteCount,
        initial_max_congestion_window: ByteCount,
        profile: BbrProfile,
    ) -> Self {
        let init = initial_max_datagram_size;
        let mut b = Self {
            debug: false,
            rtt_stats: RttStats::default(),
            pacer: Pacer::new(),
            mode: BbrMode::Startup,
            sampler: BandwidthSampler::new(BANDWIDTH_WINDOW_SIZE),
            round_trip_count: 0,
            last_sent_packet: INVALID_PACKET_NUMBER,
            current_round_trip_end: INVALID_PACKET_NUMBER,
            num_loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bandwidth: max_bandwidth_filter(BANDWIDTH_WINDOW_SIZE),
            min_rtt: Duration::ZERO,
            min_rtt_timestamp: Duration::ZERO,
            congestion_window: initial_congestion_window,
            initial_congestion_window,
            max_congestion_window: initial_max_congestion_window,
            min_congestion_window: MIN_CONGESTION_WINDOW_PACKETS * init,
            profile: BbrProfile::Standard,
            high_gain: DEFAULT_HIGH_GAIN,
            high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
            drain_gain: 1.0 / DEFAULT_HIGH_GAIN,
            pacing_rate: 0,
            pacing_gain: 1.0,
            congestion_window_gain: 1.0,
            congestion_window_gain_constant: 2.0,
            num_startup_rtts: ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
            cycle_current_offset: 0,
            last_cycle_start: Duration::ZERO,
            is_at_full_bandwidth: false,
            rounds_without_bandwidth_gain: 0,
            bandwidth_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt_at: Duration::ZERO,
            probe_rtt_round_passed: false,
            last_sample_is_app_limited: false,
            has_no_app_limited_sample: false,
            recovery_state: BbrRecoveryState::NotInRecovery,
            end_recovery_at: INVALID_PACKET_NUMBER,
            recovery_window: initial_max_congestion_window,
            enable_ack_aggregation_during_startup: false,
            expire_ack_aggregation_in_startup: false,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_while_detecting_overshooting: 0,
            bytes_lost_multiplier_while_detecting_overshooting: 2,
            cwnd_to_calculate_min_pacing_rate: initial_congestion_window,
            max_congestion_window_with_network_parameters_adjusted: initial_max_congestion_window,
            max_datagram_size: initial_max_datagram_size,
            bytes_in_flight: 0,
        };
        b.apply_profile(profile);
        b.enter_startup_mode();
        b
    }

    fn apply_profile(&mut self, profile: BbrProfile) {
        let cfg = ProfileConfig::for_profile(profile);
        self.profile = profile;
        self.high_gain = cfg.high_gain;
        self.high_cwnd_gain = cfg.high_cwnd_gain;
        self.drain_gain = 1.0 / cfg.high_gain;
        self.congestion_window_gain_constant = cfg.congestion_window_gain_constant;
        self.num_startup_rtts = cfg.num_startup_rtts;
        self.drain_to_target = cfg.drain_to_target;
        self.detect_overshooting = cfg.detect_overshooting;
        self.bytes_lost_multiplier_while_detecting_overshooting = cfg.bytes_lost_multiplier;
        self.enable_ack_aggregation_during_startup = cfg.enable_ack_aggregation_startup;
        self.expire_ack_aggregation_in_startup = cfg.expire_ack_aggregation_startup;
        if cfg.enable_overestimate_avoidance {
            self.sampler.enable_overestimate_avoidance();
        }
        self.sampler.set_reduce_extra_acked_on_bandwidth_increase(
            cfg.reduce_extra_acked_on_bandwidth_increase,
        );
    }

    #[allow(dead_code)]
    pub(super) fn profile(&self) -> BbrProfile {
        self.profile
    }

    pub(super) fn time_until_send(&self) -> Option<Time> {
        self.pacer.time_until_send(self.bandwidth_for_pacer())
    }

    pub(super) fn has_pacing_budget(&self, now: Time) -> bool {
        self.pacer.budget(now, self.bandwidth_for_pacer()) >= self.max_datagram_size
    }

    pub(super) fn on_packet_sent(
        &mut self,
        sent_time: Time,
        bytes_in_flight: ByteCount,
        packet_number: PacketNumber,
        bytes: ByteCount,
        is_retransmittable: bool,
    ) {
        let bandwidth = self.bandwidth_for_pacer();
        self.pacer.sent_packet(sent_time, bytes, bandwidth);

        self.last_sent_packet = packet_number;
        self.bytes_in_flight = bytes_in_flight;
        if bytes_in_flight == 0 {
            self.exiting_quiescence = true;
        }
        self.sampler.on_packet_sent(
            sent_time,
            packet_number,
            bytes,
            bytes_in_flight,
            is_retransmittable,
        );
    }

    pub(super) fn can_send(&self, bytes_in_flight: ByteCount) -> bool {
        bytes_in_flight < self.get_congestion_window()
    }

    #[allow(dead_code)]
    pub(super) fn maybe_exit_slow_start(&mut self) {}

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
    pub(super) fn on_packet_lost(
        &mut self,
        _number: PacketNumber,
        _lost_bytes: ByteCount,
        _prior_in_flight: ByteCount,
    ) {
    }

    #[allow(dead_code)]
    pub(super) fn on_retransmission_timeout(&mut self, _packets_retransmitted: bool) {}

    pub(super) fn set_max_datagram_size(&mut self, s: ByteCount) {
        if self.debug && s != self.max_datagram_size {
            super::diagnostic("BBRSender", format_args!("Max Datagram Size: {s}"));
        }
        if s <= self.max_datagram_size {
            // Go panics on a decrease; Quinn may report a smaller MTU after a
            // path change. Keep the invariant without panicking.
            if s == self.max_datagram_size {
                return;
            }
            self.max_datagram_size = s.max(1);
            let old_min = self.min_congestion_window;
            let old_initial = self.initial_congestion_window;
            self.initial_congestion_window =
                scale_byte_window(self.initial_congestion_window, old_initial.max(1), s.max(1));
            self.max_congestion_window =
                scale_byte_window(self.max_congestion_window, old_initial.max(1), s.max(1));
            self.min_congestion_window =
                min_congestion_window_for_max_datagram_size(self.max_datagram_size);
            self.cwnd_to_calculate_min_pacing_rate = scale_byte_window(
                self.cwnd_to_calculate_min_pacing_rate,
                old_initial.max(1),
                s.max(1),
            );
            self.max_congestion_window_with_network_parameters_adjusted = scale_byte_window(
                self.max_congestion_window_with_network_parameters_adjusted,
                old_initial.max(1),
                s.max(1),
            );
            if self.congestion_window == old_min {
                self.congestion_window = self.min_congestion_window;
            } else if self.congestion_window == old_initial {
                self.congestion_window = self.initial_congestion_window;
            }
            self.congestion_window = self
                .congestion_window
                .clamp(self.min_congestion_window, self.max_congestion_window);
            self.recovery_window = self
                .recovery_window
                .clamp(self.min_congestion_window, self.max_congestion_window);
            self.pacer.set_max_datagram_size(s);
            return;
        }
        let old_min_congestion_window = self.min_congestion_window;
        let old_initial_congestion_window = self.initial_congestion_window;
        self.rescale_packet_sized_windows(s);
        if self.congestion_window == old_min_congestion_window {
            self.congestion_window = self.min_congestion_window;
        } else if self.congestion_window == old_initial_congestion_window {
            self.congestion_window = self.initial_congestion_window;
        } else {
            self.congestion_window = self
                .max_congestion_window
                .min(self.congestion_window.max(self.min_congestion_window));
        }
        self.recovery_window = self
            .max_congestion_window
            .min(self.recovery_window.max(self.min_congestion_window));
        self.pacer.set_max_datagram_size(s);
    }

    fn rescale_packet_sized_windows(&mut self, max_datagram_size: ByteCount) {
        let old = self.max_datagram_size;
        self.max_datagram_size = max_datagram_size;
        self.initial_congestion_window =
            scale_byte_window(self.initial_congestion_window, old, max_datagram_size);
        self.max_congestion_window =
            scale_byte_window(self.max_congestion_window, old, max_datagram_size);
        self.min_congestion_window = min_congestion_window_for_max_datagram_size(max_datagram_size);
        self.cwnd_to_calculate_min_pacing_rate = scale_byte_window(
            self.cwnd_to_calculate_min_pacing_rate,
            old,
            max_datagram_size,
        );
        self.max_congestion_window_with_network_parameters_adjusted = scale_byte_window(
            self.max_congestion_window_with_network_parameters_adjusted,
            old,
            max_datagram_size,
        );
    }

    #[allow(dead_code)]
    pub(super) fn in_slow_start(&self) -> bool {
        self.mode == BbrMode::Startup
    }

    #[allow(dead_code)]
    pub(super) fn in_recovery(&self) -> bool {
        self.recovery_state != BbrRecoveryState::NotInRecovery
    }

    pub(super) fn get_congestion_window(&self) -> ByteCount {
        if self.mode == BbrMode::ProbeRtt {
            return self.probe_rtt_congestion_window();
        }
        if self.in_recovery() {
            return self.congestion_window.min(self.recovery_window);
        }
        self.congestion_window
    }

    #[allow(dead_code)]
    pub(super) fn on_congestion_event(
        &mut self,
        _number: PacketNumber,
        _lost: ByteCount,
        _prior: ByteCount,
    ) {
    }

    pub(super) fn on_congestion_event_ex(
        &mut self,
        prior_in_flight: ByteCount,
        event_time: Time,
        acked_packets: &[AckedPacketInfo],
        lost_packets: &[LostPacketInfo],
    ) {
        let total_bytes_acked_before = self.sampler.total_bytes_acked();
        let total_bytes_lost_before = self.sampler.total_bytes_lost();

        let mut is_round_start = false;
        let mut min_rtt_expired = false;

        self.maybe_app_limited(prior_in_flight);

        self.bytes_in_flight = prior_in_flight;
        for p in acked_packets {
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(p.bytes_acked);
        }
        for p in lost_packets {
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(p.bytes_lost);
        }

        if let Some(last_acked) = acked_packets.last() {
            let last_acked_packet = last_acked.packet_number;
            is_round_start = self.update_round_trip_counter(last_acked_packet);
            self.update_recovery_state(last_acked_packet, !lost_packets.is_empty(), is_round_start);
        }

        let sample = self.sampler.on_congestion_event(
            event_time,
            acked_packets,
            lost_packets,
            self.max_bandwidth.best(),
            INF_BANDWIDTH,
            self.round_trip_count,
        );
        if sample.last_packet_send_state.is_valid {
            self.last_sample_is_app_limited = sample.last_packet_send_state.is_app_limited;
            self.has_no_app_limited_sample =
                self.has_no_app_limited_sample || !self.last_sample_is_app_limited;
        }
        if total_bytes_acked_before != self.sampler.total_bytes_acked()
            && (!sample.sample_is_app_limited
                || sample.sample_max_bandwidth > self.max_bandwidth.best())
        {
            self.max_bandwidth
                .update(sample.sample_max_bandwidth, self.round_trip_count);
        }
        if sample.sample_rtt != INF_RTT {
            min_rtt_expired = self.maybe_update_min_rtt(event_time, sample.sample_rtt);
        }
        let bytes_lost = self.sampler.total_bytes_lost() - total_bytes_lost_before;
        let excess_acked = sample.extra_acked;
        let last_packet_send_state = sample.last_packet_send_state;

        if !lost_packets.is_empty() {
            self.num_loss_events_in_round += 1;
            self.bytes_lost_in_round += bytes_lost;
        }

        if self.mode == BbrMode::ProbeBw {
            self.update_gain_cycle_phase(event_time, prior_in_flight, !lost_packets.is_empty());
        }

        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bandwidth_reached(&last_packet_send_state);
        }

        self.maybe_exit_startup_or_drain(event_time);

        self.maybe_enter_or_exit_probe_rtt(event_time, is_round_start, min_rtt_expired);

        let bytes_acked = self.sampler.total_bytes_acked() - total_bytes_acked_before;

        self.calculate_pacing_rate(bytes_lost);
        self.calculate_congestion_window(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, bytes_lost);

        // Our send batches use synthetic packet numbers and are removed as
        // soon as all their bytes are acknowledged/lost. Do not prune by the
        // logical least-unacked packet number here; that could drop a still
        // partially-acked send batch.
        let _least_unacked = if let Some(p) = acked_packets.last() {
            p.packet_number - 2
        } else if let Some(p) = lost_packets.last() {
            p.packet_number + 1
        } else {
            0
        };

        if is_round_start {
            self.num_loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
    }

    pub(super) fn pacing_rate(&self) -> Bandwidth {
        if self.pacing_rate == 0 {
            return (self.high_gain
                * bandwidth_from_delta(self.initial_congestion_window, self.get_min_rtt()) as f64)
                as Bandwidth;
        }
        self.pacing_rate
    }

    pub(super) fn bandwidth_estimate(&self) -> Bandwidth {
        self.max_bandwidth.best()
    }

    fn bandwidth_for_pacer(&self) -> ByteCount {
        let bps = (self.pacing_rate() / 8) as ByteCount;
        if bps < MIN_BPS {
            return MIN_BPS;
        }
        bps
    }

    fn get_min_rtt(&self) -> Duration {
        if !self.min_rtt.is_zero() {
            return self.min_rtt;
        }
        let min_rtt = self.rtt_stats.min_rtt();
        if min_rtt.is_zero() {
            Duration::from_millis(100)
        } else {
            min_rtt
        }
    }

    fn get_target_congestion_window(&self, gain: f64) -> ByteCount {
        let bdp = bdp_from_rtt_and_bandwidth(self.get_min_rtt(), self.bandwidth_estimate());
        let mut congestion_window = (gain * bdp as f64) as ByteCount;
        if congestion_window == 0 {
            congestion_window = (gain * self.initial_congestion_window as f64) as ByteCount;
        }
        congestion_window.max(self.min_congestion_window)
    }

    fn probe_rtt_congestion_window(&self) -> ByteCount {
        self.min_congestion_window
    }

    fn maybe_update_min_rtt(&mut self, now: Time, sample_min_rtt: Duration) -> bool {
        let min_rtt_expired =
            !self.min_rtt.is_zero() && now > self.min_rtt_timestamp.saturating_add(MIN_RTT_EXPIRY);
        if min_rtt_expired || sample_min_rtt < self.min_rtt || self.min_rtt.is_zero() {
            self.min_rtt = sample_min_rtt;
            self.min_rtt_timestamp = now;
        }
        min_rtt_expired
    }

    fn set_mode(&mut self, mode: BbrMode) {
        self.mode = mode;
        if self.debug {
            let phase = match mode {
                BbrMode::Startup => "STARTUP",
                BbrMode::Drain => "DRAIN",
                BbrMode::ProbeBw => "PROBE_BW",
                BbrMode::ProbeRtt => "PROBE_RTT",
            };
            super::diagnostic("BBRSender", format_args!("Phase: {phase}"));
        }
    }

    fn enter_startup_mode(&mut self) {
        self.set_mode(BbrMode::Startup);
        self.pacing_gain = self.high_gain;
        self.congestion_window_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Time) {
        self.set_mode(BbrMode::ProbeBw);
        self.congestion_window_gain = self.congestion_window_gain_constant;
        let mut offset = (fastrand::u32(0..10000) % (GAIN_CYCLE_LENGTH as u32 - 1)) as usize;
        if offset >= 1 {
            offset += 1;
        }
        self.cycle_current_offset = offset;
        self.last_cycle_start = now;
        self.pacing_gain = PACING_GAIN[self.cycle_current_offset];
    }

    fn update_round_trip_counter(&mut self, last_acked_packet: PacketNumber) -> bool {
        if self.current_round_trip_end == INVALID_PACKET_NUMBER
            || last_acked_packet > self.current_round_trip_end
        {
            self.round_trip_count += 1;
            self.current_round_trip_end = self.last_sent_packet;
            true
        } else {
            false
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Time, prior_in_flight: ByteCount, has_losses: bool) {
        let mut should_advance_gain_cycling =
            now > self.last_cycle_start.saturating_add(self.get_min_rtt());
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.get_target_congestion_window(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }
        if self.pacing_gain < 1.0 && self.bytes_in_flight <= self.get_target_congestion_window(1.0)
        {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.cycle_current_offset = (self.cycle_current_offset + 1) % GAIN_CYCLE_LENGTH;
            self.last_cycle_start = now;
            if self.drain_to_target
                && self.pacing_gain < 1.0
                && PACING_GAIN[self.cycle_current_offset] == 1.0
                && self.bytes_in_flight > self.get_target_congestion_window(1.0)
            {
                return;
            }
            self.pacing_gain = PACING_GAIN[self.cycle_current_offset];
        }
    }

    fn check_if_full_bandwidth_reached(&mut self, last_packet_send_state: &SendTimeState) {
        if self.last_sample_is_app_limited {
            return;
        }
        let target = (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH_TARGET) as Bandwidth;
        if self.bandwidth_estimate() >= target {
            self.bandwidth_at_last_round = self.bandwidth_estimate();
            self.rounds_without_bandwidth_gain = 0;
            if self.expire_ack_aggregation_in_startup {
                self.sampler
                    .reset_max_ack_height_tracker(0, self.round_trip_count);
            }
            return;
        }

        self.rounds_without_bandwidth_gain += 1;
        if self.rounds_without_bandwidth_gain >= self.num_startup_rtts
            || self.should_exit_startup_due_to_loss(last_packet_send_state)
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn maybe_app_limited(&mut self, bytes_in_flight: ByteCount) {
        if bytes_in_flight < self.get_target_congestion_window(1.0) {
            self.sampler.on_app_limited();
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Time) {
        if self.mode == BbrMode::Startup && self.is_at_full_bandwidth {
            self.set_mode(BbrMode::Drain);
            self.pacing_gain = self.drain_gain;
            self.congestion_window_gain = self.high_cwnd_gain;
        }
        if self.mode == BbrMode::Drain
            && self.bytes_in_flight <= self.get_target_congestion_window(1.0)
        {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Time,
        is_round_start: bool,
        min_rtt_expired: bool,
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != BbrMode::ProbeRtt {
            self.set_mode(BbrMode::ProbeRtt);
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = Duration::ZERO;
        }

        if self.mode == BbrMode::ProbeRtt {
            self.sampler.on_app_limited();
            if self.exit_probe_rtt_at.is_zero() {
                if self.bytes_in_flight
                    < self.probe_rtt_congestion_window() + MAX_PACKET_BUFFER_SIZE
                {
                    self.exit_probe_rtt_at = now.saturating_add(PROBE_RTT_TIME);
                    self.probe_rtt_round_passed = false;
                }
            } else {
                if is_round_start {
                    self.probe_rtt_round_passed = true;
                }
                if now >= self.exit_probe_rtt_at && self.probe_rtt_round_passed {
                    self.min_rtt_timestamp = now;
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
            }
        }

        self.exiting_quiescence = false;
    }

    fn update_recovery_state(
        &mut self,
        last_acked_packet: PacketNumber,
        has_losses: bool,
        is_round_start: bool,
    ) {
        if !self.is_at_full_bandwidth {
            return;
        }
        if has_losses {
            self.end_recovery_at = self.last_sent_packet;
        }

        match self.recovery_state {
            BbrRecoveryState::NotInRecovery => {
                if has_losses {
                    self.recovery_state = BbrRecoveryState::Conservation;
                    self.recovery_window = 0;
                    self.current_round_trip_end = self.last_sent_packet;
                }
            }
            BbrRecoveryState::Conservation => {
                if is_round_start {
                    self.recovery_state = BbrRecoveryState::Growth;
                }
                if !has_losses && last_acked_packet > self.end_recovery_at {
                    self.recovery_state = BbrRecoveryState::NotInRecovery;
                }
            }
            BbrRecoveryState::Growth => {
                if !has_losses && last_acked_packet > self.end_recovery_at {
                    self.recovery_state = BbrRecoveryState::NotInRecovery;
                }
            }
        }
    }

    fn calculate_pacing_rate(&mut self, bytes_lost: ByteCount) {
        if self.bandwidth_estimate() == 0 {
            return;
        }
        let target_rate = (self.pacing_gain * self.bandwidth_estimate() as f64) as Bandwidth;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        if self.pacing_rate == 0 && !self.rtt_stats.min_rtt().is_zero() {
            self.pacing_rate =
                bandwidth_from_delta(self.initial_congestion_window, self.rtt_stats.min_rtt());
            return;
        }

        if self.detect_overshooting {
            self.bytes_lost_while_detecting_overshooting += bytes_lost;
            if self.pacing_rate > target_rate
                && self.bytes_lost_while_detecting_overshooting > 0
                && (self.has_no_app_limited_sample
                    || self.bytes_lost_while_detecting_overshooting
                        * self.bytes_lost_multiplier_while_detecting_overshooting as ByteCount
                        > self.initial_congestion_window)
            {
                let min_rate = bandwidth_from_delta(
                    self.cwnd_to_calculate_min_pacing_rate,
                    self.rtt_stats.min_rtt(),
                );
                self.pacing_rate = target_rate.max(min_rate);
                self.bytes_lost_while_detecting_overshooting = 0;
                self.detect_overshooting = false;
            }
        }

        self.pacing_rate = self.pacing_rate.max(target_rate);
    }

    fn calculate_congestion_window(&mut self, bytes_acked: ByteCount, excess_acked: ByteCount) {
        if self.mode == BbrMode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_congestion_window(self.congestion_window_gain);
        if self.is_at_full_bandwidth {
            target_window += self.sampler.max_ack_height();
        } else if self.enable_ack_aggregation_during_startup {
            target_window += excess_acked;
        }

        if self.is_at_full_bandwidth {
            self.congestion_window = target_window.min(self.congestion_window + bytes_acked);
        } else if self.congestion_window < target_window
            || self.sampler.total_bytes_acked() < self.initial_congestion_window
        {
            self.congestion_window += bytes_acked;
        }

        self.congestion_window = self
            .congestion_window
            .max(self.min_congestion_window)
            .min(self.max_congestion_window);
    }

    fn calculate_recovery_window(&mut self, bytes_acked: ByteCount, bytes_lost: ByteCount) {
        if self.recovery_state == BbrRecoveryState::NotInRecovery {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window =
                (self.bytes_in_flight + bytes_acked).max(self.min_congestion_window);
            return;
        }
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            self.recovery_window = self.max_datagram_size;
        }
        if self.recovery_state == BbrRecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.bytes_in_flight + bytes_acked)
            .max(self.min_congestion_window);
    }

    fn should_exit_startup_due_to_loss(&self, last_packet_send_state: &SendTimeState) -> bool {
        if self.num_loss_events_in_round < DEFAULT_STARTUP_FULL_LOSS_COUNT
            || !last_packet_send_state.is_valid
        {
            return false;
        }
        let inflight_at_send = last_packet_send_state.bytes_in_flight;
        if inflight_at_send > 0 && self.bytes_lost_in_round > 0 {
            return self.bytes_lost_in_round
                > (inflight_at_send as f64 * QUIC_BBR2_DEFAULT_LOSS_THRESHOLD) as ByteCount;
        }
        false
    }

    #[cfg(test)]
    pub(super) fn mode_name(&self) -> &'static str {
        match self.mode {
            BbrMode::Startup => "startup",
            BbrMode::Drain => "drain",
            BbrMode::ProbeBw => "probe_bw",
            BbrMode::ProbeRtt => "probe_rtt",
        }
    }

    #[cfg(test)]
    pub(super) fn pacing_gain_value(&self) -> f64 {
        self.pacing_gain
    }

    #[cfg(test)]
    pub(super) fn min_rtt_value(&self) -> Duration {
        self.min_rtt
    }

    #[cfg(test)]
    pub(super) fn sampler_overestimate_avoidance(&self) -> bool {
        self.sampler.is_overestimate_avoidance_enabled()
    }

    #[cfg(test)]
    pub(super) fn tracker_reduce_extra_acked(&self) -> bool {
        self.sampler
            .max_ack_height_tracker
            .reduce_extra_acked_on_bandwidth_increase
    }

    #[cfg(test)]
    pub(super) fn ack_aggregation_threshold(&self) -> f64 {
        self.sampler
            .max_ack_height_tracker
            .ack_aggregation_bandwidth_threshold_value()
    }

    pub(super) fn rtt_stats_mut(&mut self) -> &mut RttStats {
        &mut self.rtt_stats
    }

    pub(super) fn prune_before(&mut self, cutoff: Time) {
        self.sampler.prune_before(cutoff);
    }

    pub(super) fn remove_sent(&mut self, packet_number: PacketNumber) {
        self.sampler.remove_packet(packet_number);
    }
}

fn min_congestion_window_for_max_datagram_size(max_datagram_size: ByteCount) -> ByteCount {
    MIN_CONGESTION_WINDOW_PACKETS * max_datagram_size
}

fn scale_byte_window(
    window: ByteCount,
    old_max_datagram_size: ByteCount,
    new_max_datagram_size: ByteCount,
) -> ByteCount {
    if old_max_datagram_size == new_max_datagram_size || old_max_datagram_size <= 0 {
        return window;
    }
    let scaled = (window.max(0) as u128) * (new_max_datagram_size.max(0) as u128)
        / (old_max_datagram_size as u128);
    scaled.min(i64::MAX as u128) as ByteCount
}

// ---------------------------------------------------------------------------
// Quinn Controller adapter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SendBatchEntry {
    pn: PacketNumber,
    remaining: ByteCount,
}

#[derive(Clone, Debug)]
struct PendingAck {
    instant: Instant,
    event_time: Time,
    prior_in_flight: ByteCount,
    post_flight: ByteCount,
    acked: Vec<AckedPacketInfo>,
    completed: Vec<PacketNumber>,
}

#[derive(Clone, Default)]
struct BbrState {
    sender: Option<BbrSender>,
    base: Option<Instant>,
    mtu: u16,
    in_flight: ByteCount,
    next_pn: PacketNumber,
    batches: HashMap<Instant, VecDeque<SendBatchEntry>>,
    pending_ack: Option<PendingAck>,
    acked_buf: Vec<AckedPacketInfo>,
    lost_buf: Vec<LostPacketInfo>,
    acked_bytes_buf: ByteCount,
    completed_buf: Vec<PacketNumber>,
}

const CONTROLLER_TIME_BASE: Time = Duration::from_secs(3600);
const BATCH_RETENTION: Duration = Duration::from_secs(120);

impl BbrState {
    fn now(&self, instant: Instant) -> Time {
        let base = self.base.unwrap_or(instant);
        CONTROLLER_TIME_BASE + instant.saturating_duration_since(base)
    }

    fn sender(&mut self) -> &mut BbrSender {
        self.sender.as_mut().expect("BBR sender initialized")
    }

    fn prune(&mut self, now: Instant) {
        let cutoff_instant = now.checked_sub(BATCH_RETENTION);
        if let Some(cutoff) = cutoff_instant {
            self.batches.retain(|instant, _| *instant >= cutoff);
            let cutoff_rel = self.now(cutoff);
            if let Some(sender) = self.sender.as_mut() {
                sender.prune_before(cutoff_rel);
            }
        }
    }

    fn flush_pending(&mut self) {
        if let Some(pending) = self.pending_ack.take() {
            if let Some(sender) = self.sender.as_mut() {
                sender.on_congestion_event_ex(
                    pending.prior_in_flight,
                    pending.event_time,
                    &pending.acked,
                    &[],
                );
                for pn in pending.completed {
                    sender.remove_sent(pn);
                }
            }
            self.in_flight = pending.post_flight;
        }
    }

    fn consume_losses(
        &mut self,
        largest_lost_sent: Instant,
        lost_bytes: ByteCount,
    ) -> (Vec<LostPacketInfo>, Vec<PacketNumber>) {
        let mut lost = Vec::new();
        let mut completed = Vec::new();
        let mut remaining = lost_bytes.max(0);
        if remaining == 0 {
            return (lost, completed);
        }

        let mut keys: Vec<Instant> = self
            .batches
            .keys()
            .copied()
            .filter(|instant| *instant <= largest_lost_sent)
            .collect();
        keys.sort_unstable();

        for key in keys {
            if remaining == 0 {
                break;
            }
            let Some(queue) = self.batches.get_mut(&key) else {
                continue;
            };
            let mut drop_queue = false;
            let mut idx = 0;
            while idx < queue.len() {
                if queue[idx].remaining <= 0 {
                    queue.remove(idx);
                    continue;
                }
                let take = queue[idx].remaining.min(remaining);
                queue[idx].remaining -= take;
                remaining -= take;
                lost.push(LostPacketInfo {
                    packet_number: queue[idx].pn,
                    bytes_lost: take,
                });
                if queue[idx].remaining == 0 {
                    completed.push(queue[idx].pn);
                    queue.remove(idx);
                } else {
                    idx += 1;
                }
            }
            if queue.is_empty() {
                drop_queue = true;
            }
            if drop_queue {
                self.batches.remove(&key);
            }
        }

        if remaining > 0 {
            lost.push(LostPacketInfo {
                packet_number: i64::MAX,
                bytes_lost: remaining,
            });
        }
        (lost, completed)
    }
}

pub(super) struct BbrController {
    state: Mutex<BbrState>,
}

impl Clone for BbrController {
    fn clone(&self) -> Self {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self {
            state: Mutex::new(state.clone()),
        }
    }
}

impl std::fmt::Debug for BbrController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BbrController").finish_non_exhaustive()
    }
}

impl BbrController {
    pub(super) fn new(profile: BbrProfile, initial_mtu: u16, now: Instant, debug: bool) -> Self {
        // Go's UseBBR seeds with
        // min(conn.InitialPacketSize(), bbr.GetInitialPacketSize(UDPAddr)) and
        // GetInitialPacketSize returns the protocol initial packet size 1280
        // for UDP addresses.
        let mtu = initial_mtu.min(1280) as ByteCount;
        let mut sender = BbrSender::new(mtu, profile);
        sender.debug = debug;
        if debug {
            let name = match profile {
                BbrProfile::Standard => "standard",
                BbrProfile::Aggressive => "aggressive",
                BbrProfile::Conservative => "conservative",
            };
            super::diagnostic("BBRSender", format_args!("Profile: {name}"));
            super::diagnostic("BBRSender", format_args!("Phase: STARTUP"));
        }
        Self {
            state: Mutex::new(BbrState {
                sender: Some(sender),
                base: Some(now),
                mtu: initial_mtu,
                in_flight: 0,
                next_pn: 1,
                batches: HashMap::new(),
                pending_ack: None,
                acked_buf: Vec::new(),
                lost_buf: Vec::new(),
                acked_bytes_buf: 0,
                completed_buf: Vec::new(),
            }),
        }
    }
}

impl PacketController for BbrController {
    fn send_status(&mut self, now: Instant, in_flight: u64, rtt: &RttEstimator) -> SendStatus {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let elapsed = state.now(now);
        let bbr = state.sender();
        bbr.rtt_stats_mut().sample(rtt);
        super::send_status(
            now,
            elapsed,
            bbr.can_send(in_flight as i64),
            bbr.has_pacing_budget(elapsed),
            bbr.time_until_send(),
        )
    }

    fn on_packet_sent(
        &mut self,
        now: Instant,
        in_flight: u64,
        packet: PacketInfo,
        ack_eliciting: bool,
    ) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let elapsed = state.now(now);
        state.sender().on_packet_sent(
            elapsed,
            in_flight as i64,
            packet.number as i64,
            packet.bytes.into(),
            ack_eliciting,
        );
        // Discarded spaces do not generate congestion events. Bound
        // the lifetime of those samples.
        if packet.number.is_multiple_of(1024) {
            state.prune(now);
        }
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
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let elapsed = state.now(now);
        let mut acks = std::mem::take(&mut state.acked_buf);
        let mut losses = std::mem::take(&mut state.lost_buf);
        acks.extend(acked.iter().map(|p| AckedPacketInfo {
            packet_number: p.number as i64,
            bytes_acked: p.bytes.into(),
        }));
        losses.extend(lost.iter().map(|p| LostPacketInfo {
            packet_number: p.number as i64,
            bytes_lost: p.bytes.into(),
        }));
        let bbr = state.sender();
        if let Some(rtt) = rtt {
            bbr.rtt_stats_mut().sample(rtt);
        }
        bbr.on_congestion_event_ex(prior as i64, elapsed, &acks, &losses);
        for p in lost.iter().chain(acked) {
            bbr.remove_sent(p.number as i64);
        }
        acks.clear();
        losses.clear();
        state.acked_buf = acks;
        state.lost_buf = losses;
    }
}

impl Controller for BbrController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = last_packet_number;
        state.flush_pending();
        let rel_now = state.now(now);
        let prior = state.in_flight;
        let pn = state.next_pn;
        state.next_pn += 1;
        let bytes_i = bytes.min(i64::MAX as u64) as ByteCount;
        {
            let sender = state.sender();
            sender.on_packet_sent(rel_now, prior, pn, bytes_i, true);
        }
        state.in_flight = state.in_flight.saturating_add(bytes_i);
        state
            .batches
            .entry(now)
            .or_default()
            .push_back(SendBatchEntry {
                pn,
                remaining: bytes_i,
            });
        state.prune(now);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.flush_pending();
        let bytes_i = bytes.min(i64::MAX as u64) as ByteCount;
        {
            let sender = state.sender();
            sender.rtt_stats_mut().update_from_estimator(rtt, sent, now);
        }

        let mut matched: Option<(PacketNumber, ByteCount)> = None;
        let mut completed_pn = None;
        let mut drop_queue = false;
        if let Some(queue) = state.batches.get_mut(&sent) {
            for entry in queue.iter_mut() {
                if entry.remaining <= 0 {
                    continue;
                }
                let take = entry.remaining.min(bytes_i).max(0);
                entry.remaining -= take;
                matched = Some((entry.pn, take));
                if entry.remaining == 0 {
                    completed_pn = Some(entry.pn);
                }
                break;
            }
            drop_queue = queue.iter().all(|entry| entry.remaining <= 0);
        }
        if drop_queue {
            state.batches.remove(&sent);
        }
        if let Some(pn) = completed_pn {
            state.completed_buf.push(pn);
        }
        if let Some((pn, take)) = matched {
            state.acked_buf.push(AckedPacketInfo {
                packet_number: pn,
                bytes_acked: take,
            });
            state.acked_bytes_buf += take;
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let post_flight = in_flight.min(i64::MAX as u64) as ByteCount;
        if state.acked_buf.is_empty() {
            state.flush_pending();
            state.in_flight = post_flight;
            return;
        }
        if state.pending_ack.is_some() {
            state.flush_pending();
        }
        let acked = std::mem::take(&mut state.acked_buf);
        let acked_sum = state.acked_bytes_buf;
        state.acked_bytes_buf = 0;
        let completed = std::mem::take(&mut state.completed_buf);
        let event_time = state.now(now);
        state.pending_ack = Some(PendingAck {
            instant: now,
            event_time,
            prior_in_flight: post_flight + acked_sum,
            post_flight,
            acked,
            completed,
        });
        state.in_flight = post_flight;
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rel_now = state.now(now);
        let lost_i = lost_bytes.min(i64::MAX as u64) as ByteCount;

        if lost_i == 0 {
            // ECN or empty loss trigger: Go calls OnCongestionEvent, which is
            // a no-op for BBR. Flush pending ACKs first.
            state.flush_pending();
            return;
        }

        let pending = state.pending_ack.take();
        let (lost_list, mut completed) = state.consume_losses(sent, lost_i);

        match pending {
            Some(pending) if pending.instant == now => {
                if let Some(sender) = state.sender.as_mut() {
                    sender.on_congestion_event_ex(
                        pending.prior_in_flight,
                        pending.event_time,
                        &pending.acked,
                        &lost_list,
                    );
                    for pn in pending.completed.into_iter().chain(completed.drain(..)) {
                        sender.remove_sent(pn);
                    }
                }
                state.in_flight = pending.post_flight.saturating_sub(lost_i);
            }
            other => {
                if let Some(pending) = other {
                    if let Some(sender) = state.sender.as_mut() {
                        sender.on_congestion_event_ex(
                            pending.prior_in_flight,
                            pending.event_time,
                            &pending.acked,
                            &[],
                        );
                        for pn in pending.completed {
                            sender.remove_sent(pn);
                        }
                    }
                    state.in_flight = pending.post_flight;
                }
                let prior = state.in_flight;
                if let Some(sender) = state.sender.as_mut() {
                    sender.on_congestion_event_ex(prior, rel_now, &[], &lost_list);
                    for pn in completed {
                        sender.remove_sent(pn);
                    }
                }
                state.in_flight = prior.saturating_sub(lost_i);
            }
        }
        state.prune(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.flush_pending();
        state.mtu = new_mtu;
        if let Some(sender) = state.sender.as_mut() {
            sender.set_max_datagram_size(new_mtu as ByteCount);
        }
    }

    fn window(&self) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.flush_pending();
        state
            .sender
            .as_ref()
            .map(|s| s.get_congestion_window().max(1) as u64)
            .unwrap_or(1)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.flush_pending();
        let Some(sender) = state.sender.as_ref() else {
            return ControllerMetrics::default();
        };
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = sender.get_congestion_window().max(0) as u64;
        metrics.ssthresh = None;
        metrics.pacing_rate = Some(sender.pacing_rate());
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .sender
            .as_ref()
            .map(|s| s.initial_congestion_window.max(0) as u64)
            .unwrap_or(0)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn round_trip(
        sender: &mut BbrSender,
        now: Time,
        rtt: Duration,
        packets: &mut Vec<(PacketNumber, ByteCount)>,
        next_pn: &mut PacketNumber,
        count: usize,
        bytes: ByteCount,
        ack_time: Time,
        ack_pn_start: &mut PacketNumber,
    ) {
        sender.rtt_stats_mut().min_rtt = rtt;
        sender.rtt_stats_mut().smoothed_rtt = rtt;
        let mut prior = 0;
        for _ in 0..count {
            let pn = *next_pn;
            *next_pn += 1;
            sender.on_packet_sent(now, prior, pn, bytes, true);
            packets.push((pn, bytes));
            prior += bytes;
        }
        let mut acked = Vec::new();
        while *ack_pn_start < packets[0].0 + count as i64 {
            let idx = (*ack_pn_start - packets[0].0) as usize;
            let (pn, b) = packets[idx];
            acked.push(AckedPacketInfo {
                packet_number: pn,
                bytes_acked: b,
            });
            *ack_pn_start += 1;
        }
        sender.on_congestion_event_ex(prior, ack_time, &acked, &[]);
        packets.clear();
    }

    #[test]
    fn profiles_apply_go_config() {
        for (
            profile,
            high_gain,
            high_cwnd_gain,
            cwnd_const,
            num_rtts,
            drain,
            detect,
            mult,
            ack_agg,
            expire,
            overestimate,
            reduce,
        ) in [
            (
                BbrProfile::Standard,
                2.885,
                2.0,
                2.0,
                3,
                false,
                false,
                2u8,
                false,
                false,
                false,
                false,
            ),
            (
                BbrProfile::Conservative,
                2.25,
                1.75,
                1.75,
                2,
                true,
                true,
                1,
                false,
                false,
                true,
                true,
            ),
            (
                BbrProfile::Aggressive,
                3.0,
                2.25,
                2.5,
                4,
                false,
                false,
                2,
                true,
                true,
                false,
                false,
            ),
        ] {
            let b = BbrSender::new(1200, profile);
            assert_eq!(b.profile(), profile);
            assert_eq!(b.high_gain, high_gain);
            assert_eq!(b.high_cwnd_gain, high_cwnd_gain);
            assert_eq!(b.congestion_window_gain_constant, cwnd_const);
            assert_eq!(b.num_startup_rtts, num_rtts);
            assert_eq!(b.drain_to_target, drain);
            assert_eq!(b.detect_overshooting, detect);
            assert_eq!(b.bytes_lost_multiplier_while_detecting_overshooting, mult);
            assert_eq!(b.enable_ack_aggregation_during_startup, ack_agg);
            assert_eq!(b.expire_ack_aggregation_in_startup, expire);
            assert_eq!(b.sampler_overestimate_avoidance(), overestimate);
            assert_eq!(b.tracker_reduce_extra_acked(), reduce);
            assert_eq!(b.pacing_gain, high_gain);
            assert_eq!(b.congestion_window_gain, high_cwnd_gain);
            assert_eq!(
                b.ack_aggregation_threshold(),
                if overestimate { 2.0 } else { 1.0 }
            );
            assert!(b.in_slow_start());
        }
        assert_eq!(BbrProfile::parse("").unwrap(), BbrProfile::Standard);
        assert_eq!(
            BbrProfile::parse("Aggressive").unwrap(),
            BbrProfile::Aggressive
        );
        assert_eq!(BbrProfile::parse("turbo"), Err("unknown QUIC BBR profile"));
    }

    #[test]
    fn set_max_datagram_size_rescales_and_clamps() {
        let mut b = BbrSender::new_with_windows(1000, 20 * 1000, 80 * 1000, BbrProfile::Standard);
        b.congestion_window = b.initial_congestion_window;
        b.set_max_datagram_size(1400);
        assert_eq!(b.initial_congestion_window, 20 * 1400);
        assert_eq!(b.max_congestion_window, 80 * 1400);
        assert_eq!(b.min_congestion_window, 4 * 1400);
        assert_eq!(b.congestion_window, 20 * 1400);

        let mut b = BbrSender::new(1000, BbrProfile::Standard);
        b.congestion_window = b.min_congestion_window + 1000;
        b.recovery_window = b.min_congestion_window + 1000;
        b.set_max_datagram_size(1400);
        assert_eq!(b.congestion_window, b.min_congestion_window);
        assert_eq!(b.recovery_window, b.min_congestion_window);
    }

    #[test]
    fn startup_to_drain_to_probe_bw_and_pacing_rate() {
        // 1 MiB/s equivalent: 12 packets * 1200 bytes per RTT at 100ms RTT.
        // 12 * 1200 / 0.1s = 144000 B/s = 1.152 Mbps.
        let mut b = BbrSender::new(1200, BbrProfile::Standard);
        let mut next_pn = 1;
        let mut ack_pn = 1;
        let mut packets = Vec::new();
        let rtt = Duration::from_millis(100);
        let start = Duration::from_secs(10);
        // Round 1.
        round_trip(
            &mut b,
            start,
            rtt,
            &mut packets,
            &mut next_pn,
            12,
            1200,
            start + rtt,
            &mut ack_pn,
        );
        assert_eq!(b.mode_name(), "startup");
        assert!(b.pacing_rate() > 0);
        assert!(b.bandwidth_estimate() > 0);
        assert_eq!(b.min_rtt_value(), rtt);
        // Repeat rounds with increasing bandwidth in startup, then plateau
        // until BBR exits startup to DRAIN and PROBE_BW.
        let mut now = start + rtt;
        let mut round = 2;
        loop {
            let send_time = now + rtt;
            let ack_time = send_time + rtt;
            let count = 12 + round;
            round_trip(
                &mut b,
                send_time,
                rtt,
                &mut packets,
                &mut next_pn,
                count,
                1200,
                ack_time,
                &mut ack_pn,
            );
            now = ack_time;
            round += 1;
            if b.mode_name() == "probe_bw" || round > 20 {
                break;
            }
        }
        assert!(
            b.mode_name() == "drain" || b.mode_name() == "probe_bw",
            "expected drain/probe_bw, got {}",
            b.mode_name()
        );
        // A drain round with low in-flight should enter PROBE_BW.
        for _ in 0..10 {
            let send_time = now + rtt;
            let ack_time = send_time + rtt;
            round_trip(
                &mut b,
                send_time,
                rtt,
                &mut packets,
                &mut next_pn,
                2,
                1200,
                ack_time,
                &mut ack_pn,
            );
            now = ack_time;
            if b.mode_name() == "probe_bw" {
                break;
            }
        }
        assert_eq!(b.mode_name(), "probe_bw");
        assert!(PACING_GAIN.contains(&b.pacing_gain_value()));
        assert!(b.pacing_rate() >= b.bandwidth_estimate());
    }

    #[test]
    fn go_bbr_standard_trace_matches_golden() {
        // Golden trace produced by the Go implementation (bbr_sender.go) with
        // initial MTU 1200, 100ms RTT, 1200-byte packets, counts
        // [12,12,13,14,15,16,17,18,19,20,20lost,20,20,20] one round per 100ms.
        let mut b = BbrSender::new(1200, BbrProfile::Standard);
        let rtt = Duration::from_millis(100);
        b.rtt_stats_mut().min_rtt = rtt;
        b.rtt_stats_mut().smoothed_rtt = rtt;
        b.rtt_stats_mut().latest_rtt = rtt;
        let base = Duration::from_secs(10);
        let step = Duration::from_millis(100);
        let mut pn: PacketNumber = 1;
        let counts = [12usize, 12, 13, 14, 15, 16, 17, 18, 19, 20, 20, 20, 20, 20];
        let want_mode = [
            "startup", "startup", "startup", "startup", "startup", "startup", "startup",
            "probe_bw", "probe_bw", "probe_bw", "probe_bw", "probe_bw", "probe_bw", "probe_bw",
        ];
        let want_full = [
            false, false, false, false, false, false, false, true, true, true, true, true, true,
            true,
        ];
        let want_cwnd: [i64; 14] = [
            52800, 67200, 67200, 67200, 67200, 67200, 67200, 43200, 45600, 48000, 48000, 48000,
            48000, 48000,
        ];
        let want_bw: [u64; 14] = [
            1152000, 1152000, 1248000, 1344000, 1440000, 1536000, 1632000, 1728000, 1824000,
            1920000, 1920000, 1920000, 1920000, 1920000,
        ];
        let want_pacing_startup: [u64; 7] = [
            3072000, 3323519, 3600479, 3877439, 4154399, 4431360, 4708320,
        ];

        for (round, &count) in counts.iter().enumerate() {
            let send_time = base + step * round as u32;
            let ack_time = send_time + step;
            let mut in_flight = 0i64;
            let mut acked = Vec::new();
            let mut lost = Vec::new();
            for i in 0..count {
                let p = pn;
                pn += 1;
                b.on_packet_sent(send_time, in_flight, p, 1200, true);
                in_flight += 1200;
                if round == 10 {
                    lost.push(LostPacketInfo {
                        packet_number: p,
                        bytes_lost: 1200,
                    });
                } else {
                    acked.push(AckedPacketInfo {
                        packet_number: p,
                        bytes_acked: 1200,
                    });
                }
                let _ = i;
            }
            b.on_congestion_event_ex(in_flight, ack_time, &acked, &lost);
            assert_eq!(
                b.mode_name(),
                want_mode[round],
                "mode at round {}",
                round + 1
            );
            assert_eq!(
                b.is_at_full_bandwidth,
                want_full[round],
                "full at round {}",
                round + 1
            );
            assert_eq!(
                b.congestion_window,
                want_cwnd[round],
                "cwnd at round {}",
                round + 1
            );
            assert_eq!(
                b.bandwidth_estimate(),
                want_bw[round],
                "bandwidth at round {}",
                round + 1
            );
            assert_eq!(b.min_rtt, rtt);
            if round < want_pacing_startup.len() {
                assert_eq!(
                    b.pacing_rate(),
                    want_pacing_startup[round],
                    "pacing rate at round {}",
                    round + 1
                );
            } else {
                let expected = (b.bandwidth_estimate() as f64 * b.pacing_gain_value()) as u64;
                assert_eq!(b.pacing_rate(), expected, "pacing at round {}", round + 1);
            }
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn go_bbr_conservative_and_aggressive_traces_match_golden() {
        // Golden values from the Go implementation with the same 100ms RTT /
        // 1200b packets / round counts as the standard trace above.
        let counts = [
            12usize, 12, 13, 14, 15, 16, 17, 18, 19, 20, 20, 20, 20, 20, 20, 20,
        ];
        let rtt = Duration::from_millis(100);
        let base = Duration::from_secs(10);
        let step = Duration::from_millis(100);
        let cases: [(BbrProfile, [i64; 16], [u64; 16], &[&str]); 2] = [
            (
                BbrProfile::Conservative,
                [
                    52800, 67200, 67200, 29400, 31500, 33600, 35700, 37800, 39900, 42000, 42000,
                    42000, 42000, 42000, 42000, 42000,
                ],
                [
                    1152000, 1152000, 1248000, 1344000, 1440000, 1536000, 1632000, 1728000,
                    1824000, 1920000, 1920000, 1920000, 1920000, 1920000, 1920000, 1920000,
                ],
                &["startup", "startup", "startup", "probe_bw"],
            ),
            (
                BbrProfile::Aggressive,
                [
                    52800, 67200, 67200, 67200, 67200, 67200, 67200, 67200, 67200, 67200, 67200,
                    67200, 67200, 60000, 60000, 60000,
                ],
                [
                    1152000, 1152000, 1248000, 1344000, 1440000, 1536000, 1632000, 1728000,
                    1824000, 1920000, 1920000, 1920000, 1920000, 1920000, 1920000, 1920000,
                ],
                &["startup", "startup", "startup", "startup"],
            ),
        ];

        for (profile, want_cwnd, want_bw, extra_modes) in cases {
            let mut b = BbrSender::new(1200, profile);
            b.rtt_stats_mut().min_rtt = rtt;
            b.rtt_stats_mut().smoothed_rtt = rtt;
            b.rtt_stats_mut().latest_rtt = rtt;
            let mut pn: PacketNumber = 1;
            for (round, &count) in counts.iter().enumerate() {
                let send_time = base + step * round as u32;
                let ack_time = send_time + step;
                let mut in_flight = 0;
                let mut acked = Vec::new();
                let mut lost = Vec::new();
                for _ in 0..count {
                    let p = pn;
                    pn += 1;
                    b.on_packet_sent(send_time, in_flight, p, 1200, true);
                    in_flight += 1200;
                    if round == 10 {
                        lost.push(LostPacketInfo {
                            packet_number: p,
                            bytes_lost: 1200,
                        });
                    } else {
                        acked.push(AckedPacketInfo {
                            packet_number: p,
                            bytes_acked: 1200,
                        });
                    }
                }
                b.on_congestion_event_ex(in_flight, ack_time, &acked, &lost);
                assert_eq!(
                    b.congestion_window,
                    want_cwnd[round],
                    "{profile:?} cwnd round {}",
                    round + 1
                );
                assert_eq!(
                    b.bandwidth_estimate(),
                    want_bw[round],
                    "{profile:?} bw round {}",
                    round + 1
                );
                if round == 0 {
                    assert_eq!(b.mode_name(), "startup");
                }
                if round == 3 {
                    assert_eq!(b.mode_name(), extra_modes[3]);
                }
                if round == counts.len() - 1 {
                    assert_eq!(b.mode_name(), "probe_bw");
                    assert!(b.is_at_full_bandwidth);
                }
            }
        }
    }

    #[test]
    fn loss_in_full_bandwidth_enters_recovery_and_reduces_window() {
        let mut b = BbrSender::new(1200, BbrProfile::Standard);
        // Get into probe_bw with full bandwidth via large simulated bandwidth.
        b.rtt_stats_mut().min_rtt = Duration::from_millis(20);
        b.rtt_stats_mut().smoothed_rtt = Duration::from_millis(20);
        let mut pn = 1;
        let mut time = Duration::from_secs(5);
        let rtt = Duration::from_millis(20);
        let mut sent = Vec::new();
        // Build bandwidth samples over a few rounds.
        for _ in 0..8 {
            let mut in_flight = 0;
            for _ in 0..40 {
                b.on_packet_sent(time, in_flight, pn, 1200, true);
                sent.push((pn, 1200));
                pn += 1;
                in_flight += 1200;
            }
            time += rtt;
            let acked: Vec<_> = sent
                .iter()
                .map(|&(pn, bytes_acked)| AckedPacketInfo {
                    packet_number: pn,
                    bytes_acked,
                })
                .collect();
            b.on_congestion_event_ex(in_flight, time, &acked, &[]);
            sent.clear();
        }
        assert!(b.is_at_full_bandwidth);
        // Now lose every packet of one round while acking none.
        let mut in_flight = 0;
        for _ in 0..10 {
            b.on_packet_sent(time, in_flight, pn, 1200, true);
            sent.push((pn, 1200));
            pn += 1;
            in_flight += 1200;
        }
        let lost: Vec<_> = sent
            .iter()
            .skip(1)
            .map(|&(pn, bytes_lost)| LostPacketInfo {
                packet_number: pn,
                bytes_lost,
            })
            .collect();
        let acked = vec![AckedPacketInfo {
            packet_number: sent[0].0,
            bytes_acked: sent[0].1,
        }];
        let before = b.get_congestion_window();
        time += rtt;
        // Losses are reported with an acknowledged packet in the same event,
        // matching Go's OnCongestionEventEx call from ACK processing.
        b.on_congestion_event_ex(in_flight, time, &acked, &lost);
        assert!(b.in_recovery());
        assert!(b.get_congestion_window() <= before);
        let _ = time;
    }
}
