//! Hysteria congestion controllers matching the Go implementations:
//! - `reno`: port of quic-go's `cubicSender` in Reno mode (default before auth),
//! - `bbr`: port of `transport/internet/hysteria/congestion/bbr` with profiles,
//! - `brutal` / `force-brutal`: port of `congestion/brutal` with ACK-rate loss
//!   compensation. Hysteria paces packets; XHTTP retains application pacing.
//!
//! Quinn builds one controller per connection from a `ControllerFactory`, while
//! Go swaps the controller after Hysteria HTTP/3 auth. A per-connection
//! `Switchable` controller delegates to a real controller instance and rebuilds
//! it whenever the shared negotiated `Mode` changes.

mod bbr;
mod brutal;
mod pacer;
mod reno;

use std::{
    any::Any,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{
            AtomicBool, AtomicU8, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use quinn::{
    TransportConfig,
    congestion::{
        Controller, ControllerFactory, ControllerMetrics, PacketController, PacketInfo, SendStatus,
    },
};
use quinn_proto::RttEstimator;
use tokio::time::Sleep;
use xrustcore_proto::xray::transport::internet::QuicParams;

use crate::TransportError;
use bbr::BbrController;
pub(crate) use bbr::BbrProfile;
use brutal::BrutalController;
use reno::RenoController;

pub(crate) type Time = Duration;
pub(crate) type ByteCount = i64;
pub(crate) type PacketNumber = i64;
pub(crate) type Bandwidth = u64;
pub(crate) const INVALID_PACKET_NUMBER: PacketNumber = -1;

#[derive(Clone, Copy, Debug)]
pub(crate) struct AckedPacketInfo {
    pub(crate) packet_number: PacketNumber,
    pub(crate) bytes_acked: ByteCount,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LostPacketInfo {
    pub(crate) packet_number: PacketNumber,
    pub(crate) bytes_lost: ByteCount,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RttStats {
    pub(crate) min_rtt: Duration,
    pub(crate) smoothed_rtt: Duration,
    pub(crate) latest_rtt: Duration,
}

impl RttStats {
    fn sample(&mut self, rtt: &RttEstimator) {
        if let Some(smoothed) = rtt.smoothed() {
            self.smoothed_rtt = smoothed;
            self.latest_rtt = rtt.latest();
            self.min_rtt = rtt.min();
        }
    }

    pub(crate) fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    pub(crate) fn update_from_estimator(
        &mut self,
        rtt: &RttEstimator,
        sent: Instant,
        now: Instant,
    ) {
        self.latest_rtt = now.saturating_duration_since(sent);
        self.smoothed_rtt = rtt.get();
        self.min_rtt = if self.min_rtt.is_zero() {
            rtt.min()
        } else {
            self.min_rtt.min(rtt.min())
        };
    }
}

const MODE_RENO: u8 = 0;
const MODE_BBR_STANDARD: u8 = 1;
const MODE_BBR_CONSERVATIVE: u8 = 2;
const MODE_BBR_AGGRESSIVE: u8 = 3;
const MODE_BRUTAL: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Reno,
    Bbr(BbrProfile),
    Brutal {
        bps: u64,
        disable_loss_compensation: bool,
    },
}

pub(super) fn validate(q: &QuicParams) -> Result<(), TransportError> {
    use TransportError::InvalidConfig;
    match q.congestion.as_str() {
        "force-brutal" if q.brutal_up == 0 => {
            return Err(InvalidConfig("force-brutal requires brutalUp"));
        }
        "" | "brutal" | "force-brutal" | "reno" | "bbr" => (),
        _ => return Err(InvalidConfig("unknown QUIC congestion control")),
    }
    if [q.brutal_up, q.brutal_down]
        .into_iter()
        .any(|v| (1..65536).contains(&v))
    {
        return Err(InvalidConfig(
            "Brutal bandwidth must be at least 65536 bytes/s",
        ));
    }
    BbrProfile::parse(&q.bbr_profile).map_err(|_| InvalidConfig("unknown QUIC BBR profile"))?;
    Ok(())
}

pub(super) fn configure(t: &mut TransportConfig, packet_mode: bool, rate: &Arc<Rate>) {
    t.congestion_controller_factory(Arc::new(Factory {
        rate: rate.clone(),
        packet_mode,
    }));
}

#[derive(Clone, Copy, Default)]
pub(super) struct DebugFlags {
    bbr: bool,
    brutal: bool,
}

impl DebugFlags {
    pub(super) fn from_env(env: &xrustcore_util::PlatformEnv) -> Self {
        let enabled = |name| {
            matches!(
                env.get(name),
                Some("1" | "t" | "T" | "true" | "True" | "TRUE")
            )
        };
        Self {
            bbr: enabled("HYSTERIA_BBR_DEBUG"),
            brutal: enabled("HYSTERIA_BRUTAL_DEBUG"),
        }
    }
}

// Like the Go senders, report controller diagnostics directly on stdout.
// A closed output pipe must not terminate the QUIC driver.
fn diagnostic(sender: &str, message: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout().lock(), "[{sender}] {message}");
}

/// Negotiated congestion mode and the shared XHTTP application pacer.
pub(crate) struct Rate {
    debug: DebugFlags,
    mode: AtomicU8,
    bps: AtomicU64,
    disable_loss_compensation: AtomicBool,
    ack_rate_bits: AtomicU64,
    compensated: AtomicU64,
    bucket: Mutex<Option<(tokio::time::Instant, f64)>>,
}

impl Default for Rate {
    fn default() -> Self {
        Self {
            debug: DebugFlags::default(),
            mode: AtomicU8::new(MODE_RENO),
            bps: AtomicU64::new(0),
            disable_loss_compensation: AtomicBool::new(false),
            ack_rate_bits: AtomicU64::new(1.0f64.to_bits()),
            compensated: AtomicU64::new(0),
            bucket: Mutex::new(None),
        }
    }
}

impl std::fmt::Debug for Rate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rate")
            .field("mode", &format_args!("{:?}", self.mode()))
            .field("bps", &self.bps.load(Relaxed))
            .field("ack_rate", &self.ack_rate())
            .finish()
    }
}

impl Rate {
    pub(super) fn new(debug: DebugFlags) -> Self {
        Self {
            debug,
            ..Self::default()
        }
    }

    pub(super) fn set_mode(&self, mode: Mode) {
        let (code, bps, disable) = match mode {
            Mode::Reno => (MODE_RENO, 0, false),
            Mode::Bbr(BbrProfile::Standard) => (MODE_BBR_STANDARD, 0, false),
            Mode::Bbr(BbrProfile::Conservative) => (MODE_BBR_CONSERVATIVE, 0, false),
            Mode::Bbr(BbrProfile::Aggressive) => (MODE_BBR_AGGRESSIVE, 0, false),
            Mode::Brutal {
                bps,
                disable_loss_compensation,
            } => (MODE_BRUTAL, bps, disable_loss_compensation),
        };
        self.bps.store(bps, Relaxed);
        self.disable_loss_compensation.store(disable, Relaxed);
        self.ack_rate_bits.store(1.0f64.to_bits(), Relaxed);
        self.compensated.store(bps, Relaxed);
        if let Ok(mut bucket) = self.bucket.lock() {
            *bucket = None;
        }
        // Publish the negotiated rate before the driver can observe Brutal.
        self.mode.store(code, Release);
    }

    pub(super) fn mode(&self) -> Mode {
        match self.mode.load(Acquire) {
            MODE_RENO => Mode::Reno,
            MODE_BBR_STANDARD => Mode::Bbr(BbrProfile::Standard),
            MODE_BBR_CONSERVATIVE => Mode::Bbr(BbrProfile::Conservative),
            MODE_BBR_AGGRESSIVE => Mode::Bbr(BbrProfile::Aggressive),
            MODE_BRUTAL => Mode::Brutal {
                bps: self.bps.load(Relaxed),
                disable_loss_compensation: self.disable_loss_compensation.load(Relaxed),
            },
            _ => Mode::Reno,
        }
    }

    #[allow(dead_code)]
    pub(super) fn brutal_params(&self) -> (u64, bool) {
        (
            self.bps.load(Relaxed),
            self.disable_loss_compensation.load(Relaxed),
        )
    }

    pub(super) fn set_ack_rate(&self, rate: f64) {
        let rate = if rate.is_finite() && rate > 0.0 {
            rate
        } else {
            1.0
        };
        self.ack_rate_bits.store(rate.to_bits(), Relaxed);
        let bps = self.bps.load(Relaxed);
        let compensated = if bps == 0 {
            0
        } else {
            (bps as f64 / rate) as u64
        };
        self.compensated.store(compensated, Relaxed);
    }

    pub(super) fn ack_rate(&self) -> f64 {
        f64::from_bits(self.ack_rate_bits.load(Relaxed))
    }

    /// Negotiate the mode exactly like Go's Hysteria client/server auth switch.
    pub(super) fn negotiate(&self, q: &QuicParams, server: bool, remote_rx: u64) -> Mode {
        let profile = BbrProfile::from_params(q);
        let mode = match q.congestion.as_str() {
            "reno" => Mode::Reno,
            "bbr" => Mode::Bbr(profile),
            "" | "brutal" => {
                if server {
                    let mut rx = remote_rx;
                    if rx == 0 {
                        Mode::Bbr(profile)
                    } else {
                        if q.brutal_up > 0 {
                            rx = rx.min(q.brutal_up);
                        }
                        Mode::Brutal {
                            bps: rx,
                            disable_loss_compensation: q.brutal_disable_loss_compensation,
                        }
                    }
                } else {
                    let mut tx = q.brutal_up;
                    if tx == 0 {
                        Mode::Bbr(profile)
                    } else {
                        if remote_rx > 0 {
                            tx = tx.min(remote_rx);
                        }
                        Mode::Brutal {
                            bps: tx,
                            disable_loss_compensation: q.brutal_disable_loss_compensation,
                        }
                    }
                }
            }
            "force-brutal" => Mode::Brutal {
                bps: q.brutal_up,
                disable_loss_compensation: q.brutal_disable_loss_compensation,
            },
            _ => Mode::Reno,
        };
        self.set_mode(mode);
        mode
    }

    pub(crate) fn write(
        &self,
        cx: &mut Context<'_>,
        sleep: &mut Option<Pin<Box<Sleep>>>,
        len: usize,
        send: impl FnOnce(&mut Context<'_>, usize) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let bps = self.compensated.load(Relaxed);
        if bps == 0 || len == 0 {
            return send(cx, len);
        }
        let bps = bps as f64;
        let burst = (bps * 0.004).clamp(12_000.0, 256.0 * 1024.0);
        loop {
            if let Some(timer) = sleep {
                ready!(timer.as_mut().poll(cx));
                *sleep = None;
            }
            let now = tokio::time::Instant::now();
            let mut guard = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
            let (last, tokens) = guard.get_or_insert((now, burst));
            *tokens =
                (*tokens + now.saturating_duration_since(*last).as_secs_f64() * bps).min(burst);
            *last = now;
            // A datagram is never split by the pacer.
            let need = len.min(1200) as f64;
            if *tokens >= need {
                let n = ready!(send(cx, len.min(*tokens as usize)))?;
                *tokens -= n as f64;
                return Poll::Ready(Ok(n));
            }
            *sleep = Some(Box::pin(tokio::time::sleep(Duration::from_secs_f64(
                (need - *tokens) / bps,
            ))));
        }
    }
}

/// quic-go tests the live budget first. The minimum pacing delay only
/// applies when a timer is needed, not when another event wakes the driver.
fn send_status(
    now: Instant,
    elapsed: Time,
    can_send: bool,
    has_budget: bool,
    deadline: Option<Time>,
) -> SendStatus {
    if !can_send {
        return SendStatus::Congested;
    }
    if has_budget {
        return SendStatus::Ready;
    }
    let delay = deadline.unwrap_or_default().saturating_sub(elapsed);
    SendStatus::Paced(now + delay.max(Duration::from_nanos(1)))
}

trait Adaptive: Controller + PacketController {
    fn clone_inner(&self) -> Box<dyn Adaptive>;
}

impl<T: Controller + PacketController + Clone + 'static> Adaptive for T {
    fn clone_inner(&self) -> Box<dyn Adaptive> {
        Box::new(self.clone())
    }
}

fn build_controller(
    mode: Mode,
    rate: &Arc<Rate>,
    initial_mtu: u16,
    now: Instant,
    packet_mode: bool,
) -> Box<dyn Adaptive> {
    match mode {
        Mode::Reno => Box::new(RenoController::new(initial_mtu, now)),
        Mode::Bbr(profile) => Box::new(BbrController::new(
            profile,
            initial_mtu,
            now,
            rate.debug.bbr,
        )),
        Mode::Brutal {
            bps,
            disable_loss_compensation,
        } => Box::new(BrutalController::new(
            bps,
            disable_loss_compensation,
            rate.clone(),
            now,
            packet_mode,
        )),
    }
}

struct SwitchState {
    mode: Mode,
    initial_mtu: u16,
    mtu: u16,
    last_now: Instant,
    inner: Box<dyn Adaptive>,
}

pub(super) struct Switchable {
    rate: Arc<Rate>,
    state: Mutex<SwitchState>,
    packet_mode: bool,
}

impl Switchable {
    fn new(rate: Arc<Rate>, initial_mtu: u16, now: Instant, packet_mode: bool) -> Self {
        let mode = rate.mode();
        let inner = build_controller(mode, &rate, initial_mtu, now, packet_mode);
        Self {
            rate,
            packet_mode,
            state: Mutex::new(SwitchState {
                mode,
                initial_mtu,
                mtu: initial_mtu,
                last_now: now,
                inner,
            }),
        }
    }
}

impl Switchable {
    fn sync_rate(&self, state: &mut SwitchState, now: Instant) {
        state.last_now = now;
        let target = self.rate.mode();
        if target == state.mode {
            return;
        }
        state.mode = target;
        state.inner =
            build_controller(target, &self.rate, state.initial_mtu, now, self.packet_mode);
        if state.mtu > state.initial_mtu {
            state.inner.on_mtu_update(state.mtu);
        }
    }
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Switchable::new(
            self.rate.clone(),
            mtu,
            now,
            self.packet_mode,
        ))
    }
}

struct Factory {
    rate: Arc<Rate>,
    packet_mode: bool,
}

impl PacketController for Switchable {
    fn send_status(&mut self, now: Instant, in_flight: u64, rtt: &RttEstimator) -> SendStatus {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state.inner.send_status(now, in_flight, rtt)
    }

    fn on_packet_sent(
        &mut self,
        now: Instant,
        in_flight: u64,
        packet: PacketInfo,
        ack_eliciting: bool,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state
            .inner
            .on_packet_sent(now, in_flight, packet, ack_eliciting);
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
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        if !acked.is_empty() || !lost.is_empty() || state.mode == Mode::Reno {
            state
                .inner
                .on_feedback(now, prior, rtt, lost, spurious, acked);
        }
    }
}

impl Controller for Switchable {
    fn packet_controller(&mut self) -> Option<&mut dyn PacketController> {
        self.packet_mode.then_some(self)
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state
            .inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_rate(&mut state, now);
        state
            .inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        self.sync_rate(&mut state, now);
        state.mtu = new_mtu;
        state.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        self.sync_rate(&mut state, now);
        state.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.last_now;
        self.sync_rate(&mut state, now);
        state.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Box::new(Self {
            rate: self.rate.clone(),
            packet_mode: self.packet_mode,
            state: Mutex::new(SwitchState {
                mode: state.mode,
                initial_mtu: state.initial_mtu,
                mtu: state.mtu,
                last_now: state.last_now,
                inner: state.inner.clone_inner(),
            }),
        })
    }

    fn initial_window(&self) -> u64 {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_flags_use_go_boolean_spellings_and_are_independent() {
        let env = xrustcore_util::PlatformEnv::from_iter([
            ("HYSTERIA_BBR_DEBUG", "TRUE"),
            ("HYSTERIA_BRUTAL_DEBUG", "on"),
        ]);
        let flags = DebugFlags::from_env(&env);
        assert!(flags.bbr);
        assert!(!flags.brutal);
        let env = xrustcore_util::PlatformEnv::from_iter([("HYSTERIA_BRUTAL_DEBUG", "1")]);
        let flags = DebugFlags::from_env(&env);
        assert!(!flags.bbr);
        assert!(flags.brutal);
    }

    #[test]
    fn asymmetric_brutal_negotiation_and_forced_rate() {
        let rate = Rate::default();
        let bbr_std = Mode::Bbr(BbrProfile::Standard);
        for (mode, up, peer, client_mode, server_mode) in [
            (
                "",
                0,
                100000,
                bbr_std,
                Mode::Brutal {
                    bps: 100000,
                    disable_loss_compensation: false,
                },
            ),
            (
                "brutal",
                200000,
                0,
                Mode::Brutal {
                    bps: 200000,
                    disable_loss_compensation: false,
                },
                bbr_std,
            ),
            (
                "brutal",
                200000,
                100000,
                Mode::Brutal {
                    bps: 100000,
                    disable_loss_compensation: false,
                },
                Mode::Brutal {
                    bps: 100000,
                    disable_loss_compensation: false,
                },
            ),
            (
                "force-brutal",
                200000,
                100000,
                Mode::Brutal {
                    bps: 200000,
                    disable_loss_compensation: true,
                },
                Mode::Brutal {
                    bps: 200000,
                    disable_loss_compensation: true,
                },
            ),
            ("bbr", 200000, 100000, bbr_std, bbr_std),
            ("reno", 200000, 100000, Mode::Reno, Mode::Reno),
        ] {
            let q = QuicParams {
                congestion: mode.into(),
                brutal_up: up,
                brutal_disable_loss_compensation: mode == "force-brutal",
                ..Default::default()
            };
            assert_eq!(rate.negotiate(&q, false, peer), client_mode);
            assert_eq!(rate.negotiate(&q, true, peer), server_mode);
        }
    }

    #[test]
    fn bbr_profiles_and_loss_compensation_rate_updates() {
        let rate = Rate::default();
        for (profile, expected) in [
            ("standard", BbrProfile::Standard),
            ("conservative", BbrProfile::Conservative),
            ("aggressive", BbrProfile::Aggressive),
            ("", BbrProfile::Standard),
        ] {
            let q = QuicParams {
                congestion: "bbr".into(),
                bbr_profile: profile.into(),
                ..Default::default()
            };
            assert_eq!(rate.negotiate(&q, false, 0), Mode::Bbr(expected));
        }
        let q = QuicParams {
            congestion: "brutal".into(),
            brutal_up: 1_000_000,
            ..Default::default()
        };
        rate.negotiate(&q, false, 0);
        assert_eq!(rate.brutal_params(), (1_000_000, false));
        rate.set_ack_rate(0.8);
        assert_eq!(rate.ack_rate(), 0.8);
        assert_eq!(rate.compensated.load(Relaxed), 1_250_000);
        rate.set_mode(Mode::Reno);
        assert_eq!(rate.compensated.load(Relaxed), 0);
        assert_eq!(rate.mode(), Mode::Reno);
    }

    #[test]
    fn switchable_rebuilds_controller_after_mode_change() {
        let rate = Arc::new(Rate::default());
        rate.set_mode(Mode::Reno);
        let now = Instant::now();
        let factory = Arc::new(Factory {
            rate: rate.clone(),
            packet_mode: true,
        });
        let cc = factory.build(now, 1280);
        assert_eq!(cc.initial_window(), 32 * 1280);
        assert!(cc.metrics().ssthresh.is_some(), "expected Reno metrics");
        // BBR doesn't expose ssthresh and keeps 32*mtu initial window.
        rate.set_mode(Mode::Bbr(BbrProfile::Standard));
        assert_eq!(cc.window(), 32 * 1280);
        assert!(cc.metrics().ssthresh.is_none());
        // Brutal falls back to 8*mtu? No: Go's fixed 10240 while RTT is zero.
        rate.set_mode(Mode::Brutal {
            bps: 1_000_000,
            disable_loss_compensation: false,
        });
        assert_eq!(cc.window(), 10240);
        assert!(cc.metrics().pacing_rate.is_some());
        // Switch back to Reno.
        rate.set_mode(Mode::Reno);
        assert_eq!(cc.window(), 32 * 1280);
        assert!(cc.metrics().ssthresh.is_some());
    }
}
