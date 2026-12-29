//! Quinn owns packet scheduling. For Brutal use a per-connection controller
//! for the flight window, plus a shared application-byte pacer: Quinn's
//! Controller has no hook for setting the packet pacer's rate directly.

use std::{
    any::Any,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use quinn::{
    TransportConfig,
    congestion::{BbrConfig, Controller, ControllerFactory, NewRenoConfig},
};
use quinn_proto::RttEstimator;
use tokio::time::Sleep;
use xrustcore_proto::xray::transport::internet::QuicParams;

use crate::TransportError;

pub(super) fn validate(q: &QuicParams) -> Result<(), TransportError> {
    use TransportError::{InvalidConfig, UnsupportedSetting};
    match q.congestion.as_str() {
        "force-brutal" if q.brutal_up == 0 => {
            return Err(InvalidConfig("force-brutal requires brutalUp"));
        }
        "" | "brutal" | "force-brutal" | "reno" | "bbr" => (),
        _ => return Err(InvalidConfig("unknown Hysteria congestion control")),
    }
    if [q.brutal_up, q.brutal_down]
        .into_iter()
        .any(|v| (1..65536).contains(&v))
    {
        return Err(InvalidConfig(
            "Brutal bandwidth must be at least 65536 bytes/s",
        ));
    }
    match q.bbr_profile.as_str() {
        "" | "standard" => Ok(()),
        "aggressive" | "conservative" => Err(UnsupportedSetting("custom QUIC BBR profile")),
        _ => Err(InvalidConfig("unknown QUIC BBR profile")),
    }
}

pub(super) fn configure(t: &mut TransportConfig, q: &QuicParams, rate: &Arc<Rate>) {
    match q.congestion.as_str() {
        "reno" => t.congestion_controller_factory(Arc::new(NewRenoConfig::default())),
        "bbr" => t.congestion_controller_factory(Arc::new(BbrConfig::default())),
        _ => t.congestion_controller_factory(Arc::new(Factory {
            rate: rate.clone(),
            compensate: !q.brutal_disable_loss_compensation,
        })),
    };
}

#[derive(Default)]
pub(super) struct Rate {
    bps: AtomicU64,
    compensated: AtomicU64,
    bucket: Mutex<Option<(tokio::time::Instant, f64)>>,
}

impl Rate {
    pub(super) fn negotiate(&self, q: &QuicParams, server: bool, remote: u64) {
        let up = q.brutal_up;
        let bps = match q.congestion.as_str() {
            "reno" | "bbr" => 0,
            "force-brutal" => up,
            _ if server && remote == 0 => 0,
            _ if server && up == 0 => remote,
            _ if remote > 0 => up.min(remote),
            _ => up,
        };
        self.bps.store(bps, Relaxed);
        self.compensated.store(bps, Relaxed);
    }

    pub(super) fn write(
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

struct Factory {
    rate: Arc<Rate>,
    compensate: bool,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Adaptive {
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            factory: self,
            mtu: mtu.into(),
            start: now,
            rtt: Duration::ZERO,
            slots: [(0, 0, 0); 5],
        })
    }
}

struct Adaptive {
    bbr: Box<dyn Controller>,
    factory: Arc<Factory>,
    mtu: u64,
    start: Instant,
    rtt: Duration,
    // One-second slots: timestamp, ACK count, loss count.
    slots: [(u64, u64, u64); 5],
}

impl Adaptive {
    fn brutal(&self) -> bool {
        self.factory.rate.bps.load(Relaxed) != 0
    }

    fn sample(&mut self, now: Instant, ack: u64, loss: u64) {
        if !self.factory.compensate {
            return;
        }
        let secs = now.saturating_duration_since(self.start).as_secs();
        let slot = &mut self.slots[(secs % 5) as usize];
        if slot.0 != secs {
            *slot = (secs, 0, 0);
        }
        slot.1 += ack;
        slot.2 += loss;
        let (acks, lost) = self
            .slots
            .iter()
            .filter(|s| secs.saturating_sub(s.0) < 5)
            .fold((0, 0), |(a, l), s| (a + s.1, l + s.2));
        let ratio = if acks + lost < 50 {
            1.0
        } else {
            (acks as f64 / (acks + lost) as f64).max(0.8)
        };
        let rate = &self.factory.rate;
        rate.compensated
            .store((rate.bps.load(Relaxed) as f64 / ratio) as u64, Relaxed);
    }
}

impl Controller for Adaptive {
    fn on_sent(&mut self, now: Instant, bytes: u64, pn: u64) {
        if !self.brutal() {
            self.bbr.on_sent(now, bytes, pn);
        }
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        if self.brutal() {
            self.sample(now, 1, 0);
        } else {
            self.bbr.on_ack(now, sent, bytes, limited, rtt);
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        if !self.brutal() {
            self.bbr.on_end_acks(now, flight, limited, largest);
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.brutal() {
            // Quinn reports lost bytes per batch, not individual packet IDs.
            self.sample(now, 0, lost.div_ceil(self.mtu));
        } else {
            self.bbr.on_congestion_event(now, sent, persistent, lost);
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.bbr.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 {
        if !self.brutal() {
            return self.bbr.window();
        }
        if self.rtt.is_zero() {
            return 10240;
        }
        let bps = self.factory.rate.compensated.load(Relaxed);
        // Quinn requires room for a full additional packet to send.
        ((2.0 * bps as f64 * self.rtt.as_secs_f64()) as u64).clamp(2 * self.mtu, 1 << 30)
    }
    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            factory: self.factory.clone(),
            ..*self
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asymmetric_brutal_negotiation_and_forced_rate() {
        let rate = Rate::default();
        for (mode, up, peer, client_bps, server_bps) in [
            ("", 0, 100000, 0, 100000),
            ("brutal", 200000, 0, 200000, 0),
            ("brutal", 200000, 100000, 100000, 100000),
            ("force-brutal", 200000, 100000, 200000, 200000),
            ("bbr", 200000, 100000, 0, 0),
            ("reno", 200000, 100000, 0, 0),
        ] {
            let q = QuicParams {
                congestion: mode.into(),
                brutal_up: up,
                ..Default::default()
            };
            rate.negotiate(&q, false, peer);
            assert_eq!(rate.compensated.load(Relaxed), client_bps);
            rate.negotiate(&q, true, peer);
            assert_eq!(rate.compensated.load(Relaxed), server_bps);
        }
    }

    #[test]
    fn loss_compensation_is_capped_and_samples_expire() {
        for compensate in [false, true] {
            let now = Instant::now();
            let rate = Arc::new(Rate::default());
            rate.negotiate(&QuicParams::default(), true, 200000);
            let mut cc = Arc::new(Factory {
                rate: rate.clone(),
                compensate,
            })
            .build(now, 1200);
            cc.on_congestion_event(now, now, false, 49 * 1200);
            assert_eq!(rate.compensated.load(Relaxed), 200000);
            cc.on_congestion_event(now, now, false, 1200);
            assert_eq!(
                rate.compensated.load(Relaxed),
                if compensate { 250000 } else { 200000 }
            );
            cc.on_congestion_event(now + Duration::from_secs(5), now, false, 1200);
            assert_eq!(rate.compensated.load(Relaxed), 200000);
        }
    }
}
