//! apernet/quic-go internal/ackhandler: bounded 1-RTT loss history and
//! reordering adaptation. Never resurrect sent frames or count bytes twice.

use std::collections::VecDeque;

use crate::{Duration, Instant, TIMER_GRANULARITY, frame};

pub(super) type Spurious = tinyvec::TinyVec<[u64; 4]>;

pub(super) struct Recovery {
    pub(super) last_rtt_sent: Option<Instant>,
    lost: VecDeque<(u64, Instant)>,
    pub(super) packet_threshold_disabled: bool,
    eighths: u32,
    min_pn: u64,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            last_rtt_sent: None,
            lost: VecDeque::new(),
            packet_threshold_disabled: false,
            eighths: 1,
            min_pn: 0,
        }
    }
}

impl Recovery {
    pub(super) fn record(&mut self, pn: u64, sent: Instant) {
        if self.lost.len() == 64 {
            self.lost.pop_front();
        }
        self.lost.push_back((pn, sent));
    }

    pub(super) fn loss_delay(&self, rtt: Duration) -> Duration {
        (rtt * (8 + self.eighths) / 8).max(TIMER_GRANULARITY)
    }

    pub(super) fn detect(
        &mut self,
        ack: &frame::Ack,
        now: Instant,
        ack_delay: Duration,
        rtt: Duration,
        pto: Duration,
        next_pn: u64,
    ) -> (Spurious, bool) {
        let mut spurious = Spurious::new();
        let mut late = Duration::ZERO;
        self.lost.retain(|&(pn, sent)| {
            let age = now.saturating_duration_since(sent);
            if !ack.iter().any(|range| range.contains(&pn)) {
                return age <= 3 * pto;
            }
            spurious.push(pn);
            if pn >= self.min_pn {
                late = late.max(age.saturating_sub(ack_delay));
            }
            false
        });
        self.packet_threshold_disabled |= !spurious.is_empty();
        // Only one increase for packets already in flight.
        let relaxed = self.eighths < 8 && late > self.loss_delay(rtt);
        if relaxed {
            self.eighths *= 2;
            self.min_pn = next_pn;
        }
        (spurious, relaxed)
    }
}
