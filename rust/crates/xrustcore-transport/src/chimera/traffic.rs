//! Reservations cover both opening and established POSTs, including one
//! pre-header retry. No control request or breaker consumes a lane.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use http::{Response, StatusCode, Version};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

use super::{ClientPlan, Mode, companion::HEADER};
use crate::TransportError;

pub const PRIMARY_IDLE: Duration = Duration::from_secs(300);
pub const EXTRA_IDLE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrafficProfile {
    Standard,
    MaxChat,
    MaxFeed,
}

impl TrafficProfile {
    pub fn lanes(self) -> usize {
        if self == Self::MaxFeed { 4 } else { 1 }
    }
    pub fn companion(self) -> bool {
        self != Self::Standard
    }
    pub fn strict_max_concurrent_streams(self) -> bool {
        self.companion()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    H2Ping,
    Exporter,
}

#[derive(Default)]
struct State {
    active: [usize; 4],
    idle_since: [Option<Instant>; 4],
    retired: bool,
    control: Option<watch::Sender<Option<Instant>>>,
}

pub struct StreamPool {
    state: Arc<Mutex<State>>,
    traffic: TrafficProfile,
    offer: bool,
}

pub struct Reservation {
    state: Arc<Mutex<State>>,
    lane: usize,
    traffic: TrafficProfile,
    offer: bool,
    opened: bool,
    retried: bool,
}

/// Exactly one worker receives this lease. Only application reservations
/// renew its idle deadline. Retirement never cancels live data streams.
pub struct Companion {
    pub mode: Control,
    idle: watch::Receiver<Option<Instant>>,
    state: Arc<Mutex<State>>,
}

impl Companion {
    pub async fn cancelled(&mut self) {
        loop {
            let until = *self.idle.borrow_and_update();
            if let Some(until) = until {
                tokio::select! {
                    result = self.idle.changed() => if result.is_err() { return; },
                    () = sleep_until(until) => {
                        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if *self.idle.borrow() == Some(until) {
                            if state.control.as_ref().is_some_and(|s| self.idle.same_channel(&s.subscribe())) {
                                state.control = None;
                            }
                            return;
                        }
                    }
                }
            } else if self.idle.changed().await.is_err() {
                return;
            }
        }
    }
}

impl StreamPool {
    pub(super) fn owns(&self, lease: &Companion) -> bool {
        Arc::ptr_eq(&self.state, &lease.state)
    }

    pub fn new(plan: &ClientPlan) -> Option<Self> {
        (plan.config.mode == Mode::StreamOne).then(|| Self {
            state: Arc::default(),
            traffic: plan.config.traffic,
            offer: plan.offers_companion(),
        })
    }

    pub fn reserve(&self) -> Result<Reservation, TransportError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.retired {
            return Err(TransportError::Cancelled);
        }
        let mut lane = 0;
        for i in 1..self.traffic.lanes() {
            if state.active[i] < state.active[lane] {
                lane = i;
            }
        }
        // Hyper queues requests while waiting for peer SETTINGS/credit.
        // Cap that queue together with the live streams on each lane.
        if state.active[lane] >= 256 {
            return Err(TransportError::Chimera("too many stream reservations"));
        }
        state.active[lane] += 1;
        state.idle_since[lane] = None;
        if let Some(control) = &state.control {
            control.send_replace(None);
        }
        Ok(Reservation {
            state: self.state.clone(),
            lane,
            traffic: self.traffic,
            offer: self.offer,
            opened: false,
            retried: false,
        })
    }

    pub fn active(&self) -> [usize; 4] {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).active
    }

    pub(super) fn idle_since(&self, lane: usize) -> Option<Instant> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .idle_since[lane]
    }

    pub fn retire(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.retired = true;
        state.control = None;
    }
}

impl Drop for StreamPool {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Reservation {
    pub fn lane(&self) -> usize {
        self.lane
    }

    /// The caller has established that no DATA was sent (REFUSED_STREAM,
    /// GOAWAY above cutoff, unusable or silent reused socket).
    pub fn retry_unsent(&mut self) -> bool {
        if self.opened || self.retried {
            return false;
        }
        self.retried = true;
        true
    }

    pub fn response<B>(
        &mut self,
        response: &Response<B>,
    ) -> Result<Option<Companion>, TransportError> {
        if self.opened {
            return Err(TransportError::Chimera("duplicate response"));
        }
        self.opened = true;
        if response.version() != Version::HTTP_2 {
            return Err(TransportError::Chimera("expected HTTP/2"));
        }
        if response.status() != StatusCode::OK {
            return Err(TransportError::HttpStatus(response.status().as_u16()));
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.traffic.companion()
            || state.retired
            || state.control.as_ref().is_some_and(|s| !s.is_closed())
        {
            return Ok(None);
        }
        let mode = if self.offer && response.headers().get(HEADER).is_some_and(|v| v == "1") {
            Control::Exporter
        } else {
            Control::H2Ping
        };
        let (sender, idle) = watch::channel(None);
        state.control = Some(sender);
        Ok(Some(Companion {
            mode,
            idle,
            state: self.state.clone(),
        }))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active[self.lane] -= 1;
        if state.active[self.lane] == 0 {
            state.idle_since[self.lane] = Some(Instant::now());
        }
        if state.active == [0; 4]
            && let Some(control) = &state.control
        {
            control.send_replace(Some(Instant::now() + PRIMARY_IDLE));
        }
    }
}
