use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{Error, Result, keys::random};

const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Separate clock domains: only outgoing TAI64N timestamps use wall time.
/// `monotonic` is elapsed time from a fixed origin chosen by the driver.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub monotonic: Duration,
    pub unix: Duration,
}

impl Time {
    pub fn now(origin: Instant) -> Result<Self> {
        Ok(Self {
            monotonic: origin.elapsed(),
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Clock)?,
        })
    }

    pub(crate) fn timestamp(self, previous: Option<Duration>) -> Result<([u8; 12], Duration)> {
        const BASE: u64 = 0x4000_0000_0000_000a;
        const TICK: u32 = 1 << 24;
        let mut stamp = Duration::new(self.unix.as_secs(), self.unix.subsec_nanos() & !(TICK - 1));
        if let Some(last) = previous
            && stamp <= last
        {
            // Preserve the Go low-bit mask even on a wall clock rollback.
            let next = last.subsec_nanos() + TICK;
            stamp = if next < 1_000_000_000 {
                Duration::new(last.as_secs(), next)
            } else {
                Duration::from_secs(last.as_secs().checked_add(1).ok_or(Error::Clock)?)
            };
        }
        let secs = BASE.checked_add(stamp.as_secs()).ok_or(Error::Clock)?;
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&secs.to_be_bytes());
        bytes[8..].copy_from_slice(&stamp.subsec_nanos().to_be_bytes());
        Ok((bytes, stamp))
    }
}

fn jitter() -> Result<Duration> {
    Ok(Duration::from_millis(
        u64::from(u32::from_le_bytes(*random()?)) % 334,
    ))
}

#[derive(Default)]
pub(crate) struct Timers {
    interval: Duration,
    persistent: Option<Duration>,
    keepalive: Option<Duration>,
    another: bool,
    silence: Option<Duration>,
    earliest: Duration,
    initiate: Option<Duration>,
    give_up: Option<Duration>,
}

impl Timers {
    pub(crate) fn new(keep_alive: u16, has_endpoint: bool) -> Self {
        let mut timers = Self {
            interval: Duration::from_secs(u64::from(keep_alive)),
            ..Self::default()
        };
        if has_endpoint {
            timers.endpoint_ready();
        }
        timers
    }

    pub(crate) fn endpoint_ready(&mut self) {
        if !self.interval.is_zero() {
            self.persistent = Some(Duration::ZERO);
        }
    }

    pub(crate) fn deadline(&self) -> Option<Duration> {
        [
            self.initiate,
            self.give_up,
            self.persistent,
            self.keepalive,
            self.silence,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn traversal(&mut self, now: Duration) {
        if !self.interval.is_zero() {
            self.persistent = Some(now.saturating_add(self.interval));
        }
    }

    pub(crate) fn received(&mut self, now: Duration, data: bool) {
        self.traversal(now);
        self.silence = None;
        if data {
            if self.keepalive.is_some() {
                self.another = true;
            } else {
                self.keepalive = Some(now.saturating_add(KEEPALIVE_TIMEOUT));
            }
        }
    }

    pub(crate) fn sent(&mut self, now: Duration, data: bool) {
        self.traversal(now);
        self.keepalive = None;
        self.another = false;
        if data && self.silence.is_none() {
            let delay = KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + jitter().unwrap_or_default();
            self.silence = Some(now.saturating_add(delay));
        }
    }

    pub(crate) fn request(&mut self, now: Duration) {
        self.initiate.get_or_insert(now.max(self.earliest));
    }

    pub(crate) fn due(&self, now: Duration) -> bool {
        self.initiate.is_some_and(|at| at <= now)
    }

    pub(crate) fn timed_out(&self, now: Duration) -> bool {
        self.give_up.is_some_and(|at| at <= now)
    }

    pub(crate) fn check_rate(&self, now: Duration) -> Result<()> {
        if now < self.earliest || (self.give_up.is_some() && !self.due(now)) {
            return Err(Error::RateLimited);
        }
        Ok(())
    }

    pub(crate) fn initiated(&mut self, now: Duration) -> Result<()> {
        let retry = now.saturating_add(REKEY_TIMEOUT + jitter()?);
        self.give_up
            .get_or_insert(now.saturating_add(REKEY_ATTEMPT_TIME));
        self.earliest = now.saturating_add(REKEY_TIMEOUT);
        self.initiate = Some(retry);
        self.silence = None;
        self.sent(now, false);
        Ok(())
    }

    pub(crate) fn responded(&mut self, now: Duration) {
        self.earliest = now.saturating_add(REKEY_TIMEOUT);
        self.initiate = self.initiate.map(|at| at.max(self.earliest));
        self.received(now, false);
        self.sent(now, false);
    }

    pub(crate) fn stop_attempt(&mut self) {
        self.initiate = None;
        self.give_up = None;
    }

    pub(crate) fn poll(&mut self, now: Duration) -> bool {
        if self.silence.is_some_and(|at| at <= now) {
            self.silence = None;
            self.request(now);
        }
        let keepalive = self.keepalive.is_some_and(|at| at <= now);
        if keepalive {
            self.keepalive = None;
        }
        let persistent = self.persistent.is_some_and(|at| at <= now);
        if persistent {
            self.traversal(now);
        }
        keepalive || persistent
    }

    pub(crate) fn needs_another(&self) -> bool {
        self.another
    }

    pub(crate) fn schedule_another(&mut self, now: Duration) {
        self.keepalive = Some(now.saturating_add(KEEPALIVE_TIMEOUT));
    }
}
