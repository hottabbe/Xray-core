//! Thread-safe health observations shared by routing and management consumers.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::RwLock,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservatoryKind {
    Basic,
    Burst,
}

/// Statistics over the current window. Durations use successful samples only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BurstStatistics {
    pub all: u64,
    pub fail: u64,
    pub average: Duration,
    pub deviation: Duration,
    pub min: Duration,
    pub max: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundStatus {
    pub outbound_tag: String,
    pub alive: bool,
    /// Latest RTT for basic probes; average successful RTT for burst probes.
    pub delay: Option<Duration>,
    pub last_seen: Option<SystemTime>,
    pub last_try: SystemTime,
    /// Error from the last recorded attempt, even if a burst is still alive.
    pub last_error: Option<String>,
    pub burst: Option<BurstStatistics>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservationSnapshot {
    pub kind: ObservatoryKind,
    /// Observed outbounds in tag order. Untested outbounds are absent.
    pub statuses: Vec<OutboundStatus>,
}

struct BurstWindow {
    count: usize,
    validity: Duration,
}

struct Observation {
    last_seen: Option<SystemTime>,
    last_try: SystemTime,
    last_result: Result<Duration, String>,
    samples: VecDeque<(Instant, Option<Duration>)>,
}

pub struct ObservationStore {
    window: Option<BurstWindow>,
    entries: RwLock<BTreeMap<String, Observation>>,
}

impl ObservationStore {
    pub fn basic() -> Self {
        Self {
            window: None,
            entries: RwLock::default(),
        }
    }

    pub fn burst(count: usize, validity: Duration) -> Self {
        Self {
            window: Some(BurstWindow { count, validity }),
            ..Self::basic()
        }
    }

    pub fn kind(&self) -> ObservatoryKind {
        match self.window {
            Some(_) => ObservatoryKind::Burst,
            None => ObservatoryKind::Basic,
        }
    }

    pub fn remove(&self, tag: &str) {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag);
    }

    pub fn record(&self, tag: &str, now: Instant, result: Result<Duration, String>) {
        let timestamp = SystemTime::now();
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let entry = entries
            .entry(tag.to_owned())
            .or_insert_with(|| Observation {
                last_seen: None,
                last_try: timestamp,
                last_result: Ok(Duration::ZERO),
                samples: VecDeque::new(),
            });
        if result.is_ok() {
            entry.last_seen = Some(timestamp);
        }
        entry.last_try = timestamp;
        if let Some(window) = &self.window {
            entry
                .samples
                .push_back((now, result.as_ref().ok().copied()));
            if entry.samples.len() > window.count {
                entry.samples.pop_front();
            }
        }
        entry.last_result = result;
    }

    pub fn snapshot(&self, now: Instant) -> ObservationSnapshot {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let statuses = entries
            .iter()
            .map(|(tag, entry)| {
                let burst = self
                    .window
                    .as_ref()
                    .map(|window| statistics(entry, now, window.validity));
                let delay = match burst {
                    Some(stats) => (stats.all > stats.fail).then_some(stats.average),
                    None => entry.last_result.as_ref().ok().copied(),
                };
                OutboundStatus {
                    outbound_tag: tag.clone(),
                    alive: delay.is_some(),
                    delay,
                    last_seen: entry.last_seen,
                    last_try: entry.last_try,
                    last_error: entry.last_result.as_ref().err().cloned(),
                    burst,
                }
            })
            .collect();
        ObservationSnapshot {
            kind: self.kind(),
            statuses,
        }
    }
}

fn statistics(entry: &Observation, now: Instant, validity: Duration) -> BurstStatistics {
    let active = entry
        .samples
        .iter()
        .filter(|(at, _)| now.saturating_duration_since(*at) <= validity);
    let mut stats = BurstStatistics::default();
    let mut sum = 0u128;
    for (_, sample) in active.clone() {
        stats.all += 1;
        let Some(delay) = sample else {
            stats.fail += 1;
            continue;
        };
        stats.min = if stats.all - stats.fail == 1 {
            *delay
        } else {
            stats.min.min(*delay)
        };
        stats.max = stats.max.max(*delay);
        sum += delay.as_nanos();
    }
    let successes = stats.all - stats.fail;
    if successes == 0 {
        return stats;
    }
    let average = sum / u128::from(successes);
    stats.average = from_nanos(average);
    stats.deviation = if successes == 1 {
        stats.average / 2
    } else {
        let squared_errors: f64 = active
            .filter_map(|(_, sample)| *sample)
            .map(|sample| (sample.as_nanos().abs_diff(average) as f64).powi(2))
            .sum();
        from_nanos((squared_errors / successes as f64).sqrt() as u128)
    };
    stats
}

fn from_nanos(nanos: u128) -> Duration {
    Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn averages_and_deviations_truncate_to_whole_nanoseconds() {
        let now = Instant::now();
        let store = ObservationStore::burst(2, Duration::from_secs(1));
        store.record("node", now, Ok(Duration::from_nanos(1)));
        store.record("node", now, Ok(Duration::from_nanos(2)));
        let stats = store.snapshot(now).statuses[0].burst.unwrap();
        assert_eq!(stats.average, Duration::from_nanos(1));
        assert_eq!(stats.deviation, Duration::ZERO);
    }

    #[test]
    fn rolling_samples_ignore_expired_and_overwritten_measurements() {
        let ms = Duration::from_millis;
        let now = Instant::now();
        let store = ObservationStore::burst(3, ms(100));
        store.record("node", now, Ok(ms(1)));
        store.record("node", now + ms(10), Ok(ms(10)));
        store.record("node", now + ms(20), Err("closed".into()));
        store.record("node", now + ms(30), Ok(ms(30)));
        let snapshot = store.snapshot(now + ms(30));
        let status = &snapshot.statuses[0];
        assert!(status.alive);
        assert_eq!(
            status.burst.unwrap(),
            BurstStatistics {
                all: 3,
                fail: 1,
                min: ms(10),
                max: ms(30),
                average: ms(20),
                deviation: ms(10),
            }
        );
        let snapshot = store.snapshot(now + ms(111));
        let stats = snapshot.statuses[0].burst.unwrap();
        assert_eq!((stats.all, stats.fail), (2, 1));
        assert_eq!(stats.deviation, ms(15));
        let snapshot = store.snapshot(now + ms(131));
        assert!(!snapshot.statuses[0].alive);
        assert_eq!(snapshot.statuses[0].burst, Some(BurstStatistics::default()));
    }
}
