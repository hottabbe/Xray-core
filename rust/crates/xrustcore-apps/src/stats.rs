//! Named counters for traffic and other statistics.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicI64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Default)]
pub struct Counter(AtomicI64);

impl Counter {
    pub fn value(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Sets the value and returns its previous value.
    pub fn set(&self, value: i64) -> i64 {
        self.0.swap(value, Ordering::Relaxed)
    }

    /// Adds a signed delta and returns the new value (wrapping on overflow).
    pub fn add(&self, delta: i64) -> i64 {
        self.0
            .fetch_add(delta, Ordering::Relaxed)
            .wrapping_add(delta)
    }
}

#[derive(Default)]
pub struct StatsRegistry {
    counters: RwLock<BTreeMap<String, Arc<Counter>>>,
    online: Mutex<BTreeMap<String, Arc<OnlineMap>>>,
}

type OnlineMap = Mutex<BTreeMap<String, OnlineIp>>;

struct OnlineIp {
    sessions: usize,
    last_seen: i64,
}

/// Registration for an active session. Drops the IP when the last session ends.
pub struct OnlineSession {
    ips: Arc<OnlineMap>,
    ip: String,
}

impl Drop for OnlineSession {
    fn drop(&mut self) {
        let mut ips = self.ips.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = ips.get_mut(&self.ip) {
            entry.sessions -= 1;
            if entry.sessions == 0 {
                ips.remove(&self.ip);
            }
        }
    }
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn track_online(&self, email: &str, ip: std::net::IpAddr) -> Option<OnlineSession> {
        let mut online = self.online.lock().unwrap_or_else(|e| e.into_inner());
        let map = online.entry(email.to_owned()).or_default();
        let ip = match ip.to_canonical() {
            std::net::IpAddr::V4(ip) if ip == std::net::Ipv4Addr::LOCALHOST => return None,
            std::net::IpAddr::V6(ip) if ip == std::net::Ipv6Addr::LOCALHOST => return None,
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        let last_seen = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut ips = map.lock().unwrap_or_else(|e| e.into_inner());
        let entry = ips.entry(ip.clone()).or_insert(OnlineIp {
            sessions: 0,
            last_seen,
        });
        entry.sessions += 1;
        entry.last_seen = last_seen;
        Some(OnlineSession {
            ips: map.clone(),
            ip,
        })
    }

    /// Full enumeration only needs active users. Exact lookups also return
    /// registered users with no active addresses, as in Go.
    pub fn online_snapshot(&self, email: Option<&str>) -> BTreeMap<String, BTreeMap<String, i64>> {
        let online = self.online.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = |ips: &Arc<OnlineMap>| -> BTreeMap<String, i64> {
            ips.lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(ip, entry)| (ip.clone(), entry.last_seen))
                .collect()
        };
        if let Some(email) = email {
            return online
                .get(email)
                .map(|ips| (email.to_owned(), snapshot(ips)))
                .into_iter()
                .collect();
        }
        online
            .iter()
            .filter_map(|(email, ips)| {
                let ips = snapshot(ips);
                (!ips.is_empty()).then(|| (email.clone(), ips))
            })
            .collect()
    }

    /// Drop registered names on shutdown, leaving counter handles intact.
    pub fn clear_online(&self) {
        self.online
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn get(&self, name: &str) -> Option<Arc<Counter>> {
        self.counters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// Returns a shared handle, creating a zero counter if needed.
    pub fn get_or_register(&self, name: &str) -> Arc<Counter> {
        self.with_counter(name, Arc::clone)
    }

    /// Adds to a named counter, creating it if needed. For repeated updates,
    /// cache the handle returned by `get_or_register`.
    pub fn add(&self, name: &str, delta: i64) -> i64 {
        self.with_counter(name, |counter| counter.add(delta))
    }

    fn with_counter<T>(&self, name: &str, action: impl FnOnce(&Arc<Counter>) -> T) -> T {
        {
            let counters = self.counters.read().unwrap_or_else(|e| e.into_inner());
            if let Some(counter) = counters.get(name) {
                return action(counter);
            }
        }
        let mut counters = self.counters.write().unwrap_or_else(|e| e.into_inner());
        action(counters.entry(name.to_owned()).or_default())
    }

    /// Captures the current names and individually reads their atomic values.
    pub fn snapshot(&self) -> BTreeMap<String, i64> {
        self.counters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(name, counter)| (name.clone(), counter.value()))
            .collect()
    }

    /// Read matching counters, optionally swapping each one to zero. Hold the
    /// registry read lock so removal/re-registration can't redirect a reset.
    pub fn query(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        self.counters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(name, _)| name.contains(pattern))
            .map(|(name, counter)| {
                let value = if reset {
                    counter.set(0)
                } else {
                    counter.value()
                };
                (name.clone(), value)
            })
            .collect()
    }

    /// Detaches a counter; outstanding handles still refer to that counter.
    pub fn remove(&self, name: &str) -> Option<Arc<Counter>> {
        self.counters
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)
    }

    /// Detaches all counters without invalidating outstanding handles.
    pub fn clear(&self) {
        self.counters
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Uplink,
    Downlink,
}

impl Direction {
    fn name(self) -> &'static str {
        match self {
            Self::Uplink => "uplink",
            Self::Downlink => "downlink",
        }
    }
}

pub fn inbound_traffic(tag: &str, direction: Direction) -> String {
    format!("inbound>>>{tag}>>>traffic>>>{}", direction.name())
}

pub fn outbound_traffic(tag: &str, direction: Direction) -> String {
    format!("outbound>>>{tag}>>>traffic>>>{}", direction.name())
}

pub fn user_traffic(email: &str, direction: Direction) -> String {
    format!("user>>>{email}>>>traffic>>>{}", direction.name())
}

pub fn user_online(email: &str) -> String {
    format!("user>>>{email}>>>online")
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::{Direction::*, *};

    #[test]
    fn names_match_xray() {
        assert_eq!(
            inbound_traffic("in", Uplink),
            "inbound>>>in>>>traffic>>>uplink"
        );
        assert_eq!(
            outbound_traffic("out", Downlink),
            "outbound>>>out>>>traffic>>>downlink"
        );
        assert_eq!(user_traffic("u@x", Uplink), "user>>>u@x>>>traffic>>>uplink");
        assert_eq!(user_online("u@x"), "user>>>u@x>>>online");
    }

    #[test]
    fn concurrent_increments_share_one_counter() {
        let stats = StatsRegistry::new();
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let counter = stats.get_or_register("traffic");
                    for _ in 0..1_000 {
                        counter.add(1);
                    }
                });
            }
        });
        assert_eq!(stats.snapshot(), [("traffic".to_owned(), 8_000)].into());
    }

    #[test]
    fn removing_does_not_invalidate_handles_and_new_counters_start_at_zero() {
        let stats = StatsRegistry::new();
        assert_eq!(stats.add("traffic", i64::MAX), i64::MAX);
        let old = stats.remove("traffic").unwrap();
        assert!(stats.get("traffic").is_none());
        assert_eq!(old.add(1), i64::MIN);
        assert_eq!(old.set(0), i64::MIN);
        assert_eq!(stats.add("traffic", 1), 1);
        stats.clear();
        assert!(stats.snapshot().is_empty());
        assert_eq!(old.value(), 0);
    }
}
