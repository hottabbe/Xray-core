//! Bounded replay tracking for VMess AuthIDs and session key/IV triples.
//!
//! Go's `antireplay.MapFilter` keeps two rotating generations (120 s for
//! AuthIDs) and `SessionHistory` keeps `(user, bodyKey, bodyIV)` for three
//! minutes. The cache here uses explicit expiry timestamps and an optional
//! capacity bound so untrusted connection floods cannot grow memory without
//! limit. Expiry is inclusive: an entry recorded at `now` is still considered
//! a replay at `now + ttl`.

use std::collections::HashMap;
use std::hash::Hash;

/// AuthID replay window in seconds (same as Go's 120-second timestamp window).
pub const AUTH_ID_REPLAY_TTL_SECS: i64 = 120;
/// Session history TTL in seconds (Go `SessionHistory` uses 3 minutes).
pub const SESSION_HISTORY_TTL_SECS: i64 = 180;
/// Default maximum entries retained in each replay cache.
pub const DEFAULT_REPLAY_CAPACITY: usize = 65_536;

/// VMess session identifier protected by `SessionHistory`.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct VmessSessionId {
    /// Raw 16-byte user UUID.
    pub user: [u8; 16],
    /// Request body key (`bodyKey`).
    pub key: [u8; 16],
    /// Request body IV (`bodyIV`).
    pub nonce: [u8; 16],
}

impl std::fmt::Debug for VmessSessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VmessSessionId(<redacted>)")
    }
}

/// Time-bounded, capacity-bounded replay filter.
#[derive(Clone, Debug)]
pub struct ReplayCache<K> {
    entries: HashMap<K, i64>,
    capacity: usize,
}

impl<K> ReplayCache<K>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty cache with the given maximum entry count.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    /// Maximum number of retained entries.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of currently retained entries (including not-yet-pruned expired
    /// entries).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether no entries are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes entries whose inclusive expiry is before `now`.
    pub fn prune(&mut self, now: i64) {
        self.entries.retain(|_, expires| *expires >= now);
    }

    /// Returns whether `key` is currently recorded as seen at `now`.
    pub fn contains(&self, key: &K, now: i64) -> bool {
        self.entries.get(key).is_some_and(|expires| *expires >= now)
    }

    /// Checks `key` and records it with `now + ttl_secs` expiry.
    ///
    /// Returns `true` when the key was not seen within its window (and is now
    /// recorded), `false` for a replay. A zero capacity cache rejects every
    /// insertion (fail closed). When full, expired entries are pruned first
    /// and the entry with the earliest expiry is evicted if necessary.
    pub fn check_and_insert(&mut self, key: K, now: i64, ttl_secs: i64) -> bool {
        if self.entries.contains_key(&key) {
            let still_valid = self
                .entries
                .get(&key)
                .is_some_and(|expires| *expires >= now);
            if still_valid {
                return false;
            }
            self.entries.remove(&key);
        }
        if self.capacity == 0 {
            return false;
        }
        if self.entries.len() >= self.capacity {
            self.prune(now);
            while self.entries.len() >= self.capacity {
                let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, expires)| **expires)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        let ttl = ttl_secs.max(1);
        self.entries.insert(key, now.saturating_add(ttl));
        true
    }
}

impl<K> Default for ReplayCache<K>
where
    K: Eq + Hash + Clone,
{
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CAPACITY)
    }
}
