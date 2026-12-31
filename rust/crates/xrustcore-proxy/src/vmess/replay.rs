//! Bounded replay tracking for VMess AuthIDs and session key/IV triples.
//!
//! Go's `antireplay.MapFilter` keeps two rotating generations (120 s for
//! AuthIDs) and `SessionHistory` keeps `(user, bodyKey, bodyIV)` for three
//! minutes. The cache here uses explicit expiry timestamps and a capacity
//! bound so untrusted connection floods cannot grow memory without
//! limit. Expiry is inclusive: an entry recorded at `now` is still considered
//! a replay at `now + ttl`.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;

/// AuthID replay window in seconds (same as Go's 120-second timestamp window).
pub const AUTH_ID_REPLAY_TTL_SECS: i64 = super::AUTH_ID_TIME_WINDOW;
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
#[derive(Clone)]
pub struct ReplayCache<K> {
    entries: HashMap<K, i64>,
    expiry: BinaryHeap<Expiry<K>>,
    capacity: usize,
    pruned_through: Option<i64>,
}

impl<K> std::fmt::Debug for ReplayCache<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayCache")
            .field("len", &self.entries.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

#[derive(Clone)]
struct Expiry<K> {
    at: i64,
    key: K,
}

impl<K> PartialEq for Expiry<K> {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}

impl<K> Eq for Expiry<K> {}

impl<K> PartialOrd for Expiry<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K> Ord for Expiry<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.at.cmp(&self.at)
    }
}

impl<K> ReplayCache<K>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty cache with the given maximum entry count.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            expiry: BinaryHeap::new(),
            capacity,
            pruned_through: None,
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
        while self.expiry.peek().is_some_and(|entry| entry.at < now) {
            let Some(entry) = self.expiry.pop() else {
                break;
            };
            self.entries.remove(&entry.key);
            self.pruned_through = Some(
                self.pruned_through
                    .map_or(entry.at, |previous| previous.max(entry.at)),
            );
        }
    }

    /// Returns whether `key` is currently recorded as seen at `now`.
    pub fn contains(&self, key: &K, now: i64) -> bool {
        self.entries.get(key).is_some_and(|expires| *expires >= now)
    }

    /// Checks `key` and records it with `now + ttl_secs` expiry.
    ///
    /// Returns `true` only if the key was recorded. When capacity is exhausted
    /// or reservation fails, reject new claims without evicting active keys.
    pub fn check_and_insert(&mut self, key: K, now: i64, ttl_secs: i64) -> bool {
        self.insert_until(key, now, now.saturating_add(ttl_secs.max(1)))
    }

    pub(crate) fn insert_until(&mut self, key: K, now: i64, expires: i64) -> bool {
        // A clock rollback (or a stale sample from another connection) must
        // not reopen a window whose entries have already been discarded.
        if self.pruned_through.is_some_and(|at| now <= at)
            || expires < now
            || self.contains(&key, now)
        {
            return false;
        }
        if self.entries.len() >= self.capacity || self.entries.contains_key(&key) {
            self.prune(now);
        }
        if self.entries.len() >= self.capacity
            || self.entries.try_reserve(1).is_err()
            || self.expiry.try_reserve(1).is_err()
        {
            return false;
        }
        self.expiry.push(Expiry {
            at: expires,
            key: key.clone(),
        });
        self.entries.insert(key, expires);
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
