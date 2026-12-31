//! Replay protection primitives matching Go `SlidingWindow` and
//! `common/antireplay.MapFilter`.

use std::collections::HashSet;

const SW_BLOCK_BIT_LOG: u32 = 6;
const SW_BLOCK_BITS: u64 = 1 << SW_BLOCK_BIT_LOG;
const SW_RING_BLOCKS: usize = 1 << 7;
const SW_BLOCK_MASK: u64 = (SW_RING_BLOCKS as u64) - 1;
const SW_BIT_MASK: u64 = SW_BLOCK_BITS - 1;
const SW_SIZE: u64 = ((SW_RING_BLOCKS as u64) - 1) * SW_BLOCK_BITS;
const MAX_SALTS: usize = 65_536;

/// 64-bit packet-ID sliding window with 128 ring blocks (8128 packets wide),
/// matching Go `SlidingWindow` in `proxy/shadowsocks_2022/replay.go`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlidingWindow {
    last: u64,
    ring: [u64; SW_RING_BLOCKS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingWindow {
    /// Creates an empty window.
    pub const fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; SW_RING_BLOCKS],
        }
    }

    /// Resets the window to its initial state.
    pub fn reset(&mut self) {
        self.last = 0;
        self.ring = [0u64; SW_RING_BLOCKS];
    }

    /// Returns whether `counter` is new (not seen and within the window).
    pub fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > SW_SIZE {
            return false;
        }
        let block_index = ((counter >> SW_BLOCK_BIT_LOG) & SW_BLOCK_MASK) as usize;
        let bit_index = counter & SW_BIT_MASK;
        ((self.ring[block_index] >> bit_index) & 1) == 0
    }

    /// Marks `counter` as seen, clearing ring blocks that were skipped.
    pub fn add(&mut self, counter: u64) {
        let block_index = counter >> SW_BLOCK_BIT_LOG;
        if counter > self.last {
            let mut last_block_index = self.last >> SW_BLOCK_BIT_LOG;
            let mut diff = block_index - last_block_index;
            if diff > SW_RING_BLOCKS as u64 {
                diff = SW_RING_BLOCKS as u64;
            }
            for _ in 0..diff {
                last_block_index = (last_block_index + 1) & SW_BLOCK_MASK;
                self.ring[last_block_index as usize] = 0;
            }
            self.last = counter;
        }
        let ring_index = (block_index & SW_BLOCK_MASK) as usize;
        let bit_index = counter & SW_BIT_MASK;
        self.ring[ring_index] |= 1u64 << bit_index;
    }

    /// Checks and marks `counter` atomically; returns `false` for a duplicate
    /// or a packet behind the window.
    pub fn check_and_add(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.add(counter);
        true
    }
}

/// Two-generation salt replay filter matching Go
/// `antireplay.NewMapFilter` (60-second interval in SS2022 inbound), with a
/// count limit. A full filter rejects new salts until a generation expires.
#[derive(Clone, Debug)]
pub struct SaltReplayFilter {
    pool_a: HashSet<Vec<u8>>,
    pool_b: HashSet<Vec<u8>>,
    interval: i64,
    last_clean: Option<i64>,
}

impl Default for SaltReplayFilter {
    fn default() -> Self {
        Self::new(super::SALT_REPLAY_INTERVAL_SECONDS)
    }
}

impl SaltReplayFilter {
    /// Creates a filter with the given rotation interval in seconds. Go uses
    /// 60 seconds for SS2022 TCP salt replay protection.
    pub fn new(interval_seconds: i64) -> Self {
        Self {
            pool_a: HashSet::new(),
            pool_b: HashSet::new(),
            interval: interval_seconds,
            last_clean: None,
        }
    }

    /// Checks whether `salt` is new, recording it in the current pool.
    ///
    /// Returns `true` when the salt is unseen (and records it), `false` for a
    /// duplicate in either pool or when the filter cannot record a new salt.
    /// Pools rotate when `now - last_clean >=
    /// interval`, matching Go `ReplayFilter.Check` with an explicit clock.
    pub fn check(&mut self, salt: &[u8], now: i64) -> bool {
        match self.last_clean {
            None => self.last_clean = Some(now),
            Some(last) if now.saturating_sub(last) >= self.interval => {
                self.pool_b = std::mem::take(&mut self.pool_a);
                self.last_clean = Some(now);
            }
            Some(_) => {}
        }
        if self.len() >= MAX_SALTS
            || self.pool_a.contains(salt)
            || self.pool_b.contains(salt)
            || self.pool_a.try_reserve(1).is_err()
        {
            return false;
        }
        let mut key = Vec::new();
        if key.try_reserve_exact(salt.len()).is_err() {
            return false;
        }
        key.extend_from_slice(salt);
        self.pool_a.insert(key);
        true
    }

    /// Number of salts currently stored across both generations.
    pub fn len(&self) -> usize {
        self.pool_a.len() + self.pool_b.len()
    }

    /// Returns whether no salt is stored.
    pub fn is_empty(&self) -> bool {
        self.pool_a.is_empty() && self.pool_b.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_preserves_replay_records_until_expiration() {
        let mut filter = SaltReplayFilter::default();
        assert!(filter.check(&0usize.to_be_bytes(), 0));
        for i in 1..MAX_SALTS {
            assert!(filter.check(&i.to_be_bytes(), 59));
        }
        let new = MAX_SALTS.to_be_bytes();
        let last = (MAX_SALTS - 1).to_be_bytes();
        assert_eq!(filter.len(), MAX_SALTS);
        assert!(!filter.check(&new, 59));
        assert!(!filter.check(&new, 60));
        // A timestamp of 89 is valid both at 59 and at 119.
        assert!(super::super::validate_timestamp(89, 119).is_ok());
        assert!(!filter.check(&last, 119));
        assert!(!filter.check(&new, 119));
        assert_eq!(filter.len(), MAX_SALTS);
        assert!(super::super::validate_timestamp(89, 120).is_err());
        assert!(filter.check(&new, 120));
        assert!(filter.check(&last, 120));
        assert!(!filter.check(&new, 120));
        assert_eq!(filter.len(), 2);
    }
}
