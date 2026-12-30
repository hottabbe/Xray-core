//! Go-compatible VMess behavior-seed limited drainer.
//!
//! Mirrors `common/drain/drainer.go`, `common/dice/dice.go`,
//! `proxy/vmess/validator.go` and the behavior-seed derivations in
//! `proxy/vmess/{inbound,outbound}`. On invalid AEAD headers Go reads a
//! deterministic, behavior-seeded number of remaining bytes before closing the
//! connection (limited to raw TCP/Unix on the server). This module reproduces
//! the Go `math/rand` deterministic generator and CRC64/HMAC seed derivation
//! exactly so the drained byte counts match the Go reference.

use std::{io, sync::LazyLock};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::VmessUser;

#[path = "cooked.rs"]
mod cooked;

const RNG_LEN: usize = 607;
const RNG_TAP: usize = 273;
const RNG_MASK: u64 = (1u64 << 63) - 1;
const INT32_MAX: i32 = i32::MAX;

/// Client drainer foundation (`18`: AEAD response header length block).
pub const CLIENT_DRAIN_FOUNDATION: i32 = 18;
/// Server drainer foundation (`16 + 38`: AuthID plus fixed plaintext header).
pub const SERVER_DRAIN_FOUNDATION: i32 = 16 + 38;
/// Go `maxBaseDrainSize`.
pub const MAX_BASE_DRAIN_SIZE: i32 = 3266;
/// Go `maxRandDrain`.
pub const MAX_RAND_DRAIN: i32 = 64;

const CRC64_ISO: u64 = 0xD800_0000_0000_0000;
const CRC64_ECMA: u64 = 0xC96C_5795_D787_0F42;

pub(crate) struct GoRand {
    tap: usize,
    feed: usize,
    vec: [i64; RNG_LEN],
}

fn seedrand(x: i32) -> i32 {
    const A: i32 = 48_271;
    const Q: i32 = 44_488;
    const R: i32 = 3_399;
    let hi = x / Q;
    let lo = x % Q;
    let mut value = A * lo - R * hi;
    if value < 0 {
        value += INT32_MAX;
    }
    value
}

impl GoRand {
    /// Mirrors `math/rand.NewSource(seed).(*rngSource).Seed(seed)`.
    pub(crate) fn new(seed: i64) -> Self {
        let tap = 0usize;
        let feed = RNG_LEN - RNG_TAP;
        let mut seed = seed % i64::from(INT32_MAX);
        if seed < 0 {
            seed += i64::from(INT32_MAX);
        }
        if seed == 0 {
            seed = 89_482_311;
        }
        let mut x = seed as i32;
        let mut vec = [0i64; RNG_LEN];
        for i in -20..RNG_LEN as i32 {
            x = seedrand(x);
            if i >= 0 {
                let mut value = i64::from(x) << 40;
                x = seedrand(x);
                value ^= i64::from(x) << 20;
                x = seedrand(x);
                value ^= i64::from(x);
                value ^= cooked::COOKED[i as usize];
                vec[i as usize] = value;
            }
        }
        Self { tap, feed, vec }
    }

    fn uint64(&mut self) -> u64 {
        self.tap = if self.tap == 0 {
            RNG_LEN - 1
        } else {
            self.tap - 1
        };
        self.feed = if self.feed == 0 {
            RNG_LEN - 1
        } else {
            self.feed - 1
        };
        let value = self.vec[self.feed].wrapping_add(self.vec[self.tap]);
        self.vec[self.feed] = value;
        value as u64
    }

    fn int63(&mut self) -> i64 {
        (self.uint64() & RNG_MASK) as i64
    }

    fn int31(&mut self) -> i32 {
        (self.int63() >> 32) as i32
    }

    /// Mirrors `(*rand.Rand).Int31n(int32(n))`.
    fn int31n(&mut self, n: i32) -> i32 {
        if n <= 1 {
            return 0;
        }
        if n & (n - 1) == 0 {
            return self.int31() & (n - 1);
        }
        let max = ((1i64 << 31) - 1 - ((1i64 << 31) % i64::from(n as u32))) as i32;
        let mut value = self.int31();
        while value > max {
            value = self.int31();
        }
        value % n
    }

    /// Mirrors `DeterministicDice.Roll`: `Roll(1)` does not consume the RNG.
    fn roll(&mut self, n: i32) -> i32 {
        if n <= 1 { 0 } else { self.int31n(n) }
    }
}

fn crc64_table(poly: u64) -> [u64; 256] {
    let mut table = [0u64; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut crc = index as u64;
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
        }
        *slot = crc;
    }
    table
}

static CRC64_ISO_TABLE: LazyLock<[u64; 256]> = LazyLock::new(|| crc64_table(CRC64_ISO));
static CRC64_ECMA_TABLE: LazyLock<[u64; 256]> = LazyLock::new(|| crc64_table(CRC64_ECMA));

fn crc64_update(crc: u64, table: &[u64; 256], data: &[u8]) -> u64 {
    let mut crc = !crc;
    for &byte in data {
        let index = ((crc as u8) ^ byte) as usize;
        crc = table[index] ^ (crc >> 8);
    }
    !crc
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        padded[..32].copy_from_slice(&digest);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for ((inner, outer), key) in inner_pad
        .iter_mut()
        .zip(outer_pad.iter_mut())
        .zip(padded.iter())
    {
        *inner ^= *key;
        *outer ^= *key;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// Computes Go VMess client outbound behavior seed:
/// `crc64.ISO(HMAC-SHA256("VMessBF", user_id))`.
pub fn client_behavior_seed(user_id: &[u8; 16]) -> i64 {
    let digest = hmac_sha256(b"VMessBF", user_id);
    crc64_update(0, &CRC64_ISO_TABLE, &digest) as i64
}

/// Computes Go `TimedUserValidator` behavior seed over users in config order:
/// repeated `crc64.Update(seed, ECMA, HMAC-SHA256("VMESSBSKDF", id))`.
pub fn server_behavior_seed<'a>(users: impl IntoIterator<Item = &'a VmessUser>) -> u64 {
    let mut seed = 0u64;
    for user in users {
        let digest = hmac_sha256(b"VMESSBSKDF", &user.id);
        seed = crc64_update(seed, &CRC64_ECMA_TABLE, &digest);
    }
    seed
}

/// Error returned by [`BehaviorSeedLimitedDrainer::drain`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DrainError {
    /// Go's `"drained connection"`: the full drain size was read.
    #[error("drained connection")]
    Drained,
    /// Go's `"unable to drain connection"`: EOF or I/O failure occurred early.
    #[error("unable to drain connection: {0}")]
    Unable(io::ErrorKind),
}

/// Deterministic/limited byte drainer matching Go
/// `BehaviorSeedLimitedDrainer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BehaviorSeedLimitedDrainer {
    drain_size: i64,
}

impl BehaviorSeedLimitedDrainer {
    /// Creates a drainer with Go's deterministic rolls and an injected random
    /// roll (for tests and callers that manage randomness).
    pub fn with_random_roll(
        behavior_seed: i64,
        foundation: i32,
        max_base_drain_size: i32,
        max_rand_drain: i32,
        random_roll: i32,
    ) -> Self {
        let mut dice = GoRand::new(behavior_seed);
        let base = dice.roll(max_base_drain_size);
        let rand_drain_max = dice.roll(max_rand_drain) + 1;
        let rolled = if rand_drain_max <= 1 {
            0
        } else {
            random_roll.rem_euclid(rand_drain_max)
        };
        Self {
            drain_size: i64::from(foundation) + i64::from(base) + i64::from(rolled),
        }
    }

    /// Creates a drainer using OS-independent `fastrand` for Go's global
    /// `dice.Roll(RandDrainMax)`.
    pub fn new(
        behavior_seed: i64,
        foundation: i32,
        max_base_drain_size: i32,
        max_rand_drain: i32,
    ) -> Self {
        let mut dice = GoRand::new(behavior_seed);
        let base = dice.roll(max_base_drain_size);
        let rand_drain_max = dice.roll(max_rand_drain) + 1;
        let rolled = if rand_drain_max <= 1 {
            0
        } else {
            i32::try_from(fastrand::usize(..rand_drain_max as usize)).unwrap_or(0)
        };
        Self {
            drain_size: i64::from(foundation) + i64::from(base) + i64::from(rolled),
        }
    }

    /// Go client drainer: `Foundation=18, maxBase=3266, maxRand=64`.
    pub fn client(behavior_seed: i64) -> Self {
        Self::new(
            behavior_seed,
            CLIENT_DRAIN_FOUNDATION,
            MAX_BASE_DRAIN_SIZE,
            MAX_RAND_DRAIN,
        )
    }

    /// Go server drainer: `Foundation=16+38, maxBase=3266, maxRand=64`.
    pub fn server(behavior_seed: i64) -> Self {
        Self::new(
            behavior_seed,
            SERVER_DRAIN_FOUNDATION,
            MAX_BASE_DRAIN_SIZE,
            MAX_RAND_DRAIN,
        )
    }

    /// Remaining bytes to drain (may be negative after acknowledgements, as in
    /// Go).
    pub const fn remaining(&self) -> i64 {
        self.drain_size
    }

    /// Mirrors `AcknowledgeReceive(size)`: bytes already consumed from the
    /// connection count against the deterministic drain size.
    pub fn acknowledge_receive(&mut self, size: usize) {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        self.drain_size = self.drain_size.saturating_sub(size);
    }

    /// Mirrors Go `Drain(reader)`: returns `Ok(())` only when nothing remains
    /// to drain, `Err(Drained)` after reading the remaining bytes exactly, and
    /// `Err(Unable(kind))` on EOF or I/O failure.
    pub async fn drain<R>(&mut self, reader: &mut R) -> Result<(), DrainError>
    where
        R: AsyncRead + Unpin,
    {
        if self.drain_size <= 0 {
            return Ok(());
        }
        let mut remaining = self.drain_size;
        let mut scratch = [0u8; 4096];
        while remaining > 0 {
            let want = usize::try_from(remaining.min(scratch.len() as i64)).unwrap_or(0);
            match reader.read(&mut scratch[..want]).await {
                Ok(0) => return Err(DrainError::Unable(io::ErrorKind::UnexpectedEof)),
                Ok(read) => remaining -= i64::try_from(read).unwrap_or(0),
                Err(error) => return Err(DrainError::Unable(error.kind())),
            }
        }
        self.drain_size = 0;
        Err(DrainError::Drained)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(text: &str) -> [u8; 16] {
        *super::super::Uuid::parse(text).unwrap().as_bytes()
    }

    #[test]
    fn matches_go_random_and_seed_vectors() {
        for (seed, expected) in [
            (0i64, (402, 18, 0)),
            (1, (1801, 15, 0)),
            (-1, (1875, 48, 0)),
            (12_345, (1325, 31, 0)),
            (1_925_258_511_682_628_623, (2735, 44, 0)),
        ] {
            let mut dice = GoRand::new(seed);
            assert_eq!(
                (dice.roll(3266), dice.roll(64), dice.roll(1)),
                expected,
                "seed {seed}"
            );
        }
        let id = uuid("7ac4c931-134f-4380-930d-e3b003600b29");
        assert_eq!(client_behavior_seed(&id), 1_925_258_511_682_628_623);
        let other = uuid("27848739-7e62-4138-9fd3-098a63964b6b");
        let single = server_behavior_seed([&VmessUser::new(id)]);
        assert_eq!(single, 6_360_756_227_874_108_135);
        let two = server_behavior_seed([&VmessUser::new(id), &VmessUser::new(other)]);
        assert_eq!(two, 4_920_822_974_152_802_866);
    }

    #[tokio::test]
    async fn drain_reads_exact_remaining_and_releases_on_eof() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut drainer = BehaviorSeedLimitedDrainer::new(0, 10, 1, 1);
        assert_eq!(drainer.remaining(), 10);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            server.write_all(&[0x5a; 10]).await.unwrap();
            server.flush().await.unwrap();
        });
        assert_eq!(drainer.drain(&mut client).await, Err(DrainError::Drained));
        writer.await.unwrap();
        assert_eq!(drainer.remaining(), 0);

        let (mut client, mut server) = tokio::io::duplex(64);
        let mut drainer = BehaviorSeedLimitedDrainer::new(0, 10, 1, 1);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            server.write_all(&[0x5a; 3]).await.unwrap();
            server.shutdown().await.unwrap();
        });
        assert_eq!(
            drainer.drain(&mut client).await,
            Err(DrainError::Unable(io::ErrorKind::UnexpectedEof))
        );
        writer.await.unwrap();

        let (mut client, _server) = tokio::io::duplex(4);
        let mut drainer = BehaviorSeedLimitedDrainer::new(0, 10, 1, 1);
        drainer.acknowledge_receive(10);
        assert_eq!(drainer.drain(&mut client).await, Ok(()));
    }

    #[test]
    fn drain_size_and_acknowledgement_match_go() {
        let id = uuid("7ac4c931-134f-4380-930d-e3b003600b29");
        let seed = client_behavior_seed(&id);
        let drainer = BehaviorSeedLimitedDrainer::with_random_roll(seed, 18, 3266, 64, 26);
        // deterministic base roll is 2735; rand drain max is 44 + 1 = 45.
        assert_eq!(drainer.remaining(), 18 + 2735 + 26);
        let mut drainer = drainer;
        drainer.acknowledge_receive(100);
        assert_eq!(drainer.remaining(), 18 + 2735 + 26 - 100);
        drainer.acknowledge_receive(100_000);
        assert!(drainer.remaining() < 0);
    }
}
