//! Small deterministic PRNG, bounded mutation corpus and panic-reporting loop.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

/// xorshift64* generator with explicit seeding. Deterministic across platforms.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform value in `0..n`; `n == 0` returns zero.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.fill(&mut out);
        out
    }
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn from_hex(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert!(bytes.len().is_multiple_of(2), "hex string has odd length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
        out.push(hi << 4 | lo);
    }
    out
}

const INTERESTING_BYTES: [u8; 24] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x07, 0x08, 0x0f, 0x10, 0x11, 0x16, 0x17, 0x1f, 0x20, 0x2f, 0x30,
    0x3f, 0x7f, 0x80, 0x81, 0xfe, 0xff, b'\r', b'\n',
];

/// Produce one bounded mutation of `seeds` (or random bytes when the corpus is
/// empty). The result is always at most `max_len` bytes.
pub fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], max_len: usize) -> Vec<u8> {
    let max_len = max_len.max(1);
    let mut data = if !seeds.is_empty() && rng.below(10) < 8 {
        seeds[rng.below(seeds.len())].clone()
    } else {
        let len = rng.below(max_len + 1);
        rng.bytes(len)
    };
    let ops = 1 + rng.below(5);
    for _ in 0..ops {
        match rng.below(11) {
            0 if !data.is_empty() => {
                let index = rng.below(data.len());
                data[index] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let index = rng.below(data.len());
                data[index] = INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())];
            }
            2 if data.len() < max_len => {
                let index = rng.below(data.len() + 1);
                let byte = if rng.below(2) == 0 {
                    INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())]
                } else {
                    rng.byte()
                };
                data.insert(index, byte);
            }
            3 if !data.is_empty() => {
                let start = rng.below(data.len());
                let max_delete = (data.len() - start).min(1 + rng.below(16));
                let count = 1 + rng.below(max_delete);
                data.drain(start..start + count);
            }
            4 if !data.is_empty() && data.len() < max_len => {
                let start = rng.below(data.len());
                let count = (1 + rng.below(16)).min(data.len() - start);
                let piece = data[start..start + count].to_vec();
                let at = rng.below(data.len() + 1);
                let room = max_len - data.len();
                let piece = &piece[..piece.len().min(room)];
                data.splice(at..at, piece.iter().copied());
            }
            5 if data.len() > 1 => {
                let len = rng.below(data.len());
                data.truncate(len);
            }
            6 => {
                let byte = if rng.below(2) == 0 {
                    INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())]
                } else {
                    rng.byte()
                };
                let extra = 1 + rng.below(8);
                let room = max_len.saturating_sub(data.len());
                data.extend(std::iter::repeat_n(byte, extra.min(room)));
            }
            7 if !seeds.is_empty() => {
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let at = rng.below(data.len() + 1);
                    let start = rng.below(other.len());
                    let count = (1 + rng.below(24)).min(other.len() - start);
                    let room = max_len.saturating_sub(data.len());
                    let piece = &other[start..start + count.min(room)];
                    data.splice(at..at, piece.iter().copied());
                }
            }
            8 if data.len() >= 2 => {
                let a = rng.below(data.len());
                let b = rng.below(data.len());
                data.swap(a, b);
            }
            9 if data.len() >= 2 => {
                let index = rng.below(data.len() - 1);
                data[index..index + 2].copy_from_slice(&[0x00, 0xff]);
            }
            10 if !data.is_empty() => {
                let index = rng.below(data.len());
                data[index] = data[index].wrapping_add(1);
            }
            _ => {}
        }
    }
    data.truncate(max_len);
    data
}

/// Environment override for per-target iteration counts.
pub fn iterations(default: usize) -> usize {
    std::env::var("XRUSTCORE_FUZZ_ITERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(default)
}

/// Runs `target` on deterministic mutations of `seeds`. Panics with the target
/// name, iteration and input hex if the target panics. Returns the number of
/// iterations and elapsed time.
pub fn run<F>(
    name: &str,
    seed: u64,
    count: usize,
    max_len: usize,
    seeds: &[Vec<u8>],
    mut target: F,
) -> (usize, Duration)
where
    F: FnMut(&[u8]),
{
    let started = Instant::now();
    let mut rng = Rng::new(seed);
    for index in 0..count {
        let input = mutate(&mut rng, seeds, max_len);
        let result = catch_unwind(AssertUnwindSafe(|| target(&input)));
        if result.is_err() {
            panic!(
                "fuzz target {name} failed at iteration {index}/{count}, len={} input={}",
                input.len(),
                hex(&input)
            );
        }
    }
    (count, started.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prng_is_deterministic_and_mutations_are_bounded() {
        let mut left = Rng::new(42);
        let mut right = Rng::new(42);
        for _ in 0..16 {
            assert_eq!(left.next_u64(), right.next_u64());
        }
        let seeds = vec![b"hello".to_vec(), vec![0; 64], Vec::new()];
        let mut rng = Rng::new(7);
        for _ in 0..1000 {
            let input = mutate(&mut rng, &seeds, 32);
            assert!(input.len() <= 32);
        }
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0u8, 1, 0x7f, 0x80, 0xff];
        assert_eq!(from_hex(&hex(&bytes)), bytes);
    }
}
