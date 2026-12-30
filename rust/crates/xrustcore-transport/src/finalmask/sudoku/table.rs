//! All layouts encode the same six-bit groups bijectively. Keep the 288
//! Sudoku grids and their unique clues just once, independent of passwords
//! and layout sets. Per key we need only a permutation and its inverse.

use std::{collections::HashMap, sync::LazyLock};

use ring::digest::{SHA256, digest};

use super::{InvalidMask, TransportError};

mod cooked;

const GRIDS: usize = 288;
type Clues = [u8; 4];

struct Patterns {
    encode: Vec<Vec<Clues>>,
    decode: HashMap<Clues, u16>,
}

fn grids(g: &mut [u8; 16], i: usize, out: &mut Vec<[u8; 16]>) {
    if i == 16 {
        out.push(*g);
        return;
    }
    let block = i & 0b1010;
    for v in 1..=4 {
        if (0..4).any(|j| g[(i & 12) + j] == v || g[4 * j + i % 4] == v)
            || [0, 1, 4, 5].into_iter().any(|j| g[block + j] == v)
        {
            continue;
        }
        g[i] = v;
        grids(g, i + 1, out);
        g[i] = 0;
    }
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    let mut all = Vec::with_capacity(GRIDS);
    grids(&mut [0; 16], 0, &mut all);
    let mut encode = vec![vec![]; GRIDS];
    let mut decode = HashMap::new();
    // At fixed positions uniqueness depends only on the four two-bit
    // values. No need for a fresh hash table for each of C(16, 4) subsets.
    for a in 0..13 {
        for b in a + 1..14 {
            for c in b + 1..15 {
                for d in c + 1..16 {
                    let mut counts = [0u16; 256];
                    let key = |g: &[u8; 16]| {
                        [a, b, c, d]
                            .into_iter()
                            .fold(0usize, |n, i| (n << 2) | usize::from(g[i] - 1))
                    };
                    for g in &all {
                        counts[key(g)] += 1;
                    }
                    for (i, g) in all.iter().enumerate() {
                        if counts[key(g)] == 1 {
                            let mut hints = [a, b, c, d].map(|p| ((g[p] - 1) << 4) | p as u8);
                            hints.sort_unstable();
                            encode[i].push(hints);
                            decode.insert(hints, i as u16);
                        }
                    }
                }
            }
        }
    }
    Patterns { encode, decode }
});

pub(super) struct Table {
    order: [u16; GRIDS],
    inverse: [u16; GRIDS],
}

impl Table {
    pub(super) fn new(password: &str) -> Self {
        // Go math/rand.NewSource(int64(binary.BigEndian.Uint64(sha256[:8]))).
        // Only used for wire compatibility, never as an entropy source.
        let hash = digest(&SHA256, password.as_bytes());
        let seed = i64::from_be_bytes(std::array::from_fn(|i| hash.as_ref()[i]));
        let modulus = i32::MAX as i64;
        let mut x = seed.rem_euclid(modulus);
        if x == 0 {
            x = 89_482_311;
        }
        let mut next = || {
            x = (48_271 * x) % modulus;
            x
        };
        for _ in 0..20 {
            next();
        }
        let mut state = cooked::COOKED.map(|v| v ^ (next() << 40) ^ (next() << 20) ^ next());
        let mut tap = 0;
        let mut feed = 607 - 273;
        let mut order = std::array::from_fn(|i| i as u16);
        let mut inverse = [0; GRIDS];
        for n in (2..=GRIDS as u32).rev() {
            // Rand.Shuffle uses the internal int31n, not exported Int31n.
            loop {
                tap = (tap + 606) % 607;
                feed = (feed + 606) % 607;
                state[feed] = state[feed].wrapping_add(state[tap]);
                let product = u64::from((state[feed] >> 31) as u32) * u64::from(n);
                if product as u32 >= n.wrapping_neg() % n {
                    order.swap(n as usize - 1, (product >> 32) as usize);
                    break;
                }
            }
        }
        for (i, &id) in order.iter().enumerate() {
            inverse[id as usize] = i as u16;
        }
        Self { order, inverse }
    }

    pub(super) fn encode(&self, byte: u8) -> Clues {
        let choices = &PATTERNS.encode[self.order[byte as usize] as usize];
        let mut hints = choices[fastrand::usize(..choices.len())];
        fastrand::shuffle(&mut hints);
        hints
    }

    pub(super) fn decode(&self, mut hints: Clues) -> Option<u8> {
        hints.sort_unstable();
        let grid = *PATTERNS.decode.get(&hints)?;
        u8::try_from(self.inverse[grid as usize]).ok()
    }
}

pub(super) struct Layout {
    pub encode: [u8; 64],
    pub decode: [Option<u8>; 256],
    pub marker: u8,
    pub padding: Vec<u8>,
}

impl Layout {
    pub(super) fn new(ascii: bool, pattern: &str) -> Result<Self, TransportError> {
        let (encode, mut padding, marker) = if ascii {
            let map = std::array::from_fn(|i| if i == 63 { b'\n' } else { 0x40 | i as u8 });
            (map, (0x20..=0x3f).collect(), 0x3f)
        } else if pattern.is_empty() {
            let map = std::array::from_fn(|i| (((i & 0x30) << 1) | (i & 15)) as u8);
            let pad = (0..8).flat_map(|i| [0x80 + i, 0x10 + i]).collect();
            (map, pad, 0x80)
        } else {
            let bits = |ch| {
                pattern
                    .bytes()
                    .enumerate()
                    .filter(|&(_, b)| b == ch)
                    .map(|(i, _)| 128u8 >> i)
                    .collect::<Vec<_>>()
            };
            const BAD: TransportError = InvalidMask("Sudoku layout requires 2 x, 2 p, 4 v");
            if pattern.len() != 8 {
                return Err(BAD);
            }
            let (x, mut p, v) = (bits(b'x'), bits(b'p'), bits(b'v'));
            if (x.len(), p.len(), v.len()) != (2, 2, 4) {
                return Err(BAD);
            }
            p.extend(v);
            let mask = x[0] | x[1];
            let map =
                std::array::from_fn(|group| {
                    p.iter().enumerate().fold(mask, |n, (j, bit)| {
                        if group & (32 >> j) != 0 { n | bit } else { n }
                    })
                });
            let pad: Vec<_> = (0..=u8::MAX)
                .filter(|&b| (b & mask).count_ones() == 1 && b.count_ones() >= 5)
                .collect();
            let marker = *pad.first().ok_or(BAD)?;
            (map, pad, marker)
        };
        let mut decode = [None; 256];
        for (i, &b) in encode.iter().enumerate() {
            decode[b as usize] = Some(i as u8);
        }
        // Keep the marker at index 0 so packed padding can skip it.
        if ascii {
            padding.rotate_right(1);
        }
        Ok(Self {
            encode,
            decode,
            marker,
            padding,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_grid_has_unique_decodable_clues() {
        assert_eq!(PATTERNS.encode.len(), GRIDS);
        for (id, patterns) in PATTERNS.encode.iter().enumerate() {
            assert!(!patterns.is_empty());
            for p in patterns {
                assert_eq!(PATTERNS.decode[p], id as u16);
            }
        }
    }
}
