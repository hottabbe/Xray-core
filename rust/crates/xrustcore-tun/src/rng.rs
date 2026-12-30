//! Small deterministic PRNG for ISNs, ephemeral ports, IP IDs and TCP timestamps.

/// SplitMix64 generator. Not cryptographic; used only for protocol
/// unpredictability and deterministic tests.
pub(crate) struct Rng {
    state: u64,
}

impl Rng {
    pub(crate) fn new(seed: Option<u64>) -> Self {
        let seed = seed.unwrap_or_else(|| {
            let mut bytes = [0u8; 8];
            if xrustcore_util::fill_random(&mut bytes).is_err() {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_nanos() as u64)
                    .unwrap_or(0x9e37_79b9_7f4a_7c15);
                bytes = nanos.to_le_bytes();
            }
            u64::from_le_bytes(bytes)
        });
        Self {
            state: seed ^ 0xa076_1d64_78bd_642f,
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_with_seed() {
        let mut a = Rng::new(Some(42));
        let mut b = Rng::new(Some(42));
        let mut c = Rng::new(Some(43));
        assert_eq!(a.next_u64(), b.next_u64());
        assert_ne!(a.next_u64(), c.next_u64());
        assert_ne!(a.next_u32(), a.next_u32());
    }
}
