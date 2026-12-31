use std::io;

/// Fills the entire buffer using the OS cryptographic random source.
/// On error the caller must discard the contents of the buffer.
pub fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buffer).map_err(Into::into)
}

/// Draws a uniformly distributed OS-random 16-bit identifier, excluding zero.
pub fn random_nonzero_u16() -> io::Result<u16> {
    loop {
        let mut bytes = [0; 2];
        fill_random(&mut bytes)?;
        let id = u16::from_ne_bytes(bytes);
        if id != 0 {
            return Ok(id);
        }
    }
}

/// Allocates and fills `len` random bytes, propagating allocation and OS errors.
pub fn random_bytes(len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len)?;
    bytes.resize(len, 0);
    fill_random(&mut bytes)?;
    Ok(bytes)
}

/// Draws a uniform OS-random integer from `[from, to)`, matching Go
/// `crypto.RandBetween` including swapped bounds and singleton ranges.
pub fn random_between(from: i64, to: i64) -> io::Result<i64> {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = to as i128 - from as i128;
    if span <= 1 {
        return Ok(from);
    }
    let span = span as u128;
    let zone = 1u128 << 64;
    let limit = zone - (zone % span);
    loop {
        let mut bytes = [0u8; 8];
        fill_random(&mut bytes)?;
        let value = u128::from(u64::from_le_bytes(bytes));
        if value < limit {
            return Ok((from as i128 + (value % span) as i128) as i64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn nonzero_ids_cover_the_wire_range_without_requiring_uniqueness() {
        let ids: HashSet<_> = (0..1024).map(|_| random_nonzero_u16().unwrap()).collect();
        assert!(!ids.contains(&0));
        assert!(ids.len() > 900);
        assert!(ids.iter().any(|id| *id < 4096));
        assert!(ids.iter().any(|id| *id > u16::MAX - 4096));
    }

    #[test]
    fn random_between_uses_a_half_open_range() {
        let mut seen = HashSet::new();
        for _ in 0..2048 {
            let value = random_between(100, 1000).unwrap();
            assert!((100..1000).contains(&value));
            seen.insert(value);
        }
        assert!(seen.len() > 50);
        assert_eq!(random_between(5, 5).unwrap(), 5);
        assert_eq!(random_between(0, 1).unwrap(), 0);
        assert_eq!(random_between(7, 6).unwrap(), 6);
    }
}
