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
}
