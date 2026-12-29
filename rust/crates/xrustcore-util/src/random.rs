use std::io;

/// Fills the entire buffer using the OS cryptographic random source.
/// On error the caller must discard the contents of the buffer.
pub fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buffer).map_err(Into::into)
}

/// Allocates and fills `len` random bytes, propagating allocation and OS errors.
pub fn random_bytes(len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len)?;
    bytes.resize(len, 0);
    fill_random(&mut bytes)?;
    Ok(bytes)
}
