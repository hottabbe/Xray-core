//! Recyclable byte buffers and bounded Tokio I/O primitives.

mod io;
mod multi;
mod pool;
mod wrappers;

pub use io::{Link, copy};
pub use multi::MultiBuf;
pub use pool::{FrozenBuf, Pool, PooledBuf};
pub use wrappers::{ByteCounters, Counted, IdleTimeout};

/// Capacity in bytes of a regular buffer, matching `common/buf.Size`.
pub const BUFFER_SIZE: usize = 8 * 1024;

/// Minimum number of empty regular buffers needed to hold `len` bytes.
pub const fn buffers_for(len: usize) -> usize {
    len.div_ceil(BUFFER_SIZE)
}

#[cfg(test)]
mod tests {
    use super::buffers_for;

    #[test]
    fn counts_partial_buffers_without_overflow() {
        assert_eq!(buffers_for(0), 0);
        assert_eq!(buffers_for(8192), 1);
        assert_eq!(buffers_for(8193), 2);
        assert_eq!(buffers_for(usize::MAX), usize::MAX / 8192 + 1);
    }
}
