use std::{
    fmt, io,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::BUFFER_SIZE;

/// Thread-safe, bounded cache of fixed-size byte allocations.
#[derive(Clone)]
pub struct Pool(Arc<PoolInner>);

struct PoolInner {
    size: usize,
    max_cached: usize,
    free: Mutex<Vec<Vec<u8>>>,
}

impl Default for Pool {
    fn default() -> Self {
        Self::with_size(BUFFER_SIZE, 64)
    }
}

impl Pool {
    /// Creates a cache with the given allocation size and retention limit.
    /// A zero retention limit disables caching.
    pub fn new(size: NonZeroUsize, max_cached: usize) -> Self {
        Self::with_size(size.get(), max_cached)
    }

    fn with_size(size: usize, max_cached: usize) -> Self {
        Self(Arc::new(PoolInner {
            size,
            max_cached,
            free: Mutex::new(Vec::new()),
        }))
    }

    /// Number of bytes in each allocation.
    pub fn buffer_size(&self) -> usize {
        self.0.size
    }

    /// Obtains an empty buffer with no reserved prefix.
    pub fn get(&self) -> io::Result<PooledBuf> {
        self.get_with_headroom(0)
    }

    /// Obtains an empty buffer reserving `headroom` bytes for prepending.
    pub fn get_with_headroom(&self, headroom: usize) -> io::Result<PooledBuf> {
        if headroom > self.0.size {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let cached = self.0.free.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let bytes = match cached {
            Some(bytes) => bytes,
            None => {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(self.0.size)
                    .map_err(io::Error::other)?;
                bytes.resize(self.0.size, 0);
                bytes
            }
        };
        Ok(PooledBuf {
            storage: Storage::Owned(Slot {
                bytes,
                pool: self.clone(),
            }),
            lower: 0,
            start: headroom,
            end: headroom,
            upper: self.0.size,
        })
    }
}

struct Slot {
    bytes: Vec<u8>,
    pool: Pool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut free = self.pool.0.free.lock().unwrap_or_else(|e| e.into_inner());
        if free.len() < self.pool.0.max_cached && free.try_reserve(1).is_ok() {
            free.push(std::mem::take(&mut self.bytes));
        }
    }
}

#[derive(Default)]
enum Storage {
    #[default]
    Empty,
    Owned(Slot),
    Shared(Arc<Slot>),
}

/// A byte window that returns its allocation to the pool on last drop.
///
/// Interior splits share the allocation without copying payload bytes. Neither
/// window can mutate the allocation while the other exists. Unsplit buffers
/// require no reference-counted allocation of their own.
#[derive(Default)]
pub struct PooledBuf {
    storage: Storage,
    lower: usize,
    start: usize,
    end: usize,
    upper: usize,
}

impl PooledBuf {
    /// Number of visible bytes.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether this window contains no visible bytes.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Available prefix space within this window.
    pub fn headroom(&self) -> usize {
        self.start - self.lower
    }

    /// Available suffix space within this window.
    pub fn tailroom(&self) -> usize {
        self.upper - self.end
    }

    /// Borrows the visible bytes.
    pub fn as_slice(&self) -> &[u8] {
        let slot = match &self.storage {
            Storage::Empty => return &[],
            Storage::Owned(slot) => slot,
            Storage::Shared(slot) => slot,
        };
        &slot.bytes[self.start..self.end]
    }

    /// Borrows the visible bytes mutably, returning `None` if shared.
    pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        let range = self.start..self.end;
        match self.storage {
            Storage::Empty => Some(&mut []),
            _ => self.slot_mut().ok().map(|slot| &mut slot.bytes[range]),
        }
    }

    /// Prepends bytes. Returns `InvalidInput` for insufficient headroom or
    /// `WouldBlock` while the allocation is shared.
    pub fn prepend(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > self.headroom() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let end = self.start;
        let start = end - data.len();
        self.slot_mut()?.bytes[start..end].copy_from_slice(data);
        self.start = start;
        Ok(())
    }

    /// Appends bytes. Returns `InvalidInput` for insufficient tailroom or
    /// `WouldBlock` while the allocation is shared.
    pub fn extend_from_slice(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > self.tailroom() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let start = self.end;
        let end = start + data.len();
        self.slot_mut()?.bytes[start..end].copy_from_slice(data);
        self.end = end;
        Ok(())
    }

    /// Appends one read into the unused suffix without allocating or copying.
    /// Returns zero at EOF or when the buffer is full.
    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<usize> {
        if self.tailroom() == 0 {
            return Ok(0);
        }
        let range = self.end..self.upper;
        let n = reader.read(&mut self.slot_mut()?.bytes[range]).await?;
        self.end += n;
        Ok(n)
    }

    fn slot_mut(&mut self) -> io::Result<&mut Slot> {
        match &mut self.storage {
            Storage::Owned(slot) => Some(slot),
            Storage::Shared(slot) => Arc::get_mut(slot),
            Storage::Empty => None,
        }
        .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
    }

    /// Advances the start by at most `at` bytes, without copying.
    pub fn advance(&mut self, at: usize) {
        self.start += at.min(self.len());
    }

    pub(crate) fn reset(&mut self) {
        self.start = self.lower;
        self.end = self.lower;
    }

    /// Returns the prefix of up to `at` bytes and keeps the suffix in `self`.
    pub fn split_to(&mut self, at: usize) -> Self {
        if at == 0 {
            return Self::default();
        }
        if at >= self.len() {
            return std::mem::take(self);
        }
        let suffix = self.split_off(at);
        std::mem::replace(self, suffix)
    }

    /// Returns the suffix after `at` bytes and keeps the prefix in `self`.
    /// Indices past the end return an empty buffer.
    pub fn split_off(&mut self, at: usize) -> Self {
        if at >= self.len() {
            return Self::default();
        }
        if at == 0 {
            return std::mem::take(self);
        }
        let shared = match std::mem::take(&mut self.storage) {
            Storage::Owned(slot) => Arc::new(slot),
            Storage::Shared(slot) => slot,
            Storage::Empty => return Self::default(),
        };
        let mid = self.start + at;
        let upper = std::mem::replace(&mut self.upper, mid);
        let end = std::mem::replace(&mut self.end, mid);
        self.storage = Storage::Shared(shared.clone());
        Self {
            storage: Storage::Shared(shared),
            lower: mid,
            start: mid,
            end,
            upper,
        }
    }

    /// Consumes the buffer and makes its contents read-only.
    pub fn freeze(self) -> FrozenBuf {
        FrozenBuf(self)
    }
}

impl fmt::Debug for PooledBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledBuf")
            .field("len", &self.len())
            .field("headroom", &self.headroom())
            .field("tailroom", &self.tailroom())
            .finish()
    }
}

impl AsRef<[u8]> for PooledBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Immutable view retaining ownership of a pooled allocation.
#[derive(Debug)]
pub struct FrozenBuf(PooledBuf);

impl AsRef<[u8]> for FrozenBuf {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}
