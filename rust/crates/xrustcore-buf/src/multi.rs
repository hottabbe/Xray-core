use std::{collections::VecDeque, io, io::IoSlice};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{Pool, PooledBuf};

/// An ordered chain of nonempty pooled byte windows with constant-time length.
#[derive(Debug, Default)]
pub struct MultiBuf {
    parts: VecDeque<PooledBuf>,
    len: usize,
}

impl MultiBuf {
    /// Creates an empty chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of bytes, not the number of parts.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether there are any bytes left.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Iterates over byte slices in wire order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.parts.iter().map(PooledBuf::as_slice)
    }

    /// Appends a window, recycling it immediately if empty.
    pub fn push(&mut self, part: PooledBuf) {
        if !part.is_empty() {
            self.len += part.len();
            self.parts.push_back(part);
        }
    }

    /// Appends all windows from `other` without copying payload bytes.
    pub fn merge(&mut self, mut other: Self) {
        self.parts.append(&mut other.parts);
        self.len += other.len;
    }

    /// Returns the prefix of up to `at` bytes, keeping the suffix.
    pub fn split_to(&mut self, at: usize) -> Self {
        if at >= self.len {
            return std::mem::take(self);
        }
        let mut prefix = Self::new();
        while prefix.len < at {
            let Some(front) = self.parts.front_mut() else {
                break;
            };
            let needed = at - prefix.len;
            if needed < front.len() {
                prefix.push(front.split_to(needed));
            } else if let Some(part) = self.parts.pop_front() {
                prefix.push(part);
            }
        }
        self.len -= prefix.len;
        prefix
    }

    /// Partitions the chain without copying payload, clamping `at` to the length.
    pub fn split_at(mut self, at: usize) -> (Self, Self) {
        (self.split_to(at), self)
    }

    /// Reads one chunk into a newly checked-out buffer and appends it.
    /// Returns zero at EOF.
    pub async fn read_buf<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        pool: &Pool,
    ) -> io::Result<usize> {
        let mut part = pool.get()?;
        let n = part.read_from(reader).await?;
        self.push(part);
        Ok(n)
    }

    /// Writes up to sixteen parts with one vectored call and consumes only
    /// the accepted prefix. A zero write on nonempty input is `WriteZero`.
    pub async fn write_vectored<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        writer: &mut W,
    ) -> io::Result<usize> {
        if self.is_empty() {
            return Ok(0);
        }
        let mut slices = [IoSlice::new(&[]); 16];
        let n_slices = self.parts.len().min(slices.len());
        for (slice, part) in slices.iter_mut().zip(self.iter()) {
            *slice = IoSlice::new(part);
        }
        let n = writer.write_vectored(&slices[..n_slices]).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        if n > slices[..n_slices]
            .iter()
            .map(|slice| slice.len())
            .sum::<usize>()
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        self.len -= n;
        let mut remaining = n;
        while let Some(front) = self.parts.front_mut() {
            if remaining < front.len() {
                front.advance(remaining);
                break;
            }
            remaining -= front.len();
            self.parts.pop_front();
        }
        Ok(n)
    }

    /// Writes all remaining bytes, retaining any unwritten suffix on error.
    /// Does not flush or close the writer.
    pub async fn write_all<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        writer: &mut W,
    ) -> io::Result<()> {
        while !self.is_empty() {
            self.write_vectored(writer).await?;
        }
        Ok(())
    }
}

impl IntoIterator for MultiBuf {
    type Item = PooledBuf;
    type IntoIter = std::collections::vec_deque::IntoIter<PooledBuf>;

    fn into_iter(self) -> Self::IntoIter {
        self.parts.into_iter()
    }
}
