//! h2 strips pseudo fields and the truncation flag from trailers before
//! RecvStream sees them. Track decoded sizes and field kinds only, including
//! indexed repeats (xnet TestHrayResponseTrailerLimit). Never store peer
//! values in this table or expose them as HTTP fields.
use std::{borrow::Cow, collections::VecDeque};

use super::{NAMES, VALUES};
use crate::chimera::h2::{END_HEADERS, END_STREAM, HEADERS, PADDED};

const COMPRESSION_ERROR: u32 = 9;

#[derive(Clone, Copy)]
struct Name {
    len: usize,
    invalid_trailer: bool,
    status: bool,
}

impl Name {
    fn new(name: &[u8]) -> Self {
        Self {
            len: name.len(),
            // h2 allows "te: trailers" on a message; xnet disallows
            // TE in the trailers themselves, regardless of its value.
            invalid_trailer: name.starts_with(b":") || name == b"te",
            status: name == b":status",
        }
    }

    fn entry(self, value: &[u8]) -> Entry {
        Entry {
            name: self,
            size: 32 + self.len + value.len(),
            informational: self.status && value.starts_with(b"1"),
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    name: Name,
    size: usize,
    informational: bool,
}

fn number(src: &mut &[u8], bits: u8) -> Option<usize> {
    let mask = (1 << bits) - 1;
    let mut n = usize::from(src.split_off_first()? & mask);
    if n < usize::from(mask) {
        return Some(n);
    }
    for shift in (0..usize::BITS).step_by(7) {
        let b = *src.split_off_first()?;
        let part = usize::from(b & 127);
        if part > (usize::MAX >> shift) {
            return None;
        }
        n = n.checked_add(part << shift)?;
        if b < 128 {
            return Some(n);
        }
    }
    None
}

fn string<'a>(src: &mut &'a [u8]) -> Option<Cow<'a, [u8]>> {
    let encoded = *src.first()? >= 128;
    let n = number(src, 7)?;
    let bytes = src.split_off(..n)?;
    if !encoded {
        return Some(Cow::Borrowed(bytes));
    }
    let mut output = Vec::new();
    httlib_huffman::decode(bytes, &mut output, httlib_huffman::DecoderSpeed::FourBits).ok()?;
    Some(Cow::Owned(output))
}

#[derive(Default)]
pub(in crate::chimera::h2) struct Summary {
    pub(in crate::chimera::h2) size: usize,
    pub(in crate::chimera::h2) invalid_trailer: bool,
    pub(in crate::chimera::h2) informational: bool,
    pub(in crate::chimera::h2) end: bool,
}

pub(in crate::chimera::h2) struct Inspector {
    table: VecDeque<Entry>,
    used: usize,
    max: usize,
    partial: Vec<u8>,
    end: bool,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            used: 0,
            max: 4096,
            partial: Vec::new(),
            end: false,
        }
    }
}

impl Inspector {
    fn get(&self, n: usize) -> Option<Entry> {
        match n {
            0 => None,
            n if n < NAMES.len() => Some(
                Name::new(NAMES[n].as_bytes())
                    .entry(VALUES.get(n).copied().unwrap_or("").as_bytes()),
            ),
            n => self.table.get(n - NAMES.len()).copied(),
        }
    }

    fn trim(&mut self) {
        while self.used > self.max {
            let Some(entry) = self.table.pop_back() else {
                break;
            };
            self.used -= entry.size;
        }
    }

    fn inspect(&mut self, mut src: &[u8]) -> Option<Summary> {
        let mut info = Summary {
            end: self.end,
            ..Summary::default()
        };
        while let Some(&first) = src.first() {
            let field = if first >= 128 {
                self.get(number(&mut src, 7)?)?
            } else if (32..64).contains(&first) {
                self.max = number(&mut src, 5)?;
                if self.max > 65536 {
                    return None;
                }
                self.trim();
                continue;
            } else {
                let index = first >= 64;
                let name = match number(&mut src, if index { 6 } else { 4 })? {
                    0 => Name::new(&string(&mut src)?),
                    n => self.get(n)?.name,
                };
                let entry = name.entry(&string(&mut src)?);
                if index {
                    self.used += entry.size;
                    self.table.push_front(entry);
                    self.trim();
                }
                entry
            };
            // Repeated indexes can expand beyond usize on 32-bit hosts.
            info.size = info.size.saturating_add(field.size);
            info.invalid_trailer |= field.name.invalid_trailer;
            info.informational |= field.informational;
        }
        Some(info)
    }

    pub(in crate::chimera::h2) fn fragment(
        &mut self,
        kind: u8,
        flags: u8,
        mut data: &[u8],
        limit: u32,
    ) -> Result<Option<Summary>, u32> {
        if kind == HEADERS {
            self.end = flags & END_STREAM != 0;
            if flags & PADDED != 0 {
                let (&n, rest) = data.split_first().ok_or(1u32)?;
                data = &rest[..rest.len().checked_sub(n.into()).ok_or(1u32)?];
            }
            if flags & 32 != 0 {
                data = data.get(5..).ok_or(6u32)?;
            }
        }
        if self.partial.len() + data.len() > limit as usize * 4 {
            return Err(1);
        }
        if flags & END_HEADERS == 0 {
            self.partial.extend_from_slice(data);
            return Ok(None);
        }
        let info = if self.partial.is_empty() {
            self.inspect(data)
        } else {
            let mut block = std::mem::take(&mut self.partial);
            block.extend_from_slice(data);
            self.inspect(&block)
        };
        info.map(Some).ok_or(COMPRESSION_ERROR)
    }
}
