//! Google Drive slot **wire format**, independent of the Drive REST backend.
//! Named-object backends use the WAL instead. Decoded IDs are untrusted; a
//! Drive backend must verify the folder and exact name before using each ID.

use std::collections::HashSet;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};

use super::MAX_SEGMENT;

pub(super) const INLINE: usize = 16 << 10;
pub(super) const BLOCK: usize = 256 << 10;
const DEPTH: usize = 256;

/// Cumulative ACK (-1 before frame zero), delivery rate and selective ACKs.
/// Bit zero of the first word is reserved for W1, never a receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Credit {
    pub seq: i64,
    pub rate: i64,
    pub mask: [u32; 8],
}

impl Default for Credit {
    fn default() -> Self {
        Self {
            seq: -1,
            rate: 0,
            mask: [0; 8],
        }
    }
}

impl Credit {
    /// Validate peer credit against frames actually sent, masking off bits
    /// beyond this ring or beyond the last published sequence.
    pub fn bounded(mut self, last: i64, depth: usize) -> Option<Self> {
        if self.seq < -1
            || self.seq > last
            || !(0..=1 << 30).contains(&self.rate)
            || !(1..=DEPTH).contains(&depth)
        {
            return None;
        }
        let width = last.abs_diff(self.seq).min(depth as u64) as usize;
        for (i, word) in self.mask.iter_mut().enumerate() {
            let bits = width.saturating_sub(i * 32).min(32);
            *word &= ((1u64 << bits) - 1) as u32;
        }
        self.mask[0] &= !1;
        if self.seq == -1 && (self.rate != 0 || self.mask == [0; 8]) {
            return None;
        }
        Some(self)
    }

    pub fn confirms(&self, seq: i64) -> bool {
        if seq <= self.seq || seq < 0 {
            return seq >= 0;
        }
        let offset = seq.abs_diff(self.seq);
        if !(2..=DEPTH as u64).contains(&offset) {
            return false;
        }
        let bit = offset as usize - 1;
        self.mask[bit / 32] & (1 << (bit % 32)) != 0
    }

    pub(super) fn confirm(&mut self, seq: i64, depth: usize) -> bool {
        let Some(offset) = seq.checked_sub(self.seq) else {
            return false;
        };
        if offset < 2 || offset > depth as i64 {
            return false;
        }
        let bit = offset as usize - 1;
        let word = &mut self.mask[bit / 32];
        let old = *word;
        *word |= 1 << (bit % 32);
        old != *word
    }

    /// Advance the ordered delivery head, retaining verified successors.
    pub fn advance(&mut self) -> Option<()> {
        self.seq = self.seq.checked_add(1)?;
        let mut carry = 0;
        for word in self.mask.iter_mut().rev() {
            let next = *word << 31;
            *word = (*word >> 1) | carry;
            carry = next;
        }
        self.mask[0] &= !1;
        Some(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Body {
    Inline(Vec<u8>),
    Stream(usize),
    End,
    Error,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Frame {
    pub seq: i64,
    pub body: Body,
    pub ack: Credit,
    pub request_watermark: bool,
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*bytes)
}

impl Frame {
    pub(super) fn hint(&self) -> Option<String> {
        let (mode, size) = match &self.body {
            Body::Inline(data) => (1, data.len()),
            Body::Stream(n) => (5, *n),
            Body::End | Body::Error => return None,
        };
        let mut descriptor = [0; 13];
        descriptor[..8].copy_from_slice(&self.seq.to_be_bytes());
        descriptor[8] = mode | (u8::from(self.request_watermark) << 7);
        descriptor[9..].copy_from_slice(&(size as u32).to_be_bytes());
        Some(BASE64.encode(&descriptor))
    }

    pub(super) fn previous_hint(value: &str, seq: i64) -> Option<(i64, bool)> {
        if seq <= 0 || value.len() != 20 {
            return None;
        }
        let bytes: [u8; 13] = BASE64.decode(value.as_bytes()).ok()?.try_into().ok()?;
        let previous = i64::from_be_bytes(bytes[..8].try_into().ok()?);
        let size = u32::from_be_bytes(bytes[9..].try_into().ok()?) as usize;
        let mode = bytes[8] & 0x7f;
        let valid = match mode {
            1 => (1..=INLINE).contains(&size),
            5 => (1..=4 << 20).contains(&size),
            _ => false,
        };
        (valid && previous == seq - 1).then_some((previous, bytes[8] & 0x80 != 0))
    }

    /// Decode a file's base64 description, including the optional XDRVSL08
    /// wide mask. Credit must still be bounded against the local sender.
    pub fn decode(description: &str) -> Option<Self> {
        if description.len() > (INLINE + 70).div_ceil(3) * 4 {
            return None;
        }
        let decoded = BASE64.decode(description.as_bytes()).ok()?;
        let mut bytes = decoded.as_slice();
        let magic = take::<8>(&mut bytes)?;
        let seq = i64::from_be_bytes(take(&mut bytes)?);
        let [mode] = take(&mut bytes)?;
        let size = u32::from_be_bytes(take(&mut bytes)?) as usize;
        if seq < 0 || size > MAX_SEGMENT {
            return None;
        }
        let mut ack = Credit {
            seq: i64::from_be_bytes(take(&mut bytes)?),
            rate: i64::from_be_bytes(take(&mut bytes)?),
            ..Credit::default()
        };
        let low = u32::from_be_bytes(take(&mut bytes)?);
        ack.mask[0] = low & !1;
        match &magic {
            b"XDRVSL07" => (),
            b"XDRVSL08" => {
                let [n @ 1..=7] = take(&mut bytes)? else {
                    return None;
                };
                for word in &mut ack.mask[1..=n as usize] {
                    *word = u32::from_be_bytes(take(&mut bytes)?);
                }
            }
            _ => return None,
        }
        let body = match mode {
            1 if (1..=INLINE).contains(&size) && bytes.len() == size => {
                Body::Inline(bytes.to_vec())
            }
            3 if size == 0 && bytes.is_empty() => Body::End,
            4 if size == 0 && bytes.is_empty() => Body::Error,
            5 if size > 0 && bytes.is_empty() => Body::Stream(size),
            _ => return None,
        };
        Some(Self {
            seq,
            body,
            ack,
            request_watermark: low & 1 != 0,
        })
    }

    pub fn encode(&self) -> Option<String> {
        if self.seq < 0 {
            return None;
        }
        let (mode, size) = match &self.body {
            Body::Inline(data) if (1..=INLINE).contains(&data.len()) => (1, data.len()),
            Body::End => (3, 0),
            Body::Error => (4, 0),
            Body::Stream(n) if (1..=MAX_SEGMENT).contains(n) => (5, *n),
            _ => return None,
        };
        let words = self.ack.mask.iter().rposition(|&w| w != 0).unwrap_or(0);
        let mut out = if words == 0 { b"XDRVSL07" } else { b"XDRVSL08" }.to_vec();
        out.extend(self.seq.to_be_bytes());
        out.push(mode);
        out.extend((size as u32).to_be_bytes());
        out.extend(self.ack.seq.to_be_bytes());
        out.extend(self.ack.rate.to_be_bytes());
        out.extend((self.ack.mask[0] & !1 | u32::from(self.request_watermark)).to_be_bytes());
        if words > 0 {
            out.push(words as u8);
            for word in &self.ack.mask[1..=words] {
                out.extend(word.to_be_bytes());
            }
        }
        if let Body::Inline(data) = &self.body {
            out.extend(data);
        }
        Some(BASE64.encode(&out))
    }

    /// Verify every media block's lap tag before returning any payload.
    pub fn media(&self, mut wire: &[u8]) -> Option<Vec<u8>> {
        let Body::Stream(size @ 1..=MAX_SEGMENT) = self.body else {
            return None;
        };
        if wire.len() != size + size.div_ceil(BLOCK) * 8 {
            return None;
        }
        let mut out = Vec::with_capacity(size);
        while !wire.is_empty() {
            if i64::from_be_bytes(take(&mut wire)?) != self.seq {
                return None;
            }
            let (data, rest) = wire.split_at(wire.len().min(BLOCK));
            out.extend_from_slice(data);
            wire = rest;
        }
        Some(out)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Table {
    #[serde(rename = "s")]
    pub slots: Vec<String>,
    #[serde(rename = "w")]
    pub watermark: String,
}

#[derive(Debug)]
pub struct Ring {
    pub up: Table,
    pub down: Table,
    pub first: Vec<u8>,
}

pub(super) fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Ring {
    /// Parse the lazy ring announcement, enforcing global ID uniqueness
    /// across both directions and both watermark files.
    pub fn decode(json: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Announcement {
            u: Table,
            d: Table,
            lazy: bool,
            #[serde(default)]
            first: String,
        }
        if json.len() > 1 << 20 {
            return None;
        }
        let a: Announcement = serde_json::from_slice(json).ok()?;
        let first = BASE64.decode(a.first.as_bytes()).ok()?;
        if !a.lazy || first.len() > INLINE {
            return None;
        }
        let mut ids = HashSet::new();
        for table in [&a.u, &a.d] {
            if !(1..=DEPTH).contains(&table.slots.len()) {
                return None;
            }
            for id in table.slots.iter().chain([&table.watermark]) {
                if !valid_id(id) || !ids.insert(id) {
                    return None;
                }
            }
        }
        Some(Self {
            up: a.u,
            down: a.d,
            first,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_rejects_duplicate_or_unsafe_bindings() {
        let a = r#"{"u":{"s":["a"],"w":"b"},"d":{"s":["c"],"w":"d"},"lazy":true,"first":"aGk="}"#;
        assert_eq!(Ring::decode(a.as_bytes()).unwrap().first, b"hi");
        for bad in ["a", "b", "c", "", "a~b", "../x"] {
            assert!(
                Ring::decode(a.replace("\"d\"}", &format!("\"{bad}\"}}")).as_bytes()).is_none()
            );
        }
        assert!(Ring::decode(a.replace("true", "false").as_bytes()).is_none());
    }

    #[test]
    fn selective_credit_never_confirms_head_or_a_future_lap() {
        let frame = Frame {
            seq: 42,
            body: Body::Stream(BLOCK),
            ack: Credit::default(),
            request_watermark: true,
        };
        let hint = frame.hint().unwrap();
        assert_eq!(Frame::previous_hint(&hint, 43), Some((42, true)));
        assert_eq!(Frame::previous_hint(&hint, 44), None);

        let mut ack = Credit {
            mask: [u32::MAX; 8],
            ..Credit::default()
        }
        .bounded(40, 35)
        .unwrap();
        assert!(!ack.confirms(0));
        assert!(ack.confirms(34));
        assert!(!ack.confirms(35));
        ack.advance().unwrap();
        assert!(ack.confirms(0));
        assert!(!ack.confirms(1));
        assert!(ack.confirms(32));
        assert!(!ack.confirms(35));
        assert!(
            Credit {
                seq: i64::MAX,
                ..ack
            }
            .bounded(2, 256)
            .is_none()
        );
    }

    #[test]
    fn go_wire_vectors_and_malformed_descriptions() {
        // slotFrame.wireBytes() from transport/internet/xdrive/slots.go.
        let mut frame = Frame {
            seq: 99,
            body: Body::Inline(b"abc".to_vec()),
            request_watermark: true,
            ack: Credit {
                seq: 15,
                rate: 1002,
                mask: [10, 0, 0, 0, 0, 0, 0, 0],
            },
        };
        for (high, encoded) in [
            (
                0,
                "WERSVlNMMDcAAAAAAAAAYwEAAAADAAAAAAAAAA8AAAAAAAAD6gAAAAthYmM=",
            ),
            (
                0x1234,
                "WERSVlNMMDgAAAAAAAAAYwEAAAADAAAAAAAAAA8AAAAAAAAD6gAAAAsCAAAAAAAAEjRhYmM=",
            ),
        ] {
            frame.ack.mask[2] = high;
            assert_eq!(frame.encode().as_deref(), Some(encoded));
            assert_eq!(Frame::decode(encoded).as_ref(), Some(&frame));
        }
        let mut rng = fastrand::Rng::with_seed(11);
        for n in 0..2048 {
            let mut input = vec![0; n % 192];
            rng.fill(&mut input);
            if let Some(magic) = input.get_mut(..8) {
                magic.copy_from_slice(if n % 2 == 0 { b"XDRVSL07" } else { b"XDRVSL08" });
            }
            if let Some(frame) = Frame::decode(&BASE64.encode(&input)) {
                assert!(frame.encode().is_some());
            }
            assert!(Ring::decode(&input).is_none());
        }
    }

    #[test]
    fn slot_versions_truncation_and_stale_media() {
        for body in [
            Body::Inline(b"hello".to_vec()),
            Body::End,
            Body::Error,
            Body::Stream(BLOCK + 1),
        ] {
            let mut frame = Frame {
                seq: 5,
                ack: Credit::default(),
                request_watermark: true,
                body,
            };
            for i in [0, 7] {
                frame.ack.mask[i] = 2;
                let description = frame.encode().unwrap();
                let wire = BASE64.decode(description.as_bytes()).unwrap();
                assert_eq!(&wire[..8], if i == 0 { b"XDRVSL07" } else { b"XDRVSL08" });
                assert_eq!(Frame::decode(&description).as_ref(), Some(&frame));
                for n in 0..wire.len() {
                    assert!(Frame::decode(&BASE64.encode(&wire[..n])).is_none());
                }
            }
            if matches!(frame.body, Body::Stream(_)) {
                let mut wire = 5i64.to_be_bytes().to_vec();
                wire.resize(BLOCK + 8, 1);
                wire.extend(5i64.to_be_bytes());
                wire.push(2);
                assert_eq!(frame.media(&wire).unwrap().len(), BLOCK + 1);
                wire[BLOCK + 15] = 4;
                assert!(frame.media(&wire).is_none());
            }
        }
    }
}
