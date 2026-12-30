//! QUIC variable-length integers (RFC 9000 §16), used by capsules and
//! HTTP/3 datagram framing.

use std::fmt;

/// Largest value representable by a QUIC variable-length integer.
pub const MAX: u64 = (1 << 62) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VarIntError {
    /// The input ended before a complete varint was available.
    Incomplete,
    /// A varint occupied more than eight bytes or encoded a value above 2^62-1.
    Overflow,
    /// The value does not fit in a QUIC varint.
    TooLarge,
}

impl fmt::Display for VarIntError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "incomplete variable-length integer",
            Self::Overflow => "invalid variable-length integer",
            Self::TooLarge => "variable-length integer is too large",
        })
    }
}

impl std::error::Error for VarIntError {}

/// Number of bytes needed to encode `value`.
pub fn encoded_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Append `value` to `out`.
pub fn encode(value: u64, out: &mut Vec<u8>) -> Result<usize, VarIntError> {
    if value > MAX {
        return Err(VarIntError::TooLarge);
    }
    let len = encoded_len(value);
    match len {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes()),
        8 => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
        _ => unreachable!(),
    }
    Ok(len)
}

/// Append `value` without allocating beyond the existing vector.
pub fn push(out: &mut Vec<u8>, value: u64) -> Result<(), VarIntError> {
    encode(value, out).map(|_| ())
}

/// Decode a varint from the beginning of `input`.
///
/// Returns `Ok(None)` when the input is a proper prefix of a varint.
pub fn decode(input: &[u8]) -> Result<Option<(u64, usize)>, VarIntError> {
    let Some(&first) = input.first() else {
        return Ok(None);
    };
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Ok(None);
    }
    let mut value = (first & 0x3f) as u64;
    for &byte in &input[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    Ok(Some((value, len)))
}

/// Decode one complete varint from a cursor, advancing it.
pub fn read(input: &mut &[u8]) -> Result<u64, VarIntError> {
    match decode(input)? {
        Some((value, n)) => {
            *input = &input[n..];
            Ok(value)
        }
        None => Err(VarIntError::Incomplete),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_canonical_boundaries() {
        for value in [
            0,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX,
        ] {
            let mut out = Vec::new();
            assert_eq!(encode(value, &mut out).unwrap(), encoded_len(value));
            assert_eq!(decode(&out).unwrap(), Some((value, out.len())));
            let mut cursor = out.as_slice();
            assert_eq!(read(&mut cursor).unwrap(), value);
            assert!(cursor.is_empty());
        }
    }

    #[test]
    fn rejects_truncated_and_oversized() {
        assert_eq!(decode(&[]), Ok(None));
        for prefix in [0x40, 0x80, 0xc0] {
            assert_eq!(decode(&[prefix]), Ok(None));
        }
        let mut out = Vec::new();
        assert_eq!(encode(MAX + 1, &mut out), Err(VarIntError::TooLarge));
        // 8-byte varint cannot encode > 2^62-1 because the top bits are the tag.
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(decode(&max), Ok(Some((MAX, 8))));
        assert_eq!(read(&mut &[0x40][..]), Err(VarIntError::Incomplete));
    }
}
