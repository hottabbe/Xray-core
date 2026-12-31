//! Go-compatible HTTP/2 header padding.

use std::io;

use crate::fill_random;

/// `8 ÷ (397/62)` from Go `common/utils/padding.go`.
const H2PACK_CORRECTION_FACTOR: f64 = 1.249_370_277_078_085_7;
const BASE62_CHARS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
// 256 is not divisible by 62; reject the upper remainder to keep each digit uniform.
const BASE62_LIMIT: u8 = 248;

/// Generates a base62 padding string whose length is slightly larger than
/// `expected_len`, approximately matching the length after HTTP/2 HPACK Huffman
/// encoding. Matches Go `utils.H2Base62Pad`.
pub fn h2_base62_pad(expected_len: usize) -> io::Result<String> {
    let actual_len = (expected_len as f64 * H2PACK_CORRECTION_FACTOR) as usize;
    let mut result = String::with_capacity(actual_len);
    let mut random = [0u8; 64];
    let mut offset = random.len();
    while result.len() < actual_len {
        if offset == random.len() {
            fill_random(&mut random)?;
            offset = 0;
        }
        let byte = random[offset];
        offset += 1;
        push_base62(&mut result, byte);
    }
    Ok(result)
}

fn push_base62(output: &mut String, byte: u8) -> bool {
    if byte >= BASE62_LIMIT {
        return false;
    }
    output.push(BASE62_CHARS[usize::from(byte % 62)] as char);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_uses_the_go_correction_factor() {
        assert!(h2_base62_pad(0).unwrap().is_empty());
        assert_eq!(h2_base62_pad(100).unwrap().len(), 124);
        assert_eq!(h2_base62_pad(174).unwrap().len(), 217);
        assert_eq!(h2_base62_pad(999).unwrap().len(), 1248);
    }

    #[test]
    fn base62_digits_are_uniform_and_keep_leading_zeroes() {
        let mut encoded = String::new();
        assert!(push_base62(&mut encoded, 0));
        assert!(push_base62(&mut encoded, 61));
        assert!(push_base62(&mut encoded, 62));
        assert!(!push_base62(&mut encoded, 248));
        assert_eq!(encoded, "0z0");
        assert!(!encoded.contains('\0'));
    }

    #[test]
    fn random_pads_only_use_the_base62_alphabet_and_vary() {
        let mut pads = std::collections::HashSet::new();
        for expected in [100, 200, 500, 999] {
            let first = h2_base62_pad(expected).unwrap();
            let second = h2_base62_pad(expected).unwrap();
            assert!(first.bytes().all(|byte| BASE62_CHARS.contains(&byte)));
            assert!(!first.contains('\0'));
            assert_ne!(first, second);
            pads.insert(first);
            pads.insert(second);
        }
        assert_eq!(pads.len(), 8);
    }
}
