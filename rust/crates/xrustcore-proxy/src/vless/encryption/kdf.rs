//! Go converts arbitrary wire bytes to `string` without UTF-8 conversion.
//! `blake3::derive_key` only accepts `&str`. Compute the *context* hash with
//! the crate's safe compression API and the normal BLAKE3 tree/flags, then use
//! the crate's derive-key hasher for all secret material.

use blake3::{
    BLOCK_LEN, CHUNK_LEN, Hasher,
    hazmat::HasherExt,
    platform::{Platform, le_bytes_from_words_32},
};
use zeroize::Zeroizing;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 2;
const PARENT: u8 = 4;
const ROOT: u8 = 8;
const DERIVE_KEY_CONTEXT: u8 = 32;

// Contexts are bounded by one record (at most 17 chunks). Split at the
// largest power-of-two number of chunks strictly below the subtree size.
fn context_hash(platform: &Platform, input: &[u8], counter: u64, root: u8) -> [u8; 32] {
    let mut cv = IV;
    let mut block = [0; BLOCK_LEN];
    if input.len() > CHUNK_LEN {
        let chunks = input.len().div_ceil(CHUNK_LEN).next_power_of_two() / 2;
        let (left, right) = input.split_at(chunks * CHUNK_LEN);
        block[..32].copy_from_slice(&context_hash(platform, left, counter, 0));
        block[32..].copy_from_slice(&context_hash(platform, right, counter + chunks as u64, 0));
        platform.compress_in_place(&mut cv, &block, 64, 0, DERIVE_KEY_CONTEXT | PARENT | root);
    } else {
        let mut flags = DERIVE_KEY_CONTEXT | CHUNK_START;
        let mut rest = input;
        while rest.len() > BLOCK_LEN {
            let (full, tail) = rest.split_at(BLOCK_LEN);
            block.copy_from_slice(full);
            platform.compress_in_place(&mut cv, &block, 64, counter, flags);
            rest = tail;
            flags = DERIVE_KEY_CONTEXT;
        }
        block.fill(0);
        block[..rest.len()].copy_from_slice(rest);
        platform.compress_in_place(
            &mut cv,
            &block,
            rest.len() as u8,
            counter,
            flags | CHUNK_END | root,
        );
    }
    le_bytes_from_words_32(&cv)
}

pub(super) fn derive(context: &[u8], material: &[u8]) -> Zeroizing<[u8; 32]> {
    let context = context_hash(&Platform::detect(), context, 0, ROOT);
    let mut hasher = Zeroizing::new(Hasher::new_from_context_key(&context));
    let mut key = Zeroizing::new([0; 32]);
    Zeroizing::new(hasher.update(material).finalize_xof()).fill(&mut *key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_derive_key_non_utf8_contexts() {
        // lukechampine.com/blake3 v1.5.3: DeriveKey(out, string(ctx), key).
        let key: [u8; 96] = std::array::from_fn(|i| i as u8);
        for (len, expected) in [
            (
                16,
                "c4e60110eba7786593e0fd5265b2c72729197e9fc8899bc7f4081c9ee4a09d8e",
            ),
            (
                32,
                "00fe2eb6a15e438ba1d77677290957350070f7849779622fdb1b4d3f825caad1",
            ),
            (
                1120,
                "c6528a3d085cdc68e42e647b91679f5106861cdb38617764e9334aed1739e846",
            ),
            (
                1216,
                "459331899707c7ecfcc5f8418e2137f67c25ba877a7ba642bca7c3a68d187d45",
            ),
            (
                8213,
                "c325e2123bfb3bd7d1925ea57a1378eb4d69ca1bd854660ad343762f63ddaab8",
            ),
            (
                16645,
                "a0e6b2bb967002979825da9e7b7846faec036b4bbd20839f99e8294b045caa97",
            ),
        ] {
            let actual = blake3::Hash::from_bytes(*derive(&vec![0xfc; len], &key));
            assert_eq!(actual.to_hex().as_str(), expected);
        }
    }

    #[test]
    fn binary_context_path_matches_standard_kdf_across_tree_boundaries() {
        let text = "VLESS test input".repeat(1100);
        for n in [
            0, 1, 16, 32, 63, 64, 65, 1023, 1024, 1025, 1120, 1216, 2048, 4097, 8213, 16645,
        ] {
            let ctx = &text[..n];
            assert_eq!(
                *derive(ctx.as_bytes(), &[42; 96]),
                blake3::derive_key(ctx, &[42; 96])
            );
        }
    }
}
