//! Key parsing, BLAKE3 key derivation and EIH helpers for Shadowsocks 2022.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use xrustcore_util::base64::STANDARD;

use super::{
    AES_BLOCK_SIZE, CONTEXT_IDENTITY_SUBKEY, CONTEXT_SESSION_SUBKEY, CipherMethod,
    Shadowsocks2022Error,
};

/// Parses a base64 or raw PSK string and validates its length, matching Go
/// `ParseKey`.
///
/// Go first attempts standard padded base64 decoding; only if decoding fails
/// does it treat the input as raw bytes. A valid base64 string that decodes to
/// the wrong length is rejected rather than falling back to raw bytes.
pub fn parse_key(key: &str, key_length: usize) -> Result<Vec<u8>, Shadowsocks2022Error> {
    let raw = match STANDARD.decode(key) {
        Ok(decoded) => decoded,
        Err(_) => key.as_bytes().to_vec(),
    };
    if raw.len() != key_length {
        return Err(Shadowsocks2022Error::BadKey);
    }
    Ok(raw)
}

/// Parses a colon-separated PSK list, matching Go `ParsePSKList`.
pub fn parse_psk_list(
    password: &str,
    key_length: usize,
) -> Result<Vec<Vec<u8>>, Shadowsocks2022Error> {
    password
        .split(':')
        .map(|part| parse_key(part, key_length))
        .collect()
}

fn derive_subkey(
    context: &str,
    psk: &[u8],
    salt: &[u8],
    key_length: usize,
) -> Result<Vec<u8>, Shadowsocks2022Error> {
    if key_length == 0 {
        return Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: 16,
            actual: 0,
        });
    }
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(psk);
    hasher.update(salt);
    let mut reader = hasher.finalize_xof();
    let mut output = vec![0u8; key_length];
    reader.fill(&mut output);
    Ok(output)
}

/// Derives the SIP022 session subkey with BLAKE3 derive-key over `psk || salt`
/// and context `shadowsocks 2022 session subkey`.
pub fn derive_session_subkey(
    psk: &[u8],
    salt: &[u8],
    key_length: usize,
) -> Result<Vec<u8>, Shadowsocks2022Error> {
    derive_subkey(CONTEXT_SESSION_SUBKEY, psk, salt, key_length)
}

/// Derives the identity subkey used for TCP EIH encryption.
pub fn derive_identity_subkey(
    psk: &[u8],
    salt: &[u8],
    key_length: usize,
) -> Result<Vec<u8>, Shadowsocks2022Error> {
    derive_subkey(CONTEXT_IDENTITY_SUBKEY, psk, salt, key_length)
}

/// Returns the first 16 bytes of BLAKE3-512(PSK), matching
/// `DeriveUserPSKHash`.
pub fn derive_user_psk_hash(user_psk: &[u8]) -> [u8; AES_BLOCK_SIZE] {
    let hash = blake3::hash(user_psk);
    let mut output = [0u8; AES_BLOCK_SIZE];
    output.copy_from_slice(&hash.as_bytes()[..AES_BLOCK_SIZE]);
    output
}

pub(super) fn aes_encrypt_block(
    key: &[u8],
    block: &mut [u8; AES_BLOCK_SIZE],
) -> Result<(), Shadowsocks2022Error> {
    match key.len() {
        16 => {
            let key: [u8; 16] =
                key.try_into()
                    .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                        expected: 16,
                        actual: key.len(),
                    })?;
            let cipher = Aes128::new(&aes::cipher::Key::<Aes128>::from(key));
            let mut value = aes::Block::from(*block);
            cipher.encrypt_block(&mut value);
            *block = value.into();
            Ok(())
        }
        32 => {
            let key: [u8; 32] =
                key.try_into()
                    .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                        expected: 32,
                        actual: key.len(),
                    })?;
            let cipher = Aes256::new(&aes::cipher::Key::<Aes256>::from(key));
            let mut value = aes::Block::from(*block);
            cipher.encrypt_block(&mut value);
            *block = value.into();
            Ok(())
        }
        len => Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: if len > 16 { 32 } else { 16 },
            actual: len,
        }),
    }
}

pub(super) fn aes_decrypt_block(
    key: &[u8],
    block: &mut [u8; AES_BLOCK_SIZE],
) -> Result<(), Shadowsocks2022Error> {
    match key.len() {
        16 => {
            let key: [u8; 16] =
                key.try_into()
                    .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                        expected: 16,
                        actual: key.len(),
                    })?;
            let cipher = Aes128::new(&aes::cipher::Key::<Aes128>::from(key));
            let mut value = aes::Block::from(*block);
            cipher.decrypt_block(&mut value);
            *block = value.into();
            Ok(())
        }
        32 => {
            let key: [u8; 32] =
                key.try_into()
                    .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                        expected: 32,
                        actual: key.len(),
                    })?;
            let cipher = Aes256::new(&aes::cipher::Key::<Aes256>::from(key));
            let mut value = aes::Block::from(*block);
            cipher.decrypt_block(&mut value);
            *block = value.into();
            Ok(())
        }
        len => Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: if len > 16 { 32 } else { 16 },
            actual: len,
        }),
    }
}

fn check_psk_length(method: CipherMethod, key: &[u8]) -> Result<(), Shadowsocks2022Error> {
    if key.len() != method.key_salt_length() {
        return Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: method.key_salt_length(),
            actual: key.len(),
        });
    }
    Ok(())
}

/// Encrypts a 16-byte EIH block for TCP: `AES-ECB(identitySubkey(key, salt),
/// next_psk_hash)` using the method's key size.
pub fn encrypt_eih(
    method: CipherMethod,
    key: &[u8],
    salt: &[u8],
    next_psk_hash: &[u8; AES_BLOCK_SIZE],
) -> Result<[u8; AES_BLOCK_SIZE], Shadowsocks2022Error> {
    check_psk_length(method, key)?;
    let identity_subkey = derive_identity_subkey(key, salt, method.key_salt_length())?;
    let mut block = *next_psk_hash;
    aes_encrypt_block(&identity_subkey, &mut block)?;
    Ok(block)
}

/// Decrypts a TCP EIH block using the identity subkey derived from `key` and
/// `salt`, matching Go `DecryptEIH`. Returns the candidate user PSK hash.
pub fn decrypt_eih(
    method: CipherMethod,
    key: &[u8],
    salt: &[u8],
    eih: &[u8],
) -> Result<[u8; AES_BLOCK_SIZE], Shadowsocks2022Error> {
    check_psk_length(method, key)?;
    let eih: [u8; AES_BLOCK_SIZE] = eih
        .try_into()
        .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
    let identity_subkey = derive_identity_subkey(key, salt, method.key_salt_length())?;
    let mut block = eih;
    aes_decrypt_block(&identity_subkey, &mut block)?;
    Ok(block)
}

/// Encrypts a 16-byte UDP EIH block: `AES-ECB(key, next_psk_hash XOR
/// raw_header)`. Unlike TCP EIH, UDP EIH uses the PSK block cipher directly.
pub fn encrypt_udp_eih(
    method: CipherMethod,
    key: &[u8],
    raw_header: &[u8; AES_BLOCK_SIZE],
    next_psk_hash: &[u8; AES_BLOCK_SIZE],
) -> Result<[u8; AES_BLOCK_SIZE], Shadowsocks2022Error> {
    check_psk_length(method, key)?;
    let mut block = [0u8; AES_BLOCK_SIZE];
    for index in 0..AES_BLOCK_SIZE {
        block[index] = next_psk_hash[index] ^ raw_header[index];
    }
    aes_encrypt_block(key, &mut block)?;
    Ok(block)
}

/// Decrypts a UDP EIH block: `AES-ECB-decrypt(key, eih) XOR raw_header`,
/// matching Go `DecryptUDPEIH`. Returns the candidate user PSK hash.
pub fn decrypt_udp_eih(
    method: CipherMethod,
    key: &[u8],
    raw_header: &[u8; AES_BLOCK_SIZE],
    eih: &[u8],
) -> Result<[u8; AES_BLOCK_SIZE], Shadowsocks2022Error> {
    check_psk_length(method, key)?;
    let eih: [u8; AES_BLOCK_SIZE] = eih
        .try_into()
        .map_err(|_| Shadowsocks2022Error::PacketTooShort)?;
    let mut block = eih;
    aes_decrypt_block(key, &mut block)?;
    for index in 0..AES_BLOCK_SIZE {
        block[index] ^= raw_header[index];
    }
    Ok(block)
}
