//! VMess AuthID and AEAD header helpers.
//!
//! Mirrors Go `proxy/vmess/aead/authid.go`, `encrypt.go` and `kdf.go`:
//!
//! - AuthID: AES-128-ECB over `time (BE i64) || random (4) || CRC32(first 12)`
//!   using `KDF16(cmdKey, "AES Auth ID Encryption")`.
//! - Request header AEAD: AuthID + AES-GCM length + 8-byte nonce + AES-GCM
//!   payload, with KDF keys/nonces bound to AuthID and the connection nonce.
//! - The functions take AuthID and nonce explicitly for deterministic testing;
//!   replay tracking, timestamp window checks and random generation are left
//!   to the caller (see [`validate_auth_id_time`]).

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::aead::{Aead, Key, Payload, consts::U12};
use aes_gcm::{Aes128Gcm, Nonce};

use super::kdf::{
    KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, kdf, kdf16,
};
use super::{AUTH_ID_TIME_WINDOW, VmessError};

/// Length of a VMess AuthID in bytes.
pub const AUTH_ID_LEN: usize = 16;
/// Length of the random connection nonce included in request headers.
pub const CONNECTION_NONCE_LEN: usize = 8;
const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + 16;
const AEAD_TAG_LEN: usize = 16;

/// Decrypted AuthID fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthIdData {
    /// Unix timestamp in seconds.
    pub time: i64,
    /// Four random bytes chosen by the sender.
    pub random: [u8; 4],
    /// CRC32 of the first 12 decrypted bytes (validated during decoding).
    pub checksum: u32,
}

/// Creates a deterministic AuthID from a Unix timestamp and four random bytes.
///
/// Go `CreateAuthID` fills the random bytes from `crypto/rand` and uses the
/// current time; accepting them explicitly keeps this codec pure.
pub fn create_auth_id(cmd_key: &[u8; 16], time: i64, random: [u8; 4]) -> [u8; 16] {
    let mut plain = [0u8; AUTH_ID_LEN];
    plain[..8].copy_from_slice(&time.to_be_bytes());
    plain[8..12].copy_from_slice(&random);
    let checksum = crc32_ieee(&plain[..12]);
    plain[12..16].copy_from_slice(&checksum.to_be_bytes());

    let key = kdf16(cmd_key, &[KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY.as_bytes()]);
    let mut output = plain;
    aes128_ecb_encrypt(&key, &mut output);
    output
}

/// Decrypts an AuthID and verifies its CRC32, matching Go
/// `AuthIDDecoder.Decode` plus the CRC check in `AuthIDDecoderHolder.Match`.
pub fn decode_auth_id(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
) -> Result<AuthIdData, VmessError> {
    let key = kdf16(cmd_key, &[KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY.as_bytes()]);
    let mut plain = *auth_id;
    aes128_ecb_decrypt(&key, &mut plain);

    let mut time_bytes = [0u8; 8];
    time_bytes.copy_from_slice(&plain[..8]);
    let time = i64::from_be_bytes(time_bytes);
    let mut random = [0u8; 4];
    random.copy_from_slice(&plain[8..12]);
    let mut checksum_bytes = [0u8; 4];
    checksum_bytes.copy_from_slice(&plain[12..16]);
    let checksum = u32::from_be_bytes(checksum_bytes);
    if checksum != crc32_ieee(&plain[..12]) {
        return Err(VmessError::AuthIdChecksumMismatch);
    }
    Ok(AuthIdData {
        time,
        random,
        checksum,
    })
}

/// Validates an AuthID timestamp against `now` using Go's 120-second window.
pub fn validate_auth_id_time(time: i64, now: i64) -> Result<(), VmessError> {
    if time < 0 {
        return Err(VmessError::AuthIdNegativeTime);
    }
    if time.abs_diff(now) > AUTH_ID_TIME_WINDOW.unsigned_abs() {
        return Err(VmessError::AuthIdInvalidTime);
    }
    Ok(())
}

/// Seals a VMess AEAD request header around `plaintext`.
///
/// The wire format matches Go `SealVMessAEADHeader` with explicit AuthID and
/// connection nonce:
/// `authID (16) || AES-GCM(len, 18) || nonce (8) || AES-GCM(plaintext, len+16)`.
/// The function leaves `output` unchanged on error.
pub fn seal_aead_request_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    connection_nonce: &[u8; CONNECTION_NONCE_LEN],
    plaintext: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), VmessError> {
    let length =
        u16::try_from(plaintext.len()).map_err(|_| VmessError::HeaderTooLarge(plaintext.len()))?;
    let auth_id_bytes: &[u8] = &auth_id[..];
    let nonce_bytes: &[u8] = &connection_nonce[..];

    let length_key = kdf16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    );
    let length_nonce = kdf12(&kdf(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    ));
    let length_cipher = aes_gcm_encrypt(
        &length_key,
        &length_nonce,
        &length.to_be_bytes(),
        auth_id_bytes,
    )?;

    let payload_key = kdf16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    );
    let payload_nonce = kdf12(&kdf(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    ));
    let payload_cipher = aes_gcm_encrypt(&payload_key, &payload_nonce, plaintext, auth_id_bytes)?;

    output.extend_from_slice(auth_id);
    output.extend_from_slice(&length_cipher);
    output.extend_from_slice(connection_nonce);
    output.extend_from_slice(&payload_cipher);
    Ok(())
}

/// Opens a VMess AEAD request header.
///
/// `input` starts immediately after the 16-byte AuthID (matching Go
/// `OpenVMessAEADHeader`). Returns the decrypted plaintext and the number of
/// consumed bytes (excluding AuthID).
pub fn open_aead_request_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    input: &[u8],
) -> Result<(Vec<u8>, usize), VmessError> {
    let length_cipher = input
        .get(..AEAD_LENGTH_CIPHERTEXT_LEN)
        .ok_or(VmessError::Truncated)?;
    let nonce_slice = input
        .get(AEAD_LENGTH_CIPHERTEXT_LEN..AEAD_LENGTH_CIPHERTEXT_LEN + CONNECTION_NONCE_LEN)
        .ok_or(VmessError::Truncated)?;
    let connection_nonce: [u8; CONNECTION_NONCE_LEN] =
        nonce_slice.try_into().map_err(|_| VmessError::Truncated)?;
    let length = open_aead_request_header_length_with_nonce(
        cmd_key,
        auth_id,
        &connection_nonce,
        length_cipher,
    )?;

    let payload_offset = AEAD_LENGTH_CIPHERTEXT_LEN + CONNECTION_NONCE_LEN;
    let payload_len = length
        .checked_add(AEAD_TAG_LEN)
        .ok_or(VmessError::Truncated)?;
    let payload_end = payload_offset
        .checked_add(payload_len)
        .ok_or(VmessError::Truncated)?;
    let payload_cipher = input
        .get(payload_offset..payload_end)
        .ok_or(VmessError::Truncated)?;
    let payload =
        open_aead_request_header_payload(cmd_key, auth_id, &connection_nonce, payload_cipher)?;

    Ok((payload, payload_end))
}

/// Decrypts the request header authenticated-length block (18 bytes) with an
/// explicit connection nonce. Used by streaming server header decoding.
pub(crate) fn open_aead_request_header_length(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    connection_nonce: &[u8; CONNECTION_NONCE_LEN],
    length_cipher: &[u8],
) -> Result<usize, VmessError> {
    if length_cipher.len() != AEAD_LENGTH_CIPHERTEXT_LEN {
        return Err(VmessError::Truncated);
    }
    open_aead_request_header_length_with_nonce(cmd_key, auth_id, connection_nonce, length_cipher)
}

fn open_aead_request_header_length_with_nonce(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    connection_nonce: &[u8; CONNECTION_NONCE_LEN],
    length_cipher: &[u8],
) -> Result<usize, VmessError> {
    let auth_id_bytes: &[u8] = &auth_id[..];
    let nonce_bytes: &[u8] = &connection_nonce[..];

    let length_key = kdf16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    );
    let length_nonce = kdf12(&kdf(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    ));
    let length_plain = aes_gcm_decrypt(&length_key, &length_nonce, length_cipher, auth_id_bytes)
        .map_err(|()| VmessError::Aead("request header length"))?;
    match length_plain.as_slice() {
        [high, low] => Ok(usize::from(u16::from_be_bytes([*high, *low]))),
        _ => Err(VmessError::Aead("request header length")),
    }
}

/// Decrypts the request header payload AEAD block with an explicit connection
/// nonce. `payload_cipher` includes the trailing 16-byte tag.
pub(crate) fn open_aead_request_header_payload(
    cmd_key: &[u8; 16],
    auth_id: &[u8; AUTH_ID_LEN],
    connection_nonce: &[u8; CONNECTION_NONCE_LEN],
    payload_cipher: &[u8],
) -> Result<Vec<u8>, VmessError> {
    let auth_id_bytes: &[u8] = &auth_id[..];
    let nonce_bytes: &[u8] = &connection_nonce[..];
    let payload_key = kdf16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    );
    let payload_nonce = kdf12(&kdf(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV.as_bytes(),
            auth_id_bytes,
            nonce_bytes,
        ],
    ));
    aes_gcm_decrypt(&payload_key, &payload_nonce, payload_cipher, auth_id_bytes)
        .map_err(|()| VmessError::Aead("request header payload"))
}

pub(super) fn kdf12(full: &[u8; 32]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&full[..12]);
    nonce
}

fn aes128_ecb_encrypt(key: &[u8; 16], block: &mut [u8; 16]) {
    let cipher = Aes128::new(&Key::<Aes128>::from(*key));
    let mut value = aes::Block::from(*block);
    cipher.encrypt_block(&mut value);
    *block = value.into();
}

fn aes128_ecb_decrypt(key: &[u8; 16], block: &mut [u8; 16]) {
    let cipher = Aes128::new(&Key::<Aes128>::from(*key));
    let mut value = aes::Block::from(*block);
    cipher.decrypt_block(&mut value);
    *block = value.into();
}

fn aes_gcm_cipher(key: &[u8; 16]) -> Aes128Gcm {
    Aes128Gcm::new(&Key::<Aes128Gcm>::from(*key))
}

pub(super) fn aes_gcm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VmessError> {
    let cipher = aes_gcm_cipher(key);
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VmessError::Aead("encrypt"))
}

pub(super) fn aes_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, ()> {
    let cipher = aes_gcm_cipher(key);
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| ())
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
