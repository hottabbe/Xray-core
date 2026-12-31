//! VMess body chunk framing and AEAD state machines.
//!
//! This mirrors the request and response body paths of Go
//! `proxy/vmess/encoding/{client,server}.go` and
//! `common/crypto/{auth,chunk}.go`:
//!
//! - Chunk payloads are encrypted with AES-128-GCM or ChaCha20-Poly1305 using
//!   a 12-byte nonce whose first two bytes are a big-endian `u16` chunk
//!   counter and whose remaining ten bytes are taken from the body IV.
//! - Chunk sizes are plain big-endian `u16`, SHAKE128-masked (`ChunkMasking`)
//!   or AEAD-authenticated (`AuthenticatedLength`), with 18 wire bytes in the
//!   authenticated case.
//! - `GlobalPadding` appends `ShakeSizeParser::next_padding_len()` (0..63)
//!   cleartext padding bytes after each encrypted payload (and after the final
//!   empty chunk), matching the current Go writer.
//! - `AuthenticatedLength` keys and nonces are always derived from the
//!   *request* body key/IV, even on the response body direction. This quirk is
//!   reproduced by [`VmessBodyKeys`] and matches Go's
//!   `DecodeResponseBody`/`EncodeResponseBody`.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};

use super::chunk::{ChunkSizeDecoder, ChunkSizeEncoder, MAX_PADDING_LEN, ShakeSizeParser};
use super::kdf::{
    KDF_SALT_CONST_AUTHENTICATED_LENGTH, chacha20_poly1305_key, kdf16, response_body_iv,
    response_body_key,
};
use super::{RequestOption, SecurityType, VmessError};

/// AEAD tag length added by every chunk and authenticated length block.
pub const AEAD_TAG_LEN: usize = 16;
/// Maximum wire size of one body chunk, matching Go `buf.Size` (8192).
pub const MAX_CHUNK_SIZE: usize = 8192;

const PLAIN_SIZE_LEN: usize = 2;
const AUTH_LEN_SIZE_LEN: usize = 2 + AEAD_TAG_LEN;
const NONCE_LEN: usize = 12;

/// Body key material for one direction.
///
/// `payload_key`/`payload_iv` are used for chunk payload encryption and for
/// SHAKE128 masking/padding. `auth_len_key`/`auth_len_iv` are always the
/// request body key/IV, matching Go's `AuthenticatedLength` implementation on
/// both request and response bodies.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VmessBodyKeys {
    payload_key: [u8; 16],
    payload_iv: [u8; 16],
    auth_len_key: [u8; 16],
    auth_len_iv: [u8; 16],
}

impl std::fmt::Debug for VmessBodyKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VmessBodyKeys(<redacted>)")
    }
}

impl VmessBodyKeys {
    /// Key material for the request body (`requestBodyKey`/`requestBodyIV`).
    pub const fn request(body_key: [u8; 16], body_iv: [u8; 16]) -> Self {
        Self {
            payload_key: body_key,
            payload_iv: body_iv,
            auth_len_key: body_key,
            auth_len_iv: body_iv,
        }
    }

    /// Key material for the response body derived like Go:
    /// `SHA256(requestKey)[:16]` and `SHA256(requestIV)[:16]`, while
    /// authenticated-length keys keep using the request key/IV.
    pub fn response(request_body_key: [u8; 16], request_body_iv: [u8; 16]) -> Self {
        Self {
            payload_key: response_body_key(&request_body_key),
            payload_iv: response_body_iv(&request_body_iv),
            auth_len_key: request_body_key,
            auth_len_iv: request_body_iv,
        }
    }

    /// Payload encryption key for this direction.
    pub const fn payload_key(&self) -> &[u8; 16] {
        &self.payload_key
    }

    /// Payload IV for this direction.
    pub const fn payload_iv(&self) -> &[u8; 16] {
        &self.payload_iv
    }

    /// Input key for `AuthenticatedLength` (always the request body key).
    pub const fn auth_len_key(&self) -> &[u8; 16] {
        &self.auth_len_key
    }

    /// Input IV for `AuthenticatedLength` (always the request body IV).
    pub const fn auth_len_iv(&self) -> &[u8; 16] {
        &self.auth_len_iv
    }
}

/// Decoded chunk-size header information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedChunkSize {
    /// Number of bytes following the size field (`ciphertext + cleartext padding`).
    pub wire_payload_len: usize,
    /// Cleartext padding length appended after the ciphertext.
    pub padding_len: usize,
    /// Whether this is the terminating empty chunk (`size == tag + padding`).
    pub is_final: bool,
}

impl DecodedChunkSize {
    /// Length of the AEAD ciphertext portion (tag included) for a non-final
    /// chunk.
    pub const fn ciphertext_len(&self) -> usize {
        self.wire_payload_len.saturating_sub(self.padding_len)
    }
}

enum BodyCipher {
    Aes128Gcm(Aes128Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl BodyCipher {
    fn new(security: SecurityType, key: &[u8; 16]) -> Result<Self, VmessError> {
        match security {
            SecurityType::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map(Self::Aes128Gcm)
                .map_err(|_| VmessError::Aead("body cipher key")),
            SecurityType::ChaCha20Poly1305 => {
                let full_key = chacha20_poly1305_key(key);
                ChaCha20Poly1305::new_from_slice(&full_key)
                    .map(Self::ChaCha20Poly1305)
                    .map_err(|_| VmessError::Aead("body cipher key"))
            }
            other => Err(VmessError::UnsupportedSecurity(other.as_u8())),
        }
    }

    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), VmessError> {
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        let sealed = match self {
            Self::Aes128Gcm(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce.as_slice())
                    .map_err(|_| VmessError::Aead("body nonce"))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| VmessError::Aead("chunk encrypt"))?
            }
            Self::ChaCha20Poly1305(cipher) => {
                let nonce = ChaChaNonce::try_from(nonce.as_slice())
                    .map_err(|_| VmessError::Aead("body nonce"))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| VmessError::Aead("chunk encrypt"))?
            }
        };
        output.extend_from_slice(&sealed);
        Ok(())
    }

    fn open(&self, nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>, VmessError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(VmessError::InvalidChunk("ciphertext shorter than tag"));
        }
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128Gcm(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce.as_slice())
                    .map_err(|_| VmessError::Aead("body nonce"))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| VmessError::Aead("chunk payload"))
            }
            Self::ChaCha20Poly1305(cipher) => {
                let nonce = ChaChaNonce::try_from(nonce.as_slice())
                    .map_err(|_| VmessError::Aead("body nonce"))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| VmessError::Aead("chunk payload"))
            }
        }
    }
}

/// Go-style `GenerateChunkNonce`: big-endian `u16` counter in the first two
/// bytes, remaining ten bytes from the body IV. Overflow is rejected instead
/// of wrapping to avoid nonce reuse.
#[derive(Clone, Debug)]
struct NonceCounter {
    iv: [u8; 16],
    next: u32,
}

impl NonceCounter {
    const fn new(iv: [u8; 16]) -> Self {
        Self { iv, next: 0 }
    }

    fn next_nonce(&mut self) -> Result<[u8; NONCE_LEN], VmessError> {
        let counter = u16::try_from(self.next).map_err(|_| VmessError::NonceOverflow)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..2].copy_from_slice(&counter.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        self.next = self.next.saturating_add(1);
        Ok(nonce)
    }
}

fn validate_body_options(security: SecurityType, option: RequestOption) -> Result<(), VmessError> {
    if !security.is_supported() {
        return Err(VmessError::UnsupportedSecurity(security.as_u8()));
    }
    if option.contains(RequestOption::GLOBAL_PADDING)
        && !option.contains(RequestOption::CHUNK_MASKING)
    {
        return Err(VmessError::InvalidOption(
            "global padding requires chunk masking",
        ));
    }
    Ok(())
}

/// Sync VMess body chunk encoder.
pub struct VmessBodyWriter {
    payload_cipher: BodyCipher,
    payload_nonce: NonceCounter,
    length_cipher: Option<BodyCipher>,
    length_nonce: Option<NonceCounter>,
    mask: Option<ShakeSizeParser>,
    global_padding: bool,
    size_len: usize,
    max_payload: usize,
    finished: bool,
    poisoned: bool,
}

impl VmessBodyWriter {
    /// Creates a chunk writer for the given security and request options.
    pub fn new(
        security: SecurityType,
        option: RequestOption,
        keys: &VmessBodyKeys,
    ) -> Result<Self, VmessError> {
        validate_body_options(security, option)?;
        let payload_cipher = BodyCipher::new(security, &keys.payload_key)?;
        let payload_nonce = NonceCounter::new(keys.payload_iv);
        let chunk_masking = option.contains(RequestOption::CHUNK_MASKING);
        let global_padding = option.contains(RequestOption::GLOBAL_PADDING);
        let authenticated_length = option.contains(RequestOption::AUTHENTICATED_LENGTH);
        let mask = chunk_masking.then(|| ShakeSizeParser::new(&keys.payload_iv));

        let (length_cipher, length_nonce, size_len) = if authenticated_length {
            let auth_key = kdf16(
                &keys.auth_len_key,
                &[KDF_SALT_CONST_AUTHENTICATED_LENGTH.as_bytes()],
            );
            let cipher = BodyCipher::new(security, &auth_key)?;
            let nonce = NonceCounter::new(keys.auth_len_iv);
            (Some(cipher), Some(nonce), AUTH_LEN_SIZE_LEN)
        } else {
            (None, None, PLAIN_SIZE_LEN)
        };

        let max_padding = if global_padding {
            usize::from(MAX_PADDING_LEN)
        } else {
            0
        };
        let max_payload = MAX_CHUNK_SIZE
            .checked_sub(AEAD_TAG_LEN + size_len + max_padding)
            .ok_or(VmessError::ChunkTooLarge(MAX_CHUNK_SIZE))?;

        Ok(Self {
            payload_cipher,
            payload_nonce,
            length_cipher,
            length_nonce,
            mask,
            global_padding,
            size_len,
            max_payload,
            finished: false,
            poisoned: false,
        })
    }

    /// Number of bytes emitted for the chunk-size field (2 or 18).
    pub const fn size_len(&self) -> usize {
        self.size_len
    }

    /// Largest plaintext payload that fits in one chunk.
    pub const fn max_payload_len(&self) -> usize {
        self.max_payload
    }

    /// Reports whether the final empty chunk has been written.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Encodes one payload chunk, filling cleartext padding from the OS RNG.
    pub fn write_chunk(
        &mut self,
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), VmessError> {
        self.write_chunk_impl(plaintext, output, |padding| {
            getrandom::fill(padding).map_err(|_| VmessError::RandomSource)
        })
    }

    /// Encodes one payload chunk with a caller-provided padding fill function.
    ///
    /// Useful for deterministic tests; the receiver ignores the padding
    /// content, only its length is implied by the SHAKE stream.
    pub fn write_chunk_with(
        &mut self,
        plaintext: &[u8],
        output: &mut Vec<u8>,
        fill_padding: &mut dyn FnMut(&mut [u8]),
    ) -> Result<(), VmessError> {
        self.write_chunk_impl(plaintext, output, |padding| {
            fill_padding(padding);
            Ok(())
        })
    }

    /// Encodes the terminating empty chunk, filling padding from the OS RNG.
    pub fn write_final_chunk(&mut self, output: &mut Vec<u8>) -> Result<(), VmessError> {
        self.write_chunk(&[], output)?;
        self.finished = true;
        Ok(())
    }

    /// Encodes the terminating empty chunk with a caller-provided padding fill.
    pub fn write_final_chunk_with(
        &mut self,
        output: &mut Vec<u8>,
        fill_padding: &mut dyn FnMut(&mut [u8]),
    ) -> Result<(), VmessError> {
        self.write_chunk_with(&[], output, fill_padding)?;
        self.finished = true;
        Ok(())
    }

    fn write_chunk_impl(
        &mut self,
        plaintext: &[u8],
        output: &mut Vec<u8>,
        mut fill_padding: impl FnMut(&mut [u8]) -> Result<(), VmessError>,
    ) -> Result<(), VmessError> {
        if self.finished {
            return Err(VmessError::InvalidChunk("write after final chunk"));
        }
        if self.poisoned {
            return Err(VmessError::InvalidChunk("writer is in failed state"));
        }
        let start = output.len();
        let result = self.encode_chunk(plaintext, output, &mut fill_padding);
        if result.is_err() {
            output.truncate(start);
            self.poisoned = true;
        }
        result
    }

    fn encode_chunk(
        &mut self,
        plaintext: &[u8],
        output: &mut Vec<u8>,
        fill_padding: &mut impl FnMut(&mut [u8]) -> Result<(), VmessError>,
    ) -> Result<(), VmessError> {
        // Go seal(): padding length is drawn before the size parser consumes
        // the SHAKE stream.
        let padding_len = if self.global_padding {
            let mask = self.mask.as_mut().ok_or(VmessError::InvalidOption(
                "global padding requires chunk masking",
            ))?;
            usize::from(mask.next_padding_len())
        } else {
            0
        };

        let encrypted_len = plaintext
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(VmessError::ChunkTooLarge(usize::MAX))?;
        let payload_wire_len = encrypted_len
            .checked_add(padding_len)
            .ok_or(VmessError::ChunkTooLarge(usize::MAX))?;
        let total_wire = self
            .size_len
            .checked_add(payload_wire_len)
            .ok_or(VmessError::ChunkTooLarge(usize::MAX))?;
        if total_wire > MAX_CHUNK_SIZE {
            return Err(VmessError::ChunkTooLarge(total_wire));
        }
        let payload_u16 =
            u16::try_from(payload_wire_len).map_err(|_| VmessError::ChunkTooLarge(total_wire))?;

        if let (Some(cipher), Some(nonce_counter)) =
            (self.length_cipher.as_ref(), self.length_nonce.as_mut())
        {
            let size_plain_len = payload_wire_len
                .checked_sub(AEAD_TAG_LEN)
                .ok_or(VmessError::InvalidChunk("authenticated length underflow"))?;
            let size_plain =
                u16::try_from(size_plain_len).map_err(|_| VmessError::ChunkTooLarge(total_wire))?;
            let nonce = nonce_counter.next_nonce()?;
            cipher.seal(&nonce, &size_plain.to_be_bytes(), output)?;
        } else if let Some(mask) = self.mask.as_mut() {
            mask.encode(payload_u16, output);
        } else {
            output.extend_from_slice(&payload_u16.to_be_bytes());
        }

        let nonce = self.payload_nonce.next_nonce()?;
        self.payload_cipher.seal(&nonce, plaintext, output)?;

        if padding_len > 0 {
            let padding_start = output.len();
            output.resize(padding_start + padding_len, 0);
            fill_padding(&mut output[padding_start..])?;
        }
        Ok(())
    }
}

/// Sync VMess body chunk decoder.
pub struct VmessBodyReader {
    payload_cipher: BodyCipher,
    payload_nonce: NonceCounter,
    length_cipher: Option<BodyCipher>,
    length_nonce: Option<NonceCounter>,
    mask: Option<ShakeSizeParser>,
    global_padding: bool,
    size_len: usize,
    done: bool,
}

impl VmessBodyReader {
    /// Creates a chunk decoder for the given security and request options.
    pub fn new(
        security: SecurityType,
        option: RequestOption,
        keys: &VmessBodyKeys,
    ) -> Result<Self, VmessError> {
        validate_body_options(security, option)?;
        let payload_cipher = BodyCipher::new(security, &keys.payload_key)?;
        let payload_nonce = NonceCounter::new(keys.payload_iv);
        let chunk_masking = option.contains(RequestOption::CHUNK_MASKING);
        let global_padding = option.contains(RequestOption::GLOBAL_PADDING);
        let authenticated_length = option.contains(RequestOption::AUTHENTICATED_LENGTH);
        let mask = chunk_masking.then(|| ShakeSizeParser::new(&keys.payload_iv));

        let (length_cipher, length_nonce, size_len) = if authenticated_length {
            let auth_key = kdf16(
                &keys.auth_len_key,
                &[KDF_SALT_CONST_AUTHENTICATED_LENGTH.as_bytes()],
            );
            let cipher = BodyCipher::new(security, &auth_key)?;
            let nonce = NonceCounter::new(keys.auth_len_iv);
            (Some(cipher), Some(nonce), AUTH_LEN_SIZE_LEN)
        } else {
            (None, None, PLAIN_SIZE_LEN)
        };

        Ok(Self {
            payload_cipher,
            payload_nonce,
            length_cipher,
            length_nonce,
            mask,
            global_padding,
            size_len,
            done: false,
        })
    }

    /// Number of bytes expected for the chunk-size field (2 or 18).
    pub const fn size_len(&self) -> usize {
        self.size_len
    }

    /// Reports whether the terminating chunk or an error has been observed.
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Decodes the chunk-size field and advances the SHAKE/length stream.
    ///
    /// `input` must contain at least [`Self::size_len`] bytes. Cleartext
    /// padding length is drawn before the size field, matching Go.
    pub fn decode_size(&mut self, input: &[u8]) -> Result<DecodedChunkSize, VmessError> {
        if self.done {
            return Err(VmessError::InvalidChunk("read after final chunk"));
        }
        let size_input = input.get(..self.size_len).ok_or(VmessError::Truncated)?;

        let padding_len = if self.global_padding {
            let mask = self.mask.as_mut().ok_or(VmessError::InvalidOption(
                "global padding requires chunk masking",
            ))?;
            usize::from(mask.next_padding_len())
        } else {
            0
        };

        let decoded_size = if let (Some(cipher), Some(nonce_counter)) =
            (self.length_cipher.as_ref(), self.length_nonce.as_mut())
        {
            let nonce = nonce_counter.next_nonce()?;
            let plain = cipher.open(&nonce, size_input)?;
            match plain.as_slice() {
                [high, low] => usize::from(u16::from_be_bytes([*high, *low])),
                _ => return Err(VmessError::Aead("chunk length")),
            }
        } else if let Some(mask) = self.mask.as_mut() {
            usize::from(<ShakeSizeParser as ChunkSizeDecoder>::decode(
                mask, size_input,
            )?)
        } else {
            match size_input {
                [high, low] => usize::from(u16::from_be_bytes([*high, *low])),
                _ => return Err(VmessError::Truncated),
            }
        };

        let payload_wire_len = if self.length_cipher.is_some() {
            decoded_size
                .checked_add(AEAD_TAG_LEN)
                .ok_or(VmessError::ChunkTooLarge(usize::MAX))?
        } else {
            decoded_size
        };
        let total_wire = self
            .size_len
            .checked_add(payload_wire_len)
            .ok_or(VmessError::ChunkTooLarge(usize::MAX))?;
        if total_wire > MAX_CHUNK_SIZE {
            return Err(VmessError::ChunkTooLarge(total_wire));
        }
        let minimum = AEAD_TAG_LEN
            .checked_add(padding_len)
            .ok_or(VmessError::InvalidChunkSize(payload_wire_len))?;
        if payload_wire_len < minimum {
            return Err(VmessError::InvalidChunkSize(payload_wire_len));
        }
        let is_final = payload_wire_len == minimum;
        if is_final {
            self.done = true;
        }
        Ok(DecodedChunkSize {
            wire_payload_len: payload_wire_len,
            padding_len,
            is_final,
        })
    }

    /// Opens one AEAD chunk payload (`ciphertext` includes the trailing tag,
    /// excludes the cleartext padding bytes).
    pub fn open_payload(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, VmessError> {
        if self.done {
            return Err(VmessError::InvalidChunk("read after final chunk"));
        }
        let nonce = self.payload_nonce.next_nonce()?;
        self.payload_cipher.open(&nonce, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_counter_sequence_and_overflow() {
        let mut counter = NonceCounter::new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(
            counter.next_nonce(),
            Ok([0, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        assert_eq!(
            counter.next_nonce(),
            Ok([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        counter.next = 65_535;
        assert_eq!(
            counter.next_nonce(),
            Ok([0xff, 0xff, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        assert_eq!(counter.next_nonce(), Err(VmessError::NonceOverflow));
    }
}
