//! Stream AEAD writer/reader and session cipher for Shadowsocks 2022.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce};

use super::kdf::derive_session_subkey;
use super::{
    AEAD_TAG_SIZE, CipherMethod, MAX_PACKET_SIZE, STREAM_NONCE_SIZE, Shadowsocks2022Error,
};

/// Length of the encrypted chunk-length block (`2-byte length` + tag).
const LENGTH_BLOCK_LEN: usize = 2 + AEAD_TAG_SIZE;

pub(super) enum AeadCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
    XChaCha(XChaCha20Poly1305),
}

impl AeadCipher {
    pub(super) fn new_stream(
        method: CipherMethod,
        key: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        let expected = method.key_salt_length();
        if key.len() != expected {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected,
                actual: key.len(),
            });
        }
        if method.is_chacha() {
            ChaCha20Poly1305::new_from_slice(key)
                .map(Self::ChaCha)
                .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                    expected,
                    actual: key.len(),
                })
        } else if expected == 16 {
            Aes128Gcm::new_from_slice(key)
                .map(Self::Aes128)
                .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                    expected,
                    actual: key.len(),
                })
        } else {
            Aes256Gcm::new_from_slice(key)
                .map(Self::Aes256)
                .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                    expected,
                    actual: key.len(),
                })
        }
    }

    pub(super) fn new_udp_chacha(key: &[u8]) -> Result<Self, Shadowsocks2022Error> {
        if key.len() != 32 {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: 32,
                actual: key.len(),
            });
        }
        XChaCha20Poly1305::new_from_slice(key)
            .map(Self::XChaCha)
            .map_err(|_| Shadowsocks2022Error::InvalidKeyLength {
                expected: 32,
                actual: key.len(),
            })
    }

    pub(super) fn seal_at(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Shadowsocks2022Error> {
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        match self {
            Self::Aes128(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::Aes256(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::ChaCha(cipher) => {
                let nonce = ChaChaNonce::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::XChaCha(cipher) => {
                let nonce = XNonce::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
        }
    }

    pub(super) fn open_at(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Shadowsocks2022Error> {
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::Aes256(cipher) => {
                let nonce = AesNonce::<U12>::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::ChaCha(cipher) => {
                let nonce = ChaChaNonce::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
            Self::XChaCha(cipher) => {
                let nonce = XNonce::try_from(nonce)
                    .map_err(|_| Shadowsocks2022Error::InvalidNonceLength(nonce.len()))?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| Shadowsocks2022Error::Authentication)
            }
        }
    }
}

/// Increments a nonce as a little-endian integer (index 0 is the least
/// significant byte), matching Go `IncreaseNonce`.
pub fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

pub(super) struct SessionCipher {
    pub(super) cipher: AeadCipher,
    pub(super) nonce: [u8; STREAM_NONCE_SIZE],
}

impl SessionCipher {
    pub(super) fn from_psk_salt(
        method: CipherMethod,
        psk: &[u8],
        salt: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        if psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: psk.len(),
            });
        }
        let subkey = derive_session_subkey(psk, salt, method.key_salt_length())?;
        Self::from_session_key(method, &subkey)
    }

    pub(super) fn from_session_key(
        method: CipherMethod,
        session_key: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        Ok(Self {
            cipher: AeadCipher::new_stream(method, session_key)?,
            nonce: [0u8; STREAM_NONCE_SIZE],
        })
    }
}

/// Result of decoding one SS2022 stream chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedStreamChunk {
    /// Input bytes consumed (encrypted length block + encrypted payload).
    pub consumed: usize,
    /// Plaintext payload length.
    pub payload_len: usize,
}

/// Stateful SS2022 stream writer.
///
/// Chunk wire format: `AEAD(nonce, u16 BE payload_len)` (18 bytes) followed by
/// `AEAD(next_nonce, payload)` (`payload_len + 16` bytes). Empty chunks are
/// ignored, matching Go `StreamWriter.WriteChunk`.
pub struct StreamWriter {
    method: CipherMethod,
    session: SessionCipher,
}

impl StreamWriter {
    /// Creates a writer for `method`, deriving the session subkey from
    /// `psk || salt`. The salt must have the method's key length.
    pub fn new(
        method: CipherMethod,
        psk: &[u8],
        salt: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        if salt.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidSaltLength {
                expected: method.key_salt_length(),
                actual: salt.len(),
            });
        }
        Ok(Self {
            method,
            session: SessionCipher::from_psk_salt(method, psk, salt)?,
        })
    }

    /// Creates a writer from an already-derived 16/32-byte session key,
    /// matching Go `NewStreamWriter(w, aead)`.
    pub fn with_session_key(
        method: CipherMethod,
        session_key: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        Ok(Self {
            method,
            session: SessionCipher::from_session_key(method, session_key)?,
        })
    }

    /// Cipher method.
    pub const fn method(&self) -> CipherMethod {
        self.method
    }

    /// Current nonce (next nonce to be used).
    pub const fn nonce(&self) -> &[u8; STREAM_NONCE_SIZE] {
        &self.session.nonce
    }

    /// Encrypts and appends one chunk. Empty payload is a no-op.
    pub fn seal_chunk(
        &mut self,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Shadowsocks2022Error> {
        if payload.is_empty() {
            return Ok(());
        }
        if payload.len() > MAX_PACKET_SIZE {
            return Err(Shadowsocks2022Error::PayloadTooLarge {
                length: payload.len(),
                max: MAX_PACKET_SIZE,
            });
        }
        let length =
            u16::try_from(payload.len()).map_err(|_| Shadowsocks2022Error::PayloadTooLarge {
                length: payload.len(),
                max: MAX_PACKET_SIZE,
            })?;
        let nonce0 = self.session.nonce;
        let mut encoded = Vec::with_capacity(LENGTH_BLOCK_LEN + payload.len() + AEAD_TAG_SIZE);
        encoded.extend_from_slice(
            &self
                .session
                .cipher
                .seal_at(&nonce0, &length.to_be_bytes())?,
        );
        let mut nonce1 = nonce0;
        increment_nonce(&mut nonce1);
        encoded.extend_from_slice(&self.session.cipher.seal_at(&nonce1, payload)?);
        let mut nonce2 = nonce1;
        increment_nonce(&mut nonce2);
        output.extend_from_slice(&encoded);
        self.session.nonce = nonce2;
        Ok(())
    }

    /// Splits `data` into chunks of at most 65535 bytes and encrypts each.
    pub fn seal_data(
        &mut self,
        data: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Shadowsocks2022Error> {
        for chunk in data.chunks(MAX_PACKET_SIZE) {
            self.seal_chunk(chunk, output)?;
        }
        Ok(())
    }

    /// Seals a raw fixed-length header chunk (no 2-byte length prefix) with
    /// the current nonce and advances the nonce once.
    pub(super) fn seal_raw(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Shadowsocks2022Error> {
        let nonce = self.session.nonce;
        let sealed = self.session.cipher.seal_at(&nonce, plaintext)?;
        increment_nonce(&mut self.session.nonce);
        Ok(sealed)
    }
}

impl std::fmt::Debug for StreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamWriter")
            .field("method", &self.method)
            .field("nonce", &self.session.nonce)
            .finish()
    }
}

/// Stateful SS2022 stream reader.
pub struct StreamReader {
    method: CipherMethod,
    session: SessionCipher,
}

impl StreamReader {
    /// Creates a reader for `method`, deriving the session subkey from
    /// `psk || salt`.
    pub fn new(
        method: CipherMethod,
        psk: &[u8],
        salt: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        if salt.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidSaltLength {
                expected: method.key_salt_length(),
                actual: salt.len(),
            });
        }
        Ok(Self {
            method,
            session: SessionCipher::from_psk_salt(method, psk, salt)?,
        })
    }

    /// Creates a reader from an already-derived 16/32-byte session key.
    pub fn with_session_key(
        method: CipherMethod,
        session_key: &[u8],
    ) -> Result<Self, Shadowsocks2022Error> {
        Ok(Self {
            method,
            session: SessionCipher::from_session_key(method, session_key)?,
        })
    }

    /// Cipher method.
    pub const fn method(&self) -> CipherMethod {
        self.method
    }

    /// Current nonce (next nonce to be used).
    pub const fn nonce(&self) -> &[u8; STREAM_NONCE_SIZE] {
        &self.session.nonce
    }

    /// Decrypts the next 18-byte length block at the current nonce without
    /// advancing the reader state and returns the declared payload length.
    ///
    /// A zero-length chunk is rejected with [`Shadowsocks2022Error::InvalidRequest`],
    /// matching Go `StreamReader`.
    pub fn peek_chunk_payload_len(&self, input: &[u8]) -> Result<usize, Shadowsocks2022Error> {
        let length_cipher = input
            .get(..LENGTH_BLOCK_LEN)
            .ok_or(Shadowsocks2022Error::Truncated)?;
        let length_plain = self
            .session
            .cipher
            .open_at(&self.session.nonce, length_cipher)?;
        let [high, low] = length_plain
            .as_slice()
            .try_into()
            .map_err(|_| Shadowsocks2022Error::Authentication)?;
        let payload_len = usize::from(u16::from_be_bytes([high, low]));
        if payload_len == 0 {
            return Err(Shadowsocks2022Error::InvalidRequest);
        }
        Ok(payload_len)
    }

    /// Decrypts one chunk from the start of `input`, appends plaintext to
    /// `output`, and returns consumed/plaintext lengths. A zero-length chunk
    /// is rejected (`InvalidRequest`), matching Go `StreamReader`. On error,
    /// `output` and the nonce state are unchanged.
    pub fn open_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<DecodedStreamChunk, Shadowsocks2022Error> {
        let length_cipher = input
            .get(..LENGTH_BLOCK_LEN)
            .ok_or(Shadowsocks2022Error::Truncated)?;
        let nonce0 = self.session.nonce;
        let length_plain = self.session.cipher.open_at(&nonce0, length_cipher)?;
        if length_plain.len() != 2 {
            return Err(Shadowsocks2022Error::Authentication);
        }
        let payload_len = usize::from(u16::from_be_bytes([length_plain[0], length_plain[1]]));
        if payload_len == 0 {
            return Err(Shadowsocks2022Error::InvalidRequest);
        }
        let total = LENGTH_BLOCK_LEN
            .checked_add(payload_len)
            .and_then(|value| value.checked_add(AEAD_TAG_SIZE))
            .ok_or(Shadowsocks2022Error::Truncated)?;
        let payload_cipher = input
            .get(LENGTH_BLOCK_LEN..total)
            .ok_or(Shadowsocks2022Error::Truncated)?;
        let mut nonce1 = nonce0;
        increment_nonce(&mut nonce1);
        let payload = self.session.cipher.open_at(&nonce1, payload_cipher)?;
        if payload.len() != payload_len {
            return Err(Shadowsocks2022Error::Authentication);
        }
        let mut nonce2 = nonce1;
        increment_nonce(&mut nonce2);
        output.extend_from_slice(&payload);
        self.session.nonce = nonce2;
        Ok(DecodedStreamChunk {
            consumed: total,
            payload_len,
        })
    }

    /// Opens a raw fixed-length header chunk (no 2-byte length prefix) with
    /// the current nonce and advances the nonce once on success.
    pub(super) fn open_raw(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Shadowsocks2022Error> {
        let nonce = self.session.nonce;
        let plaintext = self.session.cipher.open_at(&nonce, ciphertext)?;
        increment_nonce(&mut self.session.nonce);
        Ok(plaintext)
    }
}

impl std::fmt::Debug for StreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamReader")
            .field("method", &self.method)
            .field("nonce", &self.session.nonce)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_length_chunk() {
        let method = CipherMethod::parse(super::super::METHOD_AES_128_GCM).unwrap();
        let key = [0x30u8; 16];
        let session = SessionCipher::from_session_key(method, &key).unwrap();
        let length_cipher = session
            .cipher
            .seal_at(&[0u8; 12], &0u16.to_be_bytes())
            .unwrap();
        let mut reader = StreamReader::with_session_key(method, &key).unwrap();
        let mut output = vec![0x55u8];
        assert_eq!(
            reader.open_chunk(&length_cipher, &mut output),
            Err(Shadowsocks2022Error::InvalidRequest)
        );
        assert_eq!(output, [0x55]);
        assert_eq!(reader.nonce(), &[0u8; 12]);
    }
}
