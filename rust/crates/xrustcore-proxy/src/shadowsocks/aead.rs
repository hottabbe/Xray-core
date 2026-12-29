//! AEAD primitives and nonce state shared by the legacy Shadowsocks codecs.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce};

use super::{LegacyMethod, MAX_NONCE_LEN, ShadowsocksError, increment_nonce};

pub(super) enum AeadCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
    XChaCha(XChaCha20Poly1305),
}

impl AeadCipher {
    pub(super) fn new(method: LegacyMethod, key: &[u8]) -> Result<Self, ShadowsocksError> {
        let expected = method.key_len();
        if key.len() != expected {
            return Err(ShadowsocksError::InvalidKeyLength {
                expected,
                actual: key.len(),
            });
        }
        match method {
            LegacyMethod::Aes128Gcm => {
                Aes128Gcm::new_from_slice(key)
                    .map(Self::Aes128)
                    .map_err(|_| ShadowsocksError::InvalidKeyLength {
                        expected,
                        actual: key.len(),
                    })
            }
            LegacyMethod::Aes256Gcm => {
                Aes256Gcm::new_from_slice(key)
                    .map(Self::Aes256)
                    .map_err(|_| ShadowsocksError::InvalidKeyLength {
                        expected,
                        actual: key.len(),
                    })
            }
            LegacyMethod::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map(Self::ChaCha)
                .map_err(|_| ShadowsocksError::InvalidKeyLength {
                    expected,
                    actual: key.len(),
                }),
            LegacyMethod::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key)
                .map(Self::XChaCha)
                .map_err(|_| ShadowsocksError::InvalidKeyLength {
                    expected,
                    actual: key.len(),
                }),
        }
    }

    pub(super) fn seal(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), ShadowsocksError> {
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        let sealed = match self {
            Self::Aes128(cipher) => {
                let nonce = aes_nonce_12(nonce)?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)?
            }
            Self::Aes256(cipher) => {
                let nonce = aes_nonce_12(nonce)?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)?
            }
            Self::ChaCha(cipher) => {
                let nonce = chacha_nonce_12(nonce)?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)?
            }
            Self::XChaCha(cipher) => {
                let nonce = xchacha_nonce_24(nonce)?;
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)?
            }
        };
        output.extend_from_slice(&sealed);
        Ok(())
    }

    pub(super) fn open(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ShadowsocksError> {
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128(cipher) => {
                let nonce = aes_nonce_12(nonce)?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)
            }
            Self::Aes256(cipher) => {
                let nonce = aes_nonce_12(nonce)?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)
            }
            Self::ChaCha(cipher) => {
                let nonce = chacha_nonce_12(nonce)?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)
            }
            Self::XChaCha(cipher) => {
                let nonce = xchacha_nonce_24(nonce)?;
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| ShadowsocksError::Authentication)
            }
        }
    }
}

fn aes_nonce_12(nonce: &[u8]) -> Result<AesNonce<U12>, ShadowsocksError> {
    AesNonce::<U12>::try_from(nonce).map_err(|_| ShadowsocksError::InvalidNonceLength(nonce.len()))
}

fn chacha_nonce_12(nonce: &[u8]) -> Result<ChaChaNonce, ShadowsocksError> {
    ChaChaNonce::try_from(nonce).map_err(|_| ShadowsocksError::InvalidNonceLength(nonce.len()))
}

fn xchacha_nonce_24(nonce: &[u8]) -> Result<XNonce, ShadowsocksError> {
    XNonce::try_from(nonce).map_err(|_| ShadowsocksError::InvalidNonceLength(nonce.len()))
}

/// Little-endian incrementing AEAD nonce. Go initializes the nonce to all
/// `0xFF` bytes and increments before each use, which is equivalent to
/// starting at zero and incrementing after each use.
#[derive(Clone)]
pub(super) struct NonceState {
    bytes: [u8; MAX_NONCE_LEN],
    len: usize,
}

impl NonceState {
    pub(super) fn new(len: usize) -> Self {
        let len = len.min(MAX_NONCE_LEN);
        Self {
            bytes: [0u8; MAX_NONCE_LEN],
            len,
        }
    }

    pub(super) fn current(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub(super) fn increment(&mut self) {
        increment_nonce(&mut self.bytes[..self.len]);
    }
}
