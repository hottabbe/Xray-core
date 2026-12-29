use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroizing;

use super::{
    EncryptionError::{Authentication, Invalid},
    Result, kdf,
};

pub(super) const TAG: usize = 16;
pub(super) const SEALED_LENGTH: usize = 2 + TAG;
pub(super) const MAX_NONCE: [u8; 12] = [255; 12];
pub(super) type Secret<const N: usize> = Zeroizing<[u8; N]>;

pub(super) fn random<const N: usize>() -> Result<Secret<N>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut *bytes)?;
    Ok(bytes)
}

/// Go common/crypto.RandBetween: reversed bounds are allowed, high is exclusive.
pub(super) fn between(a: u64, b: u64) -> Result<u64> {
    let width = a.abs_diff(b);
    if width <= 1 {
        return Ok(a.min(b));
    }
    let threshold = width.wrapping_neg() % width;
    loop {
        let value = getrandom::u64()?;
        if value >= threshold {
            return Ok(a.min(b) + value % width);
        }
    }
}

/// The client chooses; the server authenticates the first length to detect it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherSuite {
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Default for CipherSuite {
    fn default() -> Self {
        #[cfg(target_arch = "x86_64")]
        let accelerated = std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("sse4.1")
            && std::is_x86_feature_detected!("ssse3");
        #[cfg(target_arch = "aarch64")]
        let accelerated = std::arch::is_aarch64_feature_detected!("aes");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let accelerated = cfg!(target_arch = "powerpc64");
        if accelerated {
            Self::Aes256Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }
}

enum Cipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(ChaCha20Poly1305),
}

pub(super) struct Aead {
    cipher: Cipher,
    pub nonce: [u8; 12],
}

impl Aead {
    pub(super) fn new(suite: CipherSuite, context: &[u8], key: &[u8]) -> Self {
        let key = kdf::derive(context, key);
        let cipher = match suite {
            CipherSuite::Aes256Gcm => Cipher::Aes(Box::new(Aes256Gcm::new((&*key).into()))),
            CipherSuite::ChaCha20Poly1305 => Cipher::ChaCha(ChaCha20Poly1305::new((&*key).into())),
        };
        Self {
            cipher,
            nonce: [0; 12],
        }
    }

    pub(super) fn suite(&self) -> CipherSuite {
        match self.cipher {
            Cipher::Aes(_) => CipherSuite::Aes256Gcm,
            Cipher::ChaCha(_) => CipherSuite::ChaCha20Poly1305,
        }
    }

    // IncreaseNonce runs *before* each operation, least significant byte last.
    // The server PFS response at MaxNonce does not consume a counter value.
    fn next(&mut self, explicit: Option<[u8; 12]>) -> [u8; 12] {
        if let Some(nonce) = explicit {
            return nonce;
        }
        for byte in self.nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        self.nonce
    }

    /// The caller reserves TAG bytes at the end of `wire`.
    pub(super) fn seal(
        &mut self,
        wire: &mut [u8],
        aad: &[u8],
        explicit: Option<[u8; 12]>,
    ) -> Result<()> {
        let (data, tag) = wire
            .split_last_chunk_mut::<TAG>()
            .ok_or(Invalid("short AEAD buffer"))?;
        let nonce = self.next(explicit);
        let mac = match &self.cipher {
            Cipher::Aes(a) => a.encrypt_inout_detached((&nonce).into(), aad, data.into()),
            Cipher::ChaCha(a) => a.encrypt_inout_detached((&nonce).into(), aad, data.into()),
        }
        .map_err(|_| Authentication)?;
        tag.copy_from_slice(&mac);
        Ok(())
    }

    pub(super) fn open<'a>(
        &mut self,
        wire: &'a mut [u8],
        aad: &[u8],
        explicit: Option<[u8; 12]>,
    ) -> Result<&'a mut [u8]> {
        let (data, tag) = wire
            .split_last_chunk_mut::<TAG>()
            .ok_or(Invalid("short AEAD message"))?;
        let nonce = self.next(explicit);
        match &self.cipher {
            Cipher::Aes(a) => {
                a.decrypt_inout_detached((&nonce).into(), aad, (&mut *data).into(), (&*tag).into())
            }
            Cipher::ChaCha(a) => {
                a.decrypt_inout_detached((&nonce).into(), aad, (&mut *data).into(), (&*tag).into())
            }
        }
        .map_err(|_| Authentication)?;
        Ok(data)
    }

    pub(super) fn append(
        &mut self,
        wire: &mut Vec<u8>,
        plain: &[u8],
        nonce: Option<[u8; 12]>,
    ) -> Result<()> {
        let at = wire.len();
        wire.extend_from_slice(plain);
        wire.resize(wire.len() + TAG, 0);
        self.seal(&mut wire[at..], &[], nonce)
    }

    pub(super) fn append_length(&mut self, wire: &mut Vec<u8>, len: usize) -> Result<()> {
        let len = u16::try_from(len).map_err(|_| Invalid("length exceeds u16"))?;
        self.append(wire, &len.to_be_bytes(), None)
    }

    pub(super) fn open_length(&mut self, wire: &mut [u8]) -> Result<usize> {
        let length = self.open(wire, &[], None)?;
        Ok(u16::from_be_bytes(length.try_into().map_err(|_| Invalid("length field"))?) as usize)
    }
}

/// Go cipher.NewCTR(AES-256, iv). Each relay mask has its own cursor; record
/// masks advance by exactly five bytes per record, never by the payload length.
pub(super) struct Mask(Box<ctr::Ctr128BE<aes::Aes256>>);

impl Mask {
    pub(super) fn new(key: &[u8], iv: &[u8; 16]) -> Self {
        let key = Zeroizing::new(blake3::derive_key("VLESS", key));
        Self(Box::new(ctr::Ctr128BE::new((&*key).into(), iv.into())))
    }

    pub(super) fn apply(&mut self, data: &mut [u8]) -> Result<()> {
        self.0
            .try_apply_keystream(data)
            .map_err(|_| Invalid("CTR exhausted"))
    }
}
