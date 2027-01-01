//! RFC 8446 §7.1–7.3. Full and PSK-DHE handshakes, without early data.

use ring::{aead, digest, hkdf, hmac};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum CipherSuite {
    Aes128GcmSha256 = 0x1301,
    Aes256GcmSha384 = 0x1302,
    ChaCha20Poly1305Sha256 = 0x1303,
}

impl CipherSuite {
    pub const ALL: [Self; 3] = [
        Self::Aes128GcmSha256,
        Self::Aes256GcmSha384,
        Self::ChaCha20Poly1305Sha256,
    ];

    fn kdf(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        }
    }

    pub(crate) fn hash(self) -> &'static digest::Algorithm {
        self.kdf().hmac_algorithm().digest_algorithm()
    }

    fn cipher(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }
}

const CRYPTO: Error = Error::Protocol("TLS key derivation failed");

struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

struct Secret {
    suite: CipherSuite,
    prk: hkdf::Prk,
}

impl Secret {
    fn early(suite: CipherSuite, psk: &[u8]) -> Self {
        Self {
            suite,
            prk: hkdf::Salt::new(suite.kdf(), &[]).extract(psk),
        }
    }

    fn finished_key(&self) -> Result<hmac::Key> {
        let mut bytes = Zeroizing::new([0; 48]);
        let key = &mut bytes[..self.suite.hash().output_len()];
        self.expand(b"finished", &[], key)?;
        Ok(hmac::Key::new(self.suite.kdf().hmac_algorithm(), key))
    }

    fn expand(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
        if label.len() > 249 || context.len() > 255 || out.len() > u16::MAX as usize {
            return Err(CRYPTO);
        }
        let len = (out.len() as u16).to_be_bytes();
        let info: &[&[u8]] = &[
            &len,
            &[(6 + label.len()) as u8],
            b"tls13 ",
            label,
            &[context.len() as u8],
            context,
        ];
        self.prk
            .expand(info, Length(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| CRYPTO)
    }

    fn derive(&self, label: &[u8], context: &[u8]) -> Result<Self> {
        let suite = self.suite;
        let mut bytes = Zeroizing::new([0; 48]);
        let key = &mut bytes[..suite.hash().output_len()];
        self.expand(label, context, key)?;
        Ok(Self {
            suite,
            prk: hkdf::Prk::new_less_safe(suite.kdf(), key),
        })
    }

    fn extract(&self, ikm: &[u8]) -> Result<Self> {
        let suite = self.suite;
        let mut bytes = Zeroizing::new([0; 48]);
        let key = &mut bytes[..suite.hash().output_len()];
        self.expand(b"derived", digest::digest(suite.hash(), &[]).as_ref(), key)?;
        Ok(Self {
            suite,
            prk: hkdf::Salt::new(suite.kdf(), key).extract(ikm),
        })
    }
}

/// RFC 8446 §7.5. The exporter master secret is independent of both
/// directions' traffic secrets, and is stable across KeyUpdates.
pub(crate) struct Exporter(Secret);

impl Exporter {
    pub(crate) fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
        let hash = self.0.suite.hash();
        self.0
            .derive(label, digest::digest(hash, &[]).as_ref())?
            .expand(b"exporter", digest::digest(hash, context).as_ref(), out)
    }
}

pub(crate) struct Handshake {
    transcript: digest::Context,
    master: Secret,
    pub(crate) client: Traffic,
    pub(crate) server: Traffic,
}

impl Handshake {
    pub(crate) fn suite(&self) -> CipherSuite {
        self.master.suite
    }

    fn ech_confirmation(
        suite: CipherSuite,
        random: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
        out: &mut [u8; 8],
    ) -> Result<()> {
        Secret {
            suite,
            prk: hkdf::Salt::new(suite.kdf(), &[]).extract(random),
        }
        .expand(label, transcript_hash, out)
    }

    /// RFC 9849 §7.2: hash the reconstructed ClientHelloInner and
    /// ServerHello with the last eight bytes of server_random zeroed.
    pub(crate) fn confirm_ech(
        suite: CipherSuite,
        hello: &xrustcore_utls::ClientHello<'_>,
        sh: &mut [u8],
    ) -> Result<()> {
        Self::confirm_ech_with_prefix(suite, &[], hello, sh)
    }

    pub(crate) fn confirm_ech_with_prefix(
        suite: CipherSuite,
        prefix: &[u8],
        hello: &xrustcore_utls::ClientHello<'_>,
        sh: &mut [u8],
    ) -> Result<()> {
        sh.get_mut(30..38).ok_or(CRYPTO)?.fill(0);
        let mut transcript = digest::Context::new(suite.hash());
        transcript.update(prefix);
        transcript.update(hello.raw);
        transcript.update(sh);
        let mut confirmation = [0; 8];
        Self::ech_confirmation(
            suite,
            hello.random,
            b"ech accept confirmation",
            transcript.finish().as_ref(),
            &mut confirmation,
        )?;
        sh[30..38].copy_from_slice(&confirmation);
        Ok(())
    }

    /// RFC 9849 §7.2.1: hash message_hash(ClientHelloInner1) and the
    /// HelloRetryRequest with its encrypted_client_hello extension zeroed.
    pub(crate) fn confirm_ech_hrr(
        suite: CipherSuite,
        hello: &xrustcore_utls::ClientHello<'_>,
        hrr: &mut [u8],
    ) -> Result<()> {
        let start = hrr.len().checked_sub(8).ok_or(CRYPTO)?;
        hrr[start..].fill(0);
        let first_hash = digest::digest(suite.hash(), hello.raw);
        let mut transcript = digest::Context::new(suite.hash());
        transcript.update(&crate::messages::message(254, first_hash.as_ref())?);
        transcript.update(hrr);
        let mut confirmation = [0; 8];
        Self::ech_confirmation(
            suite,
            hello.random,
            b"hrr ech accept confirmation",
            transcript.finish().as_ref(),
            &mut confirmation,
        )?;
        hrr[start..].copy_from_slice(&confirmation);
        Ok(())
    }

    pub(crate) fn new(
        suite: CipherSuite,
        shared: &[u8],
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Result<Self> {
        Self::new_with_prefix(suite, shared, &[], client_hello, server_hello)
    }

    pub(crate) fn new_with_prefix(
        suite: CipherSuite,
        shared: &[u8],
        prefix: &[u8],
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Result<Self> {
        Self::with_psk(suite, shared, prefix, client_hello, server_hello, None)
    }

    pub(crate) fn with_psk(
        suite: CipherSuite,
        shared: &[u8],
        prefix: &[u8],
        client_hello: &[u8],
        server_hello: &[u8],
        psk: Option<&[u8]>,
    ) -> Result<Self> {
        let mut transcript = digest::Context::new(suite.hash());
        transcript.update(prefix);
        transcript.update(client_hello);
        transcript.update(server_hello);
        let hash = transcript.clone().finish();
        let zeros = &[0; 48][..suite.hash().output_len()];
        let early = Secret::early(suite, psk.unwrap_or(zeros));
        let hs = early.extract(shared)?;
        Ok(Self {
            transcript,
            master: hs.extract(zeros)?,
            client: Traffic::new(hs.derive(b"c hs traffic", hash.as_ref())?)?,
            server: Traffic::new(hs.derive(b"s hs traffic", hash.as_ref())?)?,
        })
    }

    /// RFC 8446 §4.2.11.2. The truncated ClientHello retains its original
    /// length fields. After HRR the prefix includes message_hash and HRR.
    pub(crate) fn verify_binder(
        suite: CipherSuite,
        psk: &[u8],
        prefix: &[u8],
        truncated: &[u8],
        binder: &[u8],
    ) -> Result<()> {
        let key = Secret::early(suite, psk)
            .derive(b"res binder", digest::digest(suite.hash(), &[]).as_ref())?
            .finished_key()?;
        let mut transcript = digest::Context::new(suite.hash());
        transcript.update(prefix);
        transcript.update(truncated);
        hmac::verify(&key, transcript.finish().as_ref(), binder)
            .map_err(|_| Error::Protocol("invalid PSK binder"))
    }

    /// Exactly one ticket per handshake, so its unique nonce can be empty.
    /// Predict client Finished without advancing the verification transcript.
    pub(crate) fn ticket_psk(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut transcript = self.transcript.clone();
        transcript.update(&crate::handshake::finished(&self.client, self)?);
        let master = self
            .master
            .derive(b"res master", transcript.finish().as_ref())?;
        let mut psk = Zeroizing::new(vec![0; self.master.suite.hash().output_len()]);
        master.expand(b"resumption", &[], &mut psk)?;
        Ok(psk)
    }

    pub(crate) fn update(&mut self, message: &[u8]) {
        self.transcript.update(message);
    }

    pub(crate) fn hash(&self) -> digest::Digest {
        self.transcript.clone().finish()
    }

    pub(crate) fn exporter(&self) -> Result<Exporter> {
        Ok(Exporter(
            self.master.derive(b"exp master", self.hash().as_ref())?,
        ))
    }

    /// Both application traffic secrets bind through *server* Finished.
    pub(crate) fn application(&self) -> Result<(Traffic, Traffic)> {
        let hash = self.hash();
        Ok((
            Traffic::new(self.master.derive(b"c ap traffic", hash.as_ref())?)?,
            Traffic::new(self.master.derive(b"s ap traffic", hash.as_ref())?)?,
        ))
    }
}

/// One direction, one epoch. Only the next sequence number can be used.
pub(crate) struct Traffic {
    // Only TLS 1.3 supports KeyUpdate. TLS 1.2 keeps no master secret
    // on the application stream.
    secret: Option<Secret>,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    sequence: u64,
}

impl Traffic {
    fn new(secret: Secret) -> Result<Self> {
        let cipher = secret.suite.cipher();
        let mut bytes = Zeroizing::new([0; 32]);
        let key = &mut bytes[..cipher.key_len()];
        secret.expand(b"key", &[], key)?;
        let key = aead::UnboundKey::new(cipher, key).map_err(|_| CRYPTO)?;
        let mut iv = [0; 12];
        secret.expand(b"iv", &[], &mut iv)?;
        Ok(Self {
            secret: Some(secret),
            key: aead::LessSafeKey::new(key),
            iv,
            sequence: 0,
        })
    }

    pub(crate) fn tls12(
        cipher: &'static aead::Algorithm,
        key: &[u8],
        fixed: &[u8],
    ) -> Result<Self> {
        let key = aead::UnboundKey::new(cipher, key).map_err(|_| CRYPTO)?;
        let mut iv = [0; 12];
        iv.get_mut(..fixed.len())
            .ok_or(CRYPTO)?
            .copy_from_slice(fixed);
        Ok(Self {
            secret: None,
            key: aead::LessSafeKey::new(key),
            iv,
            sequence: 0,
        })
    }

    pub(crate) fn is_tls12(&self) -> bool {
        self.secret.is_none()
    }

    pub(crate) fn explicit_len(&self) -> usize {
        if self.is_tls12() && self.key.algorithm() != &aead::CHACHA20_POLY1305 {
            8
        } else {
            0
        }
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) fn finished_key(&self) -> Result<hmac::Key> {
        self.secret.as_ref().ok_or(CRYPTO)?.finished_key()
    }

    pub(crate) fn update(&mut self) -> Result<()> {
        *self = Self::new(
            self.secret
                .as_ref()
                .ok_or(CRYPTO)?
                .derive(b"traffic upd", &[])?,
        )?;
        Ok(())
    }

    pub(crate) fn needs_update(&self) -> bool {
        // Stay below the 2^24.5 full-record AES-GCM limit (RFC 8446 §5.5).
        self.sequence >= 1 << 24
    }

    pub(crate) fn next(&mut self) -> Result<(&aead::LessSafeKey, aead::Nonce)> {
        self.next_with_explicit(&[])
    }

    pub(crate) fn next_with_explicit(
        &mut self,
        explicit: &[u8],
    ) -> Result<(&aead::LessSafeKey, aead::Nonce)> {
        if self.is_tls12() && self.needs_update() {
            return Err(Error::Protocol("TLS 1.2 record limit reached"));
        }
        let mut nonce = self.iv;
        if explicit.is_empty() {
            for (byte, seq) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
                *byte ^= seq;
            }
        } else {
            // RFC 5288: the peer's explicit nonce need not be its sequence.
            nonce[4..].copy_from_slice(explicit);
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Error::Protocol("TLS record sequence exhausted"))?;
        Ok((&self.key, aead::Nonce::assume_unique_for_key(nonce)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_never_wraps_and_update_starts_a_new_epoch() {
        let mut tx = Handshake::new(CipherSuite::Aes128GcmSha256, &[1; 32], b"c", b"s")
            .unwrap()
            .client;
        let first = tx.iv;
        tx.sequence = u64::MAX - 1;
        assert!(tx.needs_update());
        tx.next().unwrap();
        assert!(tx.next().is_err());
        tx.update().unwrap();
        assert_ne!(tx.iv, first);
        assert_eq!(tx.sequence, 0);
    }
}
