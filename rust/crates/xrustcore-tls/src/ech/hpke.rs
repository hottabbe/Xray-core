//! RFC 9180 base mode for the X25519/HKDF-SHA256 suites in Xray ECH keys.
//! rustls handles the client ECH transcript but its ring provider has no HPKE.

use ring::{aead, hkdf, hmac};
use rustls::{
    Error,
    crypto::hpke::{
        EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
    },
    internal::msgs::{
        enums::{HpkeAead, HpkeKdf, HpkeKem},
        handshake::HpkeSymmetricCipherSuite,
    },
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[derive(Debug)]
struct Suite(HpkeAead, &'static aead::Algorithm);

pub(super) const SUITES: &[&dyn Hpke] = &[
    &Suite(HpkeAead::AES_128_GCM, &aead::AES_128_GCM),
    &Suite(HpkeAead::AES_256_GCM, &aead::AES_256_GCM),
    &Suite(HpkeAead::CHACHA20_POLY_1305, &aead::CHACHA20_POLY1305),
];

fn invalid() -> Error {
    Error::General("invalid ECH HPKE input".into())
}

fn key(bytes: &[u8]) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| invalid())
}

fn fresh() -> Result<StaticSecret, Error> {
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *secret).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(StaticSecret::from(*secret))
}

fn extract(suite: &[u8], salt: &[u8], label: &[u8], input: &[u8]) -> hmac::Tag {
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, salt));
    for data in [b"HPKE-v1", suite, label, input] {
        mac.update(data);
    }
    mac.sign()
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(
    suite: &[u8],
    prk: hmac::Tag,
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let len = (out.len() as u16).to_be_bytes();
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk.as_ref())
        .expand(&[&len, b"HPKE-v1", suite, label, info], Length(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| invalid())
}

struct Context {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    seq: u64,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HPKE context")
    }
}

impl Context {
    fn next_nonce(&mut self) -> Result<aead::Nonce, Error> {
        let mut nonce = self.nonce;
        for (byte, seq) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *byte ^= seq;
        }
        self.seq = self.seq.checked_add(1).ok_or_else(invalid)?;
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
}

impl HpkeSealer for Context {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = plaintext.to_vec();
        let nonce = self.next_nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut buf)
            .map_err(|_| Error::EncryptError)?;
        Ok(buf)
    }
}

impl HpkeOpener for Context {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = ciphertext.to_vec();
        let nonce = self.next_nonce()?;
        let n = self
            .key
            .open_in_place(nonce, aead::Aad::from(aad), &mut buf)
            .map_err(|_| Error::DecryptError)?
            .len();
        buf.truncate(n);
        Ok(buf)
    }
}

impl Suite {
    fn setup(
        &self,
        dh: x25519_dalek::SharedSecret,
        enc: &[u8],
        recipient: &[u8],
        info: &[u8],
    ) -> Result<Context, Error> {
        if !dh.was_contributory() {
            return Err(invalid());
        }
        let kem = b"KEM\x00\x20";
        let eae = extract(kem, &[], b"eae_prk", dh.as_bytes());
        let mut shared = Zeroizing::new([0; 32]);
        expand(
            kem,
            eae,
            b"shared_secret",
            &[enc, recipient].concat(),
            &mut *shared,
        )?;

        let id = u16::from(self.0).to_be_bytes();
        let suite = [b"HPKE\x00\x20\x00\x01".as_slice(), &id].concat();
        let psk_id_hash = extract(&suite, &[], b"psk_id_hash", &[]);
        let info_hash = extract(&suite, &[], b"info_hash", info);
        let context = [&[0], psk_id_hash.as_ref(), info_hash.as_ref()].concat();
        let secret = extract(&suite, &*shared, b"secret", &[]);
        let mut key = Zeroizing::new(vec![0; self.1.key_len()]);
        let mut nonce = [0; 12];
        expand(&suite, secret, b"key", &context, &mut key)?;
        expand(&suite, secret, b"base_nonce", &context, &mut nonce)?;
        let key = aead::UnboundKey::new(self.1, &key).map_err(|_| invalid())?;
        Ok(Context {
            key: aead::LessSafeKey::new(key),
            nonce,
            seq: 0,
        })
    }
}

impl Hpke for Suite {
    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: self.0,
            },
        }
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let sk = fresh()?;
        Ok((
            HpkePublicKey(PublicKey::from(&sk).as_bytes().to_vec()),
            sk.as_bytes().to_vec().into(),
        ))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pk: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
        let sk = fresh()?;
        let enc = EncapsulatedSecret(PublicKey::from(&sk).as_bytes().to_vec());
        let dh = sk.diffie_hellman(&PublicKey::from(key(&pk.0)?));
        let ctx = self.setup(dh, &enc.0, &pk.0, info)?;
        Ok((enc, Box::new(ctx)))
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        sk: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener>, Error> {
        let sk = StaticSecret::from(key(sk.secret_bytes())?);
        let dh = sk.diffie_hellman(&PublicKey::from(key(&enc.0)?));
        Ok(Box::new(self.setup(
            dh,
            &enc.0,
            PublicKey::from(&sk).as_bytes(),
            info,
        )?))
    }

    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plain: &[u8],
        pk: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut ctx) = self.setup_sealer(info, pk)?;
        Ok((enc, ctx.seal(aad, plain)?))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        cipher: &[u8],
        sk: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, sk)?.open(aad, cipher)
    }
}
