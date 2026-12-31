//! The minimal DER leaf from reality/handshake_server_tls13.go. Both validity
//! times are Go's zero time, serial is 0, issuer and subject are empty, no SAN.
//! The final BIT STRING contains a MAC, not a PKI signature. The Ed25519
//! private key is still needed for the real TLS CertificateVerify signature.

use ml_dsa::{KeyInit, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ring::{
    hmac,
    signature::{self, Ed25519KeyPair, KeyPair},
};
use x509_parser::{oid_registry::OID_SIG_ED25519, parse_x509_certificate};
use zeroize::Zeroizing;

use super::{AuthKey, RealityClientConfig, RealityServerConfig};
use crate::{Error, MAX_HELLO_LEN, Result, random};

/// Reuse per listener. Per-connection certificates bind this identity to
/// the auth key and, optionally, the two hello messages exposed by uTLS.
pub struct RealityIdentity {
    ed25519: Ed25519KeyPair,
    ml_dsa: Option<Box<SigningKey<MlDsa65>>>,
}

fn mac_key(auth_key: &AuthKey) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA512, auth_key.as_bytes())
}

fn transcript_mac(
    key: &hmac::Key,
    public: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
) -> Result<hmac::Tag> {
    let mut mac = hmac::Context::with_key(key);
    mac.update(public);
    for (kind, raw) in [(1, client_hello), (2, server_hello)] {
        if raw.len() > MAX_HELLO_LEN {
            return Err(Error::TooLarge);
        }
        match raw {
            [t, 0, hi, lo, ..]
                if *t == kind && raw.len() == 4 + usize::from(u16::from_be_bytes([*hi, *lo])) => {}
            _ => return Err(Error::Hello("expected raw handshake transcript")),
        }
        mac.update(raw);
    }
    Ok(mac.sign())
}

impl RealityIdentity {
    pub fn generate(config: &RealityServerConfig) -> Result<Self> {
        Self::from_seed(config, random()?)
    }

    pub fn from_seed(config: &RealityServerConfig, ed25519_seed: [u8; 32]) -> Result<Self> {
        config.validate()?;
        let seed = Zeroizing::new(ed25519_seed);
        let ed25519 = Ed25519KeyPair::from_seed_unchecked(&*seed).map_err(|_| Error::Crypto)?;
        let ml_dsa = config
            .mldsa65_seed
            .as_ref()
            .map(|s| Box::new(SigningKey::<MlDsa65>::from_seed((&**s).into())));
        Ok(Self { ed25519, ml_dsa })
    }

    pub fn mldsa65_public_key(&self) -> Option<Vec<u8>> {
        self.ml_dsa
            .as_ref()
            .map(|k| k.verifying_key().encode().to_vec())
    }

    /// Pass the on-wire hellos (with encrypted SID, without record headers).
    /// After HelloRetryRequest, uTLS exposes CH2 and HRR to its verifier.
    pub fn certificate(
        &self,
        auth_key: &AuthKey,
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Result<Vec<u8>> {
        let public = self.ed25519.public_key().as_ref();
        let key = mac_key(auth_key);
        let mut der = Vec::with_capacity(if self.ml_dsa.is_some() { 3509 } else { 178 });
        // Fixed DER lengths for Certificate and TBSCertificate. No variable
        // fields other than the fixed-size key, optional signature and MAC.
        if self.ml_dsa.is_some() {
            der.extend_from_slice(b"\x30\x82\x0d\xb1\x30\x82\x0d\x63");
        } else {
            der.extend_from_slice(b"\x30\x81\xaf\x30\x63");
        }
        const ED_ALGORITHM: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70";
        const ZERO_TIME: &[u8] = b"\x18\x0f00010101000000Z";
        der.extend_from_slice(b"\xa0\x03\x02\x01\x02\x02\x01\x00"); // v3, serial 0
        der.extend_from_slice(ED_ALGORITHM);
        der.extend_from_slice(b"\x30\x00\x30\x22"); // empty issuer, validity
        der.extend_from_slice(ZERO_TIME);
        der.extend_from_slice(ZERO_TIME);
        der.extend_from_slice(b"\x30\x00\x30\x2a"); // empty subject, SPKI
        der.extend_from_slice(ED_ALGORITHM);
        der.extend_from_slice(b"\x03\x21\x00");
        der.extend_from_slice(public);
        if let Some(signing_key) = &self.ml_dsa {
            let digest = transcript_mac(&key, public, client_hello, server_hello)?;
            let sig = signing_key
                .try_sign(digest.as_ref())
                .map_err(|_| Error::MlDsa)?;
            // [3] EXPLICIT Extensions, one non-critical OID 0.0, 3309-byte OCTET STRING.
            der.extend_from_slice(
                b"\xa3\x82\x0c\xfc\x30\x82\x0c\xf8\x30\x82\x0c\xf4\x06\x01\x00\x04\x82\x0c\xed",
            );
            der.extend_from_slice(&sig.encode());
        }
        der.extend_from_slice(ED_ALGORITHM);
        der.extend_from_slice(b"\x03\x41\x00");
        der.extend_from_slice(hmac::sign(&key, public).as_ref());
        Ok(der)
    }

    /// RFC 8446 section 4.4.3, server CertificateVerify (scheme 0x0807).
    pub fn sign_certificate_verify(&self, transcript_hash: &[u8]) -> Result<[u8; 64]> {
        self.ed25519
            .sign(&signed_message(transcript_hash)?)
            .as_ref()
            .try_into()
            .map_err(|_| Error::Crypto)
    }
}

fn signed_message(hash: &[u8]) -> Result<Vec<u8>> {
    if !matches!(hash.len(), 32 | 48) {
        return Err(Error::Config("invalid TLS 1.3 transcript hash length"));
    }
    let mut msg = vec![0x20; 64];
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    msg.extend_from_slice(hash);
    Ok(msg)
}

/// Authenticated leaf key, not yet authenticated possession of its secret.
pub struct VerifiedLeaf([u8; 32]);

impl VerifiedLeaf {
    pub fn public_key(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn verify_certificate_verify(&self, transcript_hash: &[u8], sig: &[u8]) -> Result<()> {
        signature::UnparsedPublicKey::new(&signature::ED25519, self.0)
            .verify(&signed_message(transcript_hash)?, sig)
            .map_err(|_| Error::Certificate)
    }
}

impl RealityClientConfig {
    /// Verify the REALITY proof only. A normal X.509 chain is not a successful
    /// REALITY connection, even if it would pass PKI verification.
    pub fn verify_certificate(
        &self,
        auth_key: &AuthKey,
        client_hello: &[u8],
        server_hello: &[u8],
        der: &[u8],
    ) -> Result<VerifiedLeaf> {
        if der.len() > MAX_HELLO_LEN {
            return Err(Error::TooLarge);
        }
        let (rest, leaf) = parse_x509_certificate(der).map_err(|_| Error::Certificate)?;
        let spki = leaf.public_key();
        if !rest.is_empty()
            || spki.algorithm.algorithm != OID_SIG_ED25519
            || spki.algorithm.parameters.is_some()
            || spki.subject_public_key.unused_bits != 0
            || leaf.signature_value.unused_bits != 0
        {
            return Err(Error::Certificate);
        }
        let public: [u8; 32] = spki
            .subject_public_key
            .data
            .as_ref()
            .try_into()
            .map_err(|_| Error::Certificate)?;
        let key = mac_key(auth_key);
        hmac::verify(&key, &public, &leaf.signature_value.data).map_err(|_| Error::Certificate)?;
        if let Some(bytes) = &self.mldsa65_verify {
            let ext = leaf.extensions().first().ok_or(Error::MlDsa)?;
            let sig = Signature::<MlDsa65>::try_from(ext.value).map_err(|_| Error::MlDsa)?;
            let verify =
                VerifyingKey::<MlDsa65>::new_from_slice(bytes).map_err(|_| Error::MlDsa)?;
            let digest = transcript_mac(&key, &public, client_hello, server_hello)?;
            verify
                .verify(digest.as_ref(), &sig)
                .map_err(|_| Error::MlDsa)?;
        }
        Ok(VerifiedLeaf(public))
    }
}
