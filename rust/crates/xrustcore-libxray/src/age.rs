//! Native age encryption/decryption compatible with `github.com/metacubex/age`.
//!
//! Only X25519 (`age1...` / `AGE-SECRET-KEY-1...`) and ML-KEM-768 + X25519
//! hybrid (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) identities are supported.

use std::fmt;

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::STANDARD_NO_PAD,
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{Decapsulate, DecapsulationKey768, KeyExport};
#[cfg(test)]
use ml_kem::{EncapsulationKey768, TryKeyInit};
use sha2::Sha256;
use sha3::{
    Digest as _, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const AGE_ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
pub const AGE_ARMOR_FOOTER: &str = "-----END AGE ENCRYPTED FILE-----";
pub const MAX_AGE_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;

const AGE_INTRO: &str = "age-encryption.org/v1\n";
const X25519_LABEL: &str = "age-encryption.org/v1/X25519";
const PQ_LABEL: &str = "age-encryption.org/mlkem768x25519";
const FILE_KEY_SIZE: usize = 16;
const STREAM_NONCE_SIZE: usize = 16;
const CHACHA_NONCE_SIZE: usize = 12;
const CHACHA_TAG_SIZE: usize = 16;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const ENCRYPTED_CHUNK_SIZE: usize = STREAM_CHUNK_SIZE + CHACHA_TAG_SIZE;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeError {
    MissingSecretKey,
    InvalidSecretKey,
    DecryptFailed,
    ArmorMalformed,
    PlaintextTooLarge,
    PlaintextUnsupported,
    KeyTypeUnsupported,
    KeyGenerationFailed,
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingSecretKey => "missing age secret key",
            Self::InvalidSecretKey => "invalid or unsupported age secret key",
            Self::DecryptFailed => "unable to decrypt age subscription",
            Self::ArmorMalformed => "malformed age armor",
            Self::PlaintextTooLarge => "decrypted subscription exceeds the 16 MiB size limit",
            Self::PlaintextUnsupported => "decrypted subscription is unsupported",
            Self::KeyTypeUnsupported => "unsupported age key type",
            Self::KeyGenerationFailed => "failed to generate age keypair",
        })
    }
}

impl std::error::Error for AgeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeKeyPair {
    pub secret_key: String,
    pub public_key: String,
}

pub fn generate_age_key_pair(key_type: &str) -> Result<AgeKeyPair, AgeError> {
    match key_type {
        "" | "x25519" => {
            let mut secret = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *secret).map_err(|_| AgeError::KeyGenerationFailed)?;
            let secret_bytes: [u8; 32] = *secret;
            let signing = StaticSecret::from(secret_bytes);
            let public = X25519PublicKey::from(&signing).to_bytes();
            let secret_key = bech32_encode("AGE-SECRET-KEY-", &secret_bytes)
                .map_err(|_| AgeError::KeyGenerationFailed)?;
            let public_key =
                bech32_encode("age", &public).map_err(|_| AgeError::KeyGenerationFailed)?;
            Ok(AgeKeyPair {
                secret_key,
                public_key,
            })
        }
        "hybrid" => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| AgeError::KeyGenerationFailed)?;
            let identity = HybridIdentity::from_seed(&seed);
            let public = identity.public_bytes();
            let secret_key = bech32_encode("AGE-SECRET-KEY-PQ-", &*seed)
                .map_err(|_| AgeError::KeyGenerationFailed)?;
            let public_key =
                bech32_encode("age1pq", &public).map_err(|_| AgeError::KeyGenerationFailed)?;
            Ok(AgeKeyPair {
                secret_key,
                public_key,
            })
        }
        _ => Err(AgeError::KeyTypeUnsupported),
    }
}

/// Mirrors `share.DecodeSubscriptionText`.
pub fn decode_subscription_text(text: &str, secret_key: &str) -> Result<String, AgeError> {
    let (plaintext, _encrypted) = decrypt_share_text(text, secret_key)?;
    if plaintext.len() > MAX_AGE_PLAINTEXT_BYTES {
        return Err(AgeError::PlaintextTooLarge);
    }
    Ok(String::from_utf8_lossy(&plaintext).into_owned())
}

/// Returns decrypted/plain bytes and whether the input was age armor.
pub(crate) fn decrypt_share_text(
    links: &str,
    secret_key: &str,
) -> Result<(Vec<u8>, bool), AgeError> {
    let normalized = links.replace("\r\n", "\n");
    let text = normalized.trim();
    if !text.starts_with(AGE_ARMOR_HEADER) {
        return Ok((links.as_bytes().to_vec(), false));
    }
    if secret_key.trim().is_empty() {
        return Err(AgeError::MissingSecretKey);
    }
    if secret_key.trim().contains(['\r', '\n']) {
        return Err(AgeError::InvalidSecretKey);
    }
    let identity = parse_native_age_identity(secret_key)?;
    let armored = decode_armor(text)?;
    let header = parse_age_header(&armored)?;
    let file_key = unwrap_file_key(&header, &identity)?;
    verify_header_mac(&header, &file_key)?;
    let plaintext = decrypt_payload(&armored[header.payload_offset..], &file_key)?;
    Ok((plaintext, true))
}

enum Identity {
    X25519(X25519Secret),
    Hybrid(HybridIdentity),
}

struct X25519Secret {
    secret: StaticSecret,
    public: [u8; 32],
}

impl Identity {
    fn unwrap(&self, stanza: &Stanza) -> Result<Vec<u8>, UnwrapError> {
        match self {
            Self::X25519(secret) => unwrap_x25519(stanza, secret),
            Self::Hybrid(identity) => unwrap_hybrid(stanza, identity),
        }
    }
}

fn parse_native_age_identity(secret_key: &str) -> Result<Identity, AgeError> {
    let key = secret_key.trim();
    if key.is_empty() || key.contains(['\r', '\n']) {
        return Err(AgeError::InvalidSecretKey);
    }
    if key.starts_with("AGE-SECRET-KEY-1") {
        let (hrp, data) = bech32_decode(key).map_err(|_| AgeError::InvalidSecretKey)?;
        if hrp != "AGE-SECRET-KEY-" || data.len() != 32 {
            return Err(AgeError::InvalidSecretKey);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&data);
        let secret = StaticSecret::from(bytes);
        let public = X25519PublicKey::from(&secret).to_bytes();
        Ok(Identity::X25519(X25519Secret { secret, public }))
    } else if key.starts_with("AGE-SECRET-KEY-PQ-1") {
        let (hrp, data) = bech32_decode(key).map_err(|_| AgeError::InvalidSecretKey)?;
        if hrp != "AGE-SECRET-KEY-PQ-" || data.len() != 32 {
            return Err(AgeError::InvalidSecretKey);
        }
        let seed: [u8; 32] = data.try_into().map_err(|_| AgeError::InvalidSecretKey)?;
        Ok(Identity::Hybrid(HybridIdentity::from_seed(&seed)))
    } else {
        Err(AgeError::InvalidSecretKey)
    }
}

struct HybridIdentity {
    pq: DecapsulationKey768,
    x: StaticSecret,
}

impl HybridIdentity {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(seed);
        let mut reader = hasher.finalize_xof();
        let mut pq_seed = [0u8; 64];
        reader.read(&mut pq_seed);
        let mut x_seed = [0u8; 32];
        reader.read(&mut x_seed);
        let pq = DecapsulationKey768::from_seed(pq_seed.into());
        let x = StaticSecret::from(x_seed);
        Self { pq, x }
    }

    fn public_bytes(&self) -> Vec<u8> {
        let ek = self.pq.encapsulation_key().to_bytes();
        let x_public = X25519PublicKey::from(&self.x).to_bytes();
        let mut out = Vec::with_capacity(ek.len() + 32);
        out.extend_from_slice(&ek);
        out.extend_from_slice(&x_public);
        out
    }
}

#[derive(Debug)]
struct Stanza {
    r#type: String,
    args: Vec<String>,
    body: Vec<u8>,
}

struct Header {
    stanzas: Vec<Stanza>,
    mac: [u8; 32],
    payload_offset: usize,
}

enum UnwrapError {
    NoMatch,
    Malformed,
}

fn unwrap_file_key(header: &Header, identity: &Identity) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    for stanza in &header.stanzas {
        match identity.unwrap(stanza) {
            Ok(file_key) => return Ok(Zeroizing::new(file_key)),
            Err(UnwrapError::NoMatch) => continue,
            Err(UnwrapError::Malformed) => return Err(AgeError::ArmorMalformed),
        }
    }
    Err(AgeError::DecryptFailed)
}

fn unwrap_x25519(stanza: &Stanza, identity: &X25519Secret) -> Result<Vec<u8>, UnwrapError> {
    if stanza.r#type != "X25519" {
        return Err(UnwrapError::NoMatch);
    }
    if stanza.args.len() != 1 {
        return Err(UnwrapError::Malformed);
    }
    let ephemeral_bytes = decode_age_base64(&stanza.args[0]).map_err(|_| UnwrapError::Malformed)?;
    if ephemeral_bytes.len() != 32 {
        return Err(UnwrapError::Malformed);
    }
    let ephemeral: [u8; 32] = ephemeral_bytes
        .try_into()
        .map_err(|_| UnwrapError::Malformed)?;
    let shared = identity
        .secret
        .diffie_hellman(&X25519PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err(UnwrapError::Malformed);
    }
    let salt = [ephemeral.as_slice(), identity.public.as_slice()].concat();
    let mut wrapping_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(
        Some(&salt),
        shared.as_bytes(),
        X25519_LABEL.as_bytes(),
        &mut *wrapping_key,
    );
    if stanza.body.len() != FILE_KEY_SIZE + CHACHA_TAG_SIZE {
        return Err(UnwrapError::Malformed);
    }
    let cipher = ChaCha20Poly1305::new((&*wrapping_key).into());
    let nonce = chacha20poly1305::Nonce::from([0u8; CHACHA_NONCE_SIZE]);
    match cipher.decrypt(&nonce, stanza.body.as_slice()) {
        Ok(plain) if plain.len() == FILE_KEY_SIZE => Ok(plain),
        Ok(_) => Err(UnwrapError::Malformed),
        Err(_) => Err(UnwrapError::NoMatch),
    }
}

fn unwrap_hybrid(stanza: &Stanza, identity: &HybridIdentity) -> Result<Vec<u8>, UnwrapError> {
    if stanza.r#type != "mlkem768x25519" {
        return Err(UnwrapError::NoMatch);
    }
    if stanza.args.len() != 1 {
        return Err(UnwrapError::Malformed);
    }
    let enc = decode_age_base64(&stanza.args[0]).map_err(|_| UnwrapError::Malformed)?;
    if enc.len() != 1088 + 32 {
        return Err(UnwrapError::Malformed);
    }
    if stanza.body.len() != FILE_KEY_SIZE + CHACHA_TAG_SIZE {
        return Err(UnwrapError::Malformed);
    }
    let (ct_pq, ct_t) = enc.split_at(1088);
    let ct_t: [u8; 32] = ct_t.try_into().map_err(|_| UnwrapError::Malformed)?;
    let ss_pq = identity
        .pq
        .decapsulate_slice(ct_pq)
        .map_err(|_| UnwrapError::Malformed)?;
    let shared_x = identity.x.diffie_hellman(&X25519PublicKey::from(ct_t));
    if !shared_x.was_contributory() {
        return Err(UnwrapError::Malformed);
    }
    let ek_t = X25519PublicKey::from(&identity.x).to_bytes();
    let shared = hybrid_shared_secret(&ss_pq, shared_x.as_bytes(), &ct_t, &ek_t);
    let (key, base_nonce) = hpke_base_context(&shared);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = chacha20poly1305::Nonce::from(base_nonce);
    match cipher.decrypt(&nonce, stanza.body.as_slice()) {
        Ok(plain) if plain.len() == FILE_KEY_SIZE => Ok(plain),
        Ok(_) => Err(UnwrapError::Malformed),
        Err(_) => Err(UnwrapError::NoMatch),
    }
}

fn hybrid_shared_secret(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    sha3::Digest::update(&mut hash, ss_pq);
    sha3::Digest::update(&mut hash, ss_t);
    sha3::Digest::update(&mut hash, ct_t);
    sha3::Digest::update(&mut hash, ek_t);
    // Go hpke source: `\./` + `/^\` (X-Wing / MLKEM768-X25519 label).
    sha3::Digest::update(&mut hash, b"\\.//^\\");
    hash.finalize().into()
}

fn hpke_base_context(shared_secret: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let suite_id = hpke_suite_id(0x647a, 0x0001, 0x0003);
    let psk_id_hash = hpke_labeled_extract(&suite_id, None, b"psk_id_hash", &[]);
    let info_hash = hpke_labeled_extract(&suite_id, None, b"info_hash", PQ_LABEL.as_bytes());
    let mut context = Vec::with_capacity(1 + 32 + 32);
    context.push(0u8);
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = hpke_labeled_extract(&suite_id, Some(shared_secret.as_slice()), b"secret", &[]);
    let mut key = Zeroizing::new([0u8; 32]);
    hpke_labeled_expand(&suite_id, &secret, b"key", &context, &mut *key);
    let mut nonce = [0u8; 12];
    hpke_labeled_expand(&suite_id, &secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

fn hpke_suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> Vec<u8> {
    let mut suite = Vec::with_capacity(10);
    suite.extend_from_slice(b"HPKE");
    suite.extend_from_slice(&kem_id.to_be_bytes());
    suite.extend_from_slice(&kdf_id.to_be_bytes());
    suite.extend_from_slice(&aead_id.to_be_bytes());
    suite
}

fn hpke_labeled_extract(
    suite_id: &[u8],
    salt: Option<&[u8]>,
    label: &[u8],
    input_key: &[u8],
) -> [u8; 32] {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + input_key.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(input_key);
    let (prk, _) = Hkdf::<Sha256>::extract(salt, &labeled_ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

fn hpke_labeled_expand(suite_id: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let length = u16::try_from(out.len()).expect("HPKE output length fits u16");
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&length.to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    let hkdf = Hkdf::<Sha256>::from_prk(prk).expect("HPKE PRK is SHA-256 sized");
    hkdf.expand(&labeled_info, out)
        .expect("HPKE output length is bounded");
}

fn hkdf_fill(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let hkdf = Hkdf::<Sha256>::new(salt, ikm);
    hkdf.expand(info, out)
        .expect("HKDF output length is bounded");
}

fn verify_header_mac(header: &Header, file_key: &[u8]) -> Result<(), AgeError> {
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(None, file_key, b"header", &mut *mac_key);
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*mac_key)
        .map_err(|_| AgeError::ArmorMalformed)?;
    let header_bytes = header_without_mac_parts(header);
    Mac::update(&mut mac, &header_bytes);
    mac.verify_slice(&header.mac)
        .map_err(|_| AgeError::ArmorMalformed)
}

fn header_without_mac_parts(header: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(AGE_INTRO.as_bytes());
    for stanza in &header.stanzas {
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(stanza.r#type.as_bytes());
        for arg in &stanza.args {
            out.push(b' ');
            out.extend_from_slice(arg.as_bytes());
        }
        out.push(b'\n');
        let body = STANDARD_NO_PAD.encode(&stanza.body);
        let bytes = body.as_bytes();
        let mut offset = 0;
        while offset + 64 <= bytes.len() {
            out.extend_from_slice(&bytes[offset..offset + 64]);
            out.push(b'\n');
            offset += 64;
        }
        if offset < bytes.len() {
            out.extend_from_slice(&bytes[offset..]);
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"---");
    out
}

fn decode_armor(text: &str) -> Result<Vec<u8>, AgeError> {
    let mut lines = text.split('\n');
    let mut removed_whitespace = 0usize;
    let header_line = loop {
        let Some(line) = lines.next() else {
            return Err(AgeError::ArmorMalformed);
        };
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            removed_whitespace += line.len() + 1;
            if removed_whitespace > 1024 {
                return Err(AgeError::ArmorMalformed);
            }
            continue;
        }
        break line;
    };
    if header_line != AGE_ARMOR_HEADER {
        return Err(AgeError::ArmorMalformed);
    }

    let mut output = Vec::new();
    let mut expect_footer = false;
    let mut saw_footer = false;
    let mut trailing_bytes = 0usize;
    let mut trailing_non_whitespace = false;
    for raw_line in lines {
        if saw_footer {
            trailing_bytes += raw_line.len() + 1;
            if !raw_line.trim().is_empty() {
                trailing_non_whitespace = true;
            }
            continue;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if expect_footer {
            if line != AGE_ARMOR_FOOTER {
                return Err(AgeError::ArmorMalformed);
            }
            saw_footer = true;
            expect_footer = false;
            continue;
        }
        if line == AGE_ARMOR_FOOTER {
            saw_footer = true;
            continue;
        }
        if line.is_empty() {
            return Err(AgeError::ArmorMalformed);
        }
        if line.len() > 64 {
            return Err(AgeError::ArmorMalformed);
        }
        let decoded = STANDARD
            .decode(line.as_bytes())
            .map_err(|_| AgeError::ArmorMalformed)?;
        if decoded.len() > 48 {
            return Err(AgeError::ArmorMalformed);
        }
        output.extend_from_slice(&decoded);
        if decoded.len() < 48 {
            expect_footer = true;
        }
    }
    if !saw_footer || expect_footer {
        return Err(AgeError::ArmorMalformed);
    }
    if trailing_non_whitespace || trailing_bytes >= 1024 {
        return Err(AgeError::ArmorMalformed);
    }
    Ok(output)
}

fn parse_age_header(bytes: &[u8]) -> Result<Header, AgeError> {
    let mut position = 0usize;
    let intro = next_header_line(bytes, &mut position)?;
    if intro != AGE_INTRO.as_bytes().strip_suffix(b"\n").unwrap() {
        return Err(AgeError::ArmorMalformed);
    }
    let mut stanzas = Vec::new();
    loop {
        if bytes[position..].starts_with(b"---") {
            let line = next_header_line(bytes, &mut position)?;
            let parts: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
            if parts.len() != 2 || parts[0] != b"---" {
                return Err(AgeError::ArmorMalformed);
            }
            let mac_bytes =
                decode_age_base64_bytes(parts[1]).map_err(|_| AgeError::ArmorMalformed)?;
            let mac: [u8; 32] = mac_bytes.try_into().map_err(|_| AgeError::ArmorMalformed)?;
            return Ok(Header {
                stanzas,
                mac,
                payload_offset: position,
            });
        }
        let line = next_header_line(bytes, &mut position)?;
        if !line.starts_with(b"->") {
            return Err(AgeError::ArmorMalformed);
        }
        let parts: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        if parts.first().copied() != Some(b"->") || parts.len() < 2 {
            return Err(AgeError::ArmorMalformed);
        }
        let mut args = Vec::with_capacity(parts.len() - 1);
        for part in &parts[1..] {
            if !is_valid_age_string(part) {
                return Err(AgeError::ArmorMalformed);
            }
            let text = String::from_utf8(part.to_vec()).map_err(|_| AgeError::ArmorMalformed)?;
            args.push(text);
        }
        let r#type = args.remove(0);
        let mut body = Vec::new();
        loop {
            let body_line = next_header_line(bytes, &mut position)?;
            if body_line.contains(&b'\r') || body_line.contains(&b'\n') {
                return Err(AgeError::ArmorMalformed);
            }
            let decoded =
                decode_age_base64_bytes(body_line).map_err(|_| AgeError::ArmorMalformed)?;
            if decoded.len() > 48 {
                return Err(AgeError::ArmorMalformed);
            }
            body.extend_from_slice(&decoded);
            if decoded.len() < 48 {
                break;
            }
        }
        stanzas.push(Stanza { r#type, args, body });
    }
}

fn next_header_line<'a>(bytes: &'a [u8], position: &mut usize) -> Result<&'a [u8], AgeError> {
    if *position >= bytes.len() {
        return Err(AgeError::ArmorMalformed);
    }
    let newline = bytes[*position..]
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(AgeError::ArmorMalformed)?;
    let start = *position;
    let end = start + newline;
    *position = end + 1;
    Ok(&bytes[start..end])
}

fn is_valid_age_string(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().all(|byte| (33..=126).contains(byte))
}

fn decode_age_base64(value: &str) -> Result<Vec<u8>, ()> {
    if value.contains(['\r', '\n']) {
        return Err(());
    }
    decode_age_base64_bytes(value.as_bytes())
}

fn decode_age_base64_bytes(value: &[u8]) -> Result<Vec<u8>, ()> {
    if value.contains(&b'\n') || value.contains(&b'\r') {
        return Err(());
    }
    STANDARD_NO_PAD.decode(value).map_err(|_| ())
}

fn decrypt_payload(payload: &[u8], file_key: &[u8]) -> Result<Vec<u8>, AgeError> {
    if payload.len() < STREAM_NONCE_SIZE {
        return Err(AgeError::ArmorMalformed);
    }
    let (nonce, body) = payload.split_at(STREAM_NONCE_SIZE);
    let mut stream_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(Some(nonce), file_key, b"payload", &mut *stream_key);
    let cipher = ChaCha20Poly1305::new((&*stream_key).into());
    let mut plaintext = Vec::new();
    let mut offset = 0usize;
    let mut chunk_index = 0u64;
    if body.is_empty() {
        return Err(AgeError::ArmorMalformed);
    }
    loop {
        let remaining = &body[offset..];
        if remaining.is_empty() {
            return Err(AgeError::ArmorMalformed);
        }
        if remaining.len() > ENCRYPTED_CHUNK_SIZE {
            let chunk = &remaining[..ENCRYPTED_CHUNK_SIZE];
            let plain = decrypt_chunk(&cipher, chunk_index, false, chunk)
                .ok_or(AgeError::ArmorMalformed)?;
            if plaintext.len().saturating_add(plain.len()) > MAX_AGE_PLAINTEXT_BYTES {
                return Err(AgeError::PlaintextTooLarge);
            }
            plaintext.extend_from_slice(&plain);
            offset += ENCRYPTED_CHUNK_SIZE;
            chunk_index = chunk_index.checked_add(1).ok_or(AgeError::ArmorMalformed)?;
            continue;
        }
        if remaining.len() == ENCRYPTED_CHUNK_SIZE {
            let chunk = remaining;
            if let Some(plain) = decrypt_chunk(&cipher, chunk_index, false, chunk) {
                if plaintext.len().saturating_add(plain.len()) > MAX_AGE_PLAINTEXT_BYTES {
                    return Err(AgeError::PlaintextTooLarge);
                }
                plaintext.extend_from_slice(&plain);
                // A full-length chunk without the last flag cannot end the stream.
                return Err(AgeError::ArmorMalformed);
            }
            let plain =
                decrypt_chunk(&cipher, chunk_index, true, chunk).ok_or(AgeError::ArmorMalformed)?;
            if plaintext.len().saturating_add(plain.len()) > MAX_AGE_PLAINTEXT_BYTES {
                return Err(AgeError::PlaintextTooLarge);
            }
            plaintext.extend_from_slice(&plain);
            offset += ENCRYPTED_CHUNK_SIZE;
            if offset != body.len() {
                return Err(AgeError::ArmorMalformed);
            }
            break;
        }
        // Short final chunk.
        if chunk_index != 0 && remaining.len() == CHACHA_TAG_SIZE {
            return Err(AgeError::ArmorMalformed);
        }
        let plain =
            decrypt_chunk(&cipher, chunk_index, true, remaining).ok_or(AgeError::ArmorMalformed)?;
        if plaintext.len().saturating_add(plain.len()) > MAX_AGE_PLAINTEXT_BYTES {
            return Err(AgeError::PlaintextTooLarge);
        }
        plaintext.extend_from_slice(&plain);
        break;
    }
    Ok(plaintext)
}

fn chunk_nonce(index: u64, last: bool) -> chacha20poly1305::Nonce {
    let mut nonce = [0u8; CHACHA_NONCE_SIZE];
    nonce[3..11].copy_from_slice(&index.to_be_bytes());
    if last {
        nonce[11] = 1;
    }
    chacha20poly1305::Nonce::from(nonce)
}

fn decrypt_chunk(
    cipher: &ChaCha20Poly1305,
    index: u64,
    last: bool,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    cipher.decrypt(&chunk_nonce(index, last), chunk).ok()
}

// ---------------------------------------------------------------------------
// Bech32
// ---------------------------------------------------------------------------

fn bech32_polymod(values: &[u8]) -> u32 {
    let mut checksum = 1u32;
    for &value in values {
        let top = checksum >> 25;
        checksum = (checksum & 0x1ff_ffff) << 5;
        checksum ^= u32::from(value);
        for (index, generator) in BECH32_GENERATOR.iter().enumerate() {
            if (top >> index) & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let lower = hrp.to_ascii_lowercase();
    let mut out = Vec::with_capacity(lower.len() * 2 + 1);
    for byte in lower.bytes() {
        out.push(byte >> 5);
    }
    out.push(0);
    for byte in lower.bytes() {
        out.push(byte & 31);
    }
    out
}

fn bech32_verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    bech32_polymod(&values) == 1
}

fn bech32_create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let modulo = bech32_polymod(&values) ^ 1;
    let mut out = [0u8; 6];
    for (index, item) in out.iter_mut().enumerate() {
        *item = ((modulo >> (5 * (5 - index))) & 31) as u8;
    }
    out
}

fn convert_bits(data: &[u8], from_bits: u8, to_bits: u8, pad: bool) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    let max_value = ((1u16 << to_bits) - 1) as u8;
    for &value in data {
        if u32::from(value) >> from_bits != 0 {
            return Err(());
        }
        accumulator = (accumulator << from_bits) | u32::from(value);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((accumulator >> bits) & u32::from(max_value)) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((accumulator << (to_bits - bits)) & u32::from(max_value)) as u8);
        }
    } else if bits >= from_bits || (accumulator << (to_bits - bits)) & u32::from(max_value) != 0 {
        return Err(());
    }
    Ok(out)
}

fn bech32_encode(hrp: &str, data: &[u8]) -> Result<String, ()> {
    let values = convert_bits(data, 8, 5, true)?;
    if hrp.is_empty() || hrp.bytes().any(|byte| !(33..=126).contains(&byte)) {
        return Err(());
    }
    let lower_hrp = hrp.to_ascii_lowercase();
    let upper_hrp = hrp.to_ascii_uppercase();
    if hrp != lower_hrp && hrp != upper_hrp {
        return Err(());
    }
    let is_lower = hrp == lower_hrp;
    let hrp_lower = hrp.to_ascii_lowercase();
    let checksum = bech32_create_checksum(&hrp_lower, &values);
    let mut result = String::with_capacity(hrp.len() + 1 + values.len() + 6);
    result.push_str(&hrp_lower);
    result.push('1');
    for value in values.iter().chain(checksum.iter()) {
        result.push(BECH32_CHARSET[*value as usize] as char);
    }
    if is_lower {
        Ok(result)
    } else {
        Ok(result.to_ascii_uppercase())
    }
}

fn bech32_decode(input: &str) -> Result<(String, Vec<u8>), ()> {
    let lower = input.to_ascii_lowercase();
    let upper = input.to_ascii_uppercase();
    if input != lower && input != upper {
        return Err(());
    }
    let bytes = input.as_bytes();
    let separator = bytes.iter().rposition(|byte| *byte == b'1').ok_or(())?;
    if separator < 1 || separator + 7 > bytes.len() {
        return Err(());
    }
    let hrp = &input[..separator];
    if hrp.bytes().any(|byte| !(33..=126).contains(&byte)) {
        return Err(());
    }
    let data_part = lower.as_bytes();
    let mut data = Vec::with_capacity(bytes.len() - separator - 1);
    for &byte in &data_part[separator + 1..] {
        let Some(index) = BECH32_CHARSET.iter().position(|item| *item == byte) else {
            return Err(());
        };
        data.push(index as u8);
    }
    if !bech32_verify_checksum(hrp, &data) {
        return Err(());
    }
    let payload = convert_bits(&data[..data.len() - 6], 5, 8, false)?;
    Ok((hrp.to_owned(), payload))
}

// ---------------------------------------------------------------------------
// Test-only encryption matching the Go reference implementation.
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) fn encrypt_for_test(plaintext: &[u8], recipient: &str) -> Result<String, AgeError> {
    let (hrp, key_bytes) = bech32_decode(recipient).map_err(|_| AgeError::InvalidSecretKey)?;
    let mut file_key = Zeroizing::new([0u8; FILE_KEY_SIZE]);
    getrandom::fill(&mut *file_key).map_err(|_| AgeError::KeyGenerationFailed)?;
    let stanza = match hrp.as_str() {
        "age" => {
            if key_bytes.len() != 32 {
                return Err(AgeError::InvalidSecretKey);
            }
            let recipient: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| AgeError::InvalidSecretKey)?;
            wrap_x25519_for_test(&file_key, &recipient)?
        }
        "age1pq" => {
            if key_bytes.len() != 1184 + 32 {
                return Err(AgeError::InvalidSecretKey);
            }
            wrap_hybrid_for_test(&file_key, &key_bytes)?
        }
        _ => return Err(AgeError::InvalidSecretKey),
    };
    let header = Header {
        stanzas: vec![stanza],
        mac: [0u8; 32],
        payload_offset: 0,
    };
    let mut header_bytes = header_without_mac_parts(&header);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(None, &*file_key, b"header", &mut *mac_key);
    let mut hmac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*mac_key)
        .map_err(|_| AgeError::KeyGenerationFailed)?;
    Mac::update(&mut hmac, &header_bytes);
    let mac = hmac.finalize().into_bytes();
    header_bytes.push(b' ');
    header_bytes.extend_from_slice(STANDARD_NO_PAD.encode(mac).as_bytes());
    header_bytes.push(b'\n');

    let mut nonce = [0u8; STREAM_NONCE_SIZE];
    getrandom::fill(&mut nonce).map_err(|_| AgeError::KeyGenerationFailed)?;
    let mut stream_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(Some(&nonce), &*file_key, b"payload", &mut *stream_key);
    let cipher = ChaCha20Poly1305::new((&*stream_key).into());
    let mut payload = Vec::with_capacity(nonce.len() + plaintext.len() + 32);
    payload.extend_from_slice(&nonce);
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(STREAM_CHUNK_SIZE).collect()
    };
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        let nonce = chunk_nonce(index as u64, last);
        let ciphertext = cipher
            .encrypt(&nonce, *chunk)
            .map_err(|_| AgeError::KeyGenerationFailed)?;
        payload.extend_from_slice(&ciphertext);
    }
    let mut binary = header_bytes;
    binary.extend_from_slice(&payload);
    Ok(armor_encode(&binary))
}

#[cfg(test)]
fn wrap_x25519_for_test(file_key: &[u8; 16], recipient: &[u8; 32]) -> Result<Stanza, AgeError> {
    let mut ephemeral_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *ephemeral_bytes).map_err(|_| AgeError::KeyGenerationFailed)?;
    let ephemeral = StaticSecret::from(*ephemeral_bytes);
    let ephemeral_public = X25519PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&X25519PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return Err(AgeError::KeyGenerationFailed);
    }
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(&ephemeral_public);
    salt.extend_from_slice(recipient);
    let mut wrapping_key = Zeroizing::new([0u8; 32]);
    hkdf_fill(
        Some(&salt),
        shared.as_bytes(),
        X25519_LABEL.as_bytes(),
        &mut *wrapping_key,
    );
    let cipher = ChaCha20Poly1305::new((&*wrapping_key).into());
    let nonce = chacha20poly1305::Nonce::from([0u8; CHACHA_NONCE_SIZE]);
    let body = cipher
        .encrypt(&nonce, file_key.as_slice())
        .map_err(|_| AgeError::KeyGenerationFailed)?;
    Ok(Stanza {
        r#type: "X25519".into(),
        args: vec![STANDARD_NO_PAD.encode(ephemeral_public)],
        body,
    })
}

#[cfg(test)]
fn wrap_hybrid_for_test(file_key: &[u8; 16], recipient: &[u8]) -> Result<Stanza, AgeError> {
    let pq_public = EncapsulationKey768::new_from_slice(&recipient[..1184])
        .map_err(|_| AgeError::InvalidSecretKey)?;
    let recipient_x: [u8; 32] = recipient[1184..]
        .try_into()
        .map_err(|_| AgeError::InvalidSecretKey)?;
    let mut coins = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *coins).map_err(|_| AgeError::KeyGenerationFailed)?;
    let (ct_pq, ss_pq) = pq_public.encapsulate_deterministic((&*coins).into());
    let mut ephemeral_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *ephemeral_bytes).map_err(|_| AgeError::KeyGenerationFailed)?;
    let ephemeral = StaticSecret::from(*ephemeral_bytes);
    let ct_t = X25519PublicKey::from(&ephemeral).to_bytes();
    let shared_x = ephemeral.diffie_hellman(&X25519PublicKey::from(recipient_x));
    if !shared_x.was_contributory() {
        return Err(AgeError::KeyGenerationFailed);
    }
    let ss_pq_bytes: [u8; 32] = ss_pq.into();
    let shared = hybrid_shared_secret(&ss_pq_bytes, shared_x.as_bytes(), &ct_t, &recipient_x);
    let (key, base_nonce) = hpke_base_context(&shared);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = chacha20poly1305::Nonce::from(base_nonce);
    let body = cipher
        .encrypt(&nonce, file_key.as_slice())
        .map_err(|_| AgeError::KeyGenerationFailed)?;
    let mut enc = Vec::with_capacity(1088 + 32);
    enc.extend_from_slice(&ct_pq);
    enc.extend_from_slice(&ct_t);
    Ok(Stanza {
        r#type: "mlkem768x25519".into(),
        args: vec![STANDARD_NO_PAD.encode(enc)],
        body,
    })
}

#[cfg(test)]
fn armor_encode(binary: &[u8]) -> String {
    let encoded = STANDARD.encode(binary);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 64 + 80);
    out.push_str(AGE_ARMOR_HEADER);
    out.push('\n');
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(AGE_ARMOR_FOOTER);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARE_LINK: &str = "vless://12345678-abcd-abcd-abcd-123456789abc@example.com:443?encryption=none&security=tls&sni=example.com#AgeTest";

    #[test]
    fn generate_keypairs_are_unique_and_round_trip() {
        for key_type in ["x25519", "hybrid"] {
            let first = generate_age_key_pair(key_type).unwrap();
            let second = generate_age_key_pair(key_type).unwrap();
            assert_ne!(first.secret_key, second.secret_key);
            assert_ne!(first.public_key, second.public_key);
            if key_type == "x25519" {
                assert!(first.secret_key.starts_with("AGE-SECRET-KEY-1"));
                assert!(first.public_key.starts_with("age1"));
            } else {
                assert!(first.secret_key.starts_with("AGE-SECRET-KEY-PQ-1"));
                assert!(first.public_key.starts_with("age1pq1"));
            }
            let armored = encrypt_for_test(SHARE_LINK.as_bytes(), &first.public_key).unwrap();
            let decoded = decode_subscription_text(&armored, &first.secret_key).unwrap();
            assert_eq!(decoded, SHARE_LINK);
            let (plain, encrypted) = decrypt_share_text(&armored, &first.secret_key).unwrap();
            assert!(encrypted);
            assert_eq!(plain, SHARE_LINK.as_bytes());
        }
    }

    #[test]
    fn default_key_type_is_x25519_and_unsupported_type_fails() {
        let pair = generate_age_key_pair("").unwrap();
        assert!(pair.secret_key.starts_with("AGE-SECRET-KEY-1"));
        let err = generate_age_key_pair("unsupported").unwrap_err();
        assert_eq!(err.to_string(), "unsupported age key type");
    }

    #[test]
    fn plaintext_is_preserved_without_parsing() {
        for text in [
            "",
            " \r\nnot a config\r\n",
            "dmxlc3M6Ly9leGFtcGxl",
            "{\"outbounds\":[]}",
        ] {
            let decoded = decode_subscription_text(text, "unused-invalid-key").unwrap();
            assert_eq!(decoded, text);
            let (plain, encrypted) = decrypt_share_text(text, "").unwrap();
            assert!(!encrypted);
            assert_eq!(plain, text.as_bytes());
        }
    }

    #[test]
    fn rejects_age_errors_without_returning_text_or_secret() {
        let pair = generate_age_key_pair("x25519").unwrap();
        let wrong = generate_age_key_pair("x25519").unwrap();
        let armored = encrypt_for_test(b"secret subscription", &pair.public_key).unwrap();
        let cases = [
            (armored.clone(), String::new(), AgeError::MissingSecretKey),
            (
                armored.clone(),
                "invalid-key".into(),
                AgeError::InvalidSecretKey,
            ),
            (
                armored.clone(),
                wrong.secret_key.clone(),
                AgeError::DecryptFailed,
            ),
            (
                format!("{AGE_ARMOR_HEADER}\ninvalid"),
                pair.secret_key.clone(),
                AgeError::ArmorMalformed,
            ),
        ];
        for (text, key, expected) in cases {
            let error = decode_subscription_text(&text, &key).err().unwrap();
            assert_eq!(error, expected);
            let message = error.to_string();
            if !key.is_empty() {
                assert!(!message.contains(&key));
            }
        }
    }

    #[test]
    fn hybrid_wrong_key_and_malformed_armor_fail() {
        let pair = generate_age_key_pair("hybrid").unwrap();
        let wrong = generate_age_key_pair("hybrid").unwrap();
        let armored = encrypt_for_test(b"hybrid payload", &pair.public_key).unwrap();
        assert_eq!(
            decode_subscription_text(&armored, &wrong.secret_key).unwrap_err(),
            AgeError::DecryptFailed
        );
        let mut tampered = armored.clone().into_bytes();
        let last = tampered.len() - 80;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert_eq!(
            decode_subscription_text(&tampered, &pair.secret_key).unwrap_err(),
            AgeError::ArmorMalformed
        );
        assert_eq!(
            decode_subscription_text("not age", &pair.secret_key).unwrap(),
            "not age"
        );
    }

    #[test]
    fn plaintext_size_limit_counts_bytes() {
        let exact = format!(
            "{}{}",
            "界".repeat(MAX_AGE_PLAINTEXT_BYTES / 3),
            "a".repeat(MAX_AGE_PLAINTEXT_BYTES % 3)
        );
        assert_eq!(exact.len(), MAX_AGE_PLAINTEXT_BYTES);
        assert_eq!(decode_subscription_text(&exact, "").unwrap(), exact);
        let oversized = exact + "b";
        assert_eq!(
            decode_subscription_text(&oversized, "").unwrap_err(),
            AgeError::PlaintextTooLarge
        );
    }

    #[test]
    fn decrypted_size_limit_is_enforced_while_decrypting() {
        let pair = generate_age_key_pair("x25519").unwrap();
        let exact = vec![b'x'; MAX_AGE_PLAINTEXT_BYTES];
        let armored = encrypt_for_test(&exact, &pair.public_key).unwrap();
        let decoded = decode_subscription_text(&armored, &pair.secret_key).unwrap();
        assert_eq!(decoded.len(), MAX_AGE_PLAINTEXT_BYTES);
        let too_big = vec![b'x'; MAX_AGE_PLAINTEXT_BYTES + 1];
        let armored = encrypt_for_test(&too_big, &pair.public_key).unwrap();
        assert_eq!(
            decode_subscription_text(&armored, &pair.secret_key).unwrap_err(),
            AgeError::PlaintextTooLarge
        );
    }

    #[test]
    fn bech32_round_trips_and_rejects_bad_checksum_and_case() {
        let data = [7u8; 32];
        let encoded = bech32_encode("age", &data).unwrap();
        let (hrp, decoded) = bech32_decode(&encoded).unwrap();
        assert_eq!(hrp, "age");
        assert_eq!(decoded, data);
        let mut bad = encoded.clone().into_bytes();
        bad.pop();
        bad.push(if bad.last() == Some(&b'q') {
            b'p'
        } else {
            b'q'
        });
        assert!(bech32_decode(&String::from_utf8(bad).unwrap()).is_err());
        let mixed = format!("Age{}", &encoded[2..]);
        assert!(bech32_decode(&mixed).is_err());
    }

    #[test]
    fn parse_failures_map_to_malformed_not_wrong_key() {
        let pair = generate_age_key_pair("x25519").unwrap();
        let armored = encrypt_for_test(b"payload", &pair.public_key).unwrap();
        let bad_mac = armored.replacen(
            "-----END AGE ENCRYPTED FILE-----",
            "-----BAD AGE ENCRYPTED FILE-----",
            1,
        );
        assert_eq!(
            decode_subscription_text(&bad_mac, &pair.secret_key).unwrap_err(),
            AgeError::ArmorMalformed
        );
        let wrong_pair = generate_age_key_pair("x25519").unwrap();
        assert_eq!(
            decode_subscription_text(&armored, &wrong_pair.secret_key).unwrap_err(),
            AgeError::DecryptFailed
        );
    }
}

#[cfg(test)]
mod go_vectors {
    use super::*;

    const PLAINTEXT: &str = "vless://12345678-abcd-abcd-abcd-123456789abc@example.com:443?encryption=none&security=tls&sni=example.com#AgeTest";

    const X25519_SECRET: &str =
        "AGE-SECRET-KEY-1238YW2VF6DKD3GVMMYAS30J9N0ZLQY65HJU3NF43K3GWQGSTZLWQAYXUU9";
    const X25519_PUBLIC: &str = "age17jqhhy4een43dlkyuuplulwvgspmlsghuag3pssy0tfccntq3g7qv08g67";
    const X25519_ARMORED: &str = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSArald3NjYwMGF3cDhXUW5V\nZ0FlaEVmeGxDYm1HZFo4RHFxcXZ1c3RqbGg4CkM3cTI3akd6cGRXNnpUTGZwVzhm\nYnAxZEtqdko2b3VZQXJHeDNpdzcwRXcKLS0tIDMwNllmTGF2TWR2dDdPdTNBQ0g1\nekoxOFRUSlNIYTRJdHhDTEU5VzJSQUkK6FTSuCI+qJ5/tZtfX2QOAIQgBM5kyCCx\nXznjh5rvwpqfBsRT5RqZWoh4qZRPGXhkGSkGuBl4asB4ig46CQfd8cmpwdREF7w/\ninXF71gkuOybS7NtdnHfgAePvD7i4wzL5ZzH+aDHecsvvUG5RUKQfv6ifzUwYa4l\nI4LMG2ejzIZ1hYHQGm2JCmNpUJsMjup68g==\n-----END AGE ENCRYPTED FILE-----\n";

    const HYBRID_SECRET: &str =
        "AGE-SECRET-KEY-PQ-1K4PWLLFDKQKHXWDJ3J6ESS5RD9L2QGGPPJKHMRGADS787ECNLW6QXR4ZCD";
    const HYBRID_PUBLIC: &str = "age1pq1c3srsyhjqp4kvksrxdm9nt9fyqyzq5gz6zxx5uvt65sgq5cxtkqge32h8kw5jq0fv0rwehrtkpamrvw5kn2333fyr36yywp8j05nmclcvnarsze3qtzjlpjvccvtv7dgp2t0s8hvm2nmnx6vwtjr33yhyqg0dfve3wgx2zurc0kf9q5mcdlewj7ay22v2w2ervy92s46snvgze42egahty7t2ff8tmyz068ww548jzh59kg8a6gs934299lvtffljv78laprvh9qcuymtm4fc7tsmdqumdsfu3v6znukf4zdyk9f83sd0gygl4dt0tqn8xl4z4jn8vjeagunvwygzxq99w8ydvp2n280ec24xvgcm4gnwvfpyfr626w9mwnm773vmx4ndpxak7seufusls6rpvtkpatm284pcnc5y6gwre5ytkekx4zj366n5wd4dzu6musvpxxzqvtypwudk6th5qjpx52pky26y69qw97sqdh48yw7dqkg09ukx7w90q3mcj0uq7kt3ar39yqc8ze3tt5fvldg0ve3qss2rutzaqmhvdkq2ntvrz2qt3469uzf00hyymvf2xwrc92leqpavt6crtfevd4ey9mpawrvcw9na6rmxlgv5wmngysqyzmjwx9ahsq96l6g9pdwdzf24jmu633ea2v2dzkvj0mukgtmkp9pgx3ut3a4j8n6gzx7cfd9g4dmgdra4vnsqlhk9h245yq9fxjvkzp0nljuqzgqnkwnpsce99xjmgehddyf9fzvyl0pvqvx2vj6ru2p9m633x23evnsfs5pz286dnqjp3qtapurga4vp8rqgtryl9ptfh6sgrakqmg6qkezm95akcdsvyumq49nddjpxkks8ds6x7qvl9epuzz4k64tq2xscw0245ths4qzdtte963a48zp3z6wfke5e7r3kvl2qe6t4z3g0pjqrymdl6kyk0rvc0qzqs254qdwdlpuuqsqwyjtcnn69vu5vcgqlggkxmrv3wzj5t85g6z3kjfq8yu0c07qgdkjr6ehfxncud3fyvjjlhu974qkcqmec2kjd8zlu4dgu25344y554fav3d343p8c95e6n55gjluzwy0c66ksq2u573g2hsp80755tggqge83qu6934ke7gm9a45j6cywk9n0rzrdc52p3t4hx0v02v3ss3e5wj9j8r006dmsjcmyaes2lpesjvmluernpux8ka3kdl3qj8h4qy3rzy8l5e3045gn62xc383720nxs3f8us3taaqcst9hn889pek7zt023cx0y3ssah2ygu8fw52rus96m636uw39vqj8d0wgwvnk4mzw4kv6xatqushhquuns933zn0zlt2jddutyetsf6w7f3z3xcj76ejy3jek6qe9r3jl2h3634f5r25wva3hkqzz5zuw9p7e9vj8qd9t69658x55q36ukntlavr9svtuykvgpxyp9a3c0z70gqa5gzskv8cfgvjtt9au34hp2j4vqyr8tvpyqz5zklpy4tmgce7tn9jsvcqsaqjhfl3cwchg6r2y2n98ggmfr6pg0y9r9u0aukrgytpxmxrdmuy0wp0wdkqhwcw5rmmv8yqng33evqf8y0sqztw6nx9zsq5cfwyzva0p34c0wr6j0uq4q73vt855rzhn9lk03kv82kv5jfjk72x8qvkuum6w62v6h5905vvr4xu0rwvepyf0j5xwagkpvxrjmekkfjy7zp8ydc7xn3reeuxpplsfdqx72q9fveqnuv8js3sdawwpx6x5s8efss6wg94rvcuvk4yyhaq3x5qx3mmssaj6rhtc83lqc6v5pjjrh55w5sqensauhzgwj93ty72xlq60j6t5h8lvkw688qp8fz9c4aq4zq75ynsua0gt6lzysz9t73yfvusrnypg6fcpjxusumt3j8gyv8gpyme";
    const HYBRID_ARMORED: &str = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHRraHgrYmpo\nN0tzM25POGF1ZUFQWlBwcXZBMDFjUU1taXBZV25oMW9oMjAwK2F4YlRhdldhMHVP\nMjhleHBjUTdJVmNPdXQ4VGhKbFkwSjM4a0tOeVloRHpvNHBXUlZSS1VFc3NiSmIx\nam8wWWt3d2dCNU1sTVd3QXp6OHZ2TVZBbEZWT2RoWk9LV1FsMTk1UjFOeUwxdktZ\nWWYrZm5nVnhUQ2NRakNEQ3Y1ZDZaMjltaDQ1anhMaFF3MVg2Q1djRk0vbWZQdWhC\nZkxnTzEzb0pCQUo1TGgvSVFGbHBMRnlCMTBaM1dsRmVydk9uNDROZjZyOTRPc3J2\nM1NpNW4vYXByYlVDVTZCQ25pMy9DZVJmcmd0Sy8xakVWdnNtc0FpREl3N1kzYkpI\nTzQ3eDJtcW91V3EwZ1RlZENZOXN4eGZKYmlMbWVOUFp4ODlDKzlsMDJwZzgzQVBQ\ndXZpbnVyeUtiVDliMU5RT0tJWjlkYS92QmJQUXc2d2MyM1BOTzZTR1VqaFdoYWJC\nQll4dHVrNFVGWlo0R3RZKy9EZFpzZUZDVngyYmsrQkQrTmRmRTdIdW83NlRnWnJM\nMjlSN1FQdkRabVYwZ1JOT0NOaW4raDEwekQwWDExMjFybHZFbHEvZlcvcEJHZnYv\nWUppZnYxd2l6SUxaVXVNU0phUEY5a3FQTG1BTjM3eEIvck9IdGljVFdEWDQ4b0Yv\ncHdGak9DK3p0Zm12TG9jR0JoRjlkaDZ3S1ozTkgwUkI5ZEJsakZobnlJKzBVMnNY\nRGxDNmVidXVvYzZIVHBaSHBYaVNLQkVlbktWNmY0WEwvbnYvUlZBM05Kbll0R0ZN\nZ0ViMUNQdWc0NEVDdWI3alN1K2Z2R3FGMUU4SVNBS2N0SVY4NWdZLzVkbFJRaGt5\nb0J4VDNySWpCdW04NVlHQS8reW1GZmQzK2t1a21SYkp2Mml1VkM1b0RJeHNZRWdF\nRExrOUZSemdDTElxV2VrSDZRbUV0UDcxaUc5b0ozdmtBN2VlS2NHUXBrNlVMc1M3\nREJvUitRQk5XTitsaE9BSGlPZmIzMnUvSkVHMlhRRzFESXNyMUNBWlRkNThaQUkz\nRmdWRlRrY3hGYmtxSHFiN2RwU3VDU1h3YkpXZ3l0YjhlWWppT2UyUmIxOURWTVkw\nWDFDdHRtRDVvbS9MWTFCN2hiZEFJZXRPbEVjeFQyS2N3WXR5aVp0VitOMTZJVXcy\nWEY3Y0lFL1hQbVdxUE80a1NNQ0dmTUhjemdUN0tWL0syTXlYUnQ1Y2IzT2orVVlu\neE15TjcxUzlDcE5Salo1anJTVWEwdU5ZVmd5ZTJmaTViQnB0T2lIeFVjbUljbUl3\nYU91clFMTVowMEdKS2o5dC9zeHpQZ0JEMzROQVNyYmZHOXBQeFdlcm5VSlZvOFEr\nZ2hxSVRQTjVucFF0a3RQQ1RPMFoxQllmK0ZmTXNwcUE2R28wQ2g1ek41YlJscUxs\nVTdlK1hXS1ZiZVlKcXkyNWJSNlVkSnNiWTQ2TTkvck5nOVhORVhRck1YeWZ1dWFC\ncTFxVnp1VGNicFM3b2ZJcjFpZkFWTGFPN2JYVi9oa2Z5MFhWS3VTTjdmSERvQXk0\nN3JHVUMyTnE3aktiWTRnaWF3cVgrRjJLNEtYOHpWZG1kUVdUaStjVkxGWUpOeS9r\nbk9EREU0ZGxDSStsSWlpV0ZCZXpmaE85T0JzaGlNMzQvaVhsd2tTVTJHZENEcXVx\ndTFrVkVBYmtmMEFXY3NYbFpJMGVaYVNBeHlhV3NMdW9ZT3VMSC8rUzJML1NYN2t1\ndXRPQVpkQzlremhnbFMwMkMrUExQSzF4VEpYZmF4b1lkcUNDcHBYNnVxVDk4emxv\ndzFsbUE3aEdoTG51dE9NRlpkeFlTMHdEWUVIOVFwME1ncUJ3K1RKS1d4a0oxYi9N\nbVdUUElPOFlnU0FVeVd1MG5TU253ZjVIUTBIcmFHcThtV2szU0hqRk5VWFdCUQpC\nSU91UUJRUGs3UmRMdWFNR2RNeGtENzd3cm9TWDJXUWk3YkVPOFF6YTJBCi0tLSBt\nTnM3RmVVdDljNjhTcGw5U3BqcytsN1c2Z1gwWW1PYjRldTF1SHkwNjlvCr3o8ZkF\ngAH3SmhOH/o5UT9gZDDGngC0efwd33LnSQUt8obkUe4GWq3uLq/6OOTxIed9Ivly\nOJVI80xhtbBagfdNN2TkUTz68khzIrYFXO/J+7eZAXcWlskzIcX1gAO8g94I7PLL\nhDXDB7Y+NYiyU92MEf4sDCIzGFkxyOBTsa5iLRbBftmlV8cfxAYSNrlaokM=\n-----END AGE ENCRYPTED FILE-----\n";

    #[test]
    fn decrypts_go_reference_vectors_and_encrypts_to_go_keys() {
        for (secret, public, armored) in [
            (X25519_SECRET, X25519_PUBLIC, X25519_ARMORED),
            (HYBRID_SECRET, HYBRID_PUBLIC, HYBRID_ARMORED),
        ] {
            assert_eq!(
                decode_subscription_text(armored, secret).unwrap(),
                PLAINTEXT
            );
            let rust_armored = encrypt_for_test(PLAINTEXT.as_bytes(), public).unwrap();
            assert_eq!(
                decode_subscription_text(&rust_armored, secret).unwrap(),
                PLAINTEXT
            );
        }
    }
}
