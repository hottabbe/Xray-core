//! VMess key derivation helpers matching Go `proxy/vmess/aead/kdf.go`,
//! `common/protocol/id.go` and `proxy/vmess/encoding/auth.go`.
//!
//! Go's VMess KDF nests HMAC-SHA256 objects: each path element wraps the
//! previous HMAC as the underlying hash function. The shared-state nested
//! implementation below reproduces that construction byte-for-byte using
//! `sha2`.

use std::{cell::RefCell, rc::Rc};

use md5::Md5;
use sha2::{Digest, Sha256};

use crate::vless::Uuid;

/// Root KDF salt (`KDFSaltConstVMessAEADKDF`).
pub const KDF_SALT_CONST_VMESS_AEAD_KDF: &str = "VMess AEAD KDF";
/// Salt for the AES key encrypting the request AuthID.
pub const KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY: &str = "AES Auth ID Encryption";
/// Response header length AEAD key path.
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY: &str = "AEAD Resp Header Len Key";
/// Response header length AEAD nonce path.
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV: &str = "AEAD Resp Header Len IV";
/// Response header payload AEAD key path.
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY: &str = "AEAD Resp Header Key";
/// Response header payload AEAD nonce path.
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV: &str = "AEAD Resp Header IV";
/// Request header payload AEAD key path.
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY: &str = "VMess Header AEAD Key";
/// Request header payload AEAD nonce path.
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV: &str = "VMess Header AEAD Nonce";
/// Request header length AEAD key path.
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY: &str =
    "VMess Header AEAD Key_Length";
/// Request header length AEAD nonce path.
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV: &str =
    "VMess Header AEAD Nonce_Length";
/// Constant appended to UUID bytes when deriving the 16-byte VMess command key.
pub const VMESS_CMD_KEY_SALT: &str = "c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// KDF path for the `AuthenticatedLength` chunk-length AEAD key.
pub const KDF_SALT_CONST_AUTHENTICATED_LENGTH: &str = "auth_len";

const HMAC_BLOCK_SIZE: usize = 64;

/// Computes Go `vmess/aead.KDF(key, path...)`.
///
/// `path` elements are processed in order; each element wraps the previous
/// HMAC-SHA256 as the underlying hash of the next HMAC level. The final key is
/// written as the message into the innermost level. The shared-state HMAC
/// construction is reproduced exactly, including Go's handling of path
/// elements longer than the 64-byte SHA-256 block size.
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut current = new_hmac_sha256(KDF_SALT_CONST_VMESS_AEAD_KDF.as_bytes());
    for segment in path {
        current = new_nested_hmac(Rc::clone(&current), Rc::clone(&current), segment);
    }
    current.borrow_mut().write(key);
    current.borrow_mut().sum()
}

/// Computes the first 16 bytes of [`kdf`] (`KDF16`).
pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut output = [0u8; 16];
    output.copy_from_slice(&full[..16]);
    output
}

/// Minimal mirror of Go's `hash.Hash` used by nested VMess KDF HMACs.
enum HashNode {
    Sha256(Sha256),
    Hmac(HmacNode),
}

struct HmacNode {
    outer: Rc<RefCell<HashNode>>,
    inner: Rc<RefCell<HashNode>>,
    ipad: [u8; HMAC_BLOCK_SIZE],
    opad: [u8; HMAC_BLOCK_SIZE],
}

impl HashNode {
    fn write(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(data),
            Self::Hmac(hmac) => hmac.inner.borrow_mut().write(data),
        }
    }

    fn reset(&mut self) {
        match self {
            Self::Sha256(hasher) => *hasher = Sha256::new(),
            Self::Hmac(hmac) => {
                let mut inner = hmac.inner.borrow_mut();
                inner.reset();
                inner.write(&hmac.ipad);
            }
        }
    }

    fn sum(&mut self) -> [u8; 32] {
        match self {
            Self::Sha256(hasher) => {
                let digest = hasher.clone().finalize();
                let mut output = [0u8; 32];
                output.copy_from_slice(&digest);
                output
            }
            Self::Hmac(hmac) => {
                let inner_sum = hmac.inner.borrow_mut().sum();
                let mut outer = hmac.outer.borrow_mut();
                outer.reset();
                outer.write(&hmac.opad);
                outer.write(&inner_sum);
                outer.sum()
            }
        }
    }
}

fn new_hmac_sha256(key: &[u8]) -> Rc<RefCell<HashNode>> {
    let outer = Rc::new(RefCell::new(HashNode::Sha256(Sha256::new())));
    let inner = Rc::new(RefCell::new(HashNode::Sha256(Sha256::new())));
    new_nested_hmac(outer, inner, key)
}

fn new_nested_hmac(
    outer: Rc<RefCell<HashNode>>,
    inner: Rc<RefCell<HashNode>>,
    key: &[u8],
) -> Rc<RefCell<HashNode>> {
    let mut padded_key = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        outer.borrow_mut().write(key);
        let digest = outer.borrow_mut().sum();
        padded_key[..32].copy_from_slice(&digest);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for ((inner_byte, outer_byte), key_byte) in
        ipad.iter_mut().zip(opad.iter_mut()).zip(padded_key.iter())
    {
        *inner_byte ^= *key_byte;
        *outer_byte ^= *key_byte;
    }
    inner.borrow_mut().write(&ipad);
    Rc::new(RefCell::new(HashNode::Hmac(HmacNode {
        outer,
        inner,
        ipad,
        opad,
    })))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn md5(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest);
    output
}

/// Derives the 16-byte VMess command key from raw UUID bytes:
/// `MD5(uuid_bytes || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub fn cmd_key_from_bytes(id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(id);
    hasher.update(VMESS_CMD_KEY_SALT.as_bytes());
    let digest = hasher.finalize();
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest);
    output
}

/// Derives the VMess command key from a parsed UUID (Go `protocol.ID.CmdKey`).
pub fn cmd_key(uuid: &Uuid) -> [u8; 16] {
    cmd_key_from_bytes(uuid.as_bytes())
}

/// Derives the response body key: first 16 bytes of `SHA256(requestBodyKey)`.
pub fn response_body_key(request_body_key: &[u8; 16]) -> [u8; 16] {
    let digest = sha256(request_body_key);
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest[..16]);
    output
}

/// Derives the response body IV: first 16 bytes of `SHA256(requestBodyIV)`.
pub fn response_body_iv(request_body_iv: &[u8; 16]) -> [u8; 16] {
    let digest = sha256(request_body_iv);
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest[..16]);
    output
}

/// Derives the 32-byte ChaCha20-Poly1305 key used by VMess:
/// `MD5(key) || MD5(MD5(key))`, matching Go `GenerateChacha20Poly1305Key`.
pub fn chacha20_poly1305_key(key: &[u8; 16]) -> [u8; 32] {
    let first = md5(key);
    let second = md5(&first);
    let mut output = [0u8; 32];
    output[..16].copy_from_slice(&first);
    output[16..].copy_from_slice(&second);
    output
}
