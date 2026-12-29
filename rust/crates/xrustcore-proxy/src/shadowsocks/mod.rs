//! Legacy Shadowsocks AEAD (SIP004) wire codecs and asynchronous TCP handlers.
//!
//! This module follows Go `proxy/shadowsocks/config.go`, `protocol.go`,
//! `server.go`, `client.go` and `common/crypto/auth.go`:
//!
//! - supported ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`
//!   (aliases `aead_*`, `chacha20-ietf-poly1305`) and
//!   `xchacha20-ietf-poly1305` (`xchacha20-poly1305`, `aead_xchacha20_poly1305`);
//! - master key: OpenSSL `EVP_BytesToKey`-style iterative MD5 over the password;
//! - TCP request/response stream: clear salt/IV (`IVSize` 16 or 32 bytes) followed
//!   by AEAD chunks (`2-byte big-endian length` + tag, then payload + tag) with
//!   an HKDF-SHA1 subkey (salt=IV, info=`ss-subkey`) and a little-endian
//!   incrementing nonce;
//! - UDP packet: clear salt/IV followed by `AEAD(SOCKS address/port || payload)`
//!   using the all-zero nonce.
//!
//! The pure chunk/packet codecs are synchronous and deterministic (callers pass
//! salts and keys explicitly). [`handle_shadowsocks`]/[`serve_shadowsocks`] and
//! [`connect_shadowsocks`] add asynchronous TCP handlers and a transparent
//! encrypting/decrypting stream wrapper with random salt generation, multi-user
//! method/password selection, timeouts and half-close support.
//! [`serve_shadowsocks_udp`] and [`ShadowsocksUdpClient`]/[`connect_shadowsocks_udp`]
//! implement the legacy AEAD UDP server loop and client helper over UDP sockets
//! and [`crate::udp::UdpConnector`].

mod aead;
mod async_io;
mod client;
mod config;
mod packet;
mod server;
mod stream;
pub mod udp;

use md5::{Digest, Md5};
use sha1::Sha1;
use xrustcore_net::AddressError;

pub use client::{
    ShadowsocksStream, connect_shadowsocks, connect_shadowsocks_with_config,
    connect_shadowsocks_with_config_and_early_data, connect_shadowsocks_with_early_data,
};
pub use config::{
    ShadowsocksClientConfig, ShadowsocksConfigError, ShadowsocksServerConfig, ShadowsocksUser,
};
pub use packet::{DecodedUdpPacket, decode_udp_packet, encode_udp_packet};
pub use server::{MAX_REQUEST_HEADER_LEN, handle_shadowsocks, serve_shadowsocks};
pub use stream::{
    AeadStreamReader, AeadStreamWriter, DecodedChunk, DecodedTcpRequest, decode_tcp_request_header,
    encode_tcp_request_header,
};
pub use udp::{
    MAX_UDP_FLOWS, MAX_UDP_FLOWS_PER_CLIENT, MAX_UDP_PACKET_SIZE, ShadowsocksUdpClient,
    connect_shadowsocks_udp, connect_shadowsocks_udp_with_config,
    connect_shadowsocks_udp_with_socket, decode_shadowsocks_udp_request,
    encode_shadowsocks_udp_response, serve_shadowsocks_udp,
};

/// AEAD authentication tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Maximum serialized AEAD nonce accepted by the supported ciphers.
pub const MAX_NONCE_LEN: usize = 24;
/// Largest payload representable by the 16-bit length field
/// (`u16::MAX - TAG_LEN`).
pub const MAX_CHUNK_PAYLOAD: usize = (u16::MAX as usize) - TAG_LEN;
/// Largest payload chunk emitted by Go `AuthenticationWriter` for an 8 KiB
/// buffer (`buf.Size - TAG_LEN - 2`).
pub const STREAM_CHUNK_PAYLOAD: usize = 8192 - TAG_LEN - 2;
/// HKDF info string used for the TCP/UDP session subkey.
pub const SUBKEY_INFO: &[u8] = b"ss-subkey";

/// Legacy Shadowsocks AEAD cipher method.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LegacyMethod {
    /// AES-128-GCM: 16-byte key and 16-byte salt/IV, 12-byte nonce.
    Aes128Gcm,
    /// AES-256-GCM: 32-byte key and 32-byte salt/IV, 12-byte nonce.
    Aes256Gcm,
    /// ChaCha20-Poly1305 (IETF): 32-byte key, 32-byte salt/IV, 12-byte nonce.
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305: 32-byte key, 32-byte salt/IV, 24-byte nonce.
    XChaCha20Poly1305,
}

impl LegacyMethod {
    /// All supported methods in canonical order.
    pub const ALL: [Self; 4] = [
        Self::Aes128Gcm,
        Self::Aes256Gcm,
        Self::ChaCha20Poly1305,
        Self::XChaCha20Poly1305,
    ];

    /// Parses a configuration method name, accepting the aliases used by
    /// `infra/conf/shadowsocks.go` case-insensitively.
    pub fn parse(name: &str) -> Result<Self, ShadowsocksError> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
                Ok(Self::ChaCha20Poly1305)
            }
            "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
                Ok(Self::XChaCha20Poly1305)
            }
            _ => Err(ShadowsocksError::UnsupportedMethod(name.to_owned())),
        }
    }

    /// Canonical method name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-ietf-poly1305",
        }
    }

    /// Master key and HKDF subkey length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    /// Clear salt/IV length at the start of TCP streams and UDP packets.
    pub const fn iv_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    /// AEAD nonce length in bytes.
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
        }
    }
}

/// Errors returned by legacy Shadowsocks codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ShadowsocksError {
    /// The cipher method is not one of the supported AEAD methods.
    #[error("unsupported Shadowsocks cipher method: {0}")]
    UnsupportedMethod(String),
    /// A key, master key or subkey has an unexpected length.
    #[error("invalid key length {actual} (expected {expected})")]
    InvalidKeyLength {
        /// Required key length.
        expected: usize,
        /// Supplied key length.
        actual: usize,
    },
    /// A salt/IV has an unexpected length.
    #[error("invalid salt length {actual} (expected {expected})")]
    InvalidSaltLength {
        /// Required salt length.
        expected: usize,
        /// Supplied salt length.
        actual: usize,
    },
    /// An AEAD nonce has an unexpected length.
    #[error("invalid AEAD nonce length {0}")]
    InvalidNonceLength(usize),
    /// The input ended before a complete field or chunk.
    #[error("truncated Shadowsocks wire data")]
    Truncated,
    /// AEAD authentication failed (wrong key, nonce, ciphertext or tag).
    #[error("Shadowsocks AEAD authentication failed")]
    Authentication,
    /// A chunk payload exceeds the protocol or writer limit.
    #[error("chunk payload of {length} bytes exceeds maximum {max}")]
    ChunkTooLarge {
        /// Supplied payload length.
        length: usize,
        /// Maximum accepted payload length.
        max: usize,
    },
    /// An encoded UDP datagram exceeds the protocol datagram limit.
    #[error("UDP packet of {length} bytes exceeds maximum {max}")]
    PacketTooLarge {
        /// Encoded datagram length.
        length: usize,
        /// Maximum accepted datagram length.
        max: usize,
    },
    /// An address field is malformed or cannot be represented on the wire.
    #[error("invalid Shadowsocks address: {0}")]
    Address(AddressError),
}

impl From<AddressError> for ShadowsocksError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated => Self::Truncated,
            other => Self::Address(other),
        }
    }
}

fn derive_md5_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len);
    let mut digest: [u8; 16] = Md5::digest(password).into();
    key.extend_from_slice(&digest);
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(digest);
        hasher.update(password);
        digest = hasher.finalize().into();
        key.extend_from_slice(&digest);
    }
    key.truncate(key_len);
    key
}

/// Derives a Shadowsocks master key from a password using iterative MD5,
/// matching Go `passwordToCipherKey` / OpenSSL `EVP_BytesToKey`.
pub fn derive_key(password: &[u8], key_len: usize) -> Result<Vec<u8>, ShadowsocksError> {
    if key_len == 0 || !key_len.is_multiple_of(16) {
        return Err(ShadowsocksError::InvalidKeyLength {
            expected: 16,
            actual: key_len,
        });
    }
    Ok(derive_md5_key(password, key_len))
}

/// Derives the master key for `method` from a password.
pub fn derive_key_for_method(password: &[u8], method: LegacyMethod) -> Vec<u8> {
    derive_md5_key(password, method.key_len())
}

/// Derives the session subkey with HKDF-SHA1:
/// `HKDF-SHA1(secret=master_key, salt=salt, info="ss-subkey")`.
pub fn derive_subkey(
    master_key: &[u8],
    salt: &[u8],
    key_len: usize,
) -> Result<Vec<u8>, ShadowsocksError> {
    if key_len == 0 || key_len > 32 {
        return Err(ShadowsocksError::InvalidKeyLength {
            expected: 32,
            actual: key_len,
        });
    }
    let hkdf = hkdf::Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = vec![0u8; key_len];
    hkdf.expand(SUBKEY_INFO, &mut subkey)
        .map_err(|_| ShadowsocksError::InvalidKeyLength {
            expected: 32,
            actual: key_len,
        })?;
    Ok(subkey)
}

/// Increments a nonce as a little-endian integer (index 0 is the least
/// significant byte), matching Go `GenerateIncreasingNonce`.
pub fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}
