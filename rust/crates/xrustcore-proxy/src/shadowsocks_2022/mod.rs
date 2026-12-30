//! Pure wire codecs for Shadowsocks 2022 (SIP022).
//!
//! This module implements the deterministic, I/O-free parts of SIP022 matching
//! Go `proxy/shadowsocks_2022`:
//!
//! - cipher method selection (`2022-blake3-aes-128-gcm`,
//!   `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`);
//! - base64/raw PSK parsing, PSK lists and BLAKE3 derive-key session/identity
//!   subkeys, user PSK hashes and EIH encryption/decryption;
//! - stream chunk writer/reader (`2-byte length` AEAD chunk + payload chunk);
//! - TCP client request/response fixed and variable headers with EIH support;
//! - UDP client/server packet headers and payloads for AES and ChaCha methods;
//! - timestamp validation, replay sliding window and salt replay filter.
//!
//! Asynchronous TCP handlers ([`handle_shadowsocks_2022`]/
//! [`serve_shadowsocks_2022`]) and client helpers ([`connect_shadowsocks_2022`])
//! cover single-user and multi-user identity-PSK (EIH) streams with timestamp
//! validation, a shared salt replay filter, lazy server responses and
//! half-close. UDP handlers ([`serve_shadowsocks_2022_udp`],
//! [`Shadowsocks2022UdpClient`], [`connect_shadowsocks_udp_2022`]) implement
//! per-session datagram decoding/encoding with sliding-window replay
//! protection, idle expiry, multi-user EIH lookup and server-session
//! transitions. Relay inbound handlers ([`handle_shadowsocks_2022_relay`],
//! [`serve_shadowsocks_2022_relay`], [`serve_shadowsocks_2022_relay_udp`])
//! implement AES relay EIH unwrapping/rewriting and raw TCP/UDP forwarding.
//! RST/SO_LINGER signalling and runtime integration remain deferred to later
//! slices.

mod aead;
mod async_io;
mod client;
mod config;
mod kdf;
mod packet;
pub mod relay;
mod replay;
mod server;
mod stream;
pub mod udp;

use xrustcore_net::{AddressCodec, AddressError, Destination, Network};

pub use aead::{DecodedStreamChunk, StreamReader, StreamWriter, increment_nonce};
pub use client::{
    Shadowsocks2022Stream, connect_shadowsocks_2022, connect_shadowsocks_2022_with_config,
    connect_shadowsocks_2022_with_config_and_early_data, connect_shadowsocks_2022_with_early_data,
};
pub use config::{
    Shadowsocks2022ClientConfig, Shadowsocks2022ConfigError, Shadowsocks2022RelayConfig,
    Shadowsocks2022RelayDestination, Shadowsocks2022ServerConfig, Shadowsocks2022User,
};
pub use kdf::{
    decrypt_eih, decrypt_udp_eih, derive_identity_subkey, derive_session_subkey,
    derive_user_psk_hash, encrypt_eih, encrypt_udp_eih, parse_key, parse_psk_list,
};
pub use packet::{
    DecodedUdpPacket, decode_client_udp_packet, decode_client_udp_packet_multi,
    decode_server_udp_packet, encode_client_udp_packet, encode_server_udp_packet,
};
pub use relay::{
    MAX_RELAY_UDP_SESSIONS, RewrittenRelayUdpPacket, handle_shadowsocks_2022_relay,
    rewrite_shadowsocks_2022_relay_udp_packet, serve_shadowsocks_2022_relay,
    serve_shadowsocks_2022_relay_udp,
};
pub use replay::{SaltReplayFilter, SlidingWindow};
pub use server::{handle_shadowsocks_2022, serve_shadowsocks_2022};
pub use stream::{
    DecodedClientFixedHeader, DecodedClientRequest, DecodedServerFixedHeader,
    DecodedServerResponse, decode_client_fixed_header, decode_client_request,
    decode_client_request_with_user_psk, decode_server_fixed_header, decode_server_response,
    encode_client_request, encode_server_response,
};
pub use udp::{
    MAX_UDP_FLOWS_TOTAL, MAX_UDP_SESSIONS, MAX_UDP_TARGETS_PER_SESSION, Shadowsocks2022UdpClient,
    connect_shadowsocks_udp_2022, connect_shadowsocks_udp_2022_with_config,
    connect_shadowsocks_udp_2022_with_socket, serve_shadowsocks_2022_udp,
};

/// Cipher method name for AES-128-GCM.
pub const METHOD_AES_128_GCM: &str = "2022-blake3-aes-128-gcm";
/// Cipher method name for AES-256-GCM.
pub const METHOD_AES_256_GCM: &str = "2022-blake3-aes-256-gcm";
/// Cipher method name for ChaCha20-Poly1305.
pub const METHOD_CHACHA20_POLY1305: &str = "2022-blake3-chacha20-poly1305";

/// Context string for the BLAKE3 derive-key session subkey.
pub const CONTEXT_SESSION_SUBKEY: &str = "shadowsocks 2022 session subkey";
/// Context string for the BLAKE3 derive-key identity subkey.
pub const CONTEXT_IDENTITY_SUBKEY: &str = "shadowsocks 2022 identity subkey";

/// Client-to-server header type byte.
pub const HEADER_TYPE_CLIENT: u8 = 0;
/// Server-to-client header type byte.
pub const HEADER_TYPE_SERVER: u8 = 1;
/// Maximum padding length defined by SIP022.
pub const MAX_PADDING_LENGTH: usize = 900;
/// Nonce length for ChaCha20 UDP packets (XChaCha20-Poly1305).
pub const PACKET_NONCE_SIZE: usize = 24;
/// Maximum stream chunk payload (`u16::MAX`).
pub const MAX_PACKET_SIZE: usize = u16::MAX as usize;
/// Fixed TCP request header plaintext length:
/// type(1) + timestamp(8) + variable header length(2).
pub const REQUEST_HEADER_FIXED_CHUNK_LENGTH: usize = 1 + 8 + 2;
/// Minimum encapsulated SS2022 UDP packet size checked by Go.
pub const PACKET_MINIMAL_HEADER_SIZE: usize = 30;
/// Stream AEAD nonce length.
pub const STREAM_NONCE_SIZE: usize = 12;
/// AES block size used by EIH blocks.
pub const AES_BLOCK_SIZE: usize = 16;
/// AEAD authentication tag length.
pub const AEAD_TAG_SIZE: usize = 16;
/// Maximum UDP packet size enforced by the client encoder (`buf.Size`).
pub const MAX_UDP_PACKET_SIZE: usize = 8192;
/// Allowed clock skew for timestamps in seconds.
pub const TIMESTAMP_TOLERANCE_SECONDS: u64 = 30;
/// Salt replay filter interval in seconds.
pub const SALT_REPLAY_INTERVAL_SECONDS: i64 = 60;

/// Shadowsocks 2022 cipher method descriptor.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CipherMethod {
    name: &'static str,
    key_salt_len: usize,
    is_chacha: bool,
}

impl CipherMethod {
    /// Parses a method name case-insensitively, matching Go `GetCipherMethod`.
    pub fn parse(name: &str) -> Result<Self, Shadowsocks2022Error> {
        match name.to_ascii_lowercase().as_str() {
            METHOD_AES_128_GCM => Ok(Self {
                name: METHOD_AES_128_GCM,
                key_salt_len: 16,
                is_chacha: false,
            }),
            METHOD_AES_256_GCM => Ok(Self {
                name: METHOD_AES_256_GCM,
                key_salt_len: 32,
                is_chacha: false,
            }),
            METHOD_CHACHA20_POLY1305 => Ok(Self {
                name: METHOD_CHACHA20_POLY1305,
                key_salt_len: 32,
                is_chacha: true,
            }),
            _ => Err(Shadowsocks2022Error::UnsupportedMethod(name.to_owned())),
        }
    }

    /// Canonical lowercase method name.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// PSK, salt and session subkey length in bytes (16 or 32).
    pub const fn key_salt_length(self) -> usize {
        self.key_salt_len
    }

    /// Whether the method uses ChaCha20-Poly1305 (and XChaCha for UDP).
    pub const fn is_chacha(self) -> bool {
        self.is_chacha
    }
}

/// Errors returned by Shadowsocks 2022 codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Shadowsocks2022Error {
    /// Unknown method name.
    #[error("unknown Shadowsocks 2022 method: {0}")]
    UnsupportedMethod(String),
    /// A PSK did not decode to the method's key length.
    #[error("bad Shadowsocks 2022 key")]
    BadKey,
    /// A key or subkey has an unexpected length.
    #[error("invalid key length {actual} (expected {expected})")]
    InvalidKeyLength {
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// A salt has an unexpected length.
    #[error("invalid salt length {actual} (expected {expected})")]
    InvalidSaltLength {
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// An AEAD nonce has an unexpected length.
    #[error("invalid AEAD nonce length {0}")]
    InvalidNonceLength(usize),
    /// An empty PSK list was supplied.
    #[error("empty Shadowsocks 2022 PSK list")]
    EmptyPskList,
    /// Multi-key PSK lists are not supported for ChaCha20-Poly1305.
    #[error("multi-key is not supported for chacha20-poly1305")]
    MultiKeyChaCha,
    /// The input ended before a complete field or chunk.
    #[error("truncated Shadowsocks 2022 stream data")]
    Truncated,
    /// A header or packet is shorter than its minimum length.
    #[error("Shadowsocks 2022 packet is too short")]
    PacketTooShort,
    /// A chunk or packet is too large.
    #[error("Shadowsocks 2022 packet is too large")]
    PacketTooLarge,
    /// A payload exceeds the protocol limit.
    #[error("payload of {length} bytes exceeds maximum {max}")]
    PayloadTooLarge {
        /// Supplied length.
        length: usize,
        /// Maximum length.
        max: usize,
    },
    /// Padding exceeds the SIP022 limit.
    #[error("padding of {length} bytes exceeds maximum {max}")]
    PaddingTooLarge {
        /// Supplied padding length.
        length: usize,
        /// Maximum padding length.
        max: usize,
    },
    /// Variable header length does not fit into a `u16`.
    #[error("request variable header of {0} bytes exceeds 65535")]
    HeaderTooLarge(usize),
    /// Header type byte is neither client nor server.
    #[error("bad Shadowsocks 2022 header type {0}")]
    BadHeaderType(u8),
    /// Timestamp is outside the ±30 second window.
    #[error("bad Shadowsocks 2022 timestamp")]
    BadTimestamp,
    /// Request/header validation failed.
    #[error("invalid Shadowsocks 2022 request")]
    InvalidRequest,
    /// Padding length exceeds the remaining plaintext.
    #[error("invalid Shadowsocks 2022 padding")]
    NoPadding,
    /// A client request without payload and padding is forbidden by SIP022.
    #[error("request without payload and padding is not allowed")]
    EmptyRequest,
    /// The server echoed a different client salt.
    #[error("bad request salt in Shadowsocks 2022 response")]
    BadRequestSalt,
    /// AEAD authentication failed.
    #[error("Shadowsocks 2022 AEAD authentication failed")]
    Authentication,
    /// Server response carries a different client session ID.
    #[error("client session ID mismatch")]
    ClientSessionMismatch,
    /// A UDP packet ID was already seen in its session (replay).
    #[error("Shadowsocks 2022 UDP packet ID is not unique")]
    PacketIdNotUnique,
    /// An old server UDP session is no longer accepted after its grace period.
    #[error("Shadowsocks 2022 old server UDP session expired")]
    ServerSessionExpired,
    /// A new server UDP session is rejected while the old one is still fresh.
    #[error("Shadowsocks 2022 server UDP session changed too recently")]
    ServerSessionTooNew,
    /// Malformed address field.
    #[error("invalid Shadowsocks 2022 address: {0}")]
    Address(AddressError),
    /// A ChaCha20 UDP encoder was called without a 24-byte nonce.
    #[error("missing 24-byte nonce for Shadowsocks 2022 ChaCha UDP packet")]
    MissingNonce,
    /// A multi-user lookup did not find the user PSK hash.
    #[error("Shadowsocks 2022 user not found")]
    UserNotFound,
}

impl From<AddressError> for Shadowsocks2022Error {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated => Self::PacketTooShort,
            other => Self::Address(other),
        }
    }
}

/// Validates a timestamp against `now` with the SIP022 ±30 second tolerance.
pub fn validate_timestamp(epoch: u64, now: i64) -> Result<(), Shadowsocks2022Error> {
    let diff = (i128::from(epoch) - i128::from(now)).abs();
    if diff > i128::from(TIMESTAMP_TOLERANCE_SECONDS) {
        Err(Shadowsocks2022Error::BadTimestamp)
    } else {
        Ok(())
    }
}

pub(super) fn encode_address_port(
    destination: &Destination,
    output: &mut Vec<u8>,
) -> Result<(), Shadowsocks2022Error> {
    AddressCodec::Socks.encode(&destination.address, destination.port, output)?;
    Ok(())
}

pub(super) fn parse_address_port(
    input: &[u8],
    network: Network,
) -> Result<(Destination, usize), Shadowsocks2022Error> {
    let (address, port, consumed) = AddressCodec::Socks.decode(input)?;
    let destination = Destination::new(network, address, port)?;
    Ok((destination, consumed))
}
