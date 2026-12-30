//! Pure wire codecs for the VMess AEAD protocol.
//!
//! This module covers the stateless pieces of VMess that can be checked
//! against Go `proxy/vmess` directly:
//!
//! - command key derivation (`MD5(uuid || salt)`), KDF/KDF16 and response key
//!   derivation;
//! - AuthID creation/decoding and request/response AEAD header codecs;
//! - plaintext request/response headers with FNV-1a checksum and
//!   `AddressCodec::Xray` addresses;
//! - chunk-size encoders/decoders (plain and SHAKE128 masking) with padding
//!   length generation.
//!
//! Stateful body chunk streaming ([`VmessBodyReader`], [`VmessBodyWriter`],
//! [`VmessStream`]), bounded AuthID/session replay tracking ([`ReplayCache`],
//! [`VmessServerConfig`]), request/response handshake sessions and
//! asynchronous TCP/UDP/Mux server/client handlers ([`handle_vmess`],
//! [`serve_vmess`], [`connect_vmess`], [`connect_vmess_udp`],
//! [`connect_vmess_mux`]) are included as well. The legacy drainer, runtime
//! integration and reverse mux are left for later slices.

mod aead;
pub mod body;
mod chunk;
pub mod client;
pub mod config;
pub mod drain;
mod header;
mod kdf;
pub mod mux;
pub mod replay;
pub mod server;
pub mod stream;
pub mod udp;

use std::ops::BitOr;

use xrustcore_net::{AddressError, Network};

pub use crate::vless::Uuid;
pub use aead::{
    AUTH_ID_LEN, AuthIdData, CONNECTION_NONCE_LEN, create_auth_id, decode_auth_id,
    open_aead_request_header, seal_aead_request_header, validate_auth_id_time,
};
pub use body::{
    AEAD_TAG_LEN, DecodedChunkSize, MAX_CHUNK_SIZE, VmessBodyKeys, VmessBodyReader, VmessBodyWriter,
};
pub use chunk::{
    CHUNK_SIZE_BYTES, ChunkSizeDecoder, ChunkSizeEncoder, MAX_PADDING_LEN, PaddingLengthGenerator,
    PlainChunkSizeParser, ShakeSizeParser,
};
pub use client::{
    VmessHandshakeInputs, connect_vmess, connect_vmess_optimistic, connect_vmess_with_early_data,
    connect_vmess_with_inputs, connect_vmess_with_inputs_and_early_data,
};
pub use config::{
    VmessClientConfig, VmessConfigError, VmessReplay, VmessServerConfig, VmessUser,
    default_client_option,
};
pub use drain::{
    BehaviorSeedLimitedDrainer, CLIENT_DRAIN_FOUNDATION, DrainError, MAX_BASE_DRAIN_SIZE,
    MAX_RAND_DRAIN, SERVER_DRAIN_FOUNDATION, client_behavior_seed, server_behavior_seed,
};
pub use header::{
    BODY_IV_LEN, BODY_KEY_LEN, MUX_DOMAIN, RequestHeader, ResponseHeader, authenticate,
    decode_request_header, decode_request_header_plain, decode_response_header,
    decode_response_header_plain, encode_request_header, encode_request_header_plain,
    encode_response_header, encode_response_header_plain,
};
pub use kdf::{
    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
    KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY, KDF_SALT_CONST_AUTHENTICATED_LENGTH,
    KDF_SALT_CONST_VMESS_AEAD_KDF, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, VMESS_CMD_KEY_SALT, chacha20_poly1305_key,
    cmd_key, cmd_key_from_bytes, kdf, kdf16, response_body_iv, response_body_key,
};
pub use mux::{
    OptimisticVmessMuxClient, VmessMuxClient, connect_vmess_mux, connect_vmess_mux_optimistic,
    connect_vmess_mux_with_options,
};
pub use replay::{
    AUTH_ID_REPLAY_TTL_SECS, DEFAULT_REPLAY_CAPACITY, ReplayCache, SESSION_HISTORY_TTL_SECS,
    VmessSessionId,
};
pub use server::{handle_vmess, serve_vmess};
pub use stream::{VmessReadHalf, VmessStream, VmessWriteHalf};
pub use udp::{
    VmessPacketReader, VmessPacketWriter, VmessUdpStream, connect_vmess_udp,
    connect_vmess_udp_optimistic, connect_vmess_udp_with_early_data,
    connect_vmess_udp_with_early_packets,
};

pub(crate) fn unix_timestamp_secs() -> Result<i64, VmessError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| VmessError::ClockUnavailable)?;
    i64::try_from(duration.as_secs()).map_err(|_| VmessError::ClockUnavailable)
}

/// VMess protocol version byte.
pub const VMESS_VERSION: u8 = 1;
/// AuthID timestamp acceptance window in seconds.
pub const AUTH_ID_TIME_WINDOW: i64 = 120;

/// Maximum plaintext request header size: fixed fields (38), port + address
/// (up to 2 + 1 + 1 + 255), 15 bytes padding and the 4-byte FNV-1a checksum.
pub const MAX_REQUEST_PLAINTEXT_HEADER_LEN: usize = 38 + 2 + 1 + 1 + 255 + 15 + 4;
/// Maximum AEAD request header wire size (AuthID + length block + nonce +
/// ciphertext and tag).
pub const MAX_REQUEST_HEADER_LEN: usize = AUTH_ID_LEN
    + (2 + AEAD_TAG_LEN)
    + CONNECTION_NONCE_LEN
    + MAX_REQUEST_PLAINTEXT_HEADER_LEN
    + AEAD_TAG_LEN;
/// Maximum plaintext response header accepted by the client (header byte,
/// option, command id/length and up to 255 bytes of opaque command data).
pub const MAX_RESPONSE_PLAINTEXT_HEADER_LEN: usize = 4 + 255;
/// Maximum AEAD response header wire size accepted by the client.
pub const MAX_RESPONSE_HEADER_LEN: usize =
    (2 + AEAD_TAG_LEN) + MAX_RESPONSE_PLAINTEXT_HEADER_LEN + AEAD_TAG_LEN;

/// VMess security type (`protocol.SecurityType`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SecurityType {
    /// Unknown security type (`0`).
    Unknown = 0,
    /// Automatic selection (`2`); not valid on the wire.
    Auto = 2,
    /// AES-128-GCM (`3`).
    Aes128Gcm = 3,
    /// ChaCha20-Poly1305 (`4`).
    ChaCha20Poly1305 = 4,
}

impl SecurityType {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Reports whether body ciphers are defined for this security type.
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    /// Resolves client-side `AUTO` like Go
    /// `protocol.SecurityConfig.GetSecurityType`: AES-128-GCM when AES-GCM
    /// hardware support is detected, ChaCha20-Poly1305 otherwise.
    ///
    /// Wire headers always carry the resolved type; Go servers reject `AUTO`
    /// and `UNKNOWN` (legacy `NONE`/`ZERO` cipher suites were removed from
    /// upstream Xray and are not part of the current proto).
    pub fn resolve(self) -> Result<Self, VmessError> {
        match self {
            Self::Auto => {
                if has_aes_gcm_hardware_support() {
                    Ok(Self::Aes128Gcm)
                } else {
                    Ok(Self::ChaCha20Poly1305)
                }
            }
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => Ok(self),
            Self::Unknown => Err(VmessError::UnsupportedSecurity(self.as_u8())),
        }
    }
}

/// Mirrors Go `protocol.HasAESGCMHardwareSupport` for the common targets.
pub fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        (std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull"))
            || cfg!(target_os = "macos")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

impl TryFrom<u8> for SecurityType {
    type Error = VmessError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unknown),
            2 => Ok(Self::Auto),
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            other => Err(VmessError::UnknownSecurityType(other)),
        }
    }
}

/// VMess request command (`protocol.RequestCommand` subset accepted by VMess).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum RequestCommand {
    /// TCP stream (`1`).
    Tcp = 1,
    /// UDP packet stream (`2`).
    Udp = 2,
    /// mux.cool session (`3`); no address is encoded.
    Mux = 3,
}

impl RequestCommand {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the transport network associated with the command.
    pub const fn network(self) -> Network {
        match self {
            Self::Tcp | Self::Mux => Network::Tcp,
            Self::Udp => Network::Udp,
        }
    }

    /// Reports whether the command uses the virtual `v1.mux.cool` target.
    pub const fn is_mux(self) -> bool {
        matches!(self, Self::Mux)
    }
}

impl TryFrom<u8> for RequestCommand {
    type Error = VmessError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            other => Err(VmessError::UnknownCommand(other)),
        }
    }
}

/// VMess request option bitmask (`protocol.RequestOption*`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct RequestOption(u8);

impl RequestOption {
    /// Empty option mask.
    pub const NONE: Self = Self(0);
    /// Deprecated chunk stream flag (`0x01`).
    pub const CHUNK_STREAM: Self = Self(0x01);
    /// SHAKE128 chunk-size masking (`0x04`).
    pub const CHUNK_MASKING: Self = Self(0x04);
    /// Per-chunk SHAKE128 padding length (`0x08`).
    pub const GLOBAL_PADDING: Self = Self(0x08);
    /// AEAD-authenticated chunk length (`0x10`).
    pub const AUTHENTICATED_LENGTH: Self = Self(0x10);

    /// Wraps raw option bits.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw option byte.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Reports whether no option bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Reports whether every bit in `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets all bits from `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears all bits from `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for RequestOption {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl From<u8> for RequestOption {
    fn from(bits: u8) -> Self {
        Self(bits)
    }
}

/// VMess response option bitmask (`protocol.ResponseOption*`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ResponseOption(u8);

impl ResponseOption {
    /// Empty option mask.
    pub const NONE: Self = Self(0);
    /// Connection reuse flag (`0x01`).
    pub const CONNECTION_REUSE: Self = Self(0x01);

    /// Wraps raw option bits.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw option byte.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Reports whether every bit in `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for ResponseOption {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl From<u8> for ResponseOption {
    fn from(bits: u8) -> Self {
        Self(bits)
    }
}

/// Errors returned by VMess codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VmessError {
    /// The input ended before a complete field could be read.
    #[error("truncated VMess wire data")]
    Truncated,
    /// The request header version is not [`VMESS_VERSION`].
    #[error("invalid VMess version {0}")]
    InvalidVersion(u8),
    /// The command byte is not TCP, UDP or Mux.
    #[error("unknown VMess command {0:#04x}")]
    UnknownCommand(u8),
    /// The security type byte is not a defined `SecurityType`.
    #[error("unknown VMess security type {0:#04x}")]
    UnknownSecurityType(u8),
    /// The security type cannot be used to encode/decode a request header.
    #[error("unsupported VMess security type {0:#04x}")]
    UnsupportedSecurity(u8),
    /// The request reserved byte was not zero.
    #[error("invalid VMess reserved byte {0:#04x}")]
    InvalidReserved(u8),
    /// The destination network does not match the VMess command.
    #[error("destination network {0} does not match the VMess command")]
    NetworkMismatch(Network),
    /// The request header padding exceeds the 4-bit length field.
    #[error("VMess header padding of {0} bytes exceeds the 15-byte limit")]
    PaddingTooLarge(usize),
    /// The header does not fit the 16-bit length field or the protocol limit.
    #[error("VMess header of {0} bytes exceeds the protocol limit")]
    HeaderTooLarge(usize),
    /// The FNV-1a checksum at the end of the request header did not match.
    #[error("VMess header checksum mismatch: expected {expected:#010x}, got {actual:#010x}")]
    ChecksumMismatch { expected: u32, actual: u32 },
    /// The decrypted AuthID CRC32 did not match its first 12 bytes.
    #[error("VMess auth ID CRC32 mismatch")]
    AuthIdChecksumMismatch,
    /// The AuthID timestamp is negative.
    #[error("VMess auth ID timestamp is negative")]
    AuthIdNegativeTime,
    /// The AuthID timestamp is outside the 120-second window.
    #[error("VMess auth ID timestamp is outside the 120-second window")]
    AuthIdInvalidTime,
    /// The response header byte did not match the request's response header.
    #[error("unexpected VMess response header byte: expected {expected:#04x}, got {actual:#04x}")]
    ResponseHeaderMismatch { expected: u8, actual: u8 },
    /// AEAD authentication or decryption failed.
    #[error("VMess AEAD operation failed: {0}")]
    Aead(&'static str),
    /// The AuthID was already seen within the replay window.
    #[error("VMess auth ID replay detected")]
    AuthIdReplay,
    /// The `(user, bodyKey, bodyIV)` session triple was already seen.
    #[error("VMess session replay detected")]
    SessionReplay,
    /// A request option combination is not supported by the body codec.
    #[error("invalid VMess option: {0}")]
    InvalidOption(&'static str),
    /// A body chunk exceeds the 8192-byte wire limit.
    #[error("VMess chunk exceeds the 8192-byte wire limit ({0} bytes)")]
    ChunkTooLarge(usize),
    /// A decoded chunk size is smaller than the AEAD tag plus padding.
    #[error("invalid VMess chunk size {0}")]
    InvalidChunkSize(usize),
    /// Body chunk framing/state error.
    #[error("invalid VMess chunk stream: {0}")]
    InvalidChunk(&'static str),
    /// The 16-bit chunk nonce counter was exhausted.
    #[error("VMess AEAD nonce counter overflow")]
    NonceOverflow,
    /// The OS random source failed.
    #[error("OS random source failed")]
    RandomSource,
    /// The system clock is unavailable or outside the supported range.
    #[error("system clock is unavailable")]
    ClockUnavailable,
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(AddressError),
    /// An empty UDP payload cannot be encoded as a VMess packet chunk.
    #[error("empty VMess UDP packet cannot be encoded")]
    EmptyUdpPacket,
    /// A UDP datagram exceeds the maximum payload of one VMess chunk.
    #[error("VMess UDP packet of {0} bytes exceeds the chunk payload limit")]
    UdpPacketTooLarge(usize),
}

impl From<AddressError> for VmessError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated => Self::Truncated,
            other => Self::Address(other),
        }
    }
}
