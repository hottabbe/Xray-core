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
//! Stateful body chunk streaming (AEAD chunk writer/reader, global padding
//! application, authenticated length and packet framing), replay tracking,
//! drainer, sessions and network I/O are intentionally left for the full
//! VMess runtime slice.

mod aead;
mod chunk;
mod header;
mod kdf;

use std::ops::BitOr;

use xrustcore_net::{AddressError, Network};

pub use crate::vless::Uuid;
pub use aead::{
    AUTH_ID_LEN, AuthIdData, CONNECTION_NONCE_LEN, create_auth_id, decode_auth_id,
    open_aead_request_header, seal_aead_request_header, validate_auth_id_time,
};
pub use chunk::{
    CHUNK_SIZE_BYTES, ChunkSizeDecoder, ChunkSizeEncoder, MAX_PADDING_LEN, PaddingLengthGenerator,
    PlainChunkSizeParser, ShakeSizeParser,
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
    KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY, KDF_SALT_CONST_VMESS_AEAD_KDF,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, VMESS_CMD_KEY_SALT, chacha20_poly1305_key,
    cmd_key, cmd_key_from_bytes, kdf, kdf16, response_body_iv, response_body_key,
};

/// VMess protocol version byte.
pub const VMESS_VERSION: u8 = 1;
/// AuthID timestamp acceptance window in seconds.
pub const AUTH_ID_TIME_WINDOW: i64 = 120;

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
    /// The plaintext request header does not fit into the 16-bit length field.
    #[error("VMess request header of {0} bytes exceeds the 65535-byte limit")]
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
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(AddressError),
}

impl From<AddressError> for VmessError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated => Self::Truncated,
            other => Self::Address(other),
        }
    }
}
