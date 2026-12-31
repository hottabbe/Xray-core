//! XTLS Vision protocol primitives and asynchronous byte stream.
//!
//! Padding, unpadding, TLS detection and write planning mirror Go
//! `proxy/proxy.go` without performing I/O. [`VisionStream`] applies the
//! plans, including directional Direct handoffs below the record layer.
//!
//! Differences and streaming extensions are documented on the individual
//! items and in `AGENTS/reports/m3-vless-vision-core.md`.

mod async_io;
mod filter;
mod padding;
mod writer;

pub use async_io::{
    AsyncVisionStream, VisionStream, VisionStreamConfig, wrap_client, wrap_client_with_rng,
    wrap_server, wrap_server_with_rng, wrap_with_config, wrap_with_rng,
};
pub use filter::{
    MAX_TLS_RECORD_LEN, TLS_APPLICATION_DATA_START, TLS_CLIENT_HANDSHAKE_START,
    TLS_HANDSHAKE_CLIENT_HELLO, TLS_HANDSHAKE_SERVER_HELLO, TLS_SERVER_HANDSHAKE_START,
    TLS13_CIPHER_SUITES, TLS13_SUPPORTED_VERSIONS, TlsFilter, cipher_enables_xtls,
    tls13_cipher_suite_name, xtls_filter_tls,
};
pub use padding::{
    PADDING_HEADER_LEN, PADDING_OVERHEAD, UNPAD_INITIAL_MIN_LEN, UnpadEvent, UnpadOutput,
    finish_unpadding, random_below, xtls_padding, xtls_unpadding,
};
pub use writer::{VisionWriter, WriterPlan, reshape_multi_buffer, tls_record_end};

use std::{fmt, str::FromStr};

use super::XRV_FLOW;

/// Regular Xray buffer size (`buf.Size` in Go), in bytes.
pub const BUFFER_SIZE: usize = 8192;
/// Length of a serialized UUID (prepended to the first padding block).
pub const UUID_LEN: usize = 16;
/// Default number of packets analysed by `XtlsFilterTls`.
pub const NUMBER_OF_PACKET_TO_FILTER: i32 = 8;
/// Maximum padding block content length (`BUFFER_SIZE - PADDING_OVERHEAD`).
pub const MAX_PADDING_CONTENT_LEN: usize = BUFFER_SIZE - PADDING_OVERHEAD;

/// Outbound-only config alias which normalizes to [`Flow::Vision`] on the wire.
pub const XRV_UDP443_FLOW: &str = "xtls-rprx-vision-udp443";

/// Default padding seed from Go `NewVisionWriter`: `{900, 500, 900, 256}`.
pub const DEFAULT_TEST_SEED: [u32; 4] = [900, 500, 900, 256];

/// Padding block command byte (`CommandPadding*` in Go `proxy/proxy.go`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum PaddingCommand {
    /// Padding continues with another block after this one.
    Continue = 0x00,
    /// Padding ends; subsequent bytes are sent raw (through the same writer).
    End = 0x01,
    /// Padding ends and both sides switch to direct copy through the raw
    /// connection.
    Direct = 0x02,
}

impl PaddingCommand {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl From<PaddingCommand> for u8 {
    fn from(command: PaddingCommand) -> Self {
        command.as_u8()
    }
}

impl TryFrom<u8> for PaddingCommand {
    type Error = VisionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Continue),
            0x01 => Ok(Self::End),
            0x02 => Ok(Self::Direct),
            other => Err(VisionError::InvalidPaddingCommand(other)),
        }
    }
}

/// VLESS flow setting.
///
/// Go stores the flow as a string and validates it separately for inbound
/// config, outbound config and wire Addons:
///
/// * Inbound settings and user accounts accept only `""` and
///   `xtls-rprx-vision`.
/// * Outbound settings additionally accept `xtls-rprx-vision-udp443`, which
///   is never sent on the wire: Go truncates it to `xtls-rprx-vision` before
///   encoding request Addons.
/// * Wire Addons accept only `""` and `xtls-rprx-vision`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Flow {
    /// Empty flow (plain VLESS).
    #[default]
    None,
    /// `xtls-rprx-vision`.
    Vision,
    /// Outbound configuration alias `xtls-rprx-vision-udp443`.
    ///
    /// It normalizes to [`Flow::Vision`] on the wire and, unlike plain
    /// [`Flow::Vision`], allows UDP/443 (Go only rejects UDP/443 when
    /// `account.Flow == "xtls-rprx-vision"`).
    VisionUdp443,
}

/// Error returned by [`Flow`] parsers.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum FlowError {
    /// The string is not a supported flow for the selected context.
    #[error("unsupported VLESS flow {0:?}")]
    Unsupported(String),
}

impl Flow {
    /// Parses a flow for inbound settings or an inbound account.
    pub fn parse_inbound(value: &str) -> Result<Self, FlowError> {
        match value {
            "" => Ok(Self::None),
            XRV_FLOW => Ok(Self::Vision),
            other => Err(FlowError::Unsupported(other.to_owned())),
        }
    }

    /// Parses a flow for outbound settings or an outbound account.
    pub fn parse_outbound(value: &str) -> Result<Self, FlowError> {
        match value {
            "" => Ok(Self::None),
            XRV_FLOW => Ok(Self::Vision),
            XRV_UDP443_FLOW => Ok(Self::VisionUdp443),
            other => Err(FlowError::Unsupported(other.to_owned())),
        }
    }

    /// Parses a flow carried in wire Addons (only `""` and Vision are valid).
    pub fn parse_wire(value: &str) -> Result<Self, FlowError> {
        Self::parse_inbound(value)
    }

    /// Alias for [`Flow::parse_wire`].
    pub fn parse(value: &str) -> Result<Self, FlowError> {
        Self::parse_wire(value)
    }

    /// Returns the string stored in Go `MemoryAccount.Flow`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Vision => XRV_FLOW,
            Self::VisionUdp443 => XRV_UDP443_FLOW,
        }
    }

    /// Returns the flow value encoded into VLESS request Addons.
    ///
    /// Go truncates `xtls-rprx-vision-udp443` to `xtls-rprx-vision` before
    /// sending the request header.
    pub const fn wire(self) -> Self {
        match self {
            Self::VisionUdp443 => Self::Vision,
            other => other,
        }
    }

    /// Reports whether Vision padding/TLS detection is active.
    pub const fn is_vision(self) -> bool {
        matches!(self, Self::Vision | Self::VisionUdp443)
    }

    /// Reports whether this is the outbound-only `-udp443` alias.
    pub const fn is_udp443_alias(self) -> bool {
        matches!(self, Self::VisionUdp443)
    }

    /// Reports whether UDP/443 is rejected for this flow.
    ///
    /// Matching Go/Hray, only plain `xtls-rprx-vision` rejects UDP/443 before
    /// dial; `xtls-rprx-vision-udp443` allows it.
    pub const fn drops_udp443(self) -> bool {
        matches!(self, Self::Vision)
    }
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Flow {
    type Err = FlowError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_wire(value)
    }
}

/// Four `u32` parameters controlling Vision padding sizes.
///
/// Go `NewVisionWriter` uses `{900, 500, 900, 256}` when fewer than four
/// values are configured and otherwise uses the first four values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestSeed([u32; 4]);

impl TestSeed {
    /// Default seed from Go.
    pub const DEFAULT: Self = Self(DEFAULT_TEST_SEED);

    /// Creates a seed from exactly four values.
    pub const fn new(values: [u32; 4]) -> Self {
        Self(values)
    }

    /// Matches Go's `< 4` fallback: shorter slices use [`TestSeed::DEFAULT`],
    /// longer slices use their first four elements.
    pub fn from_slice(values: &[u32]) -> Self {
        if values.len() < 4 {
            return Self::DEFAULT;
        }
        Self(match values {
            [a, b, c, d, ..] => [*a, *b, *c, *d],
            _ => DEFAULT_TEST_SEED,
        })
    }

    /// Resolves the conflict between account and inbound-level `testseed`
    /// exactly like `infra/conf/vless.go`: if the account has fewer than four
    /// values, the inbound list is used; if that is also short,
    /// [`TestSeed::DEFAULT`] applies.
    pub fn resolve(account: &[u32], inbound: &[u32]) -> Self {
        if account.len() < 4 {
            Self::from_slice(inbound)
        } else {
            Self::from_slice(account)
        }
    }

    /// Returns the four values.
    pub const fn values(self) -> [u32; 4] {
        self.0
    }

    /// Borrows the four values as a slice.
    pub const fn as_slice(&self) -> &[u32; 4] {
        &self.0
    }
}

impl Default for TestSeed {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl From<[u32; 4]> for TestSeed {
    fn from(values: [u32; 4]) -> Self {
        Self::new(values)
    }
}

/// Vision configuration independent of a concrete connection.
///
/// The user UUID is carried per connection in [`TrafficState::user_uuid`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VisionConfig {
    /// Padding seed for `xtls_padding`.
    pub testseed: TestSeed,
}

impl VisionConfig {
    /// Creates a config with the given seed.
    pub const fn new(testseed: TestSeed) -> Self {
        Self { testseed }
    }

    /// Creates a config from configured seed slices using Go fallback rules.
    pub fn from_testseed_slice(values: &[u32]) -> Self {
        Self::new(TestSeed::from_slice(values))
    }
}

/// Random byte source used by Vision padding.
///
/// Production code uses [`OsRandom`] backed by `getrandom`; tests can inject a
/// deterministic script. Implementations should fill `dest` completely or
/// return an error.
pub trait RandomSource {
    /// Fills `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VisionError>;
}

/// OS random source backed by `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VisionError> {
        getrandom::fill(dest).map_err(VisionError::from)
    }
}

/// Errors returned by pure Vision helpers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VisionError {
    /// Padding content does not fit into a regular 8 KiB Xray buffer together
    /// with the 16-byte UUID and 5-byte padding header.
    #[error("Vision padding content of {len} bytes exceeds limit {max}")]
    ContentTooLarge {
        /// Supplied content length.
        len: usize,
        /// Maximum accepted content length (`8171`).
        max: usize,
    },
    /// A padding seed modulus is zero (Go's `crypto/rand.Int` rejects it).
    #[error("invalid Vision testseed modulus at index {0}")]
    InvalidTestSeed(usize),
    /// OS random number generation failed.
    #[error("Vision random number generation failed")]
    Random(#[from] getrandom::Error),
    /// A custom [`RandomSource`] failed.
    #[error("Vision random source failed")]
    RandomSource,
    /// Padding stream ended in the middle of a committed padded block.
    #[error("truncated XTLS Vision padding stream")]
    Truncated,
    /// Command byte is not Continue, End or Direct.
    #[error("invalid XTLS Vision padding command {0:#04x}")]
    InvalidPaddingCommand(u8),
    /// A Vision stream was requested for a non-Vision flow.
    #[error("VLESS flow does not enable XTLS Vision")]
    FlowNotVision,
}

/// Directional padding/read state, matching the fields of Go
/// `proxy.InboundState`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundState {
    /// Whether incoming bytes are still parsed as Vision padding blocks.
    pub within_padding_buffers: bool,
    /// Whether the inbound uplink reader has switched to direct copy.
    pub uplink_reader_direct_copy: bool,
    /// Remaining header bytes to read (Go `RemainingCommand`, `-1` initial).
    pub remaining_command: i32,
    /// Remaining content bytes to read (Go `RemainingContent`, `-1` initial).
    pub remaining_content: i32,
    /// Remaining padding bytes to skip (Go `RemainingPadding`, `-1` initial).
    pub remaining_padding: i32,
    /// Last decoded padding command (Go `CurrentCommand`).
    pub current_command: i32,
    /// Whether outgoing bytes are still wrapped in padding blocks.
    pub is_padding: bool,
    /// Whether the inbound downlink writer has switched to direct copy.
    pub downlink_writer_direct_copy: bool,
    /// Rust streaming extension: initial UUID/header bytes held while a
    /// fragmented first block is not yet decidable. Never exceeds 21 bytes.
    pending_initial: Vec<u8>,
}

impl Default for InboundState {
    fn default() -> Self {
        Self {
            within_padding_buffers: true,
            uplink_reader_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            is_padding: true,
            downlink_writer_direct_copy: false,
            pending_initial: Vec::new(),
        }
    }
}

/// Directional padding/read state, matching the fields of Go
/// `proxy.OutboundState`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundState {
    /// Whether incoming bytes are still parsed as Vision padding blocks.
    pub within_padding_buffers: bool,
    /// Whether the outbound downlink reader has switched to direct copy.
    pub downlink_reader_direct_copy: bool,
    /// Remaining header bytes to read (Go `RemainingCommand`, `-1` initial).
    pub remaining_command: i32,
    /// Remaining content bytes to read (Go `RemainingContent`, `-1` initial).
    pub remaining_content: i32,
    /// Remaining padding bytes to skip (Go `RemainingPadding`, `-1` initial).
    pub remaining_padding: i32,
    /// Last decoded padding command (Go `CurrentCommand`).
    pub current_command: i32,
    /// Whether outgoing bytes are still wrapped in padding blocks.
    pub is_padding: bool,
    /// Whether the outbound uplink writer has switched to direct copy.
    pub uplink_writer_direct_copy: bool,
    /// Rust streaming extension: initial UUID/header bytes held while a
    /// fragmented first block is not yet decidable. Never exceeds 21 bytes.
    pending_initial: Vec<u8>,
}

impl Default for OutboundState {
    fn default() -> Self {
        Self {
            within_padding_buffers: true,
            downlink_reader_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            is_padding: true,
            uplink_writer_direct_copy: false,
            pending_initial: Vec::new(),
        }
    }
}

/// Per-connection Vision state mirroring Go `proxy.TrafficState`.
#[derive(Clone, Eq, PartialEq)]
pub struct TrafficState {
    /// 16-byte user UUID expected prepended to the first padding block.
    pub user_uuid: [u8; UUID_LEN],
    /// Remaining packets to inspect for a TLS ClientHello/ServerHello.
    pub number_of_packet_to_filter: i32,
    /// Whether direct copy is allowed (TLS 1.3 with a hardware-friendly
    /// cipher suite, as detected by [`xtls_filter_tls`]).
    pub enable_xtls: bool,
    /// Whether a TLS 1.2+ ServerHello was detected.
    pub is_tls12_or_above: bool,
    /// Whether a TLS ClientHello or ServerHello was detected.
    pub is_tls: bool,
    /// Cipher suite from the ServerHello (0 until parsed).
    pub cipher: u16,
    /// Number of bytes left in the ServerHello record being scanned (`-1`
    /// when not scanning a ServerHello).
    pub remaining_server_hello: i32,
    /// Inbound endpoint state (uplink reader, downlink writer).
    pub inbound: InboundState,
    /// Outbound endpoint state (downlink reader, uplink writer).
    pub outbound: OutboundState,
}

impl std::fmt::Debug for TrafficState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficState")
            .field("user_uuid", &"<redacted>")
            .field(
                "number_of_packet_to_filter",
                &self.number_of_packet_to_filter,
            )
            .field("enable_xtls", &self.enable_xtls)
            .field("is_tls12_or_above", &self.is_tls12_or_above)
            .field("is_tls", &self.is_tls)
            .field("cipher", &self.cipher)
            .field("remaining_server_hello", &self.remaining_server_hello)
            .finish_non_exhaustive()
    }
}

impl TrafficState {
    /// Creates the initial state from Go `NewTrafficState(userUUID)`.
    pub fn new(user_uuid: [u8; UUID_LEN]) -> Self {
        Self {
            user_uuid,
            number_of_packet_to_filter: NUMBER_OF_PACKET_TO_FILTER,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            inbound: InboundState::default(),
            outbound: OutboundState::default(),
        }
    }

    /// Returns whether the reader for the given direction has switched to
    /// direct copy.
    pub const fn reader_direct_copy(&self, is_uplink: bool) -> bool {
        if is_uplink {
            self.inbound.uplink_reader_direct_copy
        } else {
            self.outbound.downlink_reader_direct_copy
        }
    }

    /// Returns whether the writer for the given direction has switched to
    /// direct copy.
    pub const fn writer_direct_copy(&self, is_uplink: bool) -> bool {
        if is_uplink {
            self.outbound.uplink_writer_direct_copy
        } else {
            self.inbound.downlink_writer_direct_copy
        }
    }
}

impl Default for TrafficState {
    fn default() -> Self {
        Self::new([0u8; UUID_LEN])
    }
}

impl From<super::Uuid> for TrafficState {
    fn from(uuid: super::Uuid) -> Self {
        Self::new(uuid.into_bytes())
    }
}
