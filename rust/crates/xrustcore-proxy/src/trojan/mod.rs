//! Trojan wire codecs, configuration and asynchronous TCP handlers.
//!
//! The codecs follow Go `proxy/trojan/protocol.go`:
//!
//! - TCP request header: `hex(SHA-224(password))` (56 lowercase ASCII hex
//!   bytes) + `CRLF` + command (`0x01` TCP, `0x03` UDP) + SOCKS address/port
//!   (ATYP `0x01` IPv4, `0x03` domain, `0x04` IPv6 followed by big-endian
//!   port) + `CRLF`.
//! - UDP packet: SOCKS address/port + big-endian `u16` payload length +
//!   `CRLF` + payload. The payload length limit matches Go `maxLength` (8192).
//!
//! Decoders operate on byte slices, never allocate from untrusted lengths and
//! return the number of consumed bytes so callers can retain trailing data.
//!
//! [`server::handle_trojan`] and [`client::connect_trojan`] implement the
//! asynchronous TCP handler and handshake helper on top of these codecs. TLS
//! is layered outside the handler. [`udp::connect_trojan_udp`] and
//! [`server::handle_trojan_with_udp_and_fallback_connector`] implement the
//! UDP command over framed datagrams on the same stream.

mod client;
mod config;
mod server;
mod udp;

pub use client::{connect_trojan, connect_trojan_with_early_data};
pub use config::{TrojanClientConfig, TrojanConfigError, TrojanServerConfig, TrojanUser};
pub use server::{
    MAX_REQUEST_HEADER_LEN, handle_trojan, handle_trojan_with_fallback,
    handle_trojan_with_fallback_connector, handle_trojan_with_udp_and_fallback_connector,
};
pub use udp::{
    MAX_UDP_FRAME_LEN, TrojanUdpStream, UdpFrameReader, connect_trojan_udp, write_udp_frame,
};

use sha2::{Digest, Sha224};
use xrustcore_net::{AddressCodec, AddressError, Destination, Network};

/// Length of the SHA-224 password hash encoded as lowercase hexadecimal ASCII.
pub const PASSWORD_HASH_LEN: usize = 56;
/// Trojan wire line separator.
pub const CRLF: [u8; 2] = *b"\r\n";
/// Trojan TCP command byte.
pub const COMMAND_TCP: u8 = 0x01;
/// Trojan UDP command byte.
pub const COMMAND_UDP: u8 = 0x03;
/// Maximum UDP payload size accepted by Go `proxy/trojan/protocol.go`.
pub const MAX_UDP_PAYLOAD: usize = 8192;

/// Trojan request command.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum TrojanCommand {
    /// TCP stream (`0x01`).
    Tcp = 0x01,
    /// UDP packets (`0x03`).
    Udp = 0x03,
}

impl TrojanCommand {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the transport network associated with the command.
    pub const fn network(self) -> Network {
        match self {
            Self::Tcp => Network::Tcp,
            Self::Udp => Network::Udp,
        }
    }
}

impl TryFrom<u8> for TrojanCommand {
    type Error = TrojanError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            COMMAND_TCP => Ok(Self::Tcp),
            COMMAND_UDP => Ok(Self::Udp),
            other => Err(TrojanError::UnknownCommand(other)),
        }
    }
}

/// Errors returned by Trojan header and UDP packet codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TrojanError {
    /// The input ended before a complete field could be read.
    #[error("truncated Trojan wire data")]
    Truncated,
    /// A separator or trailing field was not CRLF.
    #[error("invalid CRLF separator in Trojan wire data")]
    InvalidCrlf,
    /// A textual password hash did not have exactly 56 bytes.
    #[error("invalid Trojan password hash length {0} (expected 56)")]
    InvalidHashLength(usize),
    /// A password hash contained a non-lowercase-hexadecimal byte.
    #[error("Trojan password hash must be 56 lowercase hexadecimal characters")]
    InvalidHashHex,
    /// The password hash in the request does not match the configured user.
    #[error("Trojan password hash does not match")]
    HashMismatch,
    /// The command byte is not TCP (`0x01`) or UDP (`0x03`).
    #[error("unknown Trojan command {0:#04x}")]
    UnknownCommand(u8),
    /// The destination network does not match the Trojan command.
    #[error("destination network {0} does not match the Trojan command")]
    NetworkMismatch(Network),
    /// The UDP payload does not fit into the Trojan writer limit.
    #[error("Trojan UDP payload of {0} bytes exceeds the 8192-byte limit")]
    PayloadTooLarge(usize),
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(AddressError),
}

impl From<AddressError> for TrojanError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated => Self::Truncated,
            other => Self::Address(other),
        }
    }
}

/// Decoded Trojan request header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    /// Wire password hash (56 lowercase hex bytes).
    pub hash: [u8; PASSWORD_HASH_LEN],
    /// Request command.
    pub command: TrojanCommand,
    /// Target destination; its network must match `command`.
    pub destination: Destination,
}

impl RequestHeader {
    /// Creates a request header from a plaintext password.
    pub fn new(password: &str, command: TrojanCommand, destination: Destination) -> Self {
        Self {
            hash: hash_password(password),
            command,
            destination,
        }
    }
}

/// Decoded Trojan UDP packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpPacket<'a> {
    /// UDP destination encoded in the packet prefix.
    pub destination: Destination,
    /// Datagram payload.
    pub payload: &'a [u8],
}

/// Hashes a password into 56 lowercase hexadecimal ASCII bytes of its SHA-224
/// digest, matching Go `hexSha224`.
pub fn hash_password(password: &str) -> [u8; PASSWORD_HASH_LEN] {
    let digest = Sha224::digest(password.as_bytes());
    let mut output = [0u8; PASSWORD_HASH_LEN];
    for (pair, &byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(digest.iter()) {
        let [high, low] = pair;
        *high = hex_nibble(byte >> 4);
        *low = hex_nibble(byte & 0x0f);
    }
    output
}

/// Returns the hashed password as a lowercase hexadecimal string.
pub fn hash_password_hex(password: &str) -> String {
    let hash = hash_password(password);
    String::from_utf8_lossy(&hash).into_owned()
}

/// Parses and validates a 56-byte lowercase hexadecimal password hash.
///
/// Go computes hashes with `hex.Encode` (lowercase) and looks users up by the
/// exact ASCII hash string, so uppercase or non-hexadecimal input is rejected.
pub fn parse_password_hash(input: &[u8]) -> Result<[u8; PASSWORD_HASH_LEN], TrojanError> {
    if input.len() != PASSWORD_HASH_LEN {
        return Err(TrojanError::InvalidHashLength(input.len()));
    }
    if !input
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(TrojanError::InvalidHashHex);
    }
    input
        .try_into()
        .map_err(|_| TrojanError::InvalidHashLength(input.len()))
}

/// Compares a wire hash against the expected hash without early exit.
pub fn verify_password_hash(
    expected: &[u8; PASSWORD_HASH_LEN],
    actual: &[u8],
) -> Result<(), TrojanError> {
    let actual = parse_password_hash(actual)?;
    let mut difference = 0u8;
    for (&left, &right) in expected.iter().zip(actual.iter()) {
        difference |= left ^ right;
    }
    if difference == 0 {
        Ok(())
    } else {
        Err(TrojanError::HashMismatch)
    }
}

fn hex_nibble(value: u8) -> u8 {
    let nibble = value & 0x0f;
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

/// Encodes a Trojan request header and appends it to `output`.
///
/// The function leaves `output` unchanged on error.
pub fn encode_request_header(
    header: &RequestHeader,
    output: &mut Vec<u8>,
) -> Result<(), TrojanError> {
    let start = output.len();
    let result = (|| {
        parse_password_hash(&header.hash)?;
        if header.destination.network != header.command.network() {
            return Err(TrojanError::NetworkMismatch(header.destination.network));
        }
        output.extend_from_slice(&header.hash);
        output.extend_from_slice(&CRLF);
        output.push(header.command.as_u8());
        AddressCodec::Socks.encode(&header.destination.address, header.destination.port, output)?;
        output.extend_from_slice(&CRLF);
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes and authenticates a Trojan request header.
///
/// Returns the header and the number of consumed bytes; any remaining bytes
/// belong to the TCP stream or UDP packet sequence. The hash field must be
/// exactly 56 lowercase hex characters and equal `expected_hash`.
pub fn decode_request_header(
    input: &[u8],
    expected_hash: &[u8; PASSWORD_HASH_LEN],
) -> Result<(RequestHeader, usize), TrojanError> {
    let mut rest = input;
    let hash_bytes = take_array::<PASSWORD_HASH_LEN>(&mut rest)?;
    let hash = parse_password_hash(&hash_bytes)?;
    verify_password_hash(expected_hash, &hash)?;

    let crlf = take_array::<2>(&mut rest)?;
    if crlf != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }
    let command = TrojanCommand::try_from(take_u8(&mut rest)?)?;
    let (address, port, consumed) = AddressCodec::Socks.decode(rest)?;
    rest = rest.get(consumed..).ok_or(TrojanError::Truncated)?;
    let destination = Destination::new(command.network(), address, port)?;

    let crlf = take_array::<2>(&mut rest)?;
    if crlf != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }

    let consumed = input.len() - rest.len();
    Ok((
        RequestHeader {
            hash,
            command,
            destination,
        },
        consumed,
    ))
}

/// Encodes one Trojan UDP packet (`addr/port || u16 length || CRLF || payload`)
/// and appends it to `output`.
///
/// The destination must use [`Network::Udp`]. The function leaves `output`
/// unchanged on error.
pub fn encode_udp_packet(
    destination: &Destination,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), TrojanError> {
    if destination.network != Network::Udp {
        return Err(TrojanError::NetworkMismatch(destination.network));
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(TrojanError::PayloadTooLarge(payload.len()));
    }
    let length =
        u16::try_from(payload.len()).map_err(|_| TrojanError::PayloadTooLarge(payload.len()))?;

    let start = output.len();
    let result = (|| {
        AddressCodec::Socks.encode(&destination.address, destination.port, output)?;
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(&CRLF);
        output.extend_from_slice(payload);
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes one Trojan UDP packet.
///
/// Returns the packet and the number of consumed bytes. Lengths above 8192 are
/// rejected before reading the payload, matching Go `PacketReader`.
pub fn decode_udp_packet(input: &[u8]) -> Result<(UdpPacket<'_>, usize), TrojanError> {
    let mut rest = input;
    let (address, port, consumed) = AddressCodec::Socks.decode(rest)?;
    rest = rest.get(consumed..).ok_or(TrojanError::Truncated)?;
    let destination = Destination::new(Network::Udp, address, port)?;

    let length_bytes = take_array::<2>(&mut rest)?;
    let length = usize::from(u16::from_be_bytes(length_bytes));
    if length > MAX_UDP_PAYLOAD {
        return Err(TrojanError::PayloadTooLarge(length));
    }
    let crlf = take_array::<2>(&mut rest)?;
    if crlf != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }
    let payload = rest.get(..length).ok_or(TrojanError::Truncated)?;
    let total = input.len() - rest.len() + length;
    Ok((
        UdpPacket {
            destination,
            payload,
        },
        total,
    ))
}

fn take_u8(input: &mut &[u8]) -> Result<u8, TrojanError> {
    let (&byte, rest) = input.split_first().ok_or(TrojanError::Truncated)?;
    *input = rest;
    Ok(byte)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], TrojanError> {
    let (bytes, rest) = input
        .split_first_chunk::<N>()
        .ok_or(TrojanError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}
