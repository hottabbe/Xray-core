//! SOCKS4, SOCKS4a and SOCKS5 wire codecs, server handlers and client helpers.
//!
//! The codecs operate on byte slices and never perform network I/O. Decoders
//! return the number of consumed bytes so callers can keep trailing payload
//! bytes (for example UDP datagrams or bytes following a SOCKS5 request).
//! Asynchronous handlers live in [`server`], while [`client`] provides
//! helpers for an already connected proxy stream (SOCKS4/4a CONNECT and
//! SOCKS5 CONNECT with no-auth or RFC 1929 authentication) and
//! [`udp_client`] implements the SOCKS5 UDP ASSOCIATE client over a TCP control
//! stream.
//!
//! SOCKS5 address fields use `xrustcore_net::AddressCodec::Socks` (ATYP tags
//! `0x01` IPv4, `0x03` domain, `0x04` IPv6 followed by a big-endian port).

use std::net::Ipv4Addr;

use xrustcore_net::{Address, AddressCodec, AddressError, Destination, Network, Port};

pub mod client;
pub mod config;
pub mod server;
pub mod udp_client;

pub use client::{
    connect_socks4, connect_socks4_with_timeout, connect_socks4a, connect_socks4a_with_timeout,
    connect_socks5, connect_socks5_with_timeout,
};
pub use config::{Socks5ClientConfig, SocksClientConfigError};
pub use udp_client::{
    Socks5UdpClient, connect_socks5_udp, connect_socks5_udp_with_dialer,
    connect_socks5_udp_with_packet, connect_socks5_udp_with_stream,
    connect_socks5_udp_with_timeout,
};

/// SOCKS4 version byte.
pub const SOCKS4_VERSION: u8 = 0x04;
/// SOCKS5 version byte.
pub const SOCKS5_VERSION: u8 = 0x05;
/// RFC 1929 username/password authentication subnegotiation version.
pub const AUTH_VERSION: u8 = 0x01;

/// No authentication required method (`0x00`).
pub const AUTH_METHOD_NO_AUTH: u8 = 0x00;
/// Username/password authentication method (`0x02`).
pub const AUTH_METHOD_PASSWORD: u8 = 0x02;
/// Server response when none of the offered methods is acceptable (`0xFF`).
pub const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

/// Maximum domain length representable by the one-byte SOCKS length field.
pub const MAX_DOMAIN_LEN: usize = 255;
/// Maximum RFC 1929 username or password length.
pub const MAX_CREDENTIAL_LEN: usize = 255;
/// Maximum SOCKS4 user id length accepted by the codec.
pub const MAX_SOCKS4_USER_ID_LEN: usize = 255;
/// Maximum SOCKS5 UDP datagram size matching Xray's `buf.Size` (8192 bytes).
pub const MAX_UDP_PACKET_SIZE: usize = 8192;

/// SOCKS5 authentication method.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SocksAuthMethod {
    /// No authentication (`0x00`).
    NoAuth = 0x00,
    /// Username/password authentication (`0x02`).
    UsernamePassword = 0x02,
}

impl SocksAuthMethod {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the RFC name of the method.
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoAuth => "NO AUTHENTICATION REQUIRED",
            Self::UsernamePassword => "USERNAME/PASSWORD",
        }
    }
}

impl TryFrom<u8> for SocksAuthMethod {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            AUTH_METHOD_NO_AUTH => Ok(Self::NoAuth),
            AUTH_METHOD_PASSWORD => Ok(Self::UsernamePassword),
            other => Err(SocksError::InvalidAuthMethod(other)),
        }
    }
}

/// Status byte of an RFC 1929 username/password authentication reply.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SocksAuthStatus {
    /// Authentication succeeded (`0x00`).
    Success = 0x00,
    /// Authentication failed (`0xFF`, as written by Xray's Go server).
    Failure = 0xFF,
}

impl SocksAuthStatus {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Reports whether authentication succeeded.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

impl TryFrom<u8> for SocksAuthStatus {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Success),
            0xFF => Ok(Self::Failure),
            other => Err(SocksError::InvalidAuthStatus(other)),
        }
    }
}

/// SOCKS5 request command.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SocksCommand {
    /// CONNECT (`0x01`).
    Connect = 0x01,
    /// BIND (`0x02`).
    Bind = 0x02,
    /// UDP ASSOCIATE (`0x03`).
    UdpAssociate = 0x03,
}

impl SocksCommand {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the command name from RFC 1928.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Connect => "CONNECT",
            Self::Bind => "BIND",
            Self::UdpAssociate => "UDP ASSOCIATE",
        }
    }

    /// Returns the transport network associated with the command.
    pub const fn network(self) -> Network {
        match self {
            Self::Connect | Self::Bind => Network::Tcp,
            Self::UdpAssociate => Network::Udp,
        }
    }
}

impl TryFrom<u8> for SocksCommand {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Bind),
            0x03 => Ok(Self::UdpAssociate),
            other => Err(SocksError::UnknownCommand(other)),
        }
    }
}

/// SOCKS5 reply status codes from RFC 1928 (`0x00` through `0x08`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Socks5ReplyCode {
    /// `0x00` succeeded.
    Success = 0x00,
    /// `0x01` general SOCKS server failure.
    GeneralFailure = 0x01,
    /// `0x02` connection not allowed by ruleset.
    ConnectionNotAllowed = 0x02,
    /// `0x03` network unreachable.
    NetworkUnreachable = 0x03,
    /// `0x04` host unreachable.
    HostUnreachable = 0x04,
    /// `0x05` connection refused.
    ConnectionRefused = 0x05,
    /// `0x06` TTL expired.
    TtlExpired = 0x06,
    /// `0x07` command not supported.
    CommandNotSupported = 0x07,
    /// `0x08` address type not supported.
    AddressTypeNotSupported = 0x08,
}

impl Socks5ReplyCode {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the RFC 1928 description of the reply code.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "succeeded",
            Self::GeneralFailure => "general SOCKS server failure",
            Self::ConnectionNotAllowed => "connection not allowed by ruleset",
            Self::NetworkUnreachable => "network unreachable",
            Self::HostUnreachable => "host unreachable",
            Self::ConnectionRefused => "connection refused",
            Self::TtlExpired => "TTL expired",
            Self::CommandNotSupported => "command not supported",
            Self::AddressTypeNotSupported => "address type not supported",
        }
    }

    /// Reports whether the reply indicates success.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

impl TryFrom<u8> for Socks5ReplyCode {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Success),
            0x01 => Ok(Self::GeneralFailure),
            0x02 => Ok(Self::ConnectionNotAllowed),
            0x03 => Ok(Self::NetworkUnreachable),
            0x04 => Ok(Self::HostUnreachable),
            0x05 => Ok(Self::ConnectionRefused),
            0x06 => Ok(Self::TtlExpired),
            0x07 => Ok(Self::CommandNotSupported),
            0x08 => Ok(Self::AddressTypeNotSupported),
            other => Err(SocksError::InvalidReplyCode(other)),
        }
    }
}

/// SOCKS4 request command.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Socks4Command {
    /// CONNECT (`0x01`).
    Connect = 0x01,
    /// BIND (`0x02`).
    Bind = 0x02,
}

impl Socks4Command {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the command name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Connect => "CONNECT",
            Self::Bind => "BIND",
        }
    }
}

impl TryFrom<u8> for Socks4Command {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Bind),
            other => Err(SocksError::UnknownCommand(other)),
        }
    }
}

/// SOCKS4 reply code.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Socks4ReplyCode {
    /// `0x5A` request granted.
    Granted = 0x5A,
    /// `0x5B` request rejected or failed.
    Rejected = 0x5B,
    /// `0x5C` identd unreachable.
    IdentdUnreachable = 0x5C,
    /// `0x5D` identd user mismatch.
    IdentdMismatch = 0x5D,
}

impl Socks4ReplyCode {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the reply code name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Granted => "request granted",
            Self::Rejected => "request rejected or failed",
            Self::IdentdUnreachable => "request rejected: identd unreachable",
            Self::IdentdMismatch => "request rejected: identd user mismatch",
        }
    }

    /// Reports whether the request was granted.
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }
}

impl TryFrom<u8> for Socks4ReplyCode {
    type Error = SocksError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x5A => Ok(Self::Granted),
            0x5B => Ok(Self::Rejected),
            0x5C => Ok(Self::IdentdUnreachable),
            0x5D => Ok(Self::IdentdMismatch),
            other => Err(SocksError::InvalidReplyCode(other)),
        }
    }
}

/// Errors returned by SOCKS codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SocksError {
    /// The input ended before a complete field could be read.
    #[error("truncated SOCKS wire data")]
    Truncated,
    /// The version byte is not valid for this message.
    #[error("invalid SOCKS version {0:#04x}")]
    InvalidVersion(u8),
    /// A reserved field that must be zero was not zero.
    #[error("invalid SOCKS reserved byte {0:#04x}")]
    InvalidReserved(u8),
    /// The command byte is not supported.
    #[error("unknown SOCKS command {0:#04x}")]
    UnknownCommand(u8),
    /// The reply code is outside the defined range.
    #[error("invalid SOCKS reply code {0:#04x}")]
    InvalidReplyCode(u8),
    /// A method selection reply carried an unknown method.
    #[error("invalid SOCKS auth method {0:#04x}")]
    InvalidAuthMethod(u8),
    /// An authentication reply carried an unknown status.
    #[error("invalid SOCKS auth status {0:#04x}")]
    InvalidAuthStatus(u8),
    /// No authentication methods were offered.
    #[error("SOCKS auth methods list is empty")]
    EmptyAuthMethods,
    /// More than 255 authentication methods were offered.
    #[error("SOCKS auth methods list is too long: {0} bytes (maximum 255)")]
    AuthMethodsTooLong(usize),
    /// RFC 1929 username exceeds 255 bytes.
    #[error("SOCKS username is too long: {0} bytes (maximum 255)")]
    UsernameTooLong(usize),
    /// RFC 1929 password exceeds 255 bytes.
    #[error("SOCKS password is too long: {0} bytes (maximum 255)")]
    PasswordTooLong(usize),
    /// SOCKS4 user id exceeds 255 bytes.
    #[error("SOCKS4 user id is too long: {0} bytes (maximum 255)")]
    UserIdTooLong(usize),
    /// SOCKS4 user id contains an embedded NUL byte.
    #[error("SOCKS4 user id contains NUL")]
    InvalidUserId,
    /// A text field is not valid UTF-8.
    #[error("invalid UTF-8 in SOCKS {0}")]
    InvalidUtf8(&'static str),
    /// The destination network does not match the SOCKS command.
    #[error("destination network {0} does not match the SOCKS command")]
    NetworkMismatch(Network),
    /// An IPv4 address with a zero first octet is reserved for the SOCKS4a marker.
    #[error("SOCKS4 IPv4 address {0} is reserved for the SOCKS4a domain marker")]
    ReservedSocks4Address(Ipv4Addr),
    /// SOCKS5 UDP fragmentation is not supported.
    #[error("fragmented SOCKS5 UDP datagram is not supported (FRAG={0:#04x})")]
    UdpFragmentUnsupported(u8),
    /// A SOCKS5 UDP packet exceeds the 8192-byte buffer limit.
    #[error("SOCKS5 UDP packet of {0} bytes exceeds the 8192-byte buffer limit")]
    UdpPacketTooLarge(usize),
    /// A SOCKS5 UDP datagram header is malformed.
    #[error("invalid SOCKS5 UDP header: {0}")]
    UdpHeader(&'static str),
    /// A SOCKS5 UDP ASSOCIATE reply is malformed or unusable.
    #[error("invalid SOCKS5 UDP ASSOCIATE reply: {0}")]
    UdpReply(&'static str),
    /// A SOCKS4 server rejected a client request.
    #[error("SOCKS4 request rejected: {0:?}")]
    Socks4Rejected(Socks4ReplyCode),
    /// The SOCKS5 server accepted none of the offered authentication methods.
    #[error("SOCKS5 server accepted none of the offered authentication methods")]
    NoAcceptableAuthMethod,
    /// The SOCKS5 server selected an authentication method the client did not offer.
    #[error("SOCKS5 server selected unexpected auth method {0:#04x}")]
    UnexpectedAuthMethod(u8),
    /// RFC 1929 username/password authentication was rejected by the server.
    #[error("SOCKS5 username/password authentication failed")]
    AuthenticationFailed,
    /// SOCKS5 CONNECT failed with `0x01` general SOCKS server failure.
    #[error("SOCKS5 request failed: general SOCKS server failure")]
    GeneralFailure,
    /// SOCKS5 CONNECT failed with `0x02` connection not allowed by ruleset.
    #[error("SOCKS5 request failed: connection not allowed by ruleset")]
    ConnectionNotAllowed,
    /// SOCKS5 CONNECT failed with `0x03` network unreachable.
    #[error("SOCKS5 request failed: network unreachable")]
    NetworkUnreachable,
    /// SOCKS5 CONNECT failed with `0x04` host unreachable.
    #[error("SOCKS5 request failed: host unreachable")]
    HostUnreachable,
    /// SOCKS5 CONNECT failed with `0x05` connection refused.
    #[error("SOCKS5 request failed: connection refused")]
    ConnectionRefused,
    /// SOCKS5 CONNECT failed with `0x06` TTL expired.
    #[error("SOCKS5 request failed: TTL expired")]
    TtlExpired,
    /// SOCKS5 CONNECT failed with `0x07` command not supported.
    #[error("SOCKS5 request failed: command not supported")]
    CommandNotSupported,
    /// SOCKS5 CONNECT failed with `0x08` address type not supported.
    #[error("SOCKS5 request failed: address type not supported")]
    AddressTypeNotSupported,
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(#[from] AddressError),
}

/// Username/password credentials for RFC 1929 authentication.
#[derive(Clone, Eq, PartialEq)]
pub struct SocksAuth {
    /// Username (0..=255 bytes when serialized, like Go's reader).
    pub username: String,
    /// Password (0..=255 bytes when serialized, like Go's reader).
    pub password: String,
}

impl std::fmt::Debug for SocksAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksAuth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Decoded SOCKS5 request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocksRequest {
    /// Request command.
    pub command: SocksCommand,
    /// Target destination; its network must match `command.network()`.
    pub destination: Destination,
}

/// Decoded SOCKS5 reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocksReply {
    /// Reply status code.
    pub code: Socks5ReplyCode,
    /// Bound address (`BND.ADDR`).
    pub address: Address,
    /// Bound port (`BND.PORT`).
    pub port: Port,
}

/// Decoded SOCKS4/4a request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Socks4Request {
    /// Request command.
    pub command: Socks4Command,
    /// Target destination; IPv4 or domain (SOCKS4a) over TCP.
    pub destination: Destination,
    /// NUL-terminated user id from the wire.
    pub user_id: String,
}

/// Decoded SOCKS4 reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Socks4Reply {
    /// Reply code (`0x5A`..=`0x5D`).
    pub code: Socks4ReplyCode,
    /// Bound IPv4 address.
    pub address: Ipv4Addr,
    /// Bound port.
    pub port: Port,
}

fn write_atomic(
    output: &mut Vec<u8>,
    write: impl FnOnce(&mut Vec<u8>) -> Result<(), SocksError>,
) -> Result<(), SocksError> {
    let start = output.len();
    let result = write(output);
    if result.is_err() {
        output.truncate(start);
    }
    result
}

fn take_u8(input: &mut &[u8]) -> Result<u8, SocksError> {
    let (&byte, rest) = input.split_first().ok_or(SocksError::Truncated)?;
    *input = rest;
    Ok(byte)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], SocksError> {
    let (bytes, rest) = input
        .split_first_chunk::<N>()
        .ok_or(SocksError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}

/// Encodes a SOCKS5 method negotiation greeting (`VER, NMETHODS, METHODS`).
///
/// Offered method bytes are preserved verbatim so callers can offer methods
/// this codec does not know about, matching Go's `ServerSession.auth5`.
pub fn encode_greeting(methods: &[u8], output: &mut Vec<u8>) -> Result<(), SocksError> {
    if methods.is_empty() {
        return Err(SocksError::EmptyAuthMethods);
    }
    let count =
        u8::try_from(methods.len()).map_err(|_| SocksError::AuthMethodsTooLong(methods.len()))?;
    write_atomic(output, |out| {
        out.extend_from_slice(&[SOCKS5_VERSION, count]);
        out.extend_from_slice(methods);
        Ok(())
    })
}

/// Decodes a SOCKS5 method negotiation greeting.
///
/// Returns the offered methods and the number of consumed bytes.
pub fn decode_greeting(input: &[u8]) -> Result<(Vec<u8>, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let count = usize::from(take_u8(&mut rest)?);
    if count == 0 {
        return Err(SocksError::EmptyAuthMethods);
    }
    let (methods, tail) = rest.split_at_checked(count).ok_or(SocksError::Truncated)?;
    let consumed = input.len() - tail.len();
    Ok((methods.to_vec(), consumed))
}

/// Encodes the server's SOCKS5 method selection reply (`VER, METHOD`).
///
/// `None` writes `0xFF` (no acceptable methods).
pub fn encode_method_selection(
    method: Option<SocksAuthMethod>,
    output: &mut Vec<u8>,
) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        out.push(SOCKS5_VERSION);
        out.push(method.map_or(AUTH_METHOD_NO_ACCEPTABLE, SocksAuthMethod::as_u8));
        Ok(())
    })
}

/// Decodes a SOCKS5 method selection reply.
///
/// Returns `None` when the server answered `0xFF`, otherwise the selected
/// method.
pub fn decode_method_selection(
    input: &[u8],
) -> Result<(Option<SocksAuthMethod>, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let method = take_u8(&mut rest)?;
    let selected = if method == AUTH_METHOD_NO_ACCEPTABLE {
        None
    } else {
        Some(SocksAuthMethod::try_from(method)?)
    };
    Ok((selected, 2))
}

/// Encodes an RFC 1929 username/password request (`VER=1, ULEN, UNAME, PLEN, PASSWD`).
pub fn encode_auth(auth: &SocksAuth, output: &mut Vec<u8>) -> Result<(), SocksError> {
    let username = auth.username.as_bytes();
    let password = auth.password.as_bytes();
    if username.len() > MAX_CREDENTIAL_LEN {
        return Err(SocksError::UsernameTooLong(username.len()));
    }
    if password.len() > MAX_CREDENTIAL_LEN {
        return Err(SocksError::PasswordTooLong(password.len()));
    }
    write_atomic(output, |out| {
        out.push(AUTH_VERSION);
        out.push(username.len() as u8);
        out.extend_from_slice(username);
        out.push(password.len() as u8);
        out.extend_from_slice(password);
        Ok(())
    })
}

/// Decodes an RFC 1929 username/password request.
///
/// The version byte must be `0x01` per RFC 1929.
pub fn decode_auth(input: &[u8]) -> Result<(SocksAuth, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != AUTH_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let username_len = usize::from(take_u8(&mut rest)?);
    let (username_bytes, after_username) = rest
        .split_at_checked(username_len)
        .ok_or(SocksError::Truncated)?;
    let password_len = usize::from(*after_username.first().ok_or(SocksError::Truncated)?);
    let (password_bytes, tail) = after_username
        .get(1..)
        .ok_or(SocksError::Truncated)?
        .split_at_checked(password_len)
        .ok_or(SocksError::Truncated)?;
    let username = std::str::from_utf8(username_bytes)
        .map_err(|_| SocksError::InvalidUtf8("username"))?
        .to_owned();
    let password = std::str::from_utf8(password_bytes)
        .map_err(|_| SocksError::InvalidUtf8("password"))?
        .to_owned();
    let consumed = input.len() - tail.len();
    Ok((SocksAuth { username, password }, consumed))
}

/// Encodes an RFC 1929 authentication reply (`VER=1, STATUS`).
pub fn encode_auth_reply(status: SocksAuthStatus, output: &mut Vec<u8>) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        out.extend_from_slice(&[AUTH_VERSION, status.as_u8()]);
        Ok(())
    })
}

/// Decodes an RFC 1929 authentication reply.
pub fn decode_auth_reply(input: &[u8]) -> Result<(SocksAuthStatus, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != AUTH_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let status = SocksAuthStatus::try_from(take_u8(&mut rest)?)?;
    Ok((status, 2))
}

/// Encodes a SOCKS5 request (`VER=5, CMD, RSV=0, ATYP, DST.ADDR, DST.PORT`).
///
/// `destination.network` must match the network implied by the command
/// (`TCP` for CONNECT/BIND, `UDP` for UDP ASSOCIATE).
pub fn encode_request(request: &SocksRequest, output: &mut Vec<u8>) -> Result<(), SocksError> {
    let expected = request.command.network();
    if request.destination.network != expected {
        return Err(SocksError::NetworkMismatch(request.destination.network));
    }
    write_atomic(output, |out| {
        out.extend_from_slice(&[SOCKS5_VERSION, request.command.as_u8(), 0x00]);
        AddressCodec::Socks.encode(&request.destination.address, request.destination.port, out)?;
        Ok(())
    })
}

/// Decodes a SOCKS5 request.
///
/// Returns the request and the number of consumed bytes; trailing bytes belong
/// to the caller.
pub fn decode_request(input: &[u8]) -> Result<(SocksRequest, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let command = SocksCommand::try_from(take_u8(&mut rest)?)?;
    let reserved = take_u8(&mut rest)?;
    if reserved != 0x00 {
        return Err(SocksError::InvalidReserved(reserved));
    }
    let (address, port, address_len) = AddressCodec::Socks.decode(rest)?;
    rest = rest.get(address_len..).ok_or(SocksError::Truncated)?;
    let destination = Destination::new(command.network(), address, port)?;
    let consumed = input.len() - rest.len();
    Ok((
        SocksRequest {
            command,
            destination,
        },
        consumed,
    ))
}

/// Encodes a SOCKS5 reply (`VER=5, REP, RSV=0, ATYP, BND.ADDR, BND.PORT`).
pub fn encode_reply(reply: &SocksReply, output: &mut Vec<u8>) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        out.extend_from_slice(&[SOCKS5_VERSION, reply.code.as_u8(), 0x00]);
        AddressCodec::Socks.encode(&reply.address, reply.port, out)?;
        Ok(())
    })
}

/// Decodes a SOCKS5 reply.
///
/// Returns the reply and the number of consumed bytes.
pub fn decode_reply(input: &[u8]) -> Result<(SocksReply, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let code = Socks5ReplyCode::try_from(take_u8(&mut rest)?)?;
    let reserved = take_u8(&mut rest)?;
    if reserved != 0x00 {
        return Err(SocksError::InvalidReserved(reserved));
    }
    let (address, port, address_len) = AddressCodec::Socks.decode(rest)?;
    rest = rest.get(address_len..).ok_or(SocksError::Truncated)?;
    let consumed = input.len() - rest.len();
    Ok((
        SocksReply {
            code,
            address,
            port,
        },
        consumed,
    ))
}

/// Encodes a SOCKS5 UDP header (`RSV=0, RSV=0, FRAG=0, ATYP, ADDR, PORT`).
pub fn encode_udp_header(
    destination: &Destination,
    output: &mut Vec<u8>,
) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        out.extend_from_slice(&[0x00, 0x00, 0x00]);
        AddressCodec::Socks.encode(&destination.address, destination.port, out)?;
        Ok(())
    })
}

/// Decodes a SOCKS5 UDP header.
///
/// Returns the destination (tagged as [`Network::Udp`]) and the number of
/// consumed header bytes. Fragmented datagrams (`FRAG != 0`) are rejected, as
/// in Go's `DecodeUDPPacket`.
pub fn decode_udp_header(input: &[u8]) -> Result<(Destination, usize), SocksError> {
    let mut rest = input;
    let prefix = take_array::<3>(&mut rest)?;
    let fragment = prefix[2];
    if fragment != 0x00 {
        return Err(SocksError::UdpFragmentUnsupported(fragment));
    }
    let (address, port, address_len) = AddressCodec::Socks.decode(rest)?;
    let header_len = 3usize.saturating_add(address_len);
    let destination = Destination::new(Network::Udp, address, port)?;
    Ok((destination, header_len))
}

/// Encodes one SOCKS5 UDP datagram: header followed by payload.
///
/// The total packet size must not exceed [`MAX_UDP_PACKET_SIZE`] (8192 bytes),
/// matching Xray's buffer limit.
pub fn encode_udp_packet(
    destination: &Destination,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        let start = out.len();
        out.extend_from_slice(&[0x00, 0x00, 0x00]);
        AddressCodec::Socks.encode(&destination.address, destination.port, out)?;
        let header_len = out.len() - start;
        let total = header_len.saturating_add(payload.len());
        if total > MAX_UDP_PACKET_SIZE {
            return Err(SocksError::UdpPacketTooLarge(total));
        }
        out.extend_from_slice(payload);
        Ok(())
    })
}

/// Decodes one SOCKS5 UDP datagram into its destination and payload.
pub fn decode_udp_packet(input: &[u8]) -> Result<(Destination, &[u8]), SocksError> {
    if input.len() > MAX_UDP_PACKET_SIZE {
        return Err(SocksError::UdpPacketTooLarge(input.len()));
    }
    let (destination, header_len) = decode_udp_header(input)?;
    let payload = input.get(header_len..).ok_or(SocksError::Truncated)?;
    Ok((destination, payload))
}

/// Encodes a SOCKS4/4a request.
///
/// IPv4 destinations use the plain SOCKS4 form; domains use the SOCKS4a marker
/// `0.0.0.1` followed by the NUL-terminated domain after the user id. IPv6 and
/// Unix destinations are rejected, and IPv4 addresses whose first octet is
/// zero are rejected because Go/Xray interprets the first zero octet as the
/// SOCKS4a domain marker.
pub fn encode_socks4_request(
    request: &Socks4Request,
    output: &mut Vec<u8>,
) -> Result<(), SocksError> {
    if request.destination.network != Network::Tcp {
        return Err(SocksError::NetworkMismatch(request.destination.network));
    }
    let user_id = request.user_id.as_bytes();
    if user_id.contains(&0x00) {
        return Err(SocksError::InvalidUserId);
    }
    if user_id.len() > MAX_SOCKS4_USER_ID_LEN {
        return Err(SocksError::UserIdTooLong(user_id.len()));
    }
    let port = request.destination.port.get().to_be_bytes();
    match &request.destination.address {
        Address::Ipv4(ip) => {
            let octets = ip.octets();
            if octets[0] == 0x00 {
                return Err(SocksError::ReservedSocks4Address(*ip));
            }
            write_atomic(output, |out| {
                out.extend_from_slice(&[SOCKS4_VERSION, request.command.as_u8()]);
                out.extend_from_slice(&port);
                out.extend_from_slice(&octets);
                out.extend_from_slice(user_id);
                out.push(0x00);
                Ok(())
            })
        }
        Address::Domain(domain) => {
            // Reuse the shared address codec to enforce the 255-byte limit and
            // the same domain character rules used by SOCKS5.
            let mut scratch = Vec::with_capacity(MAX_DOMAIN_LEN + 3);
            AddressCodec::Socks.encode(
                &request.destination.address,
                request.destination.port,
                &mut scratch,
            )?;
            write_atomic(output, |out| {
                out.extend_from_slice(&[SOCKS4_VERSION, request.command.as_u8()]);
                out.extend_from_slice(&port);
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                out.extend_from_slice(user_id);
                out.push(0x00);
                out.extend_from_slice(domain.as_bytes());
                out.push(0x00);
                Ok(())
            })
        }
        Address::Ipv6(_) | Address::Unix(_) => Err(SocksError::Address(AddressError::Family)),
    }
}

fn take_socks4_user_id(input: &[u8]) -> Result<(String, usize), SocksError> {
    let limit = input.len().min(MAX_SOCKS4_USER_ID_LEN + 1);
    let scan = input.get(..limit).ok_or(SocksError::Truncated)?;
    let Some(nul) = scan.iter().position(|&byte| byte == 0x00) else {
        if input.len() > MAX_SOCKS4_USER_ID_LEN {
            return Err(SocksError::UserIdTooLong(input.len()));
        }
        return Err(SocksError::Truncated);
    };
    let bytes = input.get(..nul).ok_or(SocksError::Truncated)?;
    let value = std::str::from_utf8(bytes).map_err(|_| SocksError::InvalidUtf8("user id"))?;
    Ok((value.to_owned(), nul + 1))
}

fn take_socks4_domain(input: &[u8]) -> Result<(&[u8], usize), SocksError> {
    let limit = input.len().min(MAX_DOMAIN_LEN + 1);
    let scan = input.get(..limit).ok_or(SocksError::Truncated)?;
    let Some(nul) = scan.iter().position(|&byte| byte == 0x00) else {
        if input.len() > MAX_DOMAIN_LEN {
            return Err(SocksError::Address(AddressError::DomainLength));
        }
        return Err(SocksError::Truncated);
    };
    let bytes = input.get(..nul).ok_or(SocksError::Truncated)?;
    Ok((bytes, nul + 1))
}

/// Decodes a SOCKS4/4a request, including the leading version byte.
///
/// A destination IPv4 address whose first octet is `0x00` is treated as the
/// SOCKS4a domain marker, mirroring Go's `ServerSession.handshake4`.
pub fn decode_socks4_request(input: &[u8]) -> Result<(Socks4Request, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != SOCKS4_VERSION {
        return Err(SocksError::InvalidVersion(version));
    }
    let command = Socks4Command::try_from(take_u8(&mut rest)?)?;
    let port = Port::new(u16::from_be_bytes(take_array::<2>(&mut rest)?));
    let ip = Ipv4Addr::from(take_array::<4>(&mut rest)?);
    let (user_id, user_id_len) = take_socks4_user_id(rest)?;
    rest = rest.get(user_id_len..).ok_or(SocksError::Truncated)?;
    let address = if ip.octets()[0] == 0x00 {
        let (domain_bytes, domain_len) = take_socks4_domain(rest)?;
        let domain = std::str::from_utf8(domain_bytes)
            .map_err(|_| SocksError::InvalidUtf8("SOCKS4a domain"))?;
        let parsed = Address::parse_host(domain)?;
        rest = rest.get(domain_len..).ok_or(SocksError::Truncated)?;
        parsed
    } else {
        Address::Ipv4(ip)
    };
    let destination = Destination::new(Network::Tcp, address, port)?;
    let consumed = input.len() - rest.len();
    Ok((
        Socks4Request {
            command,
            destination,
            user_id,
        },
        consumed,
    ))
}

/// Encodes a SOCKS4 reply (`VN=0, CD, DSTPORT, DSTIP`).
pub fn encode_socks4_reply(reply: &Socks4Reply, output: &mut Vec<u8>) -> Result<(), SocksError> {
    write_atomic(output, |out| {
        out.extend_from_slice(&[0x00, reply.code.as_u8()]);
        out.extend_from_slice(&reply.port.get().to_be_bytes());
        out.extend_from_slice(&reply.address.octets());
        Ok(())
    })
}

/// Decodes a SOCKS4 reply (`VN=0, CD, DSTPORT, DSTIP`).
pub fn decode_socks4_reply(input: &[u8]) -> Result<(Socks4Reply, usize), SocksError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != 0x00 {
        return Err(SocksError::InvalidVersion(version));
    }
    let code = Socks4ReplyCode::try_from(take_u8(&mut rest)?)?;
    let port = Port::new(u16::from_be_bytes(take_array::<2>(&mut rest)?));
    let address = Ipv4Addr::from(take_array::<4>(&mut rest)?);
    let consumed = input.len() - rest.len();
    Ok((
        Socks4Reply {
            code,
            address,
            port,
        },
        consumed,
    ))
}
