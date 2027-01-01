use xrustcore_net::{Address, AddressCodec, AddressError, Destination, Network, Port};
use xrustcore_proto::Message;

pub use xrustcore_proto::xray::proxy::vless::encoding::Addons;

use super::capabilities::{
    CapabilitiesError, Envelope, Kind, Offer, OfferScan, ResponseScan, parse_offer_from_addons,
    scan_response,
};
use super::uuid::Uuid;

/// VLESS wire protocol version.
pub const VLESS_VERSION: u8 = 0;
/// Flow name that enables the XTLS Vision transport.
pub const XRV_FLOW: &str = "xtls-rprx-vision";
/// Maximum serialized Addons length representable by the one-byte prefix.
pub const MAX_ADDONS_LEN: usize = 255;
/// Maximum payload written by the VLESS UDP framing writer (`buf.Size - 2`).
pub const MAX_UDP_PAYLOAD: usize = 8190;

const MUX_DOMAIN: &str = "v1.mux.cool";
const RVS_DOMAIN: &str = "v1.rvs.cool";

/// VLESS request command byte.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum RequestCommand {
    /// TCP stream.
    Tcp = 0x01,
    /// UDP packet stream.
    Udp = 0x02,
    /// mux.cool session.
    Mux = 0x03,
    /// Reverse proxy tunnel.
    Rvs = 0x04,
}

impl RequestCommand {
    /// Returns the wire command byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Reports whether Go maps this command to stream transfer semantics.
    pub const fn is_stream(self) -> bool {
        !matches!(self, Self::Udp)
    }

    /// Returns the destination network associated with a header command.
    pub const fn network(self) -> Option<Network> {
        match self {
            Self::Tcp | Self::Mux | Self::Rvs => Some(Network::Tcp),
            Self::Udp => Some(Network::Udp),
        }
    }
}

impl TryFrom<u8> for RequestCommand {
    type Error = VlessError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            0x03 => Ok(Self::Mux),
            0x04 => Ok(Self::Rvs),
            other => Err(VlessError::UnknownCommand(other)),
        }
    }
}

/// Errors returned by VLESS header and UDP framing codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VlessError {
    /// The input ended before a complete field could be read.
    #[error("truncated VLESS wire data")]
    Truncated,
    /// The version byte is not supported by this codec.
    #[error("invalid VLESS version {0}")]
    InvalidVersion(u8),
    /// The response version differs from the request version.
    #[error("unexpected response version: expected {expected}, got {actual}")]
    VersionMismatch { expected: u8, actual: u8 },
    /// The command byte is not TCP, UDP, Mux or Rvs.
    #[error("unknown VLESS command {0:#04x}")]
    UnknownCommand(u8),
    /// The serialized Addons message does not fit into the one-byte length.
    #[error("VLESS addons are too large: {0} bytes (maximum 255)")]
    AddonsTooLarge(usize),
    /// The Addons protobuf payload could not be decoded.
    #[error("invalid VLESS addons protobuf: {0}")]
    Addons(String),
    /// An explicitly requested XRustCore marker could not be encoded.
    #[error(transparent)]
    Capabilities(#[from] CapabilitiesError),
    /// The destination network does not match the VLESS command.
    #[error("destination network {0} does not match the VLESS command")]
    NetworkMismatch(Network),
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// Empty payloads are skipped by the VLESS UDP writer.
    #[error("empty UDP payload cannot be encoded")]
    EmptyUdpPacket,
    /// The payload does not fit into the VLESS UDP writer limit.
    #[error("UDP payload of {0} bytes exceeds the VLESS writer limit of 8190 bytes")]
    UdpPacketTooLarge(usize),
}

/// Decoded VLESS request header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    /// Protocol version byte. Only [`VLESS_VERSION`] is valid.
    pub version: u8,
    /// 16-byte user identifier.
    pub uuid: Uuid,
    /// Protobuf `xray.proxy.vless.encoding.Addons` payload.
    pub addons: Addons,
    /// Request command.
    pub command: RequestCommand,
    /// Target destination; virtual for Mux/Rvs and ignored when encoding them.
    pub destination: Destination,
}

/// Decoded VLESS response header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseHeader {
    /// Protocol version byte, matching the request version.
    pub version: u8,
    /// Protobuf `xray.proxy.vless.encoding.Addons` payload.
    pub addons: Addons,
}

fn virtual_destination(domain: &str) -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain(domain.to_owned()),
        port: Port::default(),
    }
}

/// Encodes request header bytes and appends them to `output`.
///
/// The function leaves `output` unchanged on error. Matching Go
/// `EncodeHeaderAddons`, Addons are emitted only when `flow` equals
/// `xtls-rprx-vision`; any other flow (and any Seed) is replaced by a zero
/// addons length.
pub fn encode_request_header(
    header: &RequestHeader,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    encode_request(header, None, output)
}

/// Encodes a request with one XRustCore OFFER. Leaves `output` unchanged on error.
pub fn encode_request_header_with_extension(
    header: &RequestHeader,
    extension: &Envelope,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    encode_request(header, Some(extension), output)
}

fn encode_request(
    header: &RequestHeader,
    extension: Option<&Envelope>,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    let start = output.len();
    let result = (|| {
        if header.version != VLESS_VERSION {
            return Err(VlessError::InvalidVersion(header.version));
        }
        output.push(header.version);
        output.extend_from_slice(header.uuid.as_bytes());
        encode_header_addons(&header.addons, extension, Kind::Offer, output)?;
        output.push(header.command.as_u8());
        if !matches!(header.command, RequestCommand::Mux | RequestCommand::Rvs) {
            let expected = header.command.network();
            if expected != Some(header.destination.network) {
                return Err(VlessError::NetworkMismatch(header.destination.network));
            }
            AddressCodec::Xray.encode(
                &header.destination.address,
                header.destination.port,
                output,
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes a VLESS request header from the start of `input`.
///
/// Returns the header and the number of consumed bytes. Remaining bytes belong
/// to the request body. For Mux and Rvs commands the destination is the
/// virtual `v1.mux.cool` or `v1.rvs.cool` name with port zero, matching Go.
pub fn decode_request_header(input: &[u8]) -> Result<(RequestHeader, usize), VlessError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != VLESS_VERSION {
        return Err(VlessError::InvalidVersion(version));
    }
    let uuid = Uuid::from_bytes(take_array::<16>(&mut rest)?);
    let addons = decode_header_addons(&mut rest)?;
    let command = RequestCommand::try_from(take_u8(&mut rest)?)?;
    let destination = match command {
        RequestCommand::Mux => virtual_destination(MUX_DOMAIN),
        RequestCommand::Rvs => virtual_destination(RVS_DOMAIN),
        RequestCommand::Tcp | RequestCommand::Udp => {
            let (address, port, consumed) = AddressCodec::Xray.decode(rest)?;
            rest = rest.get(consumed..).ok_or(VlessError::Truncated)?;
            let network = if command == RequestCommand::Udp {
                Network::Udp
            } else {
                Network::Tcp
            };
            Destination::new(network, address, port)?
        }
    };
    let consumed = input.len() - rest.len();
    Ok((
        RequestHeader {
            version,
            uuid,
            addons,
            command,
            destination,
        },
        consumed,
    ))
}

/// Decodes the standard request and scans its original Addons for an OFFER.
pub fn decode_request_header_with_extension(
    input: &[u8],
) -> Result<(RequestHeader, usize, OfferScan), VlessError> {
    let (header, consumed) = decode_request_header(input)?;
    let length = usize::from(input[17]);
    let offer = parse_offer_from_addons(&input[18..18 + length]);
    Ok((header, consumed, offer))
}

/// Encodes a VLESS response header and appends it to `output`.
///
/// The function leaves `output` unchanged on error.
pub fn encode_response_header(
    header: &ResponseHeader,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    encode_response(header, None, output)
}

/// Encodes a response with one XRustCore ACCEPT. Leaves `output` unchanged on error.
pub fn encode_response_header_with_extension(
    header: &ResponseHeader,
    extension: &Envelope,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    encode_response(header, Some(extension), output)
}

fn encode_response(
    header: &ResponseHeader,
    extension: Option<&Envelope>,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    let start = output.len();
    let result = (|| {
        if header.version != VLESS_VERSION {
            return Err(VlessError::InvalidVersion(header.version));
        }
        output.push(header.version);
        encode_header_addons(&header.addons, extension, Kind::Accept, output)
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Decodes a VLESS response header, checking it against the request version.
pub fn decode_response_header(
    input: &[u8],
    expected_version: u8,
) -> Result<(ResponseHeader, usize), VlessError> {
    let mut rest = input;
    let version = take_u8(&mut rest)?;
    if version != expected_version {
        return Err(VlessError::VersionMismatch {
            expected: expected_version,
            actual: version,
        });
    }
    if version != VLESS_VERSION {
        return Err(VlessError::InvalidVersion(version));
    }
    let addons = decode_header_addons(&mut rest)?;
    let consumed = input.len() - rest.len();
    Ok((ResponseHeader { version, addons }, consumed))
}

/// Decodes the standard response and borrows its original Addons protobuf bytes.
pub fn decode_response_header_with_extension(
    input: &[u8],
    expected_version: u8,
) -> Result<(ResponseHeader, usize, &[u8]), VlessError> {
    let (header, consumed) = decode_response_header(input, expected_version)?;
    Ok((header, consumed, &input[2..consumed]))
}

/// Decodes the standard response before checking its raw Addons. An ACCEPT
/// without an outstanding OFFER is ignored; any explicit Flow/Seed is rejected
/// by the negotiation result regardless of the presence of a marker.
pub fn decode_response_header_negotiated(
    input: &[u8],
    expected_version: u8,
    offer: Option<&Offer>,
) -> Result<(ResponseHeader, usize, ResponseScan), VlessError> {
    let (header, consumed, raw) = decode_response_header_with_extension(input, expected_version)?;
    Ok((header, consumed, scan_response(raw, offer)))
}

fn encode_header_addons(
    addons: &Addons,
    extension: Option<&Envelope>,
    kind: Kind,
    output: &mut Vec<u8>,
) -> Result<(), VlessError> {
    let base = if addons.flow == XRV_FLOW {
        addons.encode_to_vec()
    } else {
        Vec::new()
    };
    if base.len() > MAX_ADDONS_LEN {
        return Err(VlessError::AddonsTooLarge(base.len()));
    }
    let field = extension
        .map(|envelope| envelope.encode_field(kind))
        .transpose()?
        .unwrap_or_default();
    let total = base
        .len()
        .checked_add(field.len())
        .ok_or(VlessError::AddonsTooLarge(usize::MAX))?;
    let length = u8::try_from(total).map_err(|_| VlessError::AddonsTooLarge(total))?;
    output.push(length);
    output.extend_from_slice(&base);
    output.extend_from_slice(&field);
    Ok(())
}

fn decode_header_addons(input: &mut &[u8]) -> Result<Addons, VlessError> {
    let length = usize::from(take_u8(input)?);
    if length == 0 {
        return Ok(Addons::default());
    }
    let (bytes, rest) = input
        .split_at_checked(length)
        .ok_or(VlessError::Truncated)?;
    *input = rest;
    Addons::decode(bytes).map_err(|error| VlessError::Addons(error.to_string()))
}

/// Encodes one VLESS UDP packet (`u16` big-endian length followed by payload).
///
/// The VLESS UDP writer skips empty payloads and buffers exceeding `buf.Size`
/// (8192 bytes, leaving at most 8190 payload bytes); this API reports those
/// cases as errors and leaves `output` unchanged on failure.
pub fn encode_udp_packet(payload: &[u8], output: &mut Vec<u8>) -> Result<(), VlessError> {
    if payload.is_empty() {
        return Err(VlessError::EmptyUdpPacket);
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(VlessError::UdpPacketTooLarge(payload.len()));
    }
    let length =
        u16::try_from(payload.len()).map_err(|_| VlessError::UdpPacketTooLarge(payload.len()))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
}

/// Decodes one VLESS UDP packet, returning its payload and consumed bytes.
///
/// Matching Go `LengthPacketReader`, the decoder accepts any length value that
/// fits into the two-byte field as long as the payload bytes are present in
/// `input`; no allocation is made from the untrusted length.
pub fn decode_udp_packet(mut input: &[u8]) -> Result<(&[u8], usize), VlessError> {
    let length_bytes = take_array::<2>(&mut input)?;
    let length = usize::from(u16::from_be_bytes(length_bytes));
    let payload = input.get(..length).ok_or(VlessError::Truncated)?;
    let consumed = 2usize.checked_add(length).ok_or(VlessError::Truncated)?;
    Ok((payload, consumed))
}

fn take_u8(input: &mut &[u8]) -> Result<u8, VlessError> {
    let (&byte, rest) = input.split_first().ok_or(VlessError::Truncated)?;
    *input = rest;
    Ok(byte)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], VlessError> {
    let (bytes, rest) = input
        .split_first_chunk::<N>()
        .ok_or(VlessError::Truncated)?;
    *input = rest;
    Ok(*bytes)
}
