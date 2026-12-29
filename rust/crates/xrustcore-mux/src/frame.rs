use std::ops::BitOr;

use xrustcore_net::{AddressCodec, AddressError, Destination, Network};

/// Maximum length of a frame metadata block in bytes.
pub const MAX_METADATA_SIZE: usize = 512;
/// Maximum payload bytes per mux.cool data frame (`buf.Size` in Go).
pub const MAX_FRAME_PAYLOAD_SIZE: usize = 8192;

/// Session status byte: new session.
pub const SESSION_STATUS_NEW: u8 = 0x01;
/// Session status byte: keep an existing session alive with optional data.
pub const SESSION_STATUS_KEEP: u8 = 0x02;
/// Session status byte: end a session.
pub const SESSION_STATUS_END: u8 = 0x03;
/// Session status byte: idle keepalive without a session.
pub const SESSION_STATUS_KEEP_ALIVE: u8 = 0x04;

/// Frame option bit: a length-prefixed payload follows the metadata.
pub const OPTION_DATA: u8 = 0x01;
/// Frame option bit: the session ended with an error.
pub const OPTION_ERROR: u8 = 0x02;

/// Target network byte inside frame metadata: TCP.
pub const TARGET_NETWORK_TCP: u8 = 0x01;
/// Target network byte inside frame metadata: UDP.
pub const TARGET_NETWORK_UDP: u8 = 0x02;

/// Errors returned by mux.cool frame codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MuxError {
    /// The input ended before a complete field could be read.
    #[error("truncated mux.cool wire data")]
    Truncated,
    /// The declared metadata length exceeds 512 bytes.
    #[error("mux.cool metadata length {0} exceeds the 512-byte limit")]
    MetadataTooLarge(usize),
    /// A frame payload length exceeds the 8192-byte buffer limit.
    #[error("mux.cool payload length {0} exceeds the 8192-byte limit")]
    PacketTooLarge(usize),
    /// The session status byte is not New, Keep, End or KeepAlive.
    #[error("unsupported mux.cool session status {0:#04x}")]
    UnsupportedStatus(u8),
    /// The option byte contains bits other than Data and Error.
    #[error("unsupported mux.cool option bits {0:#04x}")]
    UnsupportedOption(u8),
    /// A target network byte is not TCP (1) or UDP (2).
    #[error("unsupported mux.cool target network {0:#04x}")]
    UnsupportedNetwork(u8),
    /// A destination network cannot be encoded in a mux.cool frame.
    #[error("network {0} cannot be encoded in a mux.cool frame")]
    InvalidNetwork(Network),
    /// The address type byte is not IPv4 (1), domain (2) or IPv6 (3).
    #[error("unsupported mux.cool address type {0:#04x}")]
    UnsupportedAddressType(u8),
    /// A New frame requires a target destination.
    #[error("mux.cool New frame is missing its target destination")]
    MissingTarget,
    /// A target destination was supplied for End or KeepAlive.
    #[error("mux.cool frame status does not carry a target destination")]
    UnexpectedTarget,
    /// Reverse-proxy endpoints were supplied for a non-New frame.
    #[error("mux.cool frame status does not carry reverse-proxy endpoints")]
    UnexpectedEndpoints,
    /// A global ID was supplied where the wire format does not carry it.
    #[error("mux.cool frame does not carry a global ID here")]
    UnexpectedGlobalId,
    /// A local reverse endpoint requires a source endpoint first.
    #[error("mux.cool reverse metadata has a local endpoint without a source endpoint")]
    MissingSourceEndpoint,
    /// Both reverse endpoints and a global ID were supplied for one New frame.
    #[error("mux.cool New frame cannot carry both reverse endpoints and a global ID")]
    ConflictingEndpointsAndGlobalId,
    /// Option Data requires a payload.
    #[error("mux.cool frame has OptionData but no payload")]
    MissingPayload,
    /// A payload was supplied without Option Data.
    #[error("mux.cool frame has a payload but no OptionData bit")]
    UnexpectedPayload,
    /// Empty XUDP payloads are skipped by the Go packet writer.
    #[error("empty XUDP payload cannot be encoded")]
    EmptyPayload,
    /// An address field is invalid or cannot be represented on the wire.
    #[error(transparent)]
    Address(#[from] AddressError),
}

/// mux.cool session status.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SessionStatus {
    /// Establish a new logical stream with a target destination.
    New = 0x01,
    /// Continue an existing stream, optionally with a UDP target.
    Keep = 0x02,
    /// Close a logical stream.
    End = 0x03,
    /// Idle keepalive with no target.
    KeepAlive = 0x04,
}

impl SessionStatus {
    /// Returns the wire status byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for SessionStatus {
    type Error = MuxError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            SESSION_STATUS_NEW => Ok(Self::New),
            SESSION_STATUS_KEEP => Ok(Self::Keep),
            SESSION_STATUS_END => Ok(Self::End),
            SESSION_STATUS_KEEP_ALIVE => Ok(Self::KeepAlive),
            other => Err(MuxError::UnsupportedStatus(other)),
        }
    }
}

/// Target network byte inside frame metadata.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum TargetNetwork {
    /// TCP stream.
    Tcp = 0x01,
    /// UDP datagrams.
    Udp = 0x02,
}

impl TargetNetwork {
    /// Returns the wire network byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Converts to [`xrustcore_net::Network`].
    pub const fn network(self) -> Network {
        match self {
            Self::Tcp => Network::Tcp,
            Self::Udp => Network::Udp,
        }
    }
}

impl TryFrom<u8> for TargetNetwork {
    type Error = MuxError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            TARGET_NETWORK_TCP => Ok(Self::Tcp),
            TARGET_NETWORK_UDP => Ok(Self::Udp),
            other => Err(MuxError::UnsupportedNetwork(other)),
        }
    }
}

/// Frame option bit set.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct FrameOption(u8);

impl FrameOption {
    /// No option bits.
    pub const NONE: Self = Self(0);
    /// Length-prefixed payload follows the metadata.
    pub const DATA: Self = Self(OPTION_DATA);
    /// End frame reports an error.
    pub const ERROR: Self = Self(OPTION_ERROR);

    /// Converts raw option bits, rejecting reserved bits.
    pub const fn from_bits(bits: u8) -> Result<Self, MuxError> {
        if bits & !(OPTION_DATA | OPTION_ERROR) != 0 {
            Err(MuxError::UnsupportedOption(bits))
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns the raw option byte.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns true if every bit in `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns the union of two option sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Reports whether the Data option bit is set.
    pub const fn has_data(self) -> bool {
        self.contains(Self::DATA)
    }
}

impl TryFrom<u8> for FrameOption {
    type Error = MuxError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_bits(value)
    }
}

impl BitOr for FrameOption {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

/// Reverse-proxy source and local endpoints carried by New metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FrameEndpoints {
    /// Endpoint observed by the public side, written first.
    pub source: Option<Destination>,
    /// Local endpoint observed by the public side, written second.
    pub local: Option<Destination>,
}

/// Decoded mux.cool frame metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameMetadata {
    /// 16-bit session identifier, big-endian on the wire.
    pub session_id: u16,
    /// Session status byte.
    pub status: SessionStatus,
    /// Option bits.
    pub option: FrameOption,
    /// Target destination for New and Keep frames with a UDP target.
    pub target: Option<Destination>,
    /// Eight-byte XUDP global ID for New UDP+Data frames.
    pub global_id: Option<[u8; 8]>,
    /// Reverse-proxy endpoints for reverse mux New frames.
    pub endpoints: Option<FrameEndpoints>,
}

/// Decoded frame with a borrowed payload slice and consumed byte count.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedFrame<'a> {
    /// Decoded metadata.
    pub metadata: FrameMetadata,
    /// Present when OptionData is set; may be empty for a zero-length payload.
    pub payload: Option<&'a [u8]>,
    /// Number of bytes consumed from the input.
    pub consumed: usize,
}

/// Encodes metadata and optional payload into a complete mux.cool frame.
///
/// When `metadata.option` contains [`FrameOption::DATA`], `payload` must be
/// `Some` and is written as a two-byte big-endian length followed by bytes. If
/// OptionData is not set, `payload` must be `None`. The function leaves
/// `output` unchanged on error.
pub fn encode_frame(
    metadata: &FrameMetadata,
    payload: Option<&[u8]>,
    output: &mut Vec<u8>,
) -> Result<(), MuxError> {
    match (metadata.option.has_data(), payload) {
        (true, Some(bytes)) => {
            if bytes.len() > MAX_FRAME_PAYLOAD_SIZE {
                return Err(MuxError::PacketTooLarge(bytes.len()));
            }
        }
        (true, None) => return Err(MuxError::MissingPayload),
        (false, Some(_)) => return Err(MuxError::UnexpectedPayload),
        (false, None) => {}
    }
    let start = output.len();
    let result = (|| {
        encode_metadata(metadata, output)?;
        if let Some(bytes) = payload {
            let length =
                u16::try_from(bytes.len()).map_err(|_| MuxError::PacketTooLarge(bytes.len()))?;
            output.extend_from_slice(&length.to_be_bytes());
            output.extend_from_slice(bytes);
        }
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

/// Encodes only frame metadata (the two-byte length prefix and metadata body).
///
/// Matching Go `FrameMetadata.WriteTo`, New frames carry a target network,
/// port/address and either reverse endpoints or an XUDP global ID; Keep frames
/// carry an optional UDP target; End and KeepAlive carry only the common header.
pub fn encode_metadata(metadata: &FrameMetadata, output: &mut Vec<u8>) -> Result<(), MuxError> {
    let start = output.len();
    let result = (|| {
        output.extend_from_slice(&[0, 0]);
        let body_start = output.len();
        output.extend_from_slice(&metadata.session_id.to_be_bytes());
        output.push(metadata.status.as_u8());
        output.push(metadata.option.bits());
        match metadata.status {
            SessionStatus::New => {
                if metadata.endpoints.is_some() && metadata.global_id.is_some() {
                    return Err(MuxError::ConflictingEndpointsAndGlobalId);
                }
                let target = metadata.target.as_ref().ok_or(MuxError::MissingTarget)?;
                encode_target(target, output)?;
                if let Some(endpoints) = &metadata.endpoints {
                    if endpoints.source.is_none() && endpoints.local.is_some() {
                        return Err(MuxError::MissingSourceEndpoint);
                    }
                    if let Some(source) = &endpoints.source {
                        encode_endpoint(source, output)?;
                        if let Some(local) = &endpoints.local {
                            encode_endpoint(local, output)?;
                        }
                    }
                } else if let Some(global_id) = &metadata.global_id {
                    if target.network != Network::Udp || !metadata.option.has_data() {
                        return Err(MuxError::UnexpectedGlobalId);
                    }
                    output.extend_from_slice(global_id);
                }
            }
            SessionStatus::Keep => {
                if metadata.endpoints.is_some() {
                    return Err(MuxError::UnexpectedEndpoints);
                }
                if metadata.global_id.is_some() {
                    return Err(MuxError::UnexpectedGlobalId);
                }
                if let Some(target) = &metadata.target {
                    if target.network != Network::Udp {
                        return Err(MuxError::InvalidNetwork(target.network));
                    }
                    output.push(TARGET_NETWORK_UDP);
                    AddressCodec::Xray.encode(&target.address, target.port, output)?;
                }
            }
            SessionStatus::End | SessionStatus::KeepAlive => {
                if metadata.target.is_some() {
                    return Err(MuxError::UnexpectedTarget);
                }
                if metadata.endpoints.is_some() {
                    return Err(MuxError::UnexpectedEndpoints);
                }
                if metadata.global_id.is_some() {
                    return Err(MuxError::UnexpectedGlobalId);
                }
            }
        }
        let body_len = output.len() - body_start;
        if body_len > MAX_METADATA_SIZE {
            return Err(MuxError::MetadataTooLarge(body_len));
        }
        let length = u16::try_from(body_len).map_err(|_| MuxError::MetadataTooLarge(body_len))?;
        let Some(slot) = output.get_mut(start..start + 2) else {
            return Err(MuxError::Truncated);
        };
        slot.copy_from_slice(&length.to_be_bytes());
        Ok(())
    })();
    if result.is_err() {
        output.truncate(start);
    }
    result
}

fn encode_target(target: &Destination, output: &mut Vec<u8>) -> Result<(), MuxError> {
    let network = match target.network {
        Network::Tcp => TARGET_NETWORK_TCP,
        Network::Udp => TARGET_NETWORK_UDP,
        Network::Unix => return Err(MuxError::InvalidNetwork(Network::Unix)),
    };
    output.push(network);
    AddressCodec::Xray.encode(&target.address, target.port, output)?;
    Ok(())
}

fn encode_endpoint(endpoint: &Destination, output: &mut Vec<u8>) -> Result<(), MuxError> {
    let network = match endpoint.network {
        Network::Tcp => TARGET_NETWORK_TCP,
        Network::Udp => TARGET_NETWORK_UDP,
        Network::Unix => return Err(MuxError::InvalidNetwork(Network::Unix)),
    };
    output.push(network);
    AddressCodec::Xray.encode(&endpoint.address, endpoint.port, output)?;
    Ok(())
}

/// Decodes one metadata block from the start of `input`.
///
/// Returns the metadata and number of consumed bytes (two-byte length prefix
/// plus metadata body). `read_source_and_local` mirrors Go's
/// `FrameMetadata.Unmarshal(..., readSourceAndLocal)` reverse-mux flag.
pub fn decode_metadata(
    input: &[u8],
    read_source_and_local: bool,
) -> Result<(FrameMetadata, usize), MuxError> {
    let (length_bytes, rest) = input.split_first_chunk::<2>().ok_or(MuxError::Truncated)?;
    let length = usize::from(u16::from_be_bytes(*length_bytes));
    if length > MAX_METADATA_SIZE {
        return Err(MuxError::MetadataTooLarge(length));
    }
    let body = rest.get(..length).ok_or(MuxError::Truncated)?;
    let metadata = decode_metadata_body(body, read_source_and_local)?;
    Ok((metadata, 2 + length))
}

/// Decodes a complete frame (metadata plus optional length-prefixed payload).
///
/// The payload slice borrows from `input`; no buffer is allocated from the
/// untrusted length before bounds are checked. Trailing bytes are left for the
/// caller and reported through [`DecodedFrame::consumed`].
pub fn decode_frame<'a>(
    input: &'a [u8],
    read_source_and_local: bool,
) -> Result<DecodedFrame<'a>, MuxError> {
    let (metadata, metadata_consumed) = decode_metadata(input, read_source_and_local)?;
    if !metadata.option.has_data() {
        return Ok(DecodedFrame {
            metadata,
            payload: None,
            consumed: metadata_consumed,
        });
    }
    let rest = input.get(metadata_consumed..).ok_or(MuxError::Truncated)?;
    let (length_bytes, rest) = rest.split_first_chunk::<2>().ok_or(MuxError::Truncated)?;
    let length = usize::from(u16::from_be_bytes(*length_bytes));
    if length > MAX_FRAME_PAYLOAD_SIZE {
        return Err(MuxError::PacketTooLarge(length));
    }
    let payload = rest.get(..length).ok_or(MuxError::Truncated)?;
    let consumed = metadata_consumed
        .checked_add(2)
        .and_then(|value| value.checked_add(length))
        .ok_or(MuxError::Truncated)?;
    Ok(DecodedFrame {
        metadata,
        payload: Some(payload),
        consumed,
    })
}

fn decode_metadata_body(
    body: &[u8],
    read_source_and_local: bool,
) -> Result<FrameMetadata, MuxError> {
    let mut reader = SliceReader::new(body);
    let session_id = reader.take_u16()?;
    let status = SessionStatus::try_from(reader.take_u8()?)?;
    let option = FrameOption::from_bits(reader.take_u8()?)?;
    let mut target = None;
    let mut global_id = None;
    let mut endpoints = None;
    match status {
        SessionStatus::New => {
            let network = TargetNetwork::try_from(reader.take_u8()?)?.network();
            target = Some(read_destination(&mut reader, network)?);
            if read_source_and_local {
                let mut parsed = FrameEndpoints::default();
                if reader.remaining().first().is_some_and(|&byte| byte != 0) {
                    let network = TargetNetwork::try_from(reader.take_u8()?)?.network();
                    parsed.source = Some(read_destination(&mut reader, network)?);
                }
                if parsed.source.is_some()
                    && reader.remaining().first().is_some_and(|&byte| byte != 0)
                {
                    let network = TargetNetwork::try_from(reader.take_u8()?)?.network();
                    parsed.local = Some(read_destination(&mut reader, network)?);
                }
                endpoints = Some(parsed);
            } else if option.has_data()
                && target
                    .as_ref()
                    .is_some_and(|destination| destination.network == Network::Udp)
                && reader.remaining().len() >= 8
            {
                global_id = Some(reader.take_array::<8>()?);
            }
        }
        SessionStatus::Keep => {
            if reader.remaining().first() == Some(&TARGET_NETWORK_UDP) {
                let _ = reader.take_u8()?;
                target = Some(read_destination(&mut reader, Network::Udp)?);
            }
        }
        SessionStatus::End | SessionStatus::KeepAlive => {}
    }
    Ok(FrameMetadata {
        session_id,
        status,
        option,
        target,
        global_id,
        endpoints,
    })
}

fn read_destination(
    reader: &mut SliceReader<'_>,
    network: Network,
) -> Result<Destination, MuxError> {
    let (address, port, consumed) =
        AddressCodec::Xray
            .decode(reader.remaining())
            .map_err(|error| match error {
                AddressError::Truncated => MuxError::Truncated,
                AddressError::Type(tag) => MuxError::UnsupportedAddressType(tag),
                other => MuxError::Address(other),
            })?;
    reader.advance(consumed)?;
    Destination::new(network, address, port).map_err(MuxError::Address)
}

struct SliceReader<'a> {
    rest: &'a [u8],
}

impl<'a> SliceReader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    const fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    fn take_u8(&mut self) -> Result<u8, MuxError> {
        let (&byte, rest) = self.rest.split_first().ok_or(MuxError::Truncated)?;
        self.rest = rest;
        Ok(byte)
    }

    fn take_u16(&mut self) -> Result<u16, MuxError> {
        Ok(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], MuxError> {
        let (bytes, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(MuxError::Truncated)?;
        self.rest = rest;
        Ok(*bytes)
    }

    fn advance(&mut self, count: usize) -> Result<(), MuxError> {
        let Some(rest) = self.rest.get(count..) else {
            return Err(MuxError::Truncated);
        };
        self.rest = rest;
        Ok(())
    }
}
