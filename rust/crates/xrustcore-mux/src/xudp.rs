//! XUDP packet framing built on mux.cool metadata.
//!
//! Go `common/xudp.PacketWriter` emits mux.cool New/Keep frames with fixed
//! session ID zero and OptionData. The metadata carries an initial UDP target
//! plus an eight-byte global ID on New, and an optional UDP target on Keep.
//! The payload is always preceded by a two-byte big-endian length.

use xrustcore_net::{Destination, Network};

use crate::frame::{
    self, DecodedFrame, FrameMetadata, FrameOption, MAX_FRAME_PAYLOAD_SIZE, MuxError, SessionStatus,
};

/// Session ID used by single-stream XUDP packet writers.
pub const XUDP_SESSION_ID: u16 = 0;
/// Global ID length in bytes.
pub const XUDP_GLOBAL_ID_LEN: usize = 8;
/// Maximum payload written by the Go XUDP packet writer (`buf.Size - 666`).
pub const MAX_XUDP_PAYLOAD: usize = MAX_FRAME_PAYLOAD_SIZE - 666;

/// Encodes an XUDP New packet (initial UDP destination and global ID).
///
/// Mirrors the first packet written by Go `xudp.PacketWriter`: status New,
/// option Data, session ID zero, network UDP, port-then-address and eight-byte
/// global ID, followed by the length-prefixed payload.
pub fn encode_new(
    destination: &Destination,
    global_id: [u8; XUDP_GLOBAL_ID_LEN],
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), MuxError> {
    validate_payload(payload)?;
    if destination.network != Network::Udp {
        return Err(MuxError::InvalidNetwork(destination.network));
    }
    let metadata = FrameMetadata {
        session_id: XUDP_SESSION_ID,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(destination.clone()),
        global_id: Some(global_id),
        endpoints: None,
    };
    frame::encode_frame(&metadata, Some(payload), output)
}

/// Encodes an XUDP Keep packet with an optional UDP target.
///
/// Mirrors subsequent packets written by Go `xudp.PacketWriter`: status Keep,
/// option Data, session ID zero, and either a UDP target (network byte 2 plus
/// port-then-address) or no target when the destination is unchanged.
pub fn encode_keep(
    target: Option<&Destination>,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), MuxError> {
    validate_payload(payload)?;
    if let Some(destination) = target
        && destination.network != Network::Udp
    {
        return Err(MuxError::InvalidNetwork(destination.network));
    }
    let metadata = FrameMetadata {
        session_id: XUDP_SESSION_ID,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        target: target.cloned(),
        global_id: None,
        endpoints: None,
    };
    frame::encode_frame(&metadata, Some(payload), output)
}

/// Decodes one XUDP/mux frame, borrowing its payload from `input`.
pub fn decode_packet(input: &[u8]) -> Result<DecodedFrame<'_>, MuxError> {
    frame::decode_frame(input, false)
}

/// Stateful XUDP writer matching Go `common/xudp.PacketWriter`.
///
/// The first packet becomes New only when the writer is constructed with a UDP
/// initial destination; all later packets (or every packet for a non-UDP
/// initial destination) are Keep frames. As in Go, the target argument is not
/// used by the initial New packet.
#[derive(Clone, Debug)]
pub struct XudpPacketWriter {
    initial_destination: Option<Destination>,
    global_id: [u8; XUDP_GLOBAL_ID_LEN],
}

impl XudpPacketWriter {
    /// Creates a writer with the initial destination and global ID.
    pub fn new(initial_destination: Destination, global_id: [u8; XUDP_GLOBAL_ID_LEN]) -> Self {
        let initial_destination = if initial_destination.network == Network::Udp {
            Some(initial_destination)
        } else {
            None
        };
        Self {
            initial_destination,
            global_id,
        }
    }

    /// Encodes one packet, appending the frame to `output`.
    ///
    /// Empty payloads and payloads larger than [`MAX_XUDP_PAYLOAD`] are
    /// rejected; Go's writer silently skips them. On error, the writer state
    /// and `output` remain unchanged.
    pub fn write_packet(
        &mut self,
        target: Option<&Destination>,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), MuxError> {
        validate_payload(payload)?;
        let start = output.len();
        if let Some(destination) = self.initial_destination.clone() {
            encode_new(&destination, self.global_id, payload, output)?;
            self.initial_destination = None;
        } else {
            encode_keep(target, payload, output)?;
        }
        if output.len() < start {
            output.truncate(start);
            return Err(MuxError::Truncated);
        }
        Ok(())
    }
}

/// Validates one XUDP datagram payload.
///
/// Matches Go's `common/xudp.PacketWriter` limit: empty payloads and payloads
/// larger than [`MAX_XUDP_PAYLOAD`] (7526 bytes, leaving room for metadata and
/// the two-byte length prefix inside an 8192-byte mux payload) are rejected.
pub fn validate_xudp_payload(payload: &[u8]) -> Result<(), MuxError> {
    if payload.is_empty() {
        return Err(MuxError::EmptyPayload);
    }
    if payload.len() > MAX_XUDP_PAYLOAD {
        return Err(MuxError::PacketTooLarge(payload.len()));
    }
    Ok(())
}

fn validate_payload(payload: &[u8]) -> Result<(), MuxError> {
    validate_xudp_payload(payload)
}
