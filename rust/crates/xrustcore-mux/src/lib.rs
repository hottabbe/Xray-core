//! Pure mux.cool and XUDP wire codecs.
//!
//! The codecs implement the frame metadata and data framing used by
//! `proxy/vless/multiplex` and `common/xudp` without network I/O or session
//! management.

pub mod frame;
pub mod xudp;

pub use frame::{
    DecodedFrame, FrameEndpoints, FrameMetadata, FrameOption, MAX_FRAME_PAYLOAD_SIZE,
    MAX_METADATA_SIZE, MuxError, OPTION_DATA, OPTION_ERROR, SESSION_STATUS_END,
    SESSION_STATUS_KEEP, SESSION_STATUS_KEEP_ALIVE, SESSION_STATUS_NEW, SessionStatus,
    TARGET_NETWORK_TCP, TARGET_NETWORK_UDP, TargetNetwork, decode_frame, decode_metadata,
    encode_frame, encode_metadata,
};
