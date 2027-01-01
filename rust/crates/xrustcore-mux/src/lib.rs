//! Mux.cool wire codecs and async multiplexing session layer.
//!
//! The codecs in [`frame`] and [`xudp`] implement the frame metadata and data
//! framing used by `proxy/vless/multiplex` and `common/xudp`. The [`session`]
//! module plus [`client`]/[`server`] add a bounded, cancellable asynchronous
//! mux.cool carrier (logical streams over one byte stream) and XUDP datagram
//! sessions ([`MuxUdpSocket`], [`UdpConnector`]) without runtime or VLESS
//! integration.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod client;
pub mod frame;
pub mod server;
pub mod session;
pub mod udp;
pub mod xudp;

pub use client::MuxClient;
pub use frame::{
    DecodedFrame, FrameEndpoints, FrameMetadata, FrameOption, MAX_FRAME_PAYLOAD_SIZE,
    MAX_METADATA_SIZE, MuxError, OPTION_DATA, OPTION_ERROR, SESSION_STATUS_END,
    SESSION_STATUS_KEEP, SESSION_STATUS_KEEP_ALIVE, SESSION_STATUS_NEW, SessionStatus,
    TARGET_NETWORK_TCP, TARGET_NETWORK_UDP, TargetNetwork, decode_frame, decode_metadata,
    encode_frame, encode_metadata,
};
pub use server::{MuxServer, serve_mux, serve_mux_with_udp};
pub use session::{
    AsyncStream, BoxStream, DEFAULT_XUDP_BUFFER_BYTES, MuxCloseReason, MuxConnector, MuxOptions,
    MuxSessionError, MuxStream, StreamLimit, XudpProxyUdp443,
};
pub use tokio_util::sync::CancellationToken;
pub use udp::{
    BoxUdpSession, MuxUdpSocket, UdpConnector, UdpSession, XudpEndpoint, XudpFlowHandle,
    XudpManager, XudpManagerConfig, new_xudp_binding_id,
};
pub use xudp::{MAX_XUDP_PAYLOAD, XUDP_GLOBAL_ID_LEN, validate_xudp_payload};
