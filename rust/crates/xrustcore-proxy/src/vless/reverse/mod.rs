//! VLESS Reverse Proxy: intranet workers and the public portal.
//!
//! The implementation follows Go `proxy/vless/reverse`:
//!
//! - An **intranet worker** keeps outgoing VLESS connections with the `Rvs`
//!   command (`0x04`) open to a public endpoint. Each physical connection is a
//!   reverse mux.cool carrier where the public side opens logical sessions.
//! - The **public portal** accepts those `Rvs` carriers, keeps them in a pool
//!   per reverse tag, sends `Control` heartbeat messages on the special
//!   `reverse` UDP session and admits user traffic to the least loaded active
//!   worker as new mux.cool sessions carrying the target and the user's
//!   source/local endpoints.
//! - On the intranet side, non-control sessions are dispatched to local
//!   targets through [`IntranetDispatcher`] (for example
//!   [`ConnectorDispatcher`] wrapping a [`crate::Connector`]).
//!
//! TLS/REALITY and other transports wrap the physical stream outside this
//! module. The public side integrates with [`crate::vless::handle_vless`] via
//! [`crate::vless::VlessServerConfig::reverse_portals`] and
//! [`crate::vless::VlessUser::reverse_tag`].

mod control;
mod intranet;
mod mux;
mod public;

use std::io;

use xrustcore_mux::MuxError;

pub use control::{
    Control, ControlState, INTERNAL_DOMAIN, control_is_active, decode_control, encode_control,
    random_control,
};
pub use intranet::{
    ConnectorDispatcher, IntranetConfig, IntranetDispatcher, IntranetHandle, IntranetWorker,
    ReverseRequest, connect_vless_reverse, serve_intranet, spawn_intranet,
};
pub use mux::{ReverseSessionStream, ReverseUdpSocket};
pub use public::{PublicConfig, PublicPortal, PublicPortalStats};
pub use xrustcore_mux::FrameEndpoints;

/// Errors returned by the VLESS reverse proxy layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReverseError {
    /// Invalid reverse configuration (empty tag, invalid server target...).
    #[error("invalid reverse configuration: {0}")]
    Config(String),
    /// A request was rejected by reverse-mode policy.
    #[error("reverse request rejected: {0}")]
    Rejected(String),
    /// The VLESS user references a reverse tag with no configured portal.
    #[error("reverse portal {0:?} is not configured")]
    UnknownPortal(String),
    /// A Control protobuf message could not be decoded.
    #[error("invalid reverse control message: {0}")]
    Control(String),
    /// A reverse mux.cool frame or session transition was invalid.
    #[error("reverse mux protocol error: {0}")]
    Protocol(String),
    /// The reverse carrier is closed or shutting down.
    #[error("reverse carrier is closed: {0}")]
    Closed(String),
    /// The carrier reached its configured active-session limit.
    #[error("reverse carrier stream limit reached")]
    StreamLimit,
    /// No free 16-bit mux session identifier remains (or the client reuse
    /// counter reached 65535).
    #[error("reverse carrier session id space exhausted")]
    SessionIdExhausted,
    /// No portal worker is currently able to accept a session.
    #[error("no active reverse workers for portal {0:?}")]
    NoWorkers(String),
    /// The operating system random source failed while generating a Control
    /// heartbeat.
    #[error("reverse random source failed: {0}")]
    Random(String),
    /// A background task could not be joined.
    #[error("reverse task failed: {0}")]
    Task(String),
    /// mux.cool frame codec error.
    #[error(transparent)]
    Mux(#[from] MuxError),
    /// VLESS header codec/handshake error.
    #[error(transparent)]
    Vless(#[from] crate::vless::VlessError),
    /// Underlying byte-stream I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
}
