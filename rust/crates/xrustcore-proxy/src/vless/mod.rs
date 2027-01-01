//! VLESS wire codecs, encryption, UUID helpers, fallback, TCP (with XTLS
//! Vision)/UDP/Mux and reverse handlers.

pub mod capabilities;
pub mod client;
mod encoding;
pub mod encryption;
pub mod fallback;
pub mod mux;
pub mod policy;
pub mod reverse;
pub mod server;
mod uuid;
pub mod vision;
pub mod xudp;

pub use client::{
    VlessClientConfig, VlessStream, VlessUdpStream, connect_vless, connect_vless_udp,
    connect_vless_with_flow,
};
pub use encoding::{
    Addons, MAX_ADDONS_LEN, MAX_UDP_PAYLOAD, RequestCommand, RequestHeader, ResponseHeader,
    VLESS_VERSION, VlessError, XRV_FLOW, decode_request_header,
    decode_request_header_with_extension, decode_response_header,
    decode_response_header_negotiated, decode_response_header_with_extension, decode_udp_packet,
    encode_request_header, encode_request_header_with_extension, encode_response_header,
    encode_response_header_with_extension, encode_udp_packet,
};
pub use fallback::{
    DirectFallbackConnector, FallbackConfig, FallbackConnector, FallbackError, FallbackMetadata,
    FallbackRequest, FallbackTable, FallbackTarget, PROXY_V2_SIGNATURE, ProxyProtocolVersion,
    http_request_path,
};
pub use mux::{
    DirectUdpConnector, ProxyMuxConnector, VlessMuxClient, connect_vless_mux,
    connect_vless_mux_with_options,
};
pub use policy::{PolicyTimeoutStream, PolicyTimeouts};
pub use reverse::{
    ConnectorDispatcher, Control, ControlState, FrameEndpoints, INTERNAL_DOMAIN, IntranetConfig,
    IntranetDispatcher, IntranetHandle, IntranetWorker, PublicConfig, PublicPortal,
    PublicPortalStats, ReverseError, ReverseRequest, ReverseSessionStream, ReverseUdpSocket,
    control_is_active, decode_control, encode_control, random_control, serve_intranet,
    spawn_intranet,
};
pub use server::{
    VlessServerConfig, VlessUser, handle_vless, handle_vless_with_fallback,
    handle_vless_with_fallback_connector,
};
pub use uuid::{Uuid, UuidError};
pub use xrustcore_mux::{MuxClient, MuxOptions, MuxSessionError, MuxStream, StreamLimit};
#[cfg(any(target_os = "linux", target_os = "android"))]
mod splice;
