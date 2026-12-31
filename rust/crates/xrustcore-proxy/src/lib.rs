//! Wire codecs and asynchronous proxy handlers for Xray protocols.
//!
//! This crate contains framing and header codecs for VLESS, VMess, Trojan,
//! Shadowsocks legacy AEAD, Shadowsocks 2022 (SIP022), SOCKS4/4a/5 and
//! HTTP/1.x proxy messages, asynchronous SOCKS5/HTTP CONNECT and SOCKS5 UDP
//! ASSOCIATE outbound client helpers, and asynchronous SOCKS5/HTTP/VLESS/VMess/
//! Trojan and Shadowsocks (legacy AEAD and SIP022) TCP handlers, SS2022 relay
//! TCP/UDP handlers, legacy/SS2022 UDP server loops and client helpers,
//! Hysteria v2 TCP/UDP (including VMess with UDP and Mux), VLESS Reverse Proxy
//! (intranet workers and public portal),
//! VLESS Encryption, XTLS Vision (pure primitives and async VLESS TCP
//! handlers) and the connector abstraction.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod account;
pub mod connector;
pub mod http;
pub mod hysteria;
pub mod masque;
mod relay;
pub mod shadowsocks;
pub mod shadowsocks_2022;
pub mod socks;
pub mod trojan;
pub mod udp;
pub mod vless;
pub mod vmess;
pub mod xudp;

pub use connector::{AsyncStream, BoxStream, Connector, DirectConnector, ProxyError};
pub use http::{
    HttpProxyClientConfig, HttpProxyConfigError, HttpProxyError, MAX_HTTP_PROXY_HEAD_BYTES,
    connect_http_proxy, connect_http_proxy_with_timeout,
};
pub use hysteria::{
    HysteriaClientConfig, HysteriaConfigError, HysteriaServerConfig, HysteriaUdpSession,
    HysteriaUser, connect_hysteria, connect_hysteria_udp, connect_hysteria_with_early_data,
    handle_hysteria, handle_hysteria_udp,
};
pub use masque::{
    MasqueAuthenticator, MasqueClientTunnel, MasqueError, MasqueProxyConfig, MasqueProxyServer,
    MasqueServerConfig, MasqueServerHandler, MasqueUser, MasqueUsers, auth_request_filter,
    unauthorized_reject,
};
pub use shadowsocks::{
    ShadowsocksClientConfig, ShadowsocksConfigError, ShadowsocksServerConfig, ShadowsocksStream,
    ShadowsocksUdpClient, ShadowsocksUser, connect_shadowsocks, connect_shadowsocks_udp,
    connect_shadowsocks_udp_with_config, connect_shadowsocks_udp_with_socket,
    connect_shadowsocks_with_config, connect_shadowsocks_with_config_and_early_data,
    connect_shadowsocks_with_early_data, decode_shadowsocks_udp_request,
    encode_shadowsocks_udp_response, handle_shadowsocks, serve_shadowsocks, serve_shadowsocks_udp,
};
pub use shadowsocks_2022::{
    MAX_RELAY_UDP_SESSIONS, RewrittenRelayUdpPacket, Shadowsocks2022ClientConfig,
    Shadowsocks2022ConfigError, Shadowsocks2022RelayConfig, Shadowsocks2022RelayDestination,
    Shadowsocks2022ServerConfig, Shadowsocks2022Stream, Shadowsocks2022UdpClient,
    Shadowsocks2022User, connect_shadowsocks_2022, connect_shadowsocks_2022_with_config,
    connect_shadowsocks_2022_with_config_and_early_data, connect_shadowsocks_2022_with_early_data,
    connect_shadowsocks_udp_2022, connect_shadowsocks_udp_2022_with_config,
    connect_shadowsocks_udp_2022_with_socket, handle_shadowsocks_2022,
    handle_shadowsocks_2022_relay, rewrite_shadowsocks_2022_relay_udp_packet,
    serve_shadowsocks_2022, serve_shadowsocks_2022_relay, serve_shadowsocks_2022_relay_udp,
    serve_shadowsocks_2022_udp,
};
pub use socks::{
    Socks5ClientConfig, Socks5UdpClient, SocksClientConfigError, SocksError, connect_socks5,
    connect_socks5_udp, connect_socks5_udp_with_stream, connect_socks5_udp_with_timeout,
    connect_socks5_with_timeout,
};
pub use trojan::{
    MAX_REQUEST_HEADER_LEN, MAX_UDP_FRAME_LEN, TrojanClientConfig, TrojanConfigError,
    TrojanServerConfig, TrojanUdpStream, TrojanUser, UdpFrameReader, connect_trojan,
    connect_trojan_udp, connect_trojan_with_early_data, handle_trojan, handle_trojan_with_fallback,
    handle_trojan_with_fallback_connector, handle_trojan_with_udp_and_fallback_connector,
    write_udp_frame,
};
pub use udp::{UdpConnector, UdpSession};
pub use vless::{
    ConnectorDispatcher, Control, ControlState, DirectFallbackConnector, DirectUdpConnector,
    FallbackConfig, FallbackConnector, FallbackError, FallbackMetadata, FallbackRequest,
    FallbackTable, FallbackTarget, FrameEndpoints, INTERNAL_DOMAIN, IntranetConfig,
    IntranetDispatcher, IntranetHandle, IntranetWorker, PolicyTimeoutStream, PolicyTimeouts,
    ProxyMuxConnector, ProxyProtocolVersion, PublicConfig, PublicPortal, PublicPortalStats,
    ReverseError, ReverseRequest, ReverseSessionStream, VlessMuxClient, VlessStream,
    VlessUdpStream, connect_vless_mux, connect_vless_mux_with_options, connect_vless_udp,
    connect_vless_with_flow, control_is_active, decode_control, encode_control,
    handle_vless_with_fallback, handle_vless_with_fallback_connector, random_control,
    serve_intranet, spawn_intranet,
};
pub use vmess::{
    OptimisticVmessMuxClient, VmessBodyKeys, VmessBodyReader, VmessBodyWriter, VmessClientConfig,
    VmessConfigError, VmessHandshakeInputs, VmessMuxClient, VmessPacketReader, VmessPacketWriter,
    VmessReplay, VmessServerConfig, VmessStream, VmessUdpStream, VmessUser, connect_vmess,
    connect_vmess_mux, connect_vmess_mux_optimistic, connect_vmess_mux_with_options,
    connect_vmess_optimistic, connect_vmess_udp, connect_vmess_udp_optimistic,
    connect_vmess_udp_with_early_data, connect_vmess_udp_with_early_packets,
    connect_vmess_with_early_data, connect_vmess_with_inputs,
    connect_vmess_with_inputs_and_early_data, default_client_option, handle_vmess, serve_vmess,
};
pub use xudp::{
    GlobalId, XUDP_BASE_KEY_ENV, XUDP_GLOBAL_ID_LEN, XUDP_SOURCE_INBOUND_NAMES, XudpConfigError,
    XudpGlobalIdGenerator, decode_base_key, inbound_uses_xudp_global_id,
};

use std::{future::Future, time::Duration};

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_RELAY_TIMEOUT: Duration = Duration::from_secs(300);

async fn timed<T>(
    duration: Duration,
    phase: &'static str,
    operation: impl Future<Output = Result<T, ProxyError>>,
) -> Result<T, ProxyError> {
    tokio::time::timeout(duration, operation)
        .await
        .map_err(|_| ProxyError::Timeout(phase))?
}
