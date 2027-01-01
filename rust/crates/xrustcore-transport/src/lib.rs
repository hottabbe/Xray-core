//! Tokio byte streams and the Chimera protocol/relay.

mod address_port;
mod browser_dialer;
pub mod chimera;
mod config;
pub mod connectip;
pub mod finalmask;
mod grpc;
mod http_common;
mod http_mime;
mod hysteria;
pub mod masque;
mod mkcp;
mod quic;
pub mod raw;
mod registry;
mod stream;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use stream::{SpliceDirection, SplicePipe};
pub mod tls;
mod upgrade;
pub mod xdrive;
mod xhttp;

use std::{io, time::Duration};

pub use config::{
    FinalMask, MemoryStreamConfig, StreamConfig, TransportSettings, unified_protocol_name,
};
pub use hysteria::{
    HysteriaDatagram, HysteriaIdentity, HysteriaMasqueradeErrorHandler, HysteriaValidator,
};
pub use registry::{Transport, TransportRegistry};
pub use stream::{
    AsyncStream, BoxStream, DialContext, DialerProxy, ListenContext, Listener, PrefixedStream,
    ProxyDatagram, StreamAddr, StreamDialer, StreamListener,
};
pub use tls::SecurityType;
use xrustcore_core::DuplicateName;
use xrustcore_net::{AddressError, Network, SocketError};
use xrustcore_proto::typed_message::TypedMessageError;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("unsupported transport {0:?}")]
    UnsupportedTransport(String),
    #[error("transport {0}")]
    DuplicateTransport(#[from] DuplicateName),
    #[error("unsupported stream security {0}")]
    UnsupportedSecurity(SecurityType),
    #[error("unknown stream security {0:?}")]
    UnknownSecurity(String),
    #[error("unsupported stream network {0}")]
    UnsupportedNetwork(Network),
    #[error("dialerProxy {0:?} requires outbound redirection, which is not supported")]
    UnsupportedDialerProxy(String),
    #[error("unsupported transport setting: {0}")]
    UnsupportedSetting(&'static str),
    #[error("invalid FinalMask: {0}")]
    InvalidMask(&'static str),
    #[error("invalid FinalMask: {0}")]
    CustomExpression(String),
    #[error("invalid FinalMask GeoIP asset: {0}")]
    GeoIpAsset(String),
    #[error("invalid stream configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid TLS certificate or key: {0}")]
    Certificate(String),
    #[error("invalid REALITY settings: {0}")]
    RealityConfig(#[source] xrustcore_tls::Error),
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(#[source] io::Error),
    #[error("HTTP upgrade failed: {0}")]
    Upgrade(&'static str),
    #[error("HTTP request rejected: HTTP {0}")]
    HttpStatus(u16),
    #[error("HTTP/2 transport: {0}")]
    Http2(#[from] h2::Error),
    #[error("QUIC connection: {0}")]
    Quic(#[from] quinn::ConnectionError),
    #[error("HTTP/3 connection: {0}")]
    Http3(#[from] h3::error::ConnectionError),
    #[error("HTTP/3 stream: {0}")]
    Http3Stream(#[from] h3::error::StreamError),
    #[error("Chimera: {0}")]
    Chimera(&'static str),
    #[error("XHTTP transport: {0}")]
    Xhttp(#[from] hyper::Error),
    #[error("gRPC protocol: {0}")]
    Grpc(&'static str),
    #[error("truncated gRPC message")]
    GrpcTruncated,
    #[error("gRPC status {code}: {message}")]
    GrpcStatus { code: u32, message: String },
    #[error("transport task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("invalid stream address: {0}")]
    InvalidAddress(#[from] AddressError),
    #[error(transparent)]
    TypedMessage(#[from] TypedMessageError),
    #[error(transparent)]
    ConnectIp(#[from] crate::connectip::ConnectIpError),
    #[error("transport operation cancelled")]
    Cancelled,
    #[error("transport operation timed out after {0:?}")]
    TimedOut(Duration),
    #[error(transparent)]
    Socket(SocketError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<SocketError> for TransportError {
    fn from(error: SocketError) -> Self {
        match error {
            SocketError::TimedOut { timeout, .. } => Self::TimedOut(timeout),
            other => Self::Socket(other),
        }
    }
}
