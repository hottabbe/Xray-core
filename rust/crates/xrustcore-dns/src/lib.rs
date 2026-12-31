//! DNS messages and a UDP/TCP/DoT/DoH/DoQ resolver.

pub mod client;
mod doh;
mod doq;
mod event;
pub mod fakedns;
mod routes;
mod tcp_pool;
mod tls;
mod upstream;
pub mod wire;

use std::io;

use thiserror::Error;
use xrustcore_net::SocketError;

pub use client::{
    DnsClient, DnsClientConfig, DnsCore, DnsScript, DomainStrategy, HostMapping, HostValue,
    NameServer, lookup_system_records,
};
pub use event::{DnsEvent, DnsEventSink, DnsStatus};
pub use fakedns::{FakeDnsEngine, FakeDnsError, FakeDnsHolder, FakeDnsPool, FakeDnsPoolConfig};
pub use routes::check_routes;
pub use tcp_pool::TcpPoolConfig;
pub use upstream::{DnsDatagram, DnsStream, UpstreamDispatcher};
use wire::RCode;

/// Wire, configuration, or resolution failure.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("DNS message is truncated")]
    Truncated,
    #[error("DNS message exceeds 65535 bytes or a section count exceeds 65535")]
    MessageTooLarge,
    #[error("invalid DNS name")]
    InvalidName,
    #[error("invalid DNS compression pointer")]
    InvalidCompression,
    #[error("invalid DNS record data")]
    InvalidRecordData,
    #[error("trailing bytes after DNS message")]
    TrailingBytes,
    #[error("invalid DNS nameserver destination")]
    InvalidNameServer,
    #[error("invalid DNS nameserver URL: {0}")]
    InvalidNameServerUrl(&'static str),
    #[error("unsupported DNS nameserver scheme")]
    UnsupportedNameServerScheme,
    #[error("DNS over HTTPS server returned HTTP status {0}")]
    HttpStatus(u16),
    #[error("invalid or excessive DNS over HTTPS redirect")]
    HttpRedirect,
    #[error("DNS over HTTPS response has an unexpected content type")]
    InvalidContentType,
    #[error("DNS TLS error: {0}")]
    Tls(String),
    #[error("DNS over QUIC error: {0}")]
    Quic(String),
    #[error("no DNS nameservers configured")]
    NoNameServers,
    #[error("DNS response does not match the query")]
    ResponseMismatch,
    #[error("DNS response was truncated over TCP")]
    TruncatedTcpResponse,
    #[error("DNS response code {0:?}")]
    ResponseCode(RCode),
    #[error("DNS response has no matching addresses")]
    NoRecords,
    #[error("FakeDNS lookup failed: {0}")]
    FakeDns(#[from] FakeDnsError),
    #[error("invalid or too long DNS CNAME chain")]
    InvalidCnameChain,
    #[error("DNS attempt timed out")]
    Timeout,
    #[error("DNS socket error: {0}")]
    Socket(#[from] SocketError),
    #[error("DNS I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Script(String),
}
