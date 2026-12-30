//! DNS messages and a direct UDP/TCP resolver.

pub mod client;
pub mod fakedns;
mod tcp_pool;
pub mod wire;

use std::io;

use thiserror::Error;
use xrustcore_net::SocketError;

pub use client::{DnsClient, DnsClientConfig, DomainStrategy, HostMapping, HostValue, NameServer};
pub use fakedns::{FakeDnsEngine, FakeDnsError, FakeDnsHolder, FakeDnsPool, FakeDnsPoolConfig};
pub use tcp_pool::TcpPoolConfig;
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
}
