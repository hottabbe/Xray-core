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
use xrustcore_net::{AddressAttempt, AddressAttempts, SocketError};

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
    /// Retained for API compatibility; DoH accepts any response media type.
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

impl DnsError {
    // Sharing a fetch shouldn't change the error variant a caller sees.
    fn clone_shared(&self) -> Self {
        match self {
            Self::Truncated => Self::Truncated,
            Self::MessageTooLarge => Self::MessageTooLarge,
            Self::InvalidName => Self::InvalidName,
            Self::InvalidCompression => Self::InvalidCompression,
            Self::InvalidRecordData => Self::InvalidRecordData,
            Self::TrailingBytes => Self::TrailingBytes,
            Self::InvalidNameServer => Self::InvalidNameServer,
            Self::InvalidNameServerUrl(error) => Self::InvalidNameServerUrl(error),
            Self::UnsupportedNameServerScheme => Self::UnsupportedNameServerScheme,
            Self::HttpStatus(status) => Self::HttpStatus(*status),
            Self::HttpRedirect => Self::HttpRedirect,
            Self::InvalidContentType => Self::InvalidContentType,
            Self::Tls(error) => Self::Tls(error.clone()),
            Self::Quic(error) => Self::Quic(error.clone()),
            Self::NoNameServers => Self::NoNameServers,
            Self::ResponseMismatch => Self::ResponseMismatch,
            Self::TruncatedTcpResponse => Self::TruncatedTcpResponse,
            Self::ResponseCode(code) => Self::ResponseCode(*code),
            Self::NoRecords => Self::NoRecords,
            Self::FakeDns(error) => Self::FakeDns(error.clone()),
            Self::InvalidCnameChain => Self::InvalidCnameChain,
            Self::Timeout => Self::Timeout,
            Self::Socket(error) => Self::Socket(clone_socket_error(error)),
            Self::Io(error) => Self::Io(clone_io_error(error)),
            Self::Script(error) => Self::Script(error.clone()),
        }
    }
}

fn clone_socket_error(error: &SocketError) -> SocketError {
    match error {
        SocketError::InvalidEndpoint {
            destination,
            reason,
        } => SocketError::InvalidEndpoint {
            destination: destination.clone(),
            reason,
        },
        SocketError::Resolve {
            destination,
            source,
        } => SocketError::Resolve {
            destination: destination.clone(),
            source: clone_io_error(source),
        },
        SocketError::NoAddresses(destination) => SocketError::NoAddresses(destination.clone()),
        SocketError::AttemptsFailed {
            operation,
            destination,
            attempts,
        } => SocketError::AttemptsFailed {
            operation,
            destination: destination.clone(),
            attempts: AddressAttempts(
                attempts
                    .0
                    .iter()
                    .map(|attempt| AddressAttempt {
                        address: attempt.address,
                        source: clone_io_error(&attempt.source),
                    })
                    .collect(),
            ),
        },
        SocketError::TimedOut {
            destination,
            timeout,
        } => SocketError::TimedOut {
            destination: destination.clone(),
            timeout: *timeout,
        },
        SocketError::InvalidOption { option, reason } => SocketError::InvalidOption {
            option,
            reason: reason.clone(),
        },
        SocketError::UnsupportedOption { option } => SocketError::UnsupportedOption { option },
    }
}

fn clone_io_error(error: &io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(error.kind(), error.to_string()),
    }
}
