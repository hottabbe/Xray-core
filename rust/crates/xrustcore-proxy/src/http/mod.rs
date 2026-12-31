//! HTTP/1.x proxy message codecs, server handler and CONNECT clients.
//!
//! Parses and encodes HTTP/1.0 and HTTP/1.1 proxy requests (CONNECT and
//! absolute-form plain HTTP), responses, headers and Basic proxy
//! authentication. Asynchronous I/O lives in [`server`] (CONNECT and plain
//! HTTP inbound), [`client`] (HTTP/1.x CONNECT outbound), and
//! [`client_h2`] (HTTP/2 CONNECT outbound).

mod auth;
pub mod client;
pub mod client_h2;
mod error;
mod headers;
mod parse;
mod request;
mod response;
pub mod server;

use std::fmt;

use xrustcore_net::Port;

pub(crate) use auth::constant_time_eq;
pub use auth::{
    BasicAuth, encode_basic_authorization, parse_basic_authorization, verify_basic_authorization,
};
pub use client::{
    HttpProxyClientConfig, HttpProxyConfigError, HttpProxyError, MAX_HTTP_PROXY_HEAD_BYTES,
    connect_http_proxy, connect_http_proxy_with_timeout,
};
pub use error::HttpError;
pub use headers::{Header, Headers};
pub use request::{
    HttpRequest, RequestTarget, decode_request, encode_absolute_request, encode_connect_request,
    encode_request,
};
pub use response::{HttpResponse, decode_response, encode_response};

/// Maximum HTTP request line length (8 KiB).
pub const MAX_REQUEST_LINE_LEN: usize = 8 * 1024;
/// Maximum HTTP status line length (8 KiB).
pub const MAX_STATUS_LINE_LEN: usize = 8 * 1024;
/// Maximum total HTTP header block size (64 KiB).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum number of HTTP header fields.
pub const MAX_HEADER_COUNT: usize = 512;
/// Maximum length of one chunk-size line, including chunk extensions (8 KiB).
pub const MAX_CHUNK_LINE_LEN: usize = 8 * 1024;
/// Default HTTP proxy destination port.
pub const HTTP_DEFAULT_PORT: Port = Port::new(80);

/// Supported HTTP/1.x protocol versions.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HttpVersion {
    /// HTTP/1.0.
    Http10,
    /// HTTP/1.1.
    Http11,
}

impl HttpVersion {
    /// Returns the `HTTP/x.y` wire text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }

    /// Parses `HTTP/1.0` or `HTTP/1.1`.
    pub fn parse(value: &str) -> Result<Self, HttpError> {
        match value {
            "HTTP/1.0" => Ok(Self::Http10),
            "HTTP/1.1" => Ok(Self::Http11),
            _ => Err(HttpError::UnsupportedHttpVersion),
        }
    }
}

impl fmt::Display for HttpVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn write_atomic(
    output: &mut Vec<u8>,
    write: impl FnOnce(&mut Vec<u8>) -> Result<(), HttpError>,
) -> Result<(), HttpError> {
    let start = output.len();
    let result = write(output);
    if result.is_err() {
        output.truncate(start);
    }
    result
}
