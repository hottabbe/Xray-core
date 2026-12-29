use xrustcore_net::AddressError;

/// Errors returned by HTTP proxy message codecs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HttpError {
    /// The input ended before a complete HTTP message head.
    #[error("truncated HTTP message")]
    Truncated,
    /// A line used a bare CR or LF instead of CRLF.
    #[error("invalid HTTP line ending")]
    InvalidLineEnding,
    /// The request line exceeded the 8 KiB limit.
    #[error("HTTP request line exceeds 8192 bytes")]
    RequestLineTooLong,
    /// The status line exceeded the 8 KiB limit.
    #[error("HTTP status line exceeds 8192 bytes")]
    StatusLineTooLong,
    /// The header block exceeded the 64 KiB limit.
    #[error("HTTP headers exceed 65536 bytes")]
    HeadersTooLarge,
    /// More than the maximum number of header fields were present.
    #[error("too many HTTP headers (maximum 512)")]
    TooManyHeaders,
    /// The request line is malformed.
    #[error("malformed HTTP request line")]
    InvalidRequestLine,
    /// The HTTP version is not 1.0 or 1.1.
    #[error("unsupported HTTP version")]
    UnsupportedHttpVersion,
    /// The status line is malformed.
    #[error("malformed HTTP status line")]
    InvalidStatusLine,
    /// The status code is outside the valid range.
    #[error("invalid HTTP status code {0}")]
    InvalidStatusCode(u16),
    /// The reason phrase contains invalid characters.
    #[error("invalid HTTP reason phrase")]
    InvalidReason,
    /// A header line has no colon or is otherwise malformed.
    #[error("malformed HTTP header line")]
    InvalidHeaderLine,
    /// A header name is empty or contains non-token characters.
    #[error("invalid HTTP header name")]
    InvalidHeaderName,
    /// A header value contains control characters or is not valid UTF-8.
    #[error("invalid HTTP header value")]
    InvalidHeaderValue,
    /// More than one Host header was present.
    #[error("duplicate Host header")]
    DuplicateHost,
    /// The request target is malformed or unsupported.
    #[error("malformed request target")]
    InvalidRequestTarget,
    /// A CONNECT authority-form target omitted the port.
    #[error("missing port in authority")]
    MissingPort,
    /// An absolute-form request used a scheme other than `http`.
    #[error("unsupported URI scheme: {0}")]
    UnsupportedScheme(String),
    /// An origin-form request has no Host header.
    #[error("missing Host header")]
    MissingHost,
    /// An HTTP method is empty or contains non-token characters.
    #[error("invalid HTTP method")]
    InvalidMethod,
    /// A request path is empty, relative, or contains invalid characters.
    #[error("invalid request path")]
    InvalidPath,
    /// Basic authentication was expected but another scheme was supplied.
    #[error("unsupported HTTP authorization scheme")]
    UnsupportedAuthScheme,
    /// The Basic credentials are not valid Base64.
    #[error("invalid base64 in Basic authorization: {0}")]
    InvalidBase64(String),
    /// The decoded Basic credentials do not contain `:`.
    #[error("Basic authorization is missing ':'")]
    MissingAuthSeparator,
    /// A decoded text field is not valid UTF-8.
    #[error("invalid UTF-8 in {0}")]
    InvalidUtf8(&'static str),
    /// A host, port or address field is invalid.
    #[error(transparent)]
    Address(#[from] AddressError),
}
