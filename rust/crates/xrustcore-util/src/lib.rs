//! Shared Xray identifiers, encodings, OS randomness and environment settings.

pub mod base64;
pub mod browser;
pub mod http;
pub mod input;
pub mod padding;
pub mod platform;
mod random;
mod uuid;

pub use platform::PlatformEnv;
pub use random::{fill_random, random_between, random_bytes, random_nonzero_u16};
pub use uuid::{ParseUuidError, Uuid};

/// Whether a header's value should be omitted from diagnostic output.
pub fn is_sensitive_header(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "hysteria-auth",
        "x-api-key",
        "x-auth-token",
        "x-amz-security-token",
        "cf-access-client-secret",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}
