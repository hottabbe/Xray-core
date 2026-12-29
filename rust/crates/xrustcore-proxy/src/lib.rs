//! Pure wire codecs for Xray proxy protocols.
//!
//! This crate contains framing and header codecs without network I/O or
//! runtime configuration. Currently it provides VLESS request/response headers
//! and UDP framing, SOCKS4/4a/5 messages and HTTP/1.x proxy messages.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod http;
pub mod socks;
pub mod vless;
