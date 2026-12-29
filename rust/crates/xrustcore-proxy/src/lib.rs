//! Pure wire codecs for Xray proxy protocols.
//!
//! This crate contains framing and header codecs without network I/O or
//! runtime configuration. M3 currently provides VLESS request/response headers
//! and VLESS UDP length framing.

pub mod vless;
