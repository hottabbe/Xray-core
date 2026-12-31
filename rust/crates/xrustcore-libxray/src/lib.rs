//! Pure libXray-compatible API and helpers.
//!
//! This crate contains the safe, synchronous part of the libXray contract:
//! invoke API v3, port allocation, age support, share-link conversion,
//! GeoData counting, ping-batch input preparation and callback registration.
//! Runtime-backed operations (`testXray`, `runXray`, `stopXray` and the probe
//! execution of `pingBatch`) are intentionally stubbed with `not implemented`
//! until the runtime integration stage.

#![forbid(unsafe_code)]

pub mod age;
pub mod api;
pub mod geo;
pub mod hooks;
pub mod nodep;
pub mod share;
pub mod xray;

pub use api::{API_VERSION, invoke};
pub use hooks::{
    ProcessFindCallback, ProtectFd, TunFdProvider, probe_hray_route12, register_dialer_controller,
    register_listener_controller, register_process_finder, reset_dns, set_dns, set_tun_fd_provider,
};
pub use share::{
    convert_share_links_to_xray_json, convert_xray_json_to_share_links, decode_subscription_text,
    generate_age_key_pair,
};
