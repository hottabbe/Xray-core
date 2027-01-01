//! Safe libXray-compatible API and runtime glue.
//!
//! This crate implements the libXray invoke API v3, port allocation, age
//! support, share-link conversion, GeoData counting, runtime lifecycle and
//! ping batches, callback registration and the Hray Route12 probe. All native
//! `unsafe` boundary code lives in the separate `xrustcore-libxray-ffi` crate;
//! the only exception here is the isolated Windows `if_nametoindex` call in
//! `hooks` (denied by default via `#![deny(unsafe_code)]`).

#![deny(unsafe_code)]

pub mod age;
pub mod api;
mod executor;
pub mod geo;
pub mod hooks;
pub mod nodep;
pub mod share;
pub mod xray;

pub use api::{API_VERSION, invoke};
pub use hooks::{
    ProcessFindCallback, ProtectFd, probe_hray_route12, register_dialer_controller,
    register_listener_controller, register_process_finder, reset_dns, set_dns,
};
#[cfg(unix)]
pub use hooks::{TunFdProvider, set_tun_fd_provider};
pub use share::{
    convert_share_links_to_xray_json, convert_xray_json_to_share_links, decode_subscription_text,
    generate_age_key_pair,
};
pub use xrustcore_net::note_socket_protect_failure;
