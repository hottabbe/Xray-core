//! Standalone Hray `route12d` dispatcher: SNI + Route12 SID-MAC routing,
//! shared replay journal and TLS first-flight gate.

pub mod config;
pub mod dispatcher;
pub mod gate;
pub mod hello;
pub mod replay;
pub mod server;

pub use config::{
    Config, ConfigError, Route, RouteConfig, RuntimeConfig, build_runtime_config, decode_key32,
    load_config, parse_config, parse_duration, validate_address,
};
pub use dispatcher::{
    Dispatcher, MacError, ROUTE12_BUCKET_WINDOW, ROUTE12_LABEL, route12_mac,
    route12_verified_bucket, sign_client_hello,
};
pub use gate::{GateError, ServerFlight, validate_server_hello};
pub use hello::{ClientHello, HelloError, parse_client_hello, read_client_hello, valid_route_sni};
pub use replay::ReplayError;
pub use server::{bind, serve};
