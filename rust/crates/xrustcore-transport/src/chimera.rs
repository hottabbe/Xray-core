//! Hray Chimera. One authenticated HTTP/2 POST is one byte stream; the
//! short-request breaker, probes and companion use separate connections.
//!
//! [`ClientPlan`] checks an outbound profile **before** opening a socket. The
//! registered dialer fails closed until TLS can build the requested ClientHello
//! and include the final SessionID in the handshake transcript.

mod activity;
pub mod breaker;
mod client;
pub mod companion;
mod config;
mod connection;
mod headers;
pub mod probe;
pub mod route12;
mod server;
pub mod session;
pub(crate) mod site;
pub mod traffic;

#[cfg(test)]
mod tests;

pub use client::{Handshake, HttpClient, Purpose, VerifiedDial};
pub use config::{ChimeraConfig, ClientPlan, Mode};
pub use headers::valid_http_host;
pub use route12::Route12Config;
pub use traffic::TrafficProfile;

use xrustcore_core::async_trait;

use crate::{BoxStream, DialContext, StreamDialer, TransportError};

pub(crate) struct Chimera;

#[async_trait]
impl StreamDialer for Chimera {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        if ctx.cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let plan = ClientPlan::new(&ctx.stream_config, &ctx.destination)?;
        Err(TransportError::UnsupportedSetting(
            if plan.config().route12.is_some() {
                "Chimera Route12 requires a TLS ClientHello transcript hook"
            } else {
                "Chimera requires the yandex ClientHello and browser HTTP/2 client"
            },
        ))
    }
}
