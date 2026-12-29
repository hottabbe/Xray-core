//! Wire codecs and asynchronous proxy handlers for Xray protocols.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod connector;
pub mod http;
pub mod socks;
pub mod vless;

pub use connector::{AsyncStream, BoxStream, Connector, DirectConnector, ProxyError};

use std::{future::Future, time::Duration};

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_RELAY_TIMEOUT: Duration = Duration::from_secs(300);

async fn timed<T>(
    duration: Duration,
    phase: &'static str,
    operation: impl Future<Output = Result<T, ProxyError>>,
) -> Result<T, ProxyError> {
    tokio::time::timeout(duration, operation)
        .await
        .map_err(|_| ProxyError::Timeout(phase))?
}
