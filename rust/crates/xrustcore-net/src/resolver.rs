//! Process-wide system resolver hook.
//!
//! Embedders can install a custom resolver (for example an Android
//! VPN-aware resolver) that handles every system domain lookup performed by
//! the core and its callers.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock},
};

/// Asynchronous system name resolver installed by the embedder.
pub trait SystemResolver: Send + Sync {
    /// Resolves `host` and `port` into socket addresses.
    fn lookup(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
}

static SYSTEM_RESOLVER: RwLock<Option<Arc<dyn SystemResolver>>> = RwLock::new(None);

/// Installs or clears the global system resolver.
pub fn set_system_resolver(resolver: Option<Arc<dyn SystemResolver>>) {
    *SYSTEM_RESOLVER
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = resolver;
}

/// Returns the currently installed global system resolver, if any.
pub fn system_resolver() -> Option<Arc<dyn SystemResolver>> {
    SYSTEM_RESOLVER
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

/// Resolves a host through the installed [`SystemResolver`] or Tokio's
/// default resolver when no hook is installed.
pub async fn system_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Some(resolver) = system_resolver() {
        return resolver.lookup(host.to_owned(), port).await;
    }
    tokio::net::lookup_host((host, port))
        .await
        .map(Iterator::collect)
}
