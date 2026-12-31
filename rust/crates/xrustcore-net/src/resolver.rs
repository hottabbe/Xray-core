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

// A TUN must not overwrite an embedder's resolver or restore a stale one
// after another owner replaces it. The runtime keeps the strong reference.
#[cfg(windows)]
static TUN_RESOLVER: RwLock<Option<std::sync::Weak<dyn SystemResolver>>> = RwLock::new(None);

#[cfg(windows)]
pub fn set_tun_resolver(resolver: &Arc<dyn SystemResolver>) {
    *TUN_RESOLVER.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(resolver));
}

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
    #[cfg(windows)]
    {
        let resolver = TUN_RESOLVER
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        if let Some(resolver) = resolver {
            return resolver.lookup(host.to_owned(), port).await;
        }
    }
    tokio::net::lookup_host((host, port))
        .await
        .map(Iterator::collect)
}
