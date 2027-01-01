//! Hray Chimera. One authenticated HTTP/2 POST is one byte stream; the
//! short-request breaker, probes and companion use separate connections.
//!
//! [`ClientPlan`] checks the outbound profile before opening a socket.
//! [`TlsDial`] authenticates the final, signed ClientHello transcript.

mod activity;
mod backend;
pub mod breaker;
mod client;
pub mod companion;
mod config;
mod connection;
mod h2;
mod headers;
pub mod probe;
pub mod route12;
mod server;
pub mod session;
pub(crate) mod site;
pub mod traffic;

#[cfg(test)]
mod tests;

pub use backend::TlsDial;
pub use client::{Handshake, HttpClient, Purpose, VerifiedDial};
pub use config::{ChimeraConfig, ClientPlan, Mode};
pub use headers::valid_http_host;
pub use route12::Route12Config;
pub use server::listen_guarded;
pub use traffic::TrafficProfile;

use std::{io, sync::Arc, time::Duration};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use crate::{
    BoxStream, DialContext, StreamDialer, TransportError, http_common::Endpoints,
    stream::with_budget,
};

pub(crate) struct Chimera {
    pools: Endpoints<Option<Pool>>,
    owner: CancellationToken,
}

struct Pool {
    client: Arc<HttpClient<TlsDial>>,
    evicted: CancellationToken,
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.evicted.cancel();
        self.client.retire();
    }
}

impl Chimera {
    pub(crate) fn new(owner: CancellationToken) -> Self {
        Self {
            pools: Endpoints::default(),
            owner,
        }
    }

    async fn client(&self, ctx: &DialContext) -> Result<Arc<HttpClient<TlsDial>>, TransportError> {
        let slot = self.pools.slot(ctx).await;
        let mut entry = slot.lock().await;
        if let Some(pool) = &*entry {
            return Ok(pool.client.clone());
        }
        let client = Arc::new(HttpClient::prepare(ctx).await?);
        let cfg = client.plan.config();
        // Standalone breaker sessions share tickets only within the same
        // logical connection. Route12 shares the budget across all workers.
        if cfg.mode == Mode::StreamOne || cfg.route12.is_some() {
            let evicted = CancellationToken::new();
            *entry = Some(Pool {
                client: client.clone(),
                evicted: evicted.clone(),
            });
            let slot = Arc::downgrade(&slot);
            let mut profile = ctx.stream_config.tls.profile_lifetime();
            let owner = self.owner.clone();
            // Promptly discard ticket keys and idle lanes on profile drop,
            // even if the registry never sees another dial.
            tokio::spawn(async move {
                tokio::select! {
                    () = evicted.cancelled() => return,
                    () = owner.cancelled() => (),
                    _ = profile.changed() => (),
                }
                if let Some(slot) = slot.upgrade() {
                    slot.lock().await.take();
                }
            });
        }
        Ok(client)
    }
}

/// Permanent resume-only failures and an exhausted profile deadline must
/// not be multiplied by the upper-level VLESS retry loop.
pub fn no_retry(error: &TransportError) -> bool {
    matches!(error, TransportError::Io(e) if e.get_ref().is_some_and(|e|
        e.is::<OpenTimeout>() || e.downcast_ref::<session::ResumeError>().is_some_and(|err| err.no_retry())))
}

/// Route12d's default parser accepts at most 16 TLS records before the
/// ClientHello completes. Keep FinalMask fragmentation compatible when a
/// Route12 profile is active; non-Route12 transports preserve maxSplit exactly.
pub(crate) const ROUTE12_FRAGMENT_RECORD_LIMIT: usize = 16;

pub(crate) fn route12_fragment_record_limit(config: &crate::MemoryStreamConfig) -> Option<usize> {
    if config.protocol_name != "chimera" {
        return None;
    }
    let cfg = ChimeraConfig::settings(config).ok()?;
    cfg.route12
        .is_some()
        .then_some(ROUTE12_FRAGMENT_RECORD_LIMIT)
}

#[derive(Debug, thiserror::Error)]
#[error("Chimera openTimeoutMs exhausted")]
struct OpenTimeout;

#[async_trait]
impl StreamDialer for Chimera {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        if ctx.cancel.is_cancelled() || self.owner.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        // Start the profile budget before waiting for a shared client and
        // loading trust roots. Breaker has separate per-request deadlines.
        let profile_timeout = match ChimeraConfig::settings(&ctx.stream_config) {
            Ok(cfg) => {
                if ctx.diagnostics.is_some() {
                    let route = cfg.route12.as_ref();
                    let detail = format!(
                        "mode={} traffic_profile={} route12={} route12_direct={:?} tls13_tunnel={} open_timeout_ms={} reuse_timeout_ms={}",
                        cfg.mode,
                        cfg.traffic_profile,
                        route.is_some(),
                        route.map(|r| r.direct.clone()),
                        cfg.tls13_tunnel,
                        cfg.open_timeout_ms,
                        cfg.reuse_timeout_ms,
                    );
                    ctx.emit_diagnostic("chimera", "start", &detail);
                }
                (cfg.mode != "chimera-16kb" && cfg.open_timeout_ms != 0)
                    .then(|| Duration::from_millis(cfg.open_timeout_ms.into()))
            }
            Err(error) => {
                ctx.emit_diagnostic("chimera", "failed", &format!("error={error}"));
                return Err(error);
            }
        };
        let budget = profile_timeout.map_or(ctx.timeout, |d| d.min(ctx.timeout));
        let result = with_budget(&ctx.cancel, budget, async {
            let client = self.client(&ctx).await?;
            if client.plan.config.mode == Mode::Breaker {
                return client.open_breaker().await;
            }
            let (stream, lease) = client.open(&ctx.cancel, budget).await?;
            if let Some(lease) = lease {
                tokio::spawn(client.run_companion(lease));
            }
            Ok(stream)
        })
        .await
        .map_err(|e| match e {
            TransportError::TimedOut(_) if profile_timeout.is_some() => {
                TransportError::Io(io::Error::new(io::ErrorKind::TimedOut, OpenTimeout))
            }
            other => other,
        });
        match &result {
            Ok(_) => ctx.emit_diagnostic("chimera", "ok", ""),
            Err(error) => ctx.emit_diagnostic("chimera", "failed", &format!("error={error}")),
        }
        result
    }
}
