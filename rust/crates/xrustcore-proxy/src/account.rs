use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use xrustcore_mux::{BoxUdpSession, CancellationToken, MuxSessionError, UdpConnector};
use xrustcore_net::Destination;

use crate::ProxyError;

/// One configured account generation. Authentication snapshots and active
/// sessions share it; re-adding the same credentials creates a new generation.
#[derive(Clone, Debug, Default)]
pub struct AccountLifecycle {
    cancel: Arc<CancellationToken>,
    disabled: Arc<AtomicBool>,
}

impl AccountLifecycle {
    /// Delete a credential lookup without cancelling sessions authenticated
    /// under a different email with the same credential.
    pub fn disable_authentication(&self) {
        self.disabled.store(true, Ordering::Release);
    }

    pub(crate) fn accepts_authentication(&self) -> bool {
        !self.disabled.load(Ordering::Acquire) && !self.is_revoked()
    }

    pub fn revoke(&self) {
        self.cancel.cancel();
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub(crate) fn generation(&self) -> usize {
        Arc::as_ptr(&self.cancel) as usize
    }

    pub(crate) async fn until_revoked<F: Future>(&self, work: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => None,
            result = work => Some(result),
        }
    }

    pub(crate) async fn relay(
        &self,
        work: impl Future<Output = Result<(), ProxyError>>,
    ) -> Result<(), ProxyError> {
        self.until_revoked(work).await.unwrap_or(Ok(()))
    }
}

impl PartialEq for AccountLifecycle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancel, &other.cancel)
    }
}

impl Eq for AccountLifecycle {}

pub(crate) fn scoped_mux_udp(
    inner: Arc<dyn UdpConnector>,
    account: &AccountLifecycle,
) -> Arc<dyn UdpConnector> {
    Arc::new(AccountMuxUdp {
        inner,
        account: account.cancel.clone(),
    })
}

struct AccountMuxUdp {
    inner: Arc<dyn UdpConnector>,
    account: Arc<CancellationToken>,
}

#[async_trait]
impl UdpConnector for AccountMuxUdp {
    async fn connect_udp(&self, target: Destination) -> Result<BoxUdpSession, MuxSessionError> {
        self.inner.connect_udp(target).await
    }

    fn xudp_account(&self) -> Option<Arc<CancellationToken>> {
        Some(self.account.clone())
    }
}
