use std::{io, net::SocketAddr, sync::Arc};

use tokio::sync::{Notify, OnceCell};
use xrustcore_core::async_trait;
use xrustcore_net::Destination;
use xrustcore_proxy::{
    ProxyError,
    udp::{UdpConnector, UdpSession},
};

use crate::dispatch::RoutedConnector;

/// Carriers that open an association before delivering the first datagram
/// defer the actual dial on a FakeDNS mapping miss. In particular, waiting
/// before opening the carrier would deadlock clients waiting for its reply
/// header before sending data.
pub(crate) struct UnmappedFakeUdp {
    connector: RoutedConnector,
    source: SocketAddr,
    target: Destination,
    ready: Notify,
    session: OnceCell<Result<Box<dyn UdpSession>, Arc<ProxyError>>>,
}

impl UnmappedFakeUdp {
    pub(crate) fn new(connector: RoutedConnector, source: SocketAddr, target: Destination) -> Self {
        Self {
            connector,
            source,
            target,
            ready: Notify::new(),
            session: OnceCell::new(),
        }
    }

    fn connected(
        result: &Result<Box<dyn UdpSession>, Arc<ProxyError>>,
    ) -> Result<&dyn UdpSession, ProxyError> {
        result
            .as_deref()
            .map_err(|error| io::Error::other(error.clone()).into())
    }

    async fn wait(&self) -> Result<&dyn UdpSession, ProxyError> {
        loop {
            let ready = self.ready.notified();
            if let Some(result) = self.session.get() {
                return Self::connected(result);
            }
            tokio::select! {
                () = ready => {}
                () = self.connector.cancel.cancelled() => {
                    return Err(io::Error::from(io::ErrorKind::Interrupted).into());
                }
            }
        }
    }
}

#[async_trait]
impl UdpSession for UnmappedFakeUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.session.get()?.as_ref().ok()?.rejection()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        let result = self
            .session
            .get_or_init(|| async {
                self.connector
                    .connect_udp_with_payload(self.source, self.target.clone(), payload)
                    .await
                    .and_then(|session| {
                        session
                            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied).into())
                    })
                    .map_err(Arc::new)
            })
            .await;
        self.ready.notify_waiters();
        Self::connected(result)?.send(payload).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        self.wait().await?.recv(buffer).await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.wait().await?.recv_from(buffer).await
    }
}
