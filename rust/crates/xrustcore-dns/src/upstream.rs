use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UdpSocket,
    sync::Mutex,
    time::Instant,
};
use xrustcore_net::{Address, Destination, SocketError, dial_tcp, system_lookup};

use crate::DnsError;

pub trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsStream for T {}

/// A point-to-point datagram association to a DNS nameserver.
#[async_trait]
pub trait DnsDatagram: Send + Sync {
    async fn send(&self, request: &[u8]) -> io::Result<()>;
    async fn recv(&self, response: &mut [u8]) -> io::Result<usize>;
}

/// Opens routed upstreams. The tag is the synthetic inbound tag of the
/// DNS query. Implementations must not resolve via the calling DnsClient.
#[async_trait]
pub trait UpstreamDispatcher: Send + Sync {
    async fn tcp(
        &self,
        tag: &str,
        protocol: &str,
        target: Destination,
    ) -> io::Result<Box<dyn DnsStream>>;
    /// Routed h2c leaves TLS to the outbound and retains HTTPS routing metadata.
    async fn h2c(&self, tag: &str, target: Destination) -> io::Result<Box<dyn DnsStream>> {
        self.tcp(tag, "https", target).await
    }
    /// A redirect changes the dial destination but not the configured MITM name.
    async fn h2c_target(
        &self,
        tag: &str,
        target: Destination,
        _server_name: &Address,
    ) -> io::Result<Box<dyn DnsStream>> {
        self.h2c(tag, target).await
    }
    async fn udp(&self, tag: &str, target: Destination) -> io::Result<Box<dyn DnsDatagram>>;
}

#[async_trait]
impl DnsDatagram for UdpSocket {
    async fn send(&self, request: &[u8]) -> io::Result<()> {
        if self.send(request).await? != request.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    async fn recv(&self, response: &mut [u8]) -> io::Result<usize> {
        self.recv(response).await
    }
}

#[derive(Clone, Default)]
pub(crate) struct Upstream {
    pub(crate) dispatcher: Option<Arc<dyn UpstreamDispatcher>>,
    pub(crate) tag: String,
    pub(crate) bootstrap: Arc<Bootstrap>,
}

impl Upstream {
    pub(crate) async fn tcp(
        &self,
        protocol: &str,
        target: &Destination,
        timeout: Duration,
    ) -> Result<Box<dyn DnsStream>, DnsError> {
        if let Some(dispatcher) = &self.dispatcher {
            return Ok(dispatcher.tcp(&self.tag, protocol, target.clone()).await?);
        }
        let addresses = self.bootstrap.resolve(target).await?;
        let budget = timeout / u32::try_from(addresses.len()).unwrap_or(u32::MAX).max(1);
        let mut last = DnsError::NoRecords;
        for &peer in addresses.iter() {
            let mut target = target.clone();
            target.address = peer.ip().into();
            match dial_tcp(&target, budget).await {
                Ok(socket) => return Ok(Box::new(socket)),
                Err(SocketError::TimedOut { .. }) => last = DnsError::Timeout,
                Err(error) => last = error.into(),
            }
        }
        Err(last)
    }
}

const BOOTSTRAP_TTL: Duration = Duration::from_secs(30);

struct CachedEndpoint {
    address: Address,
    port: u16,
    expires: Instant,
    peers: Arc<[SocketAddr]>,
}

/// One bounded positive cache per configured upstream. System getaddrinfo
/// never uses the application's DNS client; the caller owns the deadline.
#[derive(Default)]
pub(crate) struct Bootstrap(Mutex<Option<CachedEndpoint>>);

impl Bootstrap {
    pub(crate) async fn resolve(
        &self,
        target: &Destination,
    ) -> Result<Arc<[SocketAddr]>, DnsError> {
        self.resolve_with(target, async |host, port| {
            Ok(system_lookup(host, port)
                .await?
                .into_iter()
                .take(32)
                .collect::<Vec<_>>()
                .into())
        })
        .await
    }

    async fn resolve_with(
        &self,
        target: &Destination,
        lookup: impl AsyncFnOnce(&str, u16) -> io::Result<Arc<[SocketAddr]>>,
    ) -> Result<Arc<[SocketAddr]>, DnsError> {
        let port = target.port.get();
        let host = match &target.address {
            Address::Ipv4(ip) => return Ok(Arc::new([SocketAddr::new((*ip).into(), port)])),
            Address::Ipv6(ip) => return Ok(Arc::new([SocketAddr::new((*ip).into(), port)])),
            Address::Domain(host) => host,
            Address::Unix(_) => return Err(DnsError::InvalidNameServer),
        };
        let mut state = self.0.lock().await;
        if let Some(entry) = state.as_ref()
            && entry.expires > Instant::now()
            && entry.address == target.address
            && entry.port == port
        {
            return Ok(entry.peers.clone());
        }
        let peers = lookup(host, port).await?;
        if peers.is_empty() {
            return Err(DnsError::NoRecords);
        }
        *state = Some(CachedEndpoint {
            address: target.address.clone(),
            port,
            expires: Instant::now() + BOOTSTRAP_TTL,
            peers: peers.clone(),
        });
        Ok(peers)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::pending};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bootstrap_shares_positive_results_and_recovers_after_failure_or_timeout() {
        let resolver = Bootstrap::default();
        let target: Destination = "tcp:resolver.test:53".parse().unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 53));
        let calls = Cell::new(0);
        let lookup = async |host: &str, port| {
            assert_eq!(host, "resolver.test");
            assert_eq!(port, 53);
            calls.set(calls.get() + 1);
            Ok(Arc::<[SocketAddr]>::from([peer]))
        };
        let (first, second) = tokio::join!(
            resolver.resolve_with(&target, lookup),
            resolver.resolve_with(&target, lookup)
        );
        assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
        assert_eq!(calls.get(), 1);
        tokio::time::advance(BOOTSTRAP_TTL).await;
        let failed = resolver
            .resolve_with(&target, async |_, _| Err(io::ErrorKind::NotFound.into()))
            .await;
        assert!(
            matches!(failed, Err(DnsError::Io(error)) if error.kind() == io::ErrorKind::NotFound)
        );
        let hung = resolver.resolve_with(&target, async |_, _| pending().await);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), hung)
                .await
                .is_err()
        );
        assert_eq!(
            &*resolver.resolve_with(&target, lookup).await.unwrap(),
            &[peer]
        );
        assert_eq!(calls.get(), 2);
    }
}
