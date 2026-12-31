use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::timeout,
};
use xrustcore_core::{CancellationToken, async_trait};
use xrustcore_mux::FrameEndpoints;
use xrustcore_net::{Address, Destination};
use xrustcore_proto::xray::proxy::vless::Account;
use xrustcore_proto::xray::transport::internet::DomainStrategy;
use xrustcore_proxy::{
    BoxStream, Connector, PolicyTimeoutStream, PolicyTimeouts, ProxyError,
    udp::{UdpConnector, UdpSession},
    vless::{
        VlessUser,
        encryption::Client,
        reverse::{
            IntranetConfig, IntranetDispatcher, IntranetHandle, IntranetWorker, PublicPortal,
            ReverseError, ReverseRequest, ReverseSessionStream, ReverseUdpSocket,
        },
    },
};
use xrustcore_session::Inbound;
use xrustcore_transport::MemoryStreamConfig;

use crate::{
    dispatch::{Dispatcher, RoutedConnector},
    hray::FlowLog,
    log::RuntimeLogger,
    sender::Via,
    sniff::Sniffing,
    stats::Traffic,
};

pub(crate) fn account_portal(
    user: &mut VlessUser,
    account: &Account,
) -> crate::SettingsResult<Option<(String, Arc<PublicPortal>)>> {
    let Some(reverse) = &account.reverse else {
        return Ok(None);
    };
    let portal = Arc::new(PublicPortal::from_proto(reverse)?);
    // Distinct management accounts can share the same wire UUID.
    let key = xrustcore_util::Uuid::new_v4()?.to_string();
    user.reverse_tag = Some(key.clone());
    Ok(Some((key, portal)))
}

/// One routed outbound tag can have carriers owned by several users. Each
/// account owns its own portal so revoking it cannot close another account's
/// carriers, even when they share the same tag.
#[derive(Default)]
pub(crate) struct ReversePortal {
    accounts: Mutex<Vec<PortalAccount>>,
}

struct PortalAccount {
    portal: Arc<PublicPortal>,
    cancel: CancellationToken,
}

impl PortalAccount {
    fn close(&self) {
        self.cancel.cancel();
        self.portal.close();
    }
}

impl ReversePortal {
    pub(crate) fn attach(&self, portal: Arc<PublicPortal>) {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(PortalAccount {
                portal,
                cancel: CancellationToken::new(),
            });
    }

    pub(crate) fn detach(&self, portal: &Arc<PublicPortal>) {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|account| {
                if Arc::ptr_eq(portal, &account.portal) {
                    account.close();
                    false
                } else {
                    true
                }
            });
    }

    pub(crate) fn all_in(&self, portals: &[Arc<PublicPortal>]) -> bool {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .all(|account| {
                portals
                    .iter()
                    .any(|portal| Arc::ptr_eq(&account.portal, portal))
            })
    }

    pub(crate) fn close(&self) {
        for portal in self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            portal.close();
        }
    }

    pub(crate) async fn open_udp_session(
        &self,
        tag: &str,
        target: Destination,
        global_id: Option<[u8; 8]>,
        endpoints: Option<FrameEndpoints>,
    ) -> Result<ReverseUdpSocket, ProxyError> {
        let mut candidates: Vec<_> = self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|account| {
                let stats = account.portal.stats();
                (stats.workers != 0).then(|| (stats, account.portal.clone()))
            })
            .collect();
        candidates.sort_by_key(|(stats, _)| {
            (
                stats.workers == stats.draining_workers,
                stats.active_sessions,
            )
        });
        let mut error = ReverseError::NoWorkers(tag.to_owned()).into();
        for (_, portal) in candidates {
            match portal
                .open_udp_session(target.clone(), global_id, endpoints.clone())
                .await
            {
                Ok(socket) => return Ok(socket),
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }

    pub(crate) async fn open_stream(
        &self,
        tag: &str,
        target: Destination,
        endpoints: Option<FrameEndpoints>,
    ) -> Result<RevocableStream, ProxyError> {
        let mut candidates: Vec<_> = self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|account| {
                let stats = account.portal.stats();
                (stats.workers != 0)
                    .then(|| (stats, account.portal.clone(), account.cancel.clone()))
            })
            .collect();
        candidates.sort_by_key(|(stats, _, _)| {
            (
                stats.workers == stats.draining_workers,
                stats.active_sessions,
            )
        });
        let mut error = ReverseError::NoWorkers(tag.to_owned()).into();
        for (_, portal, cancel) in candidates {
            match portal.open_stream(target.clone(), endpoints.clone()).await {
                Ok(stream) => {
                    return Ok(RevocableStream {
                        stream,
                        revoked: Box::pin(cancel.cancelled_owned()),
                    });
                }
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }
}

/// Closing a public portal cancels carriers; also wake per-session I/O that
/// may already be waiting on a mux receive queue when its account is revoked.
pub(crate) struct RevocableStream {
    stream: ReverseSessionStream,
    revoked: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl RevocableStream {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.revoked.as_mut().poll(cx).is_ready() {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        Ok(())
    }
}

impl AsyncRead for RevocableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for RevocableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.check(cx).is_err() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(crate) struct ReverseWorker {
    pub(crate) config: IntranetConfig,
    pub(crate) sniffing: Arc<Sniffing>,
    pub(crate) encryption: Option<Arc<Client>>,
    pub(crate) running: Mutex<Option<IntranetHandle>>,
    pub(crate) policy: PolicyTimeouts,
}

impl ReverseWorker {
    pub(crate) fn start(
        &self,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        stream: Arc<MemoryStreamConfig>,
        strategy: DomainStrategy,
        cancel: CancellationToken,
        via: Option<Via>,
    ) {
        let worker = self.build(dispatcher, logger, stream, strategy, cancel.clone(), via);
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(worker.spawn_with_cancel(cancel));
    }

    pub(crate) async fn shutdown(&self) -> Result<(), ProxyError> {
        let handle = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.shutdown().await?;
        }
        Ok(())
    }

    fn build(
        &self,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        stream: Arc<MemoryStreamConfig>,
        strategy: DomainStrategy,
        cancel: CancellationToken,
        via: Option<Via>,
    ) -> IntranetWorker {
        let xudp = dispatcher.xudp.clone();
        let connector = RoutedConnector {
            outbound: Default::default(),
            dispatcher,
            logger,
            cancel,
            sniffing: self.sniffing.clone(),
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
            inbound: Inbound {
                name: "vless-reverse".into(),
                ..Inbound::default()
            },
            original_destination: None,
        };
        connector.authenticated(
            self.config.client.user.email.as_deref(),
            self.config.client.user.level,
            None,
        );
        let carrier = Arc::new(CarrierConnector {
            connector: connector.clone(),
            via: via.filter(|_| stream.dialer_proxy().is_none()),
            stream,
            strategy,
            encryption: self.encryption.clone(),
            handshake_timeout: self.config.client.handshake_timeout,
            policy: self.policy,
        });
        let mut config = self.config.clone();
        config.xudp = Some(xudp);
        IntranetWorker::new(carrier, Arc::new(LocalDispatcher(connector)), config)
    }
}

/// The carrier dials the VLESS server, independently of local target routing.
struct CarrierConnector {
    connector: RoutedConnector,
    via: Option<Via>,
    stream: Arc<MemoryStreamConfig>,
    strategy: DomainStrategy,
    encryption: Option<Arc<Client>>,
    handshake_timeout: std::time::Duration,
    policy: PolicyTimeouts,
}

#[async_trait]
impl Connector for CarrierConnector {
    async fn connect(&self, server: Destination) -> Result<BoxStream, ProxyError> {
        let mut flow = FlowLog::new(
            self.connector.logger.clone(),
            server.clone(),
            server.clone(),
        );
        let mut connector = self.connector.clone();
        if let Some(via) = &self.via {
            connector.outbound.gateway = via.gateway(&connector.inbound)?;
        }
        let mut stream = connector
            .dial_vless_transport(&self.stream, &server, self.strategy)
            .await?;
        flow.observe_transport(stream.as_ref());
        if let Some(encryption) = &self.encryption {
            stream = Box::new(
                timeout(self.handshake_timeout, encryption.handshake(stream))
                    .await
                    .map_err(|_| ProxyError::Timeout("VLESS encryption handshake"))?
                    .map_err(std::io::Error::from)?,
            );
        }
        let stream = Box::new(PolicyTimeoutStream::new(stream, self.policy)) as BoxStream;
        // Reverse owns the carrier handshake and multiplexing. Count the
        // carrier stream, including its command/response and control frames.
        Ok(Traffic::disabled().wrap_flow(stream, Some(flow)))
    }
}

struct LocalDispatcher(RoutedConnector);

impl LocalDispatcher {
    fn connector(&self, request: &ReverseRequest) -> RoutedConnector {
        let mut connector = self.0.clone();
        connector.inbound.tag.clone_from(&request.tag);
        if let Some(endpoints) = &request.endpoints {
            connector.inbound.source.clone_from(&endpoints.source);
            connector.inbound.local.clone_from(&endpoints.local);
        }
        connector
    }
}

#[async_trait]
impl IntranetDispatcher for LocalDispatcher {
    async fn dispatch(&self, request: ReverseRequest) -> Result<BoxStream, ProxyError> {
        self.connector(&request).connect(request.target).await
    }

    async fn dispatch_with_payload(
        &self,
        request: ReverseRequest,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.connector(&request)
            .connect_with_payload(request.target, uplink, prefix)
            .await
    }

    async fn dispatch_udp(
        &self,
        request: ReverseRequest,
        initial_payload: &[u8],
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        let connector = self.connector(&request);
        let source = request
            .endpoints
            .as_ref()
            .and_then(|endpoints| endpoints.source.as_ref())
            .and_then(destination_socket)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        connector
            .connect_udp_with_payload(source, request.target, initial_payload)
            .await
    }
}

fn destination_socket(destination: &Destination) -> Option<SocketAddr> {
    let ip = match destination.address {
        Address::Ipv4(ip) => ip.into(),
        Address::Ipv6(ip) => ip.into(),
        Address::Domain(_) | Address::Unix(_) => return None,
    };
    Some(SocketAddr::new(ip, destination.port.get()))
}
