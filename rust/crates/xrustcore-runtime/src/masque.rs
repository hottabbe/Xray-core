//! Runtime integration for the MASQUE inbound: authentication adapter,
//! stack-flow handler and listener task.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_buf::IdleTimeout;
use xrustcore_core::{CancellationToken, ComponentResult, async_trait};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    Connector, ProxyError, UdpConnector,
    masque::{
        MasqueAuthenticator, MasqueProxyConfig, MasqueProxyServer, MasqueServerHandler, MasqueUser,
        MasqueUsers, parse_basic_authorization,
    },
};
use xrustcore_transport::{
    PrefixedStream,
    masque::{MasqueRequest, MasqueServer},
};
use xrustcore_tun::{Reject443Event, TcpStream, UdpFlow};

use crate::{
    SettingsResult,
    dispatch::{Dispatcher, RoutedConnector},
    inbound::{InboundConfig, Protocol},
    log::RuntimeLogger,
    stats::Traffic,
};

const UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 8;
const REPLY_QUEUE: usize = 64;
const UDP_BUFFER: usize = 65_535;

pub(crate) struct InboundMasqueAuth {
    inbound: Arc<InboundConfig>,
    logger: Arc<RuntimeLogger>,
}

impl InboundMasqueAuth {
    pub(crate) fn new(inbound: Arc<InboundConfig>, logger: Arc<RuntimeLogger>) -> Self {
        Self { inbound, logger }
    }
}

impl MasqueAuthenticator for InboundMasqueAuth {
    fn authenticate(&self, request: &MasqueRequest) -> Option<MasqueUser> {
        let users = self.inbound.protocol.masque_users();
        let user = MasqueUsers::new(users)
            .ok()?
            .authenticate_headers(&request.headers);
        if user.is_none() {
            let name = parse_basic_authorization(&request.headers)
                .map(|(name, _)| name)
                .unwrap_or_default();
            let _ = self.logger.log(
                Level::Debug,
                format_args!("MASQUE: authentication failed for {name}"),
            );
        }
        user
    }

    fn contains_user(&self, user: &MasqueUser) -> bool {
        let users = self.inbound.protocol.masque_users();
        MasqueUsers::new(users)
            .ok()
            .and_then(|users| users.get(&user.email).cloned())
            .is_some_and(|current| current.password == user.password && current.level == user.level)
    }
}

pub(crate) struct InboundMasqueHandler {
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    handshake_timeout: Duration,
    idle_timeout: Duration,
}

impl InboundMasqueHandler {
    pub(crate) fn new(
        inbound: Arc<InboundConfig>,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        config: &MasqueProxyConfig,
    ) -> Self {
        Self {
            inbound,
            dispatcher,
            logger,
            handshake_timeout: config.handshake_timeout(),
            idle_timeout: config.idle_timeout(),
        }
    }

    fn connector(
        &self,
        user: &MasqueUser,
        source: SocketAddr,
        network: Network,
        cancel: CancellationToken,
    ) -> Arc<RoutedConnector> {
        let connector = self.inbound.connector(
            self.dispatcher.clone(),
            self.logger.clone(),
            cancel,
            network,
            source,
            None,
        );
        connector.authenticated(Some(&user.email), user.level, None);
        Arc::new(connector)
    }
}

struct TrafficStream<S> {
    inner: S,
    traffic: Traffic,
}

impl<S> TrafficStream<S> {
    fn new(inner: S, traffic: Traffic) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrafficStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let size = buf.filled().len().saturating_sub(before);
            if size > 0 {
                self.traffic.read(size);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrafficStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            self.traffic.written(size);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            self.traffic.written(size);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn socket_destination(network: Network, addr: SocketAddr) -> SettingsResult<Destination> {
    Ok(Destination {
        network,
        address: addr.ip().to_canonical().into(),
        port: Port::new(addr.port()),
    })
}

#[async_trait]
impl MasqueServerHandler for InboundMasqueHandler {
    async fn handle_tcp(
        &self,
        user: MasqueUser,
        source: SocketAddr,
        destination: SocketAddr,
        stream: TcpStream,
        cancel: CancellationToken,
    ) {
        let Ok(target) = socket_destination(Network::Tcp, destination) else {
            return;
        };
        let label = target.to_string();
        let connector = self.connector(&user, source, Network::Tcp, cancel.clone());
        let mut stream = TrafficStream::new(stream, self.inbound.traffic.clone());
        let mut prefix = Vec::new();
        let result: Result<(), ProxyError> = async {
            let mut target = timeout(
                self.handshake_timeout,
                connector.connect_with_payload(target, &mut stream, &mut prefix),
            )
            .await
            .map_err(|_| ProxyError::Timeout("MASQUE TCP dial"))??;
            let mut inbound =
                IdleTimeout::new(PrefixedStream::new(prefix, stream), self.idle_timeout);
            tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(()),
                result = copy_bidirectional(&mut inbound, &mut target) => {
                    result.map(|_| ()).map_err(ProxyError::Io)
                }
            }
        }
        .await;
        if let Err(error) = result {
            let _ = self.logger.log(
                Level::Debug,
                format_args!("MASQUE TCP {source} -> {label}: {error}"),
            );
        }
    }

    async fn handle_udp(
        &self,
        user: MasqueUser,
        source: SocketAddr,
        _destination: SocketAddr,
        flow: UdpFlow,
        cancel: CancellationToken,
    ) {
        let connector = self.connector(&user, source, Network::Udp, cancel.clone());
        let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(REPLY_QUEUE);
        let mut targets = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
        let mut tasks: JoinSet<()> = JoinSet::new();
        let idle = tokio::time::sleep(self.idle_timeout);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = &mut idle => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                    targets.retain(|_, sender| !sender.is_closed());
                }
                Some((payload, from)) = reply_rx.recv() => {
                    connector.inbound_datagram(false, payload.len());
                    if flow.send_from(&payload, from).await.is_err() {
                        break;
                    }
                    idle.as_mut().reset(Instant::now() + self.idle_timeout);
                }
                datagram = flow.recv() => match datagram {
                    Ok(datagram) => {
                        connector.inbound_datagram(true, datagram.data.len());
                        idle.as_mut().reset(Instant::now() + self.idle_timeout);
                        let destination = datagram.destination;
                        if let Some(sender) = targets.get(&destination).filter(|s| !s.is_closed()) {
                            if sender.capacity() > 0 {
                                let _ = sender.try_send(datagram.data);
                            }
                        } else if targets.len() < UDP_DESTINATIONS {
                            let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                            let _ = sender.try_send(datagram.data);
                            targets.insert(destination, sender);
                            let connector = connector.clone();
                            let reply = reply_tx.clone();
                            let task_cancel = cancel.clone();
                            let handshake_timeout = self.handshake_timeout;
                            tasks.spawn(async move {
                                relay_udp_target(
                                    connector,
                                    source,
                                    destination,
                                    receiver,
                                    reply,
                                    handshake_timeout,
                                    task_cancel,
                                )
                                .await;
                            });
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_udp_target(
    connector: Arc<RoutedConnector>,
    source: SocketAddr,
    destination: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
    reply: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    handshake_timeout: Duration,
    cancel: CancellationToken,
) {
    let Ok(target) = socket_destination(Network::Udp, destination) else {
        return;
    };
    let Some(first) = packets.recv().await else {
        return;
    };
    let session = match timeout(
        handshake_timeout,
        connector.connect_udp_with_payload(source, target, &first),
    )
    .await
    {
        Ok(Ok(Some(session))) => session,
        _ => return,
    };
    if session.send(&first).await.is_err() {
        return;
    }
    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        let result: Result<(), ProxyError> = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(payload) = packets.recv() => session.send(&payload).await,
            result = session.recv(&mut buffer) => match result {
                Ok((size, _)) => {
                    let payload = buffer[..size.min(buffer.len())].to_vec();
                    let _ = reply.try_send((payload, destination));
                    Ok(())
                }
                Err(error) => Err(error),
            },
        };
        if result.is_err() {
            break;
        }
    }
}

pub(crate) async fn serve_masque(
    listener: MasqueServer,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
) -> ComponentResult {
    let protocol = inbound.protocol.snapshot();
    let Protocol::Masque(config) = protocol.as_ref() else {
        return Err("MASQUE listener requires a MASQUE inbound".into());
    };
    let config = config.clone();
    let auth = Arc::new(InboundMasqueAuth::new(inbound.clone(), logger.clone()));
    let registry = inbound.protocol.masque_tunnel_registry();
    let handler = Arc::new(InboundMasqueHandler::new(
        inbound,
        dispatcher,
        logger.clone(),
        &config,
    ));
    let mut server = MasqueProxyServer::new(config.clone(), auth, handler);
    if let Some(registry) = registry {
        server = server.with_tunnel_registry(registry);
    }
    if config.reject_udp_443() {
        let _ = logger.log(Level::Debug, "hray.icmp.reject443");
        let event_logger = logger.clone();
        server = server.with_reject_event(Reject443Event::new(move || {
            let _ = event_logger.log(Level::Debug, "hray.udp443.icmp");
        }));
    }
    if let Err(error) = server.run(listener, cancel).await {
        let _ = logger.log(Level::Debug, format_args!("MASQUE listener: {error}"));
    }
    Ok(())
}
