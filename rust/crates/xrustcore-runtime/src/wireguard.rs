mod dns;
mod endpoints;
#[cfg(target_os = "linux")]
mod kernel;
mod link;
mod server;

use link::{Dialer, PacketLink, TunnelTcp};
pub(crate) use server::Server;

use std::{
    collections::{HashMap, hash_map::Entry},
    future, io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::StreamExt;
use tokio::{
    io::copy_bidirectional,
    sync::{Mutex, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant as AsyncInstant, sleep, sleep_until, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_buf::IdleTimeout;
use xrustcore_core::{CancellationToken, ComponentResult, async_trait};
use xrustcore_net::{Address, Destination, Network};
use xrustcore_proto::xray::{
    app::policy, proxy::wireguard as proto, transport::internet::DomainStrategy,
};
use xrustcore_proxy::{
    Connector, PolicyTimeouts, ProxyError,
    udp::{UdpConnector, UdpSession},
};
use xrustcore_transport::{DialContext, MemoryStreamConfig, PrefixedStream, finalmask::PacketIo};
use xrustcore_tun::{Config, IncomingTcp, IncomingUdp, IpPrefix, MemoryTun, Route, Stack};
use xrustcore_wireguard::{Datagram, DeviceConfig, Event, PublicKey, Time, WireGuardDevice};

use crate::{
    SettingsResult,
    config::{connection_idle, handshake, policy_timeouts},
    dispatch::{Dispatcher, RoutedConnector},
    inbound::{InboundConfig, endpoint},
    log::RuntimeLogger,
    stats::Traffic,
};

const QUEUE: usize = 256;
const PACKET_SIZE: usize = 65536;
const MAX_FLOWS_PER_NETWORK: usize = 1024;
const MAX_UDP_DESTINATIONS: usize = 16;
const DEFAULT_HANDSHAKE: Duration = Duration::from_secs(4);

struct Prepared {
    stack: Config,
    device: WireGuardDevice,
    peers: Vec<(PublicKey, Destination)>,
    dns: Vec<IpAddr>,
    no_kernel_tun: bool,
}

impl Prepared {
    fn new(raw: proto::DeviceConfig, client: bool) -> SettingsResult<Self> {
        if raw.is_client != client {
            return Err("WireGuard is_client does not match handler direction".into());
        }
        let addresses = raw
            .endpoint
            .iter()
            .map(|s| {
                if s.contains('/') {
                    s.parse().map_err(io::Error::other)
                } else {
                    s.parse().map(IpPrefix::host).map_err(io::Error::other)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let config = DeviceConfig::try_from(raw)?;
        let mut stack = if client {
            Config::remote()
        } else {
            Config::local()
        }
        .mtu(config.mtu)
        // The runtime relays enforce the user's idle policy after acceptance.
        .idle_timeout(None);
        stack.local_addresses = addresses;
        if client {
            for prefix in config.peers.iter().flat_map(|peer| &peer.allowed_ips) {
                if config
                    .local_addresses
                    .iter()
                    .any(|ip| ip.is_ipv4() == prefix.address().is_ipv4())
                {
                    stack =
                        stack.route(Route::new(IpPrefix::new(prefix.address(), prefix.bits())?));
                }
            }
            if stack.routes.is_empty() {
                return Err(
                    "WireGuard outbound has no route with a matching local address family".into(),
                );
            }
        }
        stack.validate()?;
        Ok(Self {
            stack,
            peers: config
                .peers
                .iter()
                .filter_map(|peer| Some((peer.public_key, peer.endpoint.clone()?)))
                .collect(),
            dns: if client && config.dns.is_empty() {
                vec![
                    std::net::Ipv4Addr::new(1, 1, 1, 1).into(),
                    std::net::Ipv4Addr::new(1, 0, 0, 1).into(),
                    std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).into(),
                    std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001).into(),
                ]
            } else {
                config.dns.clone()
            },
            no_kernel_tun: config.no_kernel_tun,
            device: WireGuardDevice::new(config)?,
        })
    }

    fn open(config: Arc<Config>, no_kernel_tun: bool) -> SettingsResult<(Dialer, PacketLink)> {
        #[cfg(target_os = "linux")]
        if !no_kernel_tun && kernel::supported() {
            return Ok(kernel::open(config)?);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = no_kernel_tun;
        let tun = MemoryTun::new(QUEUE);
        let stack = Stack::start((*config).clone(), tun.clone())?;
        Ok((Dialer::User(stack), PacketLink::User(tun)))
    }
}

pub(crate) struct Client {
    state: Mutex<ClientState>,
    stream: Arc<MemoryStreamConfig>,
    strategy: DomainStrategy,
    handshake: Duration,
    policy: PolicyTimeouts,
}

enum ClientState {
    Prepared(Box<Prepared>),
    Active(Active),
    Closed,
}

struct Active {
    link: Link,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

#[derive(Clone)]
struct Link {
    dialer: Dialer,
    config: Arc<Config>,
    dns: Arc<[IpAddr]>,
    dns_cache: Arc<dns::Cache>,
    commands: mpsc::Sender<Ready>,
}

type SessionStatus = Result<Option<watch::Receiver<bool>>, xrustcore_wireguard::Error>;

struct Ready {
    target: IpAddr,
    reply: oneshot::Sender<SessionStatus>,
}

impl Link {
    async fn wait_ready(&self, target: IpAddr) -> Result<(), ProxyError> {
        let closed = || io::Error::new(io::ErrorKind::NotConnected, "WireGuard outbound closed");
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Ready { target, reply })
            .await
            .map_err(|_| closed())?;
        if let Some(mut pending) = result
            .await
            .map_err(|_| closed())?
            .map_err(io::Error::other)?
        {
            pending
                .wait_for(|ready| *ready)
                .await
                .map_err(|_| closed())?;
        }
        Ok(())
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Client {
    pub(crate) fn new(
        raw: proto::DeviceConfig,
        stream: MemoryStreamConfig,
        strategy: DomainStrategy,
        policy: Option<&policy::Config>,
    ) -> SettingsResult<Self> {
        let mut prepared = Prepared::new(raw, true)?;
        let timeouts = policy_timeouts(policy, 0);
        prepared.stack.udp_socket_idle_timeout = Some(timeouts.connection_idle);
        Ok(Self {
            state: Mutex::new(ClientState::Prepared(Box::new(prepared))),
            stream: Arc::new(stream),
            strategy,
            handshake: handshake(policy, 0)
                .filter(|time| !time.is_zero())
                .unwrap_or(DEFAULT_HANDSHAKE),
            policy: timeouts,
        })
    }

    async fn start(
        &self,
        connector: &RoutedConnector,
        traffic: &Traffic,
    ) -> Result<(), ProxyError> {
        let mut state = self.state.lock().await;
        let ClientState::Prepared(prepared) = &mut *state else {
            return match &*state {
                ClientState::Active(active) if !active.task.is_finished() => Ok(()),
                _ => Err(
                    io::Error::new(io::ErrorKind::NotConnected, "WireGuard outbound closed").into(),
                ),
            };
        };
        let dispatcher = &connector.dispatcher;
        let logger = &connector.logger;
        let source_ip = connector.source_ip(&self.stream)?;
        let cancel = dispatcher.cancel.child_token();
        let mut endpoints = HashMap::new();
        let chain = self
            .stream
            .finalmask
            .udp_chain()
            .map_err(io::Error::other)?;
        let (_, first) = prepared
            .peers
            .first()
            .ok_or(ProxyError::Unsupported("missing WireGuard peer"))?;
        let mut ctx = DialContext::new(first.clone(), self.stream.clone(), cancel.clone());
        ctx.source_ip = source_ip;
        ctx.timeout = self.handshake;
        ctx.diagnostics = connector
            .logger
            .debug_enabled()
            .then(|| crate::dial_debug::current_or_new(&connector.logger).diagnostics());
        connector.attach_proxy(&mut ctx);
        let routes = chain.routes_packets(&ctx);
        let mut refresh = Vec::new();
        for (key, destination) in &prepared.peers {
            let mut query = ctx.clone();
            query.destination = destination.clone();
            if !endpoints.contains_key(destination) {
                let addrs = tokio::select! {
                    () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    result = timeout(self.handshake, endpoints::resolve(dispatcher, &query, self.strategy)) =>
                        result.map_err(|_| ProxyError::Timeout("WireGuard endpoint DNS"))??,
                };
                endpoints.insert(destination.clone(), addrs);
            }
            if routes && matches!(destination.address, Address::Domain(_)) {
                refresh.push((*key, query));
            }
        }
        // As in wireguard-go Bind.Open, one PacketConn serves all peers.
        // Only the device may promote a received source to a send endpoint.
        let socket = tokio::select! {
            () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
            result = timeout(self.handshake, chain.dial_packet(&ctx, &endpoints[first])) =>
                result.map_err(|_| ProxyError::Timeout("WireGuard endpoint dial"))?.map_err(io::Error::other)?,
        };
        for (key, destination) in &prepared.peers {
            let mut addrs = endpoints[destination].clone();
            if !routes {
                addrs.truncate(1);
            }
            endpoints::prepare(&socket, &mut addrs)?;
            prepared
                .device
                .set_endpoint_candidates(*key, addrs)
                .map_err(io::Error::other)?;
        }
        // Keep the prepared device available for retry until both the
        // PacketConn and the stack/kernel TUN have opened successfully.
        let config = Arc::new(prepared.stack.clone());
        let (dialer, tun) =
            Prepared::open(config.clone(), prepared.no_kernel_tun).map_err(io::Error::other)?;
        let ClientState::Prepared(prepared) = std::mem::replace(&mut *state, ClientState::Closed)
        else {
            unreachable!("client state locked during startup");
        };
        let dns = prepared.dns.clone().into();
        let device = prepared.device;
        let (commands, receive) = mpsc::channel(QUEUE);
        let (updates, candidates) = mpsc::channel(QUEUE);
        let mut transport = Sockets::new(socket, traffic.clone(), self.handshake);
        let task = tokio::spawn({
            let (dialer, cancel, logger) = (dialer.clone(), cancel.clone(), logger.clone());
            let dispatcher = Arc::downgrade(dispatcher);
            let (strategy, budget) = (self.strategy, self.handshake);
            async move {
                tokio::select! {
                    () = cancel.cancelled() => {},
                    () = endpoints::refresh(dispatcher, &refresh, strategy, budget, updates), if !refresh.is_empty() => {},
                    result = tun.write_packets() => if let Err(error) = result {
                        let _ = logger.log(Level::Warning, format_args!("WireGuard outbound TUN: {error}"));
                    },
                    result = drive(device, &tun, &mut transport, receive, candidates) => if let Err(error) = result {
                        let _ = logger.log(Level::Warning, format_args!("WireGuard outbound: {error}"));
                    },
                }
                transport.tasks.shutdown().await;
                #[allow(irrefutable_let_patterns)]
                if let Dialer::User(stack) = dialer {
                    stack.close().await;
                }
            }
        });
        *state = ClientState::Active(Active {
            link: Link {
                dialer,
                config,
                dns,
                dns_cache: Arc::default(),
                commands,
            },
            cancel,
            task,
        });
        Ok(())
    }

    pub(crate) async fn shutdown(&self) {
        let mut state = self.state.lock().await;
        if let ClientState::Active(mut active) = std::mem::replace(&mut *state, ClientState::Closed)
        {
            active.cancel.cancel();
            let _ = (&mut active.task).await;
        }
    }

    async fn link(
        &self,
        connector: &RoutedConnector,
        traffic: &Traffic,
    ) -> Result<Link, ProxyError> {
        // The shared device takes its gateway from the flow that first opens
        // it, including a gateway inherited from a preceding loopback hop.
        self.start(connector, traffic).await?;
        match &*self.state.lock().await {
            ClientState::Active(active) => Ok(active.link.clone()),
            _ => {
                Err(io::Error::new(io::ErrorKind::NotConnected, "WireGuard outbound closed").into())
            }
        }
    }

    pub(crate) fn idle(&self) -> Duration {
        self.policy.connection_idle
    }

    pub(crate) async fn tcp(
        &self,
        connector: &RoutedConnector,
        destination: Destination,
        traffic: &Traffic,
    ) -> Result<TunnelTcp, ProxyError> {
        let operation = async {
            let link = self.link(connector, traffic).await?;
            let target = resolve_target(&link, destination).await?;
            link.dial_tcp(target)
                .await
                .map(|stream| stream.with_policy(self.policy))
                .map_err(|error| {
                    io::Error::other(format!("WireGuard TCP dial to {target}: {error}")).into()
                })
        };
        tokio::select! {
            () = connector.cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
            result = timeout(self.handshake, operation) =>
                result.map_err(|_| ProxyError::Timeout("WireGuard TCP dial (tunnel handshake or target)"))?,
        }
    }

    pub(crate) async fn udp(
        &self,
        connector: &RoutedConnector,
        destination: Destination,
        traffic: &Traffic,
    ) -> Result<Box<dyn UdpSession>, ProxyError> {
        let operation = async {
            let link = self.link(connector, traffic).await?;
            let target = resolve_target(&link, destination).await?;
            link.dial_udp(target).await
        };
        timeout(self.handshake, operation)
            .await
            .map_err(|_| ProxyError::Timeout("WireGuard UDP tunnel handshake or DNS"))?
    }
}

struct ClientUdp {
    socket: xrustcore_tun::UdpSocket,
    target: SocketAddr,
}

#[async_trait]
impl UdpSession for ClientUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket.send(payload).await.map_err(io::Error::other)?;
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let data = self.socket.recv().await.map_err(io::Error::other)?;
        let len = data.len().min(buffer.len());
        buffer[..len].copy_from_slice(&data[..len]);
        Ok((len, self.target))
    }
}

struct Sockets {
    socket: Arc<PacketIo>,
    receive: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    send: mpsc::Sender<Datagram>,
    tasks: JoinSet<()>,
}

impl Sockets {
    fn new(socket: PacketIo, traffic: Traffic, handshake: Duration) -> Self {
        let socket = Arc::new(socket);
        let (rx, receive) = mpsc::channel(QUEUE);
        let (send, outgoing) = mpsc::channel::<Datagram>(QUEUE);
        let mut tasks = JoinSet::new();
        {
            let socket = socket.clone();
            tasks.spawn(async move {
                let reader = async {
                    let mut buf = vec![0; PACKET_SIZE];
                    loop {
                        match socket.recv_from(&mut buf).await {
                            Ok((n, src)) => {
                                traffic.read(n);
                                if rx.send((src, buf[..n].to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
                                ) =>
                            {
                                break;
                            }
                            Err(_) => sleep(Duration::from_millis(100)).await,
                        }
                    }
                };
                // Standalone custom UDP waits for a reply on first write.
                // Let other DNS candidates proceed while a silent one waits.
                let standalone = socket.requires_handshake();
                let writer = tokio_stream::wrappers::ReceiverStream::new(outgoing)
                    .for_each_concurrent(if standalone { 16 } else { 1 }, |packet| {
                        let (socket, traffic) = (&socket, &traffic);
                        async move {
                            let send = socket.send_to(&packet.bytes, packet.dst);
                            let result = if standalone {
                                timeout(handshake, send)
                                    .await
                                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                            } else {
                                send.await
                            };
                            if let Ok(n) = result {
                                traffic.written(n);
                            }
                        }
                    });
                tokio::select! { () = reader => {}, () = writer => {} }
            });
        }
        Self {
            socket,
            receive,
            send,
            tasks,
        }
    }

    fn send(&self, packet: Datagram) {
        let _ = self.send.try_send(packet);
    }

    fn send_with_fallback(&self, device: &WireGuardDevice, packet: Datagram) {
        for &dst in device.handshake_fallbacks(&packet) {
            if dst != packet.dst {
                self.send(Datagram {
                    dst,
                    bytes: packet.bytes.clone(),
                });
            }
        }
        self.send(packet);
    }
}

async fn drive(
    mut device: WireGuardDevice,
    tun: &PacketLink,
    sockets: &mut Sockets,
    mut commands: mpsc::Receiver<Ready>,
    mut candidates: mpsc::Receiver<endpoints::Candidates>,
) -> ComponentResult {
    let origin = Instant::now();
    let mut pending = HashMap::<PublicKey, watch::Sender<bool>>::new();
    loop {
        let deadline = poll_packets(&mut device, sockets, origin)?;
        tokio::select! {
            () = device_timer(deadline, origin) => {}
            packet = tun.recv() => {
                if let Ok(Some(out)) = device.encapsulate_ip(&packet?, Time::now(origin)?) {
                    sockets.send_with_fallback(&device, out);
                }
            }
            Some((source, packet)) = sockets.receive.recv() => {
                let now = Time::now(origin)?;
                device.set_under_load(sockets.receive.len() >= QUEUE / 2);
                if let Ok(event) = device.handle_udp_packet(source, &packet, now) {
                    match event {
                        Event::Transmit(reply) => sockets.send(reply),
                        Event::Deliver { packet, .. } => tun.deliver(packet),
                        _ => {}
                    }
                    pending.retain(|key, ready| {
                        if device.session_ready(*key, now) {
                            ready.send_replace(true);
                            false
                        } else {
                            ready.receiver_count() > 0
                        }
                    });
                }
            }
            Some(command) = commands.recv() => {
                let result = request_ready(&mut device, &mut pending, command.target, sockets, Time::now(origin)?);
                let _ = command.reply.send(result);
            }
            Some((key, mut addrs)) = candidates.recv() => {
                if endpoints::prepare(&sockets.socket, &mut addrs).is_ok() {
                    let _ = device.set_endpoint_candidates(key, addrs);
                }
            }
            Some(result) = sockets.tasks.join_next() => {
                result?;
                if sockets.tasks.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "WireGuard UDP sockets closed").into());
                }
            }
        }
    }
}

fn poll_packets(
    device: &mut WireGuardDevice,
    sockets: &Sockets,
    origin: Instant,
) -> SettingsResult<Option<Duration>> {
    let now = Time::now(origin)?;
    // Bound each drain to give socket and stack input an opportunity to run.
    for _ in 0..QUEUE {
        match device.poll_timeout(now)? {
            Some(packet) => sockets.send_with_fallback(device, packet),
            None => break,
        }
    }
    Ok(device.next_deadline())
}

async fn device_timer(deadline: Option<Duration>, origin: Instant) {
    if let Some(at) = deadline {
        sleep_until((origin + at).into()).await;
    } else {
        future::pending::<()>().await;
    }
}

fn request_ready(
    device: &mut WireGuardDevice,
    pending: &mut HashMap<PublicKey, watch::Sender<bool>>,
    target: IpAddr,
    sockets: &Sockets,
    now: Time,
) -> SessionStatus {
    use xrustcore_wireguard::Error;
    let key = device.peer_for_ip(target).ok_or(Error::NotAllowed)?;
    if device.session_ready(key, now) {
        return Ok(None);
    }
    let slot = match pending.entry(key) {
        Entry::Occupied(slot) if slot.get().receiver_count() > 0 => {
            return Ok(Some(slot.get().subscribe()));
        }
        Entry::Occupied(slot) => {
            slot.remove();
            pending.entry(key)
        }
        entry => entry,
    };
    match device.initiate(key, now) {
        Ok(packet) => sockets.send_with_fallback(device, packet),
        // A TCP SYN or keepalive may already have started the exchange.
        Err(Error::RateLimited) => {}
        Err(error) => return Err(error),
    }
    let (ready, wait) = watch::channel(false);
    slot.insert_entry(ready);
    Ok(Some(wait))
}

#[derive(Clone)]
struct InboundFlows {
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
}

impl InboundFlows {
    fn connector(
        &self,
        network: Network,
        source: SocketAddr,
        local: SocketAddr,
        user: &xrustcore_wireguard::UserInfo,
    ) -> RoutedConnector {
        let connector = self.inbound.connector(
            self.dispatcher.clone(),
            self.logger.clone(),
            self.cancel.clone(),
            network,
            source,
            Some(local),
        );
        connector.authenticated(Some(&user.email), user.level, None);
        connector
    }

    async fn serve(&self, stack: &Stack, user: &xrustcore_wireguard::UserInfo) -> ComponentResult {
        let (mut tcp, mut udp) = (JoinSet::new(), JoinSet::new());
        // Hold one accept future per network across iterations; dropping a
        // concurrently fulfilled accept can otherwise discard a connection.
        let mut accept_tcp = Box::pin(stack.accept_tcp());
        let mut accept_udp = Box::pin(stack.accept_udp());
        let result = loop {
            tokio::select! {
                () = self.cancel.cancelled() => break Ok(()),
                Some(_) = tcp.join_next() => {}
                Some(_) = udp.join_next() => {}
                connection = &mut accept_tcp, if tcp.len() < MAX_FLOWS_PER_NETWORK => {
                    let connection = match connection {
                        Ok(connection) => connection,
                        Err(error) => break Err(error.into()),
                    };
                    accept_tcp = Box::pin(stack.accept_tcp());
                    let connector = self.connector(Network::Tcp, connection.source, connection.destination, user);
                    tcp.spawn(run_flow(connector, user.level, move |c, dial, idle| relay_tcp(c, connection, dial, idle)));
                }
                connection = &mut accept_udp, if udp.len() < MAX_FLOWS_PER_NETWORK => {
                    let connection = match connection {
                        Ok(connection) => connection,
                        Err(error) => break Err(error.into()),
                    };
                    accept_udp = Box::pin(stack.accept_udp());
                    let connector = self.connector(Network::Udp, connection.source, connection.destination, user);
                    udp.spawn(run_flow(connector, user.level, move |c, dial, idle| relay_udp(c, connection, dial, idle)));
                }
            }
        };
        tokio::join!(tcp.shutdown(), udp.shutdown());
        result
    }
}

async fn run_flow<F>(
    connector: RoutedConnector,
    level: u32,
    relay: impl FnOnce(RoutedConnector, Duration, Duration) -> F,
) where
    F: Future<Output = Result<(), ProxyError>>,
{
    let policy = connector.dispatcher.user_stats.policy.as_ref();
    let idle = connection_idle(policy, level);
    let dial = handshake(policy, level)
        .filter(|time| !time.is_zero())
        .unwrap_or(DEFAULT_HANDSHAKE);
    if let Err(error) = relay(connector.clone(), dial, idle).await {
        let _ = connector.logger.log(
            Level::Debug,
            format_args!(
                "inbound {:?} WireGuard flow: {error}",
                connector.inbound.tag
            ),
        );
    }
}

async fn relay_tcp(
    connector: RoutedConnector,
    mut connection: IncomingTcp,
    dial: Duration,
    idle: Duration,
) -> Result<(), ProxyError> {
    let target = endpoint(Network::Tcp, connection.destination);
    let mut prefix = Vec::new();
    let mut outbound = timeout(
        dial,
        connector.connect_with_payload(target, &mut connection.stream, &mut prefix),
    )
    .await
    .map_err(|_| ProxyError::Timeout("WireGuard inbound TCP dial"))??;
    copy_bidirectional(
        &mut IdleTimeout::new(PrefixedStream::new(prefix, connection.stream), idle),
        &mut outbound,
    )
    .await?;
    Ok(())
}

async fn relay_udp(
    connector: RoutedConnector,
    connection: IncomingUdp,
    dial: Duration,
    idle: Duration,
) -> Result<(), ProxyError> {
    let flow = Arc::new(connection.flow);
    let mut destinations = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
    let mut sessions = JoinSet::new();
    let (activity, mut timer) = watch::channel(AsyncInstant::now());
    loop {
        let deadline = *timer.borrow_and_update() + idle;
        tokio::select! {
            () = sleep_until(deadline) => return Ok(()),
            _ = timer.changed() => {}
            Some(result) = sessions.join_next() => {
                if let Ok(target) = result {
                    if destinations.get(&target).is_some_and(mpsc::Sender::is_closed) {
                        destinations.remove(&target);
                    }
                } else {
                    destinations.retain(|_, tx| !tx.is_closed());
                }
            }
            packet = flow.recv() => {
                let packet = packet.map_err(io::Error::other)?;
                activity.send_replace(AsyncInstant::now());
                let target = packet.destination;
                if let Some(tx) = destinations.get(&target).filter(|tx| !tx.is_closed()) {
                    let _ = tx.try_send(packet.data);
                    continue;
                }
                if destinations.len() >= MAX_UDP_DESTINATIONS && !destinations.contains_key(&target) {
                    continue;
                }
                let (tx, rx) = mpsc::channel(8);
                destinations.insert(target, tx);
                let (mut connector, flow, activity) = (connector.clone(), flow.clone(), activity.clone());
                let local = endpoint(Network::Udp, target);
                connector.inbound.local = Some(local.clone());
                connector.inbound.gateway = Some(local);
                sessions.spawn(async move {
                    let result = async {
                        let Some(session) = timeout(dial, connector.connect_udp_with_payload(
                            flow.source(), endpoint(Network::Udp, target), &packet.data,
                        )).await.map_err(|_| ProxyError::Timeout("WireGuard inbound UDP dial"))?? else {
                            return Ok(());
                        };
                        timeout(idle, session.send(&packet.data)).await
                            .map_err(|_| ProxyError::Timeout("WireGuard inbound UDP send"))??;
                        relay_datagrams(&*session, &flow, target, idle, rx, activity).await
                    }.await;
                    if let Err(error) = result {
                        let _ = connector.logger.log(Level::Debug, format_args!("inbound {:?} WireGuard UDP to {target}: {error}", connector.inbound.tag));
                    }
                    target
                });
            }
        }
    }
}

async fn relay_datagrams(
    session: &dyn UdpSession,
    flow: &xrustcore_tun::UdpFlow,
    target: SocketAddr,
    idle: Duration,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    activity: watch::Sender<AsyncInstant>,
) -> Result<(), ProxyError> {
    let mut buffer = vec![0; PACKET_SIZE];
    let send = async {
        while let Some(data) = outgoing.recv().await {
            timeout(idle, session.send(&data))
                .await
                .map_err(|_| ProxyError::Timeout("WireGuard inbound UDP send"))??;
        }
        Ok(())
    };
    let receive = async {
        loop {
            let (size, _) = session.recv_from(&mut buffer).await?;
            flow.send_from(&buffer[..size], target)
                .await
                .map_err(io::Error::other)?;
            activity.send_replace(AsyncInstant::now());
        }
    };
    tokio::select! { result = send => result, result = receive => result }
}

async fn resolve_target(link: &Link, destination: Destination) -> Result<SocketAddr, ProxyError> {
    let ip = match destination.address {
        Address::Ipv4(ip) => ip.into(),
        Address::Ipv6(ip) => ip.into(),
        Address::Domain(ref domain) => {
            let addresses = dns::resolve(link, domain).await?;
            addresses
                .into_iter()
                .find(|&ip| link.config.source_for(ip).is_ok())
                .ok_or_else(|| {
                    io::Error::other(
                        "WireGuard target DNS has no address reachable through its routes",
                    )
                })?
        }
        _ => return Err(ProxyError::Unsupported("WireGuard non-IP destination")),
    };
    Ok(SocketAddr::new(ip, destination.port.get()))
}
