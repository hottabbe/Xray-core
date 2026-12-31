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
        let mut sockets = HashMap::new();
        let mut endpoints = HashMap::new();
        let chain = self
            .stream
            .finalmask
            .udp_chain()
            .map_err(io::Error::other)?;
        let roaming = source_ip.is_none()
            && chain.is_empty()
            && self
                .stream
                .sockopt
                .as_ref()
                .is_none_or(|opt| opt == &Default::default())
            && xrustcore_net::outbound_interface().is_none();
        let mut refresh = Vec::new();
        if roaming {
            // Listen on unconnected UDP sockets. The core accepts a new source
            // only after peer authentication, never on a socket address alone.
            sockets.insert(
                Carrier::Family(true),
                Socket::Plain(endpoints::socket(true)?),
            );
            if let Ok(socket) = endpoints::socket(false) {
                sockets.insert(Carrier::Family(false), Socket::Plain(socket));
            }
        }
        for (key, destination) in &prepared.peers {
            if roaming {
                let addrs = if let Some(addrs) = endpoints.get(destination) {
                    Vec::clone(addrs)
                } else {
                    let mut addrs = tokio::select! {
                        () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                        result = timeout(self.handshake, endpoints::resolve(dispatcher, destination, self.strategy)) =>
                            result.map_err(|_| ProxyError::Timeout("WireGuard endpoint DNS"))??,
                    };
                    addrs.retain(|addr| sockets.contains_key(&Carrier::Family(addr.is_ipv4())));
                    endpoints.insert(destination.clone(), addrs.clone());
                    addrs
                };
                prepared
                    .device
                    .set_endpoint_candidates(*key, addrs)
                    .map_err(io::Error::other)?;
                if matches!(destination.address, Address::Domain(_)) {
                    refresh.push((*key, destination.clone()));
                }
                continue;
            }
            let remote = if let Some(remote) = endpoints.get(destination) {
                remote[0]
            } else {
                let socket = tokio::select! {
                    () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    result = timeout(self.handshake, self.dial_peer(connector, destination.clone(), &cancel, source_ip)) =>
                        result.map_err(|_| ProxyError::Timeout("WireGuard endpoint dial"))??,
                };
                let remote = socket.peer_addr()?;
                sockets
                    .entry(Carrier::Fixed(remote))
                    .or_insert(Socket::Masked(Box::new(socket)));
                endpoints.insert(destination.clone(), vec![remote]);
                remote
            };
            prepared
                .device
                .set_endpoint(*key, remote)
                .map_err(io::Error::other)?;
        }
        let ClientState::Prepared(prepared) = std::mem::replace(&mut *state, ClientState::Closed)
        else {
            unreachable!("client state locked during startup");
        };
        let dns = prepared.dns.clone().into();
        let config = Arc::new(prepared.stack.clone());
        let (dialer, tun) =
            Prepared::open(config.clone(), prepared.no_kernel_tun).map_err(io::Error::other)?;
        let device = prepared.device;
        let (commands, receive) = mpsc::channel(QUEUE);
        let (updates, candidates) = mpsc::channel(QUEUE);
        let mut transport = Sockets::new(sockets, traffic.clone());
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

    async fn dial_peer(
        &self,
        connector: &RoutedConnector,
        destination: Destination,
        cancel: &CancellationToken,
        source_ip: Option<IpAddr>,
    ) -> Result<PacketIo, ProxyError> {
        let strategy = if self.strategy == DomainStrategy::AsIs {
            DomainStrategy::UseIp
        } else {
            self.strategy
        };
        let mut ctx = DialContext::new(destination, self.stream.clone(), cancel.clone());
        ctx.source_ip = source_ip;
        ctx.timeout = self.handshake;
        connector.attach_proxy(&mut ctx);
        ctx.resolved_addr = connector
            .dispatcher
            .resolve_endpoint(&ctx.destination, strategy, source_ip)
            .await?;
        Ok(self
            .stream
            .finalmask
            .udp_chain()
            .map_err(io::Error::other)?
            .dial(&ctx, ctx.destination.clone())
            .await
            .map_err(io::Error::other)?)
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
    receive: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    send: HashMap<Carrier, mpsc::Sender<Datagram>>,
    tasks: JoinSet<()>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Carrier {
    Listener,
    Fixed(SocketAddr),
    Family(bool),
}

enum Socket {
    Masked(Box<PacketIo>),
    Plain(tokio::net::UdpSocket),
}

impl Socket {
    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Masked(socket) => socket.recv_from(buffer).await,
            Self::Plain(socket) => socket.recv_from(buffer).await,
        }
    }

    async fn send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Masked(socket) => socket.send_to(packet, dst).await,
            Self::Plain(socket) => {
                if !dst.ip().is_loopback() && xrustcore_net::outbound_interface().is_some() {
                    return Err(io::Error::other(
                        "outbound interface changed after WireGuard bind",
                    ));
                }
                socket.send_to(packet, dst).await
            }
        }
    }
}

impl Sockets {
    fn new(sockets: impl IntoIterator<Item = (Carrier, Socket)>, traffic: Traffic) -> Self {
        let (rx, receive) = mpsc::channel(QUEUE);
        let mut send = HashMap::new();
        let mut tasks = JoinSet::new();
        for (remote, socket) in sockets {
            let (tx, mut outgoing) = mpsc::channel::<Datagram>(QUEUE);
            send.insert(remote, tx);
            let (rx, traffic) = (rx.clone(), traffic.clone());
            tasks.spawn(async move {
                let reader = async {
                    let mut buf = vec![0; PACKET_SIZE];
                    loop {
                        match socket.recv_from(&mut buf).await {
                            Ok((n, src)) => {
                                traffic.read(n);
                                // Connected FinalMask carriers may change the physical endpoint
                                // underneath their stable logical peer (e.g. UDP hop).
                                let source = match remote {
                                    Carrier::Fixed(peer) => peer,
                                    _ => src,
                                };
                                if rx.send((source, buf[..n].to_vec())).await.is_err() {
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
                let writer = async {
                    while let Some(packet) = outgoing.recv().await {
                        if let Ok(n) = socket.send_to(&packet.bytes, packet.dst).await {
                            traffic.written(n);
                        }
                    }
                };
                tokio::select! { () = reader => {}, () = writer => {} }
            });
        }
        Self {
            receive,
            send,
            tasks,
        }
    }

    fn send(&self, packet: Datagram) {
        if let Some(tx) = self
            .send
            .get(&Carrier::Fixed(packet.dst))
            .or_else(|| self.send.get(&Carrier::Family(packet.dst.is_ipv4())))
            .or_else(|| self.send.get(&Carrier::Listener))
        {
            let _ = tx.try_send(packet);
        }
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
                addrs.retain(|addr| sockets.send.contains_key(&Carrier::Family(addr.is_ipv4())));
                let _ = device.set_endpoint_candidates(key, addrs);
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
