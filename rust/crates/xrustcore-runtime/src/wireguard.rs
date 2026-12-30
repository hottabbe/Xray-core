mod dns;

use std::{
    collections::{HashMap, hash_map::Entry},
    future, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as SyncMutex},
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
    Connector, ProxyError,
    udp::{UdpConnector, UdpSession},
};
use xrustcore_transport::{DialContext, MemoryStreamConfig, PrefixedStream, finalmask::PacketIo};
use xrustcore_tun::{Config, IncomingTcp, IncomingUdp, IpPrefix, MemoryTun, Route, Stack};
use xrustcore_wireguard::{Datagram, DeviceConfig, Event, PublicKey, Time, WireGuardDevice};

use crate::{
    SettingsResult,
    config::{connection_idle, handshake},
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
    user_keys: Vec<PublicKey>,
    dns: Vec<IpAddr>,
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
            user_keys: if client {
                Vec::new()
            } else {
                config.peers.iter().map(|peer| peer.public_key).collect()
            },
            dns: config.dns.clone(),
            device: WireGuardDevice::new(config)?,
        })
    }

    fn open(self) -> Result<(WireGuardDevice, Stack, MemoryTun), xrustcore_tun::Error> {
        let tun = MemoryTun::new(QUEUE);
        let stack = Stack::start(self.stack, tun.clone())?;
        Ok((self.device, stack, tun))
    }
}

pub(crate) struct Server(SyncMutex<Option<Prepared>>);

impl Server {
    pub(crate) fn new(
        raw: proto::DeviceConfig,
        policy: Option<&policy::Config>,
    ) -> SettingsResult<Self> {
        let mut prepared = Prepared::new(raw, false)?;
        prepared.stack.udp_idle_timeout = prepared
            .user_keys
            .iter()
            .filter_map(|&key| prepared.device.peer_config(key)?.user.as_ref())
            .map(|user| connection_idle(policy, user.level))
            .max()
            .unwrap_or_else(|| connection_idle(policy, 0))
            .max(Duration::from_secs(1));
        Ok(Self(SyncMutex::new(Some(prepared))))
    }

    pub(crate) async fn serve(
        &self,
        socket: PacketIo,
        inbound: Arc<InboundConfig>,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        cancel: CancellationToken,
    ) -> ComponentResult {
        let prepared = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or("WireGuard inbound already started")?;
        let mut identities = xrustcore_wireguard::AllowedIps::default();
        let mut users = HashMap::new();
        // Build the same LPM used for authenticated IP source checks, in peer order.
        for key in &prepared.user_keys {
            if let Some(peer) = prepared.device.peer_config(*key) {
                for &prefix in &peer.allowed_ips {
                    identities.insert(prefix, *key);
                }
                if let Some(user) = &peer.user {
                    users.insert(*key, (user.email.clone(), user.level));
                }
            }
        }
        let (device, stack, tun) = prepared.open()?;
        let mut transport = Sockets::new([(None, socket)], inbound.traffic.clone());
        let cancel = cancel.child_token();
        let flows = InboundFlows {
            inbound,
            dispatcher,
            logger,
            cancel: cancel.clone(),
            identities,
            users,
        };
        let packets = async {
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(()),
                result = drive(device, &tun, &mut transport, None) => result,
            };
            cancel.cancel();
            transport.tasks.shutdown().await;
            result
        };
        let proxy = async {
            let result = flows.serve(&stack).await;
            cancel.cancel();
            result
        };
        let (packets, proxy) = tokio::join!(packets, proxy);
        stack.close().await;
        packets.and(proxy)
    }
}

pub(crate) struct Client {
    state: Mutex<ClientState>,
    stream: Arc<MemoryStreamConfig>,
    strategy: DomainStrategy,
    handshake: Duration,
    idle: Duration,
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
    stack: Stack,
    config: Arc<Config>,
    dns: Arc<[IpAddr]>,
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
        let idle = connection_idle(policy, 0);
        let mut prepared = Prepared::new(raw, true)?;
        prepared.stack.udp_socket_idle_timeout = Some(idle);
        Ok(Self {
            state: Mutex::new(ClientState::Prepared(Box::new(prepared))),
            stream: Arc::new(stream),
            strategy,
            handshake: handshake(policy, 0)
                .filter(|time| !time.is_zero())
                .unwrap_or(DEFAULT_HANDSHAKE),
            idle,
        })
    }

    pub(crate) async fn start(
        &self,
        dispatcher: &Dispatcher,
        logger: &Arc<RuntimeLogger>,
        lifetime: &CancellationToken,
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
        let cancel = lifetime.child_token();
        let mut sockets = HashMap::new();
        let mut endpoints = HashMap::new();
        for (key, destination) in &prepared.peers {
            let remote = if let Some(remote) = endpoints.get(destination) {
                *remote
            } else {
                let socket = tokio::select! {
                    () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    result = timeout(self.handshake, self.dial_peer(dispatcher, destination.clone(), &cancel)) =>
                        result.map_err(|_| ProxyError::Timeout("WireGuard endpoint dial"))??,
                };
                let remote = socket.peer_addr()?;
                sockets.entry(Some(remote)).or_insert(socket);
                endpoints.insert(destination.clone(), remote);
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
        let (device, stack, tun) = prepared.open().map_err(io::Error::other)?;
        let (commands, receive) = mpsc::channel(QUEUE);
        let mut transport = Sockets::new(sockets, traffic.clone());
        let task = tokio::spawn({
            let (stack, cancel, logger) = (stack.clone(), cancel.clone(), logger.clone());
            async move {
                tokio::select! {
                    () = cancel.cancelled() => {},
                    result = drive(device, &tun, &mut transport, Some(receive)) => if let Err(error) = result {
                        let _ = logger.log(Level::Warning, format_args!("WireGuard outbound: {error}"));
                    },
                }
                transport.tasks.shutdown().await;
                stack.close().await;
            }
        });
        *state = ClientState::Active(Active {
            link: Link {
                stack,
                config,
                dns,
                commands,
            },
            cancel,
            task,
        });
        Ok(())
    }

    async fn dial_peer(
        &self,
        dispatcher: &Dispatcher,
        destination: Destination,
        cancel: &CancellationToken,
    ) -> Result<PacketIo, ProxyError> {
        let strategy = if self.strategy == DomainStrategy::AsIs {
            DomainStrategy::UseIp
        } else {
            self.strategy
        };
        let mut ctx = DialContext::new(destination, self.stream.clone(), cancel.clone());
        ctx.timeout = self.handshake;
        ctx.resolved_addr = dispatcher
            .resolve_endpoint(&ctx.destination, strategy)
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
        self.start(
            &connector.dispatcher,
            &connector.logger,
            &connector.dispatcher.cancel,
            traffic,
        )
        .await?;
        match &*self.state.lock().await {
            ClientState::Active(active) => Ok(active.link.clone()),
            _ => {
                Err(io::Error::new(io::ErrorKind::NotConnected, "WireGuard outbound closed").into())
            }
        }
    }

    pub(crate) fn idle(&self) -> Duration {
        self.idle
    }

    pub(crate) async fn tcp(
        &self,
        connector: &RoutedConnector,
        destination: Destination,
        traffic: &Traffic,
    ) -> Result<xrustcore_tun::TcpStream, ProxyError> {
        let operation = async {
            let link = self.link(connector, traffic).await?;
            let target = resolve_target(connector, &link, destination).await?;
            link.stack.dial_tcp(target).await.map_err(|error| {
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
            let target = resolve_target(connector, &link, destination).await?;
            let socket = link.stack.dial_udp().await.map_err(io::Error::other)?;
            socket.connect(target).map_err(io::Error::other)?;
            // Once the first datagram leaves the stack it may be fragmented.
            // Establish the peer first so no fragments rely on WG staging.
            link.wait_ready(target.ip()).await?;
            Ok(Box::new(ClientUdp { socket, target }) as Box<dyn UdpSession>)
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
    send: HashMap<Option<SocketAddr>, mpsc::Sender<Datagram>>,
    tasks: JoinSet<()>,
}

impl Sockets {
    fn new(
        sockets: impl IntoIterator<Item = (Option<SocketAddr>, PacketIo)>,
        traffic: Traffic,
    ) -> Self {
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
                                let source = remote.unwrap_or(src);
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
            .get(&Some(packet.dst))
            .or_else(|| self.send.get(&None))
        {
            let _ = tx.try_send(packet);
        }
    }
}

async fn drive(
    mut device: WireGuardDevice,
    tun: &MemoryTun,
    sockets: &mut Sockets,
    mut commands: Option<mpsc::Receiver<Ready>>,
) -> ComponentResult {
    let origin = Instant::now();
    let mut pending = HashMap::<PublicKey, watch::Sender<bool>>::new();
    loop {
        let now = Time::now(origin)?;
        // Bound each drain to give socket and stack input an opportunity to run,
        // even when a large set of peers share the same keepalive deadline.
        for _ in 0..QUEUE {
            match device.poll_timeout(now)? {
                Some(packet) => sockets.send(packet),
                None => break,
            }
        }
        let deadline = device.next_deadline();
        let timer = async {
            if let Some(at) = deadline {
                sleep_until((origin + at).into()).await;
            } else {
                future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = timer => {}
            packet = tun.recv_outbound() => {
                if let Ok(Some(out)) = device.encapsulate_ip(&packet?, Time::now(origin)?) {
                    sockets.send(out);
                }
            }
            Some((source, packet)) = sockets.receive.recv() => {
                let now = Time::now(origin)?;
                device.set_under_load(sockets.receive.len() >= QUEUE / 2);
                if let Ok(event) = device.handle_udp_packet(source, &packet, now) {
                    match event {
                        Event::Transmit(reply) => sockets.send(reply),
                        Event::Deliver { packet, .. } => { let _ = tun.try_inject(packet); }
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
            Some(command) = async { commands.as_mut()?.recv().await }, if commands.is_some() => {
                let result = request_ready(&mut device, &mut pending, command.target, sockets, Time::now(origin)?);
                let _ = command.reply.send(result);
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
        Ok(packet) => sockets.send(packet),
        // A TCP SYN or keepalive may already have started the exchange.
        Err(Error::RateLimited) => {}
        Err(error) => return Err(error),
    }
    let (ready, wait) = watch::channel(false);
    slot.insert_entry(ready);
    Ok(Some(wait))
}

struct InboundFlows {
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
    identities: xrustcore_wireguard::AllowedIps,
    users: HashMap<PublicKey, (String, u32)>,
}

impl InboundFlows {
    fn connector(
        &self,
        network: Network,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Option<(RoutedConnector, u32)> {
        let (email, level) = self.users.get(&self.identities.lookup(source.ip())?)?;
        let connector = self.inbound.connector(
            self.dispatcher.clone(),
            self.logger.clone(),
            self.cancel.clone(),
            network,
            source,
            Some(local),
        );
        connector.authenticated(Some(email), *level, None);
        Some((connector, *level))
    }

    async fn serve(&self, stack: &Stack) -> ComponentResult {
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
                    if let Some((connector, level)) = self.connector(Network::Tcp, connection.source, connection.destination) {
                        tcp.spawn(run_flow(connector, level, move |c, dial, idle| relay_tcp(c, connection, dial, idle)));
                    }
                }
                connection = &mut accept_udp, if udp.len() < MAX_FLOWS_PER_NETWORK => {
                    let connection = match connection {
                        Ok(connection) => connection,
                        Err(error) => break Err(error.into()),
                    };
                    accept_udp = Box::pin(stack.accept_udp());
                    if let Some((connector, level)) = self.connector(Network::Udp, connection.source, connection.destination) {
                        udp.spawn(run_flow(connector, level, move |c, dial, idle| relay_udp(c, connection, dial, idle)));
                    }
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

async fn resolve_target(
    connector: &RoutedConnector,
    link: &Link,
    destination: Destination,
) -> Result<SocketAddr, ProxyError> {
    let ip = match destination.address {
        Address::Ipv4(ip) => ip.into(),
        Address::Ipv6(ip) => ip.into(),
        Address::Domain(ref domain) => {
            let addresses = if link.dns.is_empty() {
                connector
                    .dispatcher
                    .dns
                    .resolve_ip(domain)
                    .await
                    .map_err(io::Error::other)?
            } else {
                dns::resolve(link, domain).await?
            };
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
