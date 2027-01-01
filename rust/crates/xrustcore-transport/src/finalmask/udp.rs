use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{Mutex, mpsc, oneshot},
    time::Instant,
};
use xrustcore_net::{Address, Destination, ListenOptions, Network};
use xrustcore_proto::{Name, TypedMessage};
use xrustcore_util::PlatformEnv;

use super::{
    BaseDialer, FinalMask, InvalidMask, TransportError, UDP_READ_SIZE, UDP_SIZE,
    UnsupportedSetting, check_chain,
    custom::{Endpoints, Prefix, Standalone},
    delay,
    filter::Filter,
    header::Headers,
    hop::{Hop, Socket},
    noise::Noise,
    proto, realm,
    salamander::Gecko,
    sudoku::{MAX_WIRE, Sudoku},
    turn, unpack, xdns, xicmp,
};
use crate::DialContext;

enum Stage {
    Filter(Filter),
    Headers(Headers),
    Custom(Prefix),
    Gecko(Gecko),
    Noise(Noise),
    Sudoku(Box<Sudoku>),
    Punch(realm::PunchMetadata),
}

/// A stateful mask chain for one UDP socket, including any per-peer state.
#[derive(Default)]
pub struct UdpChain {
    stages: Vec<Stage>,
    hop: Option<Hop>,
    turn: Option<turn::Plan>,
    realm: Option<realm::Plan>,
    tunnel: Option<TunnelPlan>,
    // The standalone handshake is sent through the socket-facing stages
    // only. Application datagrams also pass through these outer stages.
    standalone: Vec<(Standalone, UdpChain)>,
    burst: bool,
    limited: bool,
    wide: bool,
}

enum TunnelPlan {
    Dns(xdns::Plan),
    Icmp(xicmp::Plan),
}

impl FinalMask {
    pub fn udp_chain(&self) -> Result<UdpChain, TransportError> {
        let env = self.resolved_platform_env();
        self.udp_chain_for_env(0, &env)
    }

    /// Compile UDP masks with an explicit environment for GeoIP and Lua file lookup.
    pub fn udp_chain_with_env(&self, env: &PlatformEnv) -> Result<UdpChain, TransportError> {
        self.udp_chain_for_env(0, env)
    }

    pub(crate) fn udp_chain_for(&self, mtu: usize) -> Result<UdpChain, TransportError> {
        let env = self.resolved_platform_env();
        self.udp_chain_for_env(mtu, &env)
    }

    fn udp_chain_for_env(&self, mtu: usize, env: &PlatformEnv) -> Result<UdpChain, TransportError> {
        check_chain(&self.udp)?;
        let name = proto::header::custom::UdpStandaloneConfig::full_name();
        let mut masks = self.udp.as_slice();
        let mut size = mtu;
        let mut layers = Vec::new();
        while let Some(index) = masks.iter().position(|m| m.r#type == name) {
            let (outer, bound) = self.compile_udp(&masks[..index], size, env)?;
            if outer.hop.is_some()
                || outer.turn.is_some()
                || outer.realm.is_some()
                || outer.tunnel.is_some()
            {
                return Err(InvalidMask(
                    "socket-owning masks must follow standalone custom UDP",
                ));
            }
            let standalone = Standalone::new(unpack(&masks[index])?)?;
            size = bound.max(standalone.handshake_size());
            layers.push((standalone, outer));
            masks = &masks[index + 1..];
        }
        let (mut plan, _) = self.compile_udp(masks, size, env)?;
        plan.standalone = layers;
        Ok(plan)
    }

    fn compile_udp(
        &self,
        mut messages: &[TypedMessage],
        mtu: usize,
        env: &PlatformEnv,
    ) -> Result<(UdpChain, usize), TransportError> {
        let mut stages = Vec::new();
        let mut hop = None;
        let mut turn = None;
        let mut realm = None;
        let mut tunnel = None;
        let mut burst = false;
        let mut limited = false;
        let mut wide = false;
        let mut size = mtu;
        while let Some((m, rest)) = messages.split_first() {
            let name = &m.r#type;
            if Headers::supports(m) {
                let count = messages.iter().take_while(|m| Headers::supports(m)).count();
                let headers = Headers::parse(&messages[..count])?;
                limited = true;
                size += headers.overhead;
                if size > UDP_SIZE {
                    return Err(InvalidMask("header datagram exceeds 4096 bytes"));
                }
                stages.push(Stage::Headers(headers));
                messages = &messages[count..];
                continue;
            }
            if name == &proto::filter::Config::full_name() {
                stages.push(Stage::Filter(Filter::with_registry(
                    unpack(m)?,
                    env,
                    self.geo_registry.as_ref(),
                )?));
            } else if name == &proto::sudoku::Config::full_name() {
                let plan = Sudoku::new(unpack(m)?)?;
                size = plan.wire_bound(size);
                if size > MAX_WIRE {
                    return Err(InvalidMask("Sudoku exceeds UDP payload limit"));
                }
                limited = true;
                wide = true;
                stages.push(Stage::Sudoku(Box::new(plan)));
            } else if name == &proto::header::custom::UdpConfig::full_name() {
                let prefix = Prefix::new(unpack(m)?)?;
                limited = true;
                size += prefix.overhead();
                if size > UDP_SIZE {
                    return Err(InvalidMask("custom datagram exceeds 4096 bytes"));
                }
                stages.push(Stage::Custom(prefix));
            } else if name == &proto::salamander::GeckoConfig::full_name() {
                limited = true;
                let g = Gecko::new(unpack(m)?)?;
                size = (size + 8).max(g.max);
                if size > UDP_SIZE {
                    return Err(InvalidMask("Gecko datagram exceeds 4096 bytes"));
                }
                stages.push(Stage::Gecko(g));
            } else if name == &proto::noise::Config::full_name() {
                burst = true;
                let noise = Noise::new(unpack(m)?, env)?;
                size = size.max(noise.max_size);
                stages.push(Stage::Noise(noise));
            } else if name == &proto::xdns::Config::full_name()
                || name == &proto::xicmp::Config::full_name()
            {
                if !rest.is_empty() {
                    return Err(InvalidMask("XDNS and XICMP require the last UDP position"));
                }
                tunnel = Some(if name == &proto::xdns::Config::full_name() {
                    TunnelPlan::Dns(xdns::Plan::new(unpack(m)?, size, env)?)
                } else {
                    TunnelPlan::Icmp(xicmp::Plan::new(unpack(m)?, size)?)
                });
            } else if name == &proto::realm::Config::full_name() {
                if !rest.is_empty() {
                    return Err(UnsupportedSetting(
                        "REALM requires direct access to the UDP socket",
                    ));
                }
                realm = Some(realm::Plan::new(unpack(m)?)?);
            } else if name == &proto::turn::Config::full_name() {
                if !rest.is_empty() {
                    return Err(InvalidMask("TURN must be last in config order"));
                }
                turn = Some(turn::Plan::new(unpack(m)?)?);
            } else if name == &proto::udphop::Config::full_name() {
                if !rest.is_empty() {
                    return Err(InvalidMask("udphop must be last in config order"));
                }
                hop = Some(Hop::new(unpack(m)?)?);
            } else {
                return Err(UnsupportedSetting("finalmask UDP type"));
            }
            messages = rest;
        }
        limited |= hop.is_some();
        if limited && size > if wide { MAX_WIRE } else { UDP_SIZE } {
            return Err(InvalidMask("masked datagram exceeds wire limit"));
        }
        Ok((
            UdpChain {
                stages,
                hop,
                turn,
                realm,
                tunnel,
                standalone: Vec::new(),
                burst,
                limited,
                wide,
            },
            size,
        ))
    }
}

impl UdpChain {
    fn read_size(&self) -> usize {
        if self.wide { 65_536 } else { UDP_READ_SIZE }
    }

    fn wire_limit(&self) -> usize {
        if self.wide { MAX_WIRE } else { UDP_SIZE }
    }

    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
            && self.hop.is_none()
            && self.turn.is_none()
            && self.realm.is_none()
            && self.tunnel.is_none()
            && self.standalone.is_empty()
    }

    /// Validate masks that require a client dial before binding a listener.
    pub fn validate_server(&self) -> Result<(), TransportError> {
        if self.turn.is_some() {
            return Err(UnsupportedSetting("TURN is client only"));
        }
        if self.hop.is_some() {
            return Err(UnsupportedSetting("udphop is client only"));
        }
        Ok(())
    }

    pub(super) fn decode(
        &self,
        client: bool,
        peer: SocketAddr,
        original: Option<SocketAddr>,
        local: impl Fn() -> Option<SocketAddr>,
        buf: &mut [u8],
        mut n: usize,
    ) -> Option<usize> {
        if n > buf.len() || (self.limited && n > self.wire_limit()) {
            return None;
        }
        for stage in self.stages.iter().rev() {
            match stage {
                Stage::Filter(f) if !client && !f.allows(Some(peer.ip())) => return None,
                Stage::Punch(meta) if meta.decode(&buf[..n]).is_some() => return None,
                Stage::Headers(h) => {
                    n = h.open(&mut buf[..n])?.len();
                    buf.copy_within(h.prefix..h.prefix + n, 0);
                }
                Stage::Custom(p) => {
                    let offset = p.strip(client, peer, local(), &buf[..n])?;
                    buf.copy_within(offset..n, 0);
                    n -= offset;
                }
                Stage::Gecko(g) => n = g.decode(peer, original, buf, n)?,
                Stage::Sudoku(plan) => {
                    let decoded = plan.decode_datagram(&buf[..n]).ok()?;
                    n = decoded.len();
                    buf[..n].copy_from_slice(&decoded);
                }
                _ => {}
            }
        }
        Some(n)
    }

    /// Open a connected UDP client, resolving the configured endpoint only
    /// after a possible per-connection hop has selected its address.
    /// The caller sets the cancellation and timeout budget for this operation.
    pub async fn dial(
        mut self,
        ctx: &DialContext,
        dest: Destination,
    ) -> Result<PacketIo, TransportError> {
        if dest.network != Network::Udp {
            return Err(TransportError::UnsupportedNetwork(dest.network));
        }
        let options = BaseDialer::new(ctx)?;
        let mut dest = ctx.socket_target(&dest).await?;
        if let Some(ip) = ctx.resolved_addr {
            if !matches!(dest.address, Address::Domain(_)) {
                return Err(TransportError::InvalidConfig(
                    "resolved_addr requires a domain destination",
                ));
            }
            dest.address = ip.into();
        }
        if let Some(hop) = &self.hop {
            hop.initial(&mut dest)?;
        }
        if let Some(plan) = self.tunnel.take() {
            let conn = match plan {
                TunnelPlan::Dns(plan) => plan.dial(&dest, &options, false).await?,
                TunnelPlan::Icmp(plan) => plan.dial(&dest, false)?,
            };
            let peer = conn.peer;
            return self.attach(Socket::Tunnel(conn), peer);
        }
        if let Some(plan) = self.realm.take() {
            if ctx.proxy_tag().is_some() {
                // REALM sends to multiple STUN servers and punch candidates
                // from the same local port. A connected link cannot do that.
                return Err(UnsupportedSetting("REALM requires direct UDP access"));
            }
            let dial = plan.dial(options.socket_options(), true).await?;
            self.stages.push(Stage::Punch(dial.meta));
            let mut io = self.attach(Socket::Fixed(dial.socket), Some(dial.peer))?;
            io._port_map = dial.port_map;
            return Ok(io);
        }
        if let Some(plan) = self.turn.take() {
            let peer = match &dest.address {
                Address::Ipv4(ip) => SocketAddr::new((*ip).into(), dest.port.get()),
                Address::Ipv6(ip) => SocketAddr::new((*ip).into(), dest.port.get()),
                // A redirected link has no resolved peer IP to put in
                // XOR-PEER-ADDRESS. Go's TURN resolvePeer falls back to DNS.
                Address::Domain(host) if ctx.proxy_tag().is_some() => {
                    xrustcore_net::system_lookup(host, dest.port.get())
                        .await?
                        .into_iter()
                        .next()
                        .ok_or(InvalidMask("unresolved TURN peer"))?
                }
                Address::Domain(_) => options.dial_udp(&dest).await?.peer_addr()?,
                Address::Unix(_) => return Err(InvalidMask("invalid TURN destination")),
            };
            let conn = plan.dial(ctx, peer, &options).await?;
            return self.attach(Socket::Turn(conn), Some(peer));
        }
        self.dial_base(&dest, options).await
    }

    /// Can WriteTo select the physical destination? Like Go, UDPHop (even
    /// local-only), REALM, XDNS, XICMP and a connected dialerProxy choose
    /// their own path. Don't fan one handshake out repeatedly down that path.
    pub fn routes_packets(&self, ctx: &DialContext) -> bool {
        self.turn.is_some()
            || (ctx.proxy_tag().is_none()
                && self.hop.is_none()
                && self.realm.is_none()
                && self.tunnel.is_none())
    }

    /// Open a client PacketConn, using the first usable resolved candidate
    /// for the initial bind or mask-owned dial. Unlike `dial`, there is no
    /// connected peer: use `send_to`, and authenticate `recv_from` sources
    /// before trusting them. The caller owns resolution and the dial budget.
    ///
    /// - Direct UDP shares a binding per family and interface policy. A
    ///   concrete source address restricts the local family, not the peer.
    /// - TURN shares one allocation; sources are XOR-PEER-ADDRESS or the
    ///   channel's peer (not the initial peer returned by Go's turn.conn).
    /// - UDPHop and REALM override writes with the current hop or punched
    ///   peer, but reads expose the actual source. XDNS and XICMP similarly
    ///   choose their own path and report resolver or echo addresses.
    /// - A tagged UDP link without TURN has only its dialled destination.
    ///   REALM cannot punch through such a link and rejects it.
    ///
    /// Stateful stages see the logical WriteTo address and the source of
    /// each ReadFrom. A custom reply that depends on captures from another
    /// address cannot validate after a move, just as in Go.
    pub async fn dial_packet(
        mut self,
        ctx: &DialContext,
        candidates: &[SocketAddr],
    ) -> Result<PacketIo, TransportError> {
        if ctx.destination.network != Network::Udp {
            return Err(TransportError::UnsupportedNetwork(ctx.destination.network));
        }
        let options = BaseDialer::new(ctx)?;
        let &first = candidates.first().ok_or(InvalidMask("missing UDP peer"))?;
        let mut dest = super::hop::endpoint(first)?;
        let mut port_map = None;
        let socket = if let Some(plan) = self.tunnel.take() {
            Socket::Tunnel(match plan {
                TunnelPlan::Dns(plan) => plan.dial(&dest, &options, true).await?,
                TunnelPlan::Icmp(plan) => plan.dial(&dest, true)?,
            })
        } else if let Some(plan) = self.realm.take() {
            if ctx.proxy_tag().is_some() {
                return Err(UnsupportedSetting("REALM requires direct UDP access"));
            }
            let dial = plan.dial(options.socket_options(), false).await?;
            self.stages.push(Stage::Punch(dial.meta));
            port_map = dial.port_map;
            Socket::Punched(dial.socket, dial.peer)
        } else if let Some(plan) = self.turn.take() {
            Socket::Tunnel(plan.dial_packet(&options).await?)
        } else if ctx.proxy_tag().is_some() {
            if let Some(hop) = &self.hop {
                hop.initial(&mut dest)?;
            }
            Socket::client(options.dial_udp(&dest).await?, self.hop.as_ref(), options)
        } else {
            let bind = |addr| {
                let peer = match &self.hop {
                    Some(hop) => hop.initial_addr(addr)?,
                    None => addr,
                };
                super::packet::Direct::new(
                    options.socket_options().clone(),
                    peer,
                    self.hop.is_some(),
                )
            };
            let mut socket = bind(first);
            for &candidate in &candidates[1..] {
                if socket.is_ok() {
                    break;
                }
                socket = bind(candidate);
            }
            Socket::Packet(Box::new(socket?))
        };
        let mut io = self.attach_as(socket, None, true)?;
        io._port_map = port_map;
        Ok(io)
    }

    pub(crate) async fn dial_base(
        self,
        dest: &Destination,
        options: BaseDialer,
    ) -> Result<PacketIo, TransportError> {
        let socket = options.dial_udp(dest).await?;
        let peer = socket.peer_addr()?;
        let socket = Socket::client(socket, self.hop.as_ref(), options);
        self.attach(socket, Some(peer))
    }

    /// Wrap an existing connected socket. Masks which own dial require
    /// [`crate::raw::dial_udp`] instead.
    pub fn wrap_client(self, socket: UdpSocket) -> Result<PacketIo, TransportError> {
        if self.tunnel.is_some() {
            return Err(UnsupportedSetting("XDNS and XICMP require dial_udp"));
        }
        if self.realm.is_some() {
            return Err(UnsupportedSetting("REALM requires dial_udp"));
        }
        if self.turn.is_some() {
            return Err(UnsupportedSetting("TURN requires dial_udp"));
        }
        if self.hop.is_some() {
            return Err(UnsupportedSetting("udphop requires dial_udp"));
        }
        let peer = socket.peer_addr()?;
        self.attach(Socket::Fixed(socket), Some(peer))
    }

    /// XICMP owns its sockets (Go HandleListen); it has no underlying UDP bind.
    pub async fn listen(
        mut self,
        options: &ListenOptions,
        bind: &Destination,
    ) -> Result<PacketIo, TransportError> {
        self.validate_server()?;
        if bind.network != Network::Udp {
            return Err(TransportError::UnsupportedNetwork(bind.network));
        }
        if let Some(TunnelPlan::Icmp(plan)) =
            self.tunnel.take_if(|p| matches!(p, TunnelPlan::Icmp(_)))
        {
            return self.attach(Socket::Tunnel(plan.listen()?), None);
        }
        self.wrap_server(options.listen_udp(bind).await?)
    }

    pub fn wrap_server(mut self, socket: UdpSocket) -> Result<PacketIo, TransportError> {
        self.validate_server()?;
        if let Some(plan) = self.tunnel.take() {
            let conn = match plan {
                TunnelPlan::Dns(plan) => plan.listen(socket)?,
                TunnelPlan::Icmp(plan) => plan.listen()?,
            };
            return self.attach(Socket::Tunnel(conn), None);
        }
        if let Some(plan) = self.realm.take() {
            let listener = plan.listen(socket)?;
            return self.attach(Socket::Realm(listener), None);
        }
        self.attach(Socket::Fixed(socket), None)
    }

    fn attach(self, socket: Socket, peer: Option<SocketAddr>) -> Result<PacketIo, TransportError> {
        self.attach_as(socket, peer, peer.is_some())
    }

    fn attach_as(
        mut self,
        socket: Socket,
        peer: Option<SocketAddr>,
        client: bool,
    ) -> Result<PacketIo, TransportError> {
        let standalone = std::mem::take(&mut self.standalone);
        let mut io = self.attach_stages(socket, peer, client);
        for (plan, outer) in standalone.into_iter().rev() {
            let socket = if client {
                let local = io.local_addr()?;
                let io = Arc::new(io);
                let client = plan.client(Arc::clone(&io), local, peer);
                Socket::StandaloneClient(io, client)
            } else {
                Socket::StandaloneServer(Box::new(io), plan)
            };
            io = outer.attach_stages(socket, peer, client);
        }
        Ok(io)
    }

    fn attach_stages(self, socket: Socket, peer: Option<SocketAddr>, client: bool) -> PacketIo {
        let next = self.hop.as_ref().and_then(Hop::deadline);
        PacketIo {
            socket,
            peer,
            client,
            masks: self,
            write: Mutex::new(next),
            scratch: Mutex::new(Vec::new()),
            _port_map: None,
        }
    }
}

/// Tokio packet socket with one mask chain. `recv_from` skips rejected or
/// malformed packets. Noise is ordinary wire data, not a receive-side filter.
pub struct PacketIo {
    socket: Socket,
    // Both listeners and PacketConn clients lack a fixed peer. Direction
    // still determines custom templates and server-only filtering.
    client: bool,
    peer: Option<SocketAddr>,
    masks: UdpChain,
    write: Mutex<Option<Instant>>,
    // Keep the large Sudoku wire buffer off the stack and reuse it across
    // datagrams. The unmasked fast path never acquires the read lock.
    scratch: Mutex<Vec<u8>>,
    _port_map: Option<super::realm::PortMapSession>,
}

pub(super) type Packet = (Bytes, SocketAddr);

#[derive(Clone, Copy)]
pub(super) enum Receive {
    Plain,
    Original,
    // Standalone handshakes must also reply from the intercepted address.
    Transparent(u32),
}

pub(super) enum Completion {
    Report(oneshot::Sender<io::Result<usize>>),
    Queued { noise: bool },
}

enum Outbox {
    Tunnel(mpsc::Sender<Packet>),
    Proxy(mpsc::Sender<(Packet, Completion)>),
}

/// DNS resolvers, proxy links and ICMP echo have no single writable UDP fd. Use a
/// bounded queue as the readiness boundary for both Tokio and Quinn.
pub(super) struct Tunnel {
    pub(super) local: SocketAddr,
    pub(super) peer: Option<SocketAddr>,
    sizes: std::ops::RangeInclusive<usize>,
    tx: Outbox,
    pub(super) inbox: Inbox,
    task: tokio::task::AbortHandle,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tunnel {
    pub(super) fn spawn<F, Fut>(
        local: SocketAddr,
        peer: Option<SocketAddr>,
        sizes: std::ops::RangeInclusive<usize>,
        run: F,
    ) -> Self
    where
        F: FnOnce(mpsc::Receiver<Packet>, mpsc::Sender<Packet>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::spawn_with(local, peer, sizes, Outbox::Tunnel, run).0
    }

    pub(super) fn spawn_proxy<F, Fut>(local: SocketAddr, peer: Option<SocketAddr>, run: F) -> Self
    where
        F: FnOnce(mpsc::Receiver<(Packet, Completion)>, mpsc::Sender<Packet>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::spawn_with(local, peer, 0..=u16::MAX as usize, Outbox::Proxy, run).0
    }

    fn spawn_with<T, Fut>(
        local: SocketAddr,
        peer: Option<SocketAddr>,
        sizes: std::ops::RangeInclusive<usize>,
        outbox: fn(mpsc::Sender<T>) -> Outbox,
        run: impl FnOnce(mpsc::Receiver<T>, mpsc::Sender<Packet>) -> Fut,
    ) -> (Self, tokio::task::JoinHandle<()>)
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(256);
        let (out, inbox) = Inbox::new();
        let task = tokio::spawn(run(rx, out));
        (
            Self {
                local,
                peer,
                sizes,
                tx: outbox(tx),
                inbox,
                task: task.abort_handle(),
            },
            task,
        )
    }

    fn packet(&self, data: &[u8], peer: Option<SocketAddr>) -> io::Result<Packet> {
        if !self.sizes.contains(&data.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let addr = self.peer.or(peer).ok_or(io::ErrorKind::NotConnected)?;
        Ok((Bytes::copy_from_slice(data), addr))
    }

    pub(super) async fn send(&self, data: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
        let packet = self.packet(data, peer)?;
        match &self.tx {
            Outbox::Tunnel(tx) => {
                tx.send(packet)
                    .await
                    .map_err(|_| io::ErrorKind::NotConnected)?;
                Ok(data.len())
            }
            Outbox::Proxy(tx) => {
                // Await the actual write, including through nested tagged links.
                // FinalMask decides which errors to ignore and when to start a delay.
                let (done, result) = oneshot::channel();
                tx.send((packet, Completion::Report(done)))
                    .await
                    .map_err(|_| io::ErrorKind::NotConnected)?;
                result.await.map_err(|_| io::ErrorKind::NotConnected)?
            }
        }
    }

    pub(super) async fn writable(&self) -> io::Result<()> {
        match &self.tx {
            Outbox::Tunnel(tx) => tx.reserve().await.map(drop),
            Outbox::Proxy(tx) => tx.reserve().await.map(drop),
        }
        .map_err(|_| io::ErrorKind::NotConnected.into())
    }

    pub(super) fn try_send(&self, data: &[u8], peer: SocketAddr, noise: bool) -> io::Result<usize> {
        fn kind<T>(e: mpsc::error::TrySendError<T>) -> io::ErrorKind {
            match e {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::NotConnected,
            }
        }
        let packet = self.packet(data, Some(peer))?;
        match &self.tx {
            Outbox::Tunnel(tx) => tx.try_send(packet).map_err(kind)?,
            Outbox::Proxy(tx) => tx
                .try_send((packet, Completion::Queued { noise }))
                .map_err(kind)?,
        }
        Ok(data.len())
    }
}

// Both tunnels identify clients by the low half of fd00::/64, port 0.
pub(super) fn client_addr(id: [u8; 8]) -> SocketAddr {
    let ip = std::net::Ipv6Addr::from_bits((0xfd_u128 << 120) | u128::from(u64::from_be_bytes(id)));
    SocketAddr::new(ip.into(), 0)
}

/// One bounded datagram inbox per consumer of a control/data socket.
pub(super) struct Inbox(std::sync::Mutex<mpsc::Receiver<Packet>>);

impl Inbox {
    pub(super) fn new() -> (mpsc::Sender<Packet>, Self) {
        let (tx, rx) = mpsc::channel(256);
        (tx, Self(std::sync::Mutex::new(rx)))
    }

    pub(super) fn close(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).close();
    }

    pub(super) fn closed(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).is_closed()
    }

    pub(super) fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut rx = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (data, addr) = ready!(rx.poll_recv(cx)).ok_or(io::ErrorKind::NotConnected)?;
        let len = data.len().min(out.len());
        out[..len].copy_from_slice(&data[..len]);
        Poll::Ready(Ok((len, addr)))
    }
}

impl PacketIo {
    /// Bridge masks that must await a handshake, a delay, or multiple writes
    /// to Quinn's synchronous UDP API.
    pub(crate) fn into_quic(mut self) -> io::Result<(Self, Option<tokio::task::JoinHandle<()>>)> {
        let hop = self.masks.hop.take();
        if hop.is_none()
            && !self.masks.burst
            && !self
                .masks
                .stages
                .iter()
                .any(|s| matches!(s, Stage::Gecko(_)))
            && !matches!(
                self.socket,
                Socket::StandaloneClient(..) | Socket::StandaloneServer(..)
            )
        {
            return Ok((self, None));
        }
        let peer = self.peer;
        let client = self.client;
        // This driver owns the timer instead of PacketIo's lazy write-side
        // update, so the previous port expires even on an idle connection.
        let mut next = self.write.get_mut().take();
        let (carrier, task) = Tunnel::spawn_with(
            self.local_addr()?,
            peer,
            1..=UDP_SIZE,
            Outbox::Tunnel,
            move |mut rx, tx| async move {
                let send = async {
                    loop {
                        let packet = match (&hop, next) {
                            (Some(hop), Some(deadline)) => tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(deadline) => {
                                    if let Err(error) = hop.update(&self.socket, &mut next).await {
                                        tracing::warn!(%error, "UDP hop failed; retaining previous socket");
                                        next = hop.deadline();
                                    }
                                    continue;
                                }
                                packet = rx.recv() => packet,
                            },
                            _ => rx.recv().await,
                        };
                        let Some((data, to)) = packet else { break };
                        if self.send_to(&data, to).await.is_err() {
                            break;
                        }
                    }
                };
                let receive = async {
                    let mut buf = self.wire_buffer();
                    while let Ok((n, from)) = self.recv_from(&mut buf).await {
                        if !(1..=UDP_SIZE).contains(&n) {
                            continue;
                        }
                        // Rotated sockets still represent the same logical
                        // peer to a client endpoint (including zero-CID QUIC).
                        if tx
                            .send((Bytes::copy_from_slice(&buf[..n]), peer.unwrap_or(from)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = send => (),
                    _ = receive => (),
                }
            },
        );
        let io = UdpChain::default().attach_stages(Socket::Tunnel(carrier), peer, client);
        Ok((io, Some(task)))
    }

    pub(super) fn endpoints(&self, remote: SocketAddr) -> Endpoints {
        let local = match &self.socket {
            Socket::Packet(s) => s.local_addr(Some(remote)).ok(),
            Socket::StandaloneClient(io, _) => io.endpoints(remote).local,
            _ => self.local_addr().ok(),
        };
        Endpoints {
            local,
            remote: Some(remote),
        }
    }

    pub(crate) fn unmasked(&self) -> bool {
        self.masks.is_empty() && matches!(self.socket, Socket::Fixed(_))
    }

    pub(crate) fn into_plain(self) -> io::Result<UdpSocket> {
        match self.socket {
            Socket::Fixed(s) => Ok(s),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    pub(crate) fn wire_buffer(&self) -> Vec<u8> {
        vec![0; self.masks.read_size()]
    }

    pub(crate) async fn writable(&self) -> io::Result<()> {
        match &self.socket {
            Socket::Tunnel(c) | Socket::StandaloneClient(_, c) => c.writable().await,
            Socket::Turn(c) => c.socket().writable().await,
            socket => socket.physical()?.writable().await,
        }
    }

    // The carrier handles all asynchronous and multi-datagram stages.
    pub(crate) fn try_send(&self, peer: SocketAddr, mut data: Vec<u8>) -> io::Result<()> {
        for stage in &self.masks.stages {
            if !self.seal(stage, &mut data, peer, None)? {
                return Ok(());
            }
        }
        let sent = match &self.socket {
            Socket::Turn(c) => c.try_send(&data, false)?,
            Socket::Tunnel(c) => c.try_send(&data, peer, false)?,
            socket if self.peer.is_some() => socket.physical()?.try_send(&data)?,
            socket => socket.physical()?.try_send_to(&data, peer)?,
        };
        if sent != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    pub(crate) fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        loop {
            let (n, addr) = match &self.socket {
                Socket::Turn(c) => ready!(c.inbox.poll_recv(cx, buf))?,
                Socket::Realm(c) => ready!(c.inbox.poll_recv(cx, buf))?,
                Socket::Tunnel(c) => ready!(c.inbox.poll_recv(cx, buf))?,
                socket => {
                    let mut out = ReadBuf::new(buf);
                    let addr = ready!(socket.physical()?.poll_recv_from(cx, &mut out))?;
                    (out.filled().len(), addr)
                }
            };
            if let Some(n) =
                self.masks
                    .decode(self.client, addr, None, || self.local_addr().ok(), buf, n)
            {
                return Poll::Ready(Ok((n, addr)));
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The first send to an endpoint may block awaiting its custom response.
    pub fn requires_handshake(&self) -> bool {
        matches!(self.socket, Socket::StandaloneClient(..))
    }

    /// Logical peer of a dialled socket (stable across remote hops).
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer.ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.send_to(data, self.peer_addr()?).await
    }

    /// Ensure a usable local binding for a new destination. Also called by
    /// `send_to`; DNS users may preflight a list and discard unusable families.
    pub fn prepare_peer(&self, peer: SocketAddr) -> io::Result<()> {
        if self.peer.is_some_and(|addr| addr != peer) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match &self.socket {
            Socket::Packet(s) => s.prepare(peer),
            Socket::StandaloneClient(io, _) => io.prepare_peer(peer),
            _ => Ok(()),
        }
    }

    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.send_via(data, peer, None).await
    }

    /// Encode a transparent reply with the listener's existing mask state,
    /// substituting only the final physical send (dokodemo FakeUDP).
    pub async fn send_transparent(
        &self,
        data: &[u8],
        peer: SocketAddr,
        socket: &UdpSocket,
    ) -> io::Result<usize> {
        if self.client {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.send_via(data, peer, Some(socket)).await
    }

    async fn send_via(
        &self,
        data: &[u8],
        peer: SocketAddr,
        via: Option<&UdpSocket>,
    ) -> io::Result<usize> {
        if data.len() > u16::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.prepare_peer(peer)?;
        let sent = if self.masks.is_empty() {
            self.write_packet(data, peer, via).await?
        } else {
            self.encode_and_send(&mut data.to_vec(), peer, via).await?
        };
        Ok(if sent { data.len() } else { 0 })
    }

    pub(crate) async fn send_buf(&self, data: &mut Vec<u8>, peer: SocketAddr) -> io::Result<()> {
        self.encode_and_send(data, peer, None).await.map(drop)
    }

    async fn encode_and_send(
        &self,
        data: &mut Vec<u8>,
        peer: SocketAddr,
        via: Option<&UdpSocket>,
    ) -> io::Result<bool> {
        let _guard = if self.masks.burst || self.masks.hop.is_some() {
            let mut next = self.write.lock().await;
            if let Some(hop) = &self.masks.hop {
                hop.update(&self.socket, &mut next).await?;
            }
            Some(next)
        } else {
            None
        };
        // Gecko can fragment each already-fragmented datagram when nested.
        // Bound fan-out even for adversarial data in a long chain.
        let mut budget = 4096;
        self.send_stages(&self.masks.stages, data, peer, via, &mut budget)
            .await
    }

    async fn send_stages(
        &self,
        mut stages: &[Stage],
        data: &mut Vec<u8>,
        peer: SocketAddr,
        via: Option<&UdpSocket>,
        budget: &mut usize,
    ) -> io::Result<bool> {
        let mut wrapped = false;
        while let Some((stage, rest)) = stages.split_first() {
            match stage {
                Stage::Noise(noise) => {
                    let burst = match noise.scripted_burst(peer).await {
                        Some(burst) => burst,
                        None => noise.before(peer)?,
                    };
                    for (mut packet, millis) in burst {
                        *budget = budget.checked_sub(1).ok_or(io::ErrorKind::InvalidInput)?;
                        let _ =
                            Box::pin(self.send_stages(rest, &mut packet, peer, via, budget)).await;
                        if *budget == 0 {
                            return Err(io::ErrorKind::InvalidInput.into());
                        }
                        delay(millis).await;
                    }
                    // The next noise layer sees these writes first, and
                    // refreshes its own reset for each of them.
                    noise.sent(peer);
                }
                Stage::Gecko(gecko) => {
                    if data.len() > UDP_SIZE {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    for mut part in gecko.encode(data)? {
                        *budget = budget.checked_sub(1).ok_or(io::ErrorKind::InvalidInput)?;
                        Box::pin(self.send_stages(rest, &mut part, peer, via, budget)).await?;
                    }
                    return Ok(true);
                }
                Stage::Filter(_) | Stage::Punch(_) => {}
                _ => {
                    if !self.seal(stage, data, peer, via)? {
                        return Ok(wrapped);
                    }
                    wrapped = true;
                }
            }
            stages = rest;
        }
        Ok(self.write_packet(data, peer, via).await? || wrapped)
    }

    fn seal(
        &self,
        stage: &Stage,
        data: &mut Vec<u8>,
        peer: SocketAddr,
        via: Option<&UdpSocket>,
    ) -> io::Result<bool> {
        let size = data.len();
        let result = match stage {
            Stage::Headers(headers) => headers.seal(data),
            Stage::Custom(prefix) => {
                let endpoints = via.map_or_else(
                    || self.endpoints(peer),
                    |socket| Endpoints {
                        local: socket.local_addr().ok(),
                        remote: Some(peer),
                    },
                );
                prefix
                    .prepend(self.client, peer, endpoints, data)
                    .map_err(io::Error::other)
            }
            Stage::Sudoku(plan) => {
                *data = plan.encode_datagram(data)?;
                return Ok(true);
            }
            Stage::Filter(_) | Stage::Punch(_) => return Ok(true),
            Stage::Gecko(_) | Stage::Noise(_) => return Err(io::ErrorKind::Unsupported.into()),
        };
        if let Err(error) = result {
            tracing::debug!(%error, %peer, size, "FinalMask dropped UDP packet");
            return Ok(false);
        }
        Ok(true)
    }

    async fn write_packet(
        &self,
        data: &[u8],
        peer: SocketAddr,
        via: Option<&UdpSocket>,
    ) -> io::Result<bool> {
        let n = match (via, &self.socket) {
            (Some(socket), Socket::Fixed(_)) => {
                let peer = match peer {
                    SocketAddr::V6(v6) if let Some(ip) = v6.ip().to_ipv4_mapped() => {
                        SocketAddr::new(ip.into(), v6.port())
                    }
                    _ => peer,
                };
                socket.send_to(data, peer).await?
            }
            (Some(_), Socket::StandaloneServer(inner, _)) => {
                Box::pin(inner.send_via(data, peer, via)).await?
            }
            (Some(_), _) => return Err(io::ErrorKind::Unsupported.into()),
            (None, _) => {
                self.socket
                    .write(data, self.peer.is_none().then_some(peer))
                    .await?
            }
        };
        if n != 0 && n != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(n == data.len())
    }

    /// Read one decoded datagram with the same recvmsg's original destination.
    /// Standalone passes application packets through; its handshake is consumed.
    /// REALM owns the control/data receive loop; XDNS/XICMP deliver logical
    /// tunnel packets. These and client-only carriers (TURN, UDPHop, etc.)
    /// have no original-destination metadata for the logical payload.
    pub async fn recv_from_original(
        &self,
        out: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
        self.recv_with(out, Receive::Original).await
    }

    /// Like `recv_from_original`, with transparent standalone handshake replies.
    pub async fn recv_from_transparent(
        &self,
        out: &mut [u8],
        mark: u32,
    ) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
        self.recv_with(out, Receive::Transparent(mark)).await
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (size, peer, _) = self.recv_with(out, Receive::Plain).await?;
        Ok((size, peer))
    }

    pub(super) async fn recv_with(
        &self,
        out: &mut [u8],
        mode: Receive,
    ) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
        let mode = if self.client { Receive::Plain } else { mode };
        let punch = matches!(self.masks.stages.last(), Some(Stage::Punch(_)));
        let size = self.masks.read_size();
        if (self.masks.limited || punch || matches!(self.socket, Socket::StandaloneServer(..)))
            && out.len() < size
        {
            let mut scratch = self.scratch.lock().await;
            scratch.resize(size, 0);
            loop {
                let (n, peer, original) = self.receive(&mut scratch, mode).await?;
                // Go NewUDPConn drops a complete Sudoku payload that cannot
                // fit in the caller's buffer, rather than passing a prefix.
                if n > out.len() && matches!(self.masks.stages.first(), Some(Stage::Sudoku(_))) {
                    continue;
                }
                let n = n.min(out.len());
                out[..n].copy_from_slice(&scratch[..n]);
                return Ok((n, peer, original));
            }
        }
        self.receive(out, mode).await
    }

    async fn receive(
        &self,
        buf: &mut [u8],
        mode: Receive,
    ) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
        loop {
            // WireGuard keeps a reader running even during long write-idle
            // periods. Rotate (and retire the previous port) on the timer
            // too, without cancelling a partially read proxy stream.
            let (n, peer, original) = if let Some(hop) = &self.masks.hop
                && let Some(at) = self.write.try_lock().ok().and_then(|guard| *guard)
            {
                tokio::select! {
                    result = self.socket.recv_from(buf, mode) => result?,
                    _ = tokio::time::sleep_until(at) => {
                        let mut next = self.write.lock().await;
                        hop.update(&self.socket, &mut next).await?;
                        continue;
                    }
                }
            } else {
                self.socket.recv_from(buf, mode).await?
            };
            let dst = original.as_ref().and_then(Destination::socket_addr);
            if let Some(n) = self.masks.decode(
                self.client,
                self.peer.unwrap_or(peer),
                dst,
                || match (mode, dst) {
                    (Receive::Transparent(_), Some(local)) => Some(local),
                    _ => self.local_addr().ok(),
                },
                buf,
                n,
            ) {
                return Ok((n, peer, original));
            }
        }
    }
}
