//! REALM uses a rendezvous server for signaling only. Discovery, hole
//! punching and application traffic all use the same local UDP port.

mod http;
mod portmap;
mod punch;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use serde::Deserialize;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior, interval, sleep, timeout, timeout_at},
};
use xrustcore_net::DialOptions;

use super::{
    InvalidMask, TransportError,
    proto::realm::{Config, Family},
    stun::{BINDING, Builder, Id, MAPPED, Message, SUCCESS, XOR_MAPPED},
    udp::{Inbox, Packet},
};
use http::{Client, Registration};
pub(crate) use portmap::PortMapSession;
use portmap::{PortMapConfig, PortMapper};
use punch::{Attempt, INTERVAL, TIMEOUT};
pub use punch::{PunchMetadata, PunchType};

const STUN_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_ACTIVE: usize = 16;
const MAX_CANDIDATES: usize = 64;

pub(super) struct Plan {
    http: Client,
    family: Family,
    stun: Vec<String>,
    port_mapping: Option<PortMapConfig>,
}

pub(crate) struct RealmDial {
    pub(crate) socket: UdpSocket,
    pub(crate) peer: SocketAddr,
    pub(crate) meta: PunchMetadata,
    pub(crate) port_map: Option<PortMapSession>,
}

#[derive(Deserialize)]
struct Event {
    addresses: Vec<SocketAddr>,
    nonce: String,
    obfs: String,
}

struct Binding {
    transaction: Id,
    source: SocketAddr,
    mapped: SocketAddr,
}

impl Binding {
    fn parse(wire: &[u8], source: SocketAddr) -> Option<Self> {
        let m = Message::parse(wire)?;
        if m.kind != BINDING | SUCCESS {
            return None;
        }
        let mapped = m.address(XOR_MAPPED).or_else(|| m.address(MAPPED))?;
        Some(Self {
            transaction: m.id,
            source,
            mapped,
        })
    }
}

impl Plan {
    pub(super) fn new(config: Config) -> Result<Self, TransportError> {
        let port_mapping = match config.port_mapping {
            Some(mapping) if mapping.enabled => {
                if mapping.timeout < 0 || mapping.lifetime < 0 {
                    return Err(InvalidMask(
                        "negative REALM port mapping timeout or lifetime",
                    ));
                }
                Some(
                    PortMapConfig::from_seconds(mapping.timeout, mapping.lifetime)
                        .map_err(|_| InvalidMask("invalid REALM port mapping config"))?,
                )
            }
            _ => None,
        };
        let family = match config.ip_mode.to_ascii_lowercase().as_str() {
            "" | "dual" => Family::Dual,
            "v4" => Family::V4,
            "v6" => Family::V6,
            _ => return Err(InvalidMask("unknown REALM IP mode")),
        };
        if !(1..=16).contains(&config.stun_servers.len()) {
            return Err(InvalidMask("REALM requires 1..16 STUN servers"));
        }
        for server in &config.stun_servers {
            let dest = format!("udp:{server}")
                .parse::<xrustcore_net::Destination>()
                .map_err(|_| InvalidMask("invalid REALM STUN server"))?;
            if dest.port.get() == 0 {
                return Err(InvalidMask("invalid REALM STUN port"));
            }
        }
        Ok(Self {
            http: Client::new(&config)?,
            family,
            stun: config.stun_servers,
            port_mapping,
        })
    }

    fn allows(&self, addr: &SocketAddr) -> bool {
        match self.family {
            Family::V4 => addr.is_ipv4(),
            Family::V6 => addr.is_ipv6(),
            Family::Dual => true,
        }
    }

    async fn servers(&self, local: Option<SocketAddr>) -> Result<Vec<SocketAddr>, TransportError> {
        timeout(STUN_TIMEOUT, async {
            let mut addrs = Vec::new();
            for server in &self.stun {
                let Ok(dest) = format!("udp:{server}").parse::<xrustcore_net::Destination>() else {
                    continue;
                };
                let ips = match &dest.address {
                    xrustcore_net::Address::Ipv4(ip) => {
                        vec![SocketAddr::new((*ip).into(), dest.port.get())]
                    }
                    xrustcore_net::Address::Ipv6(ip) => {
                        vec![SocketAddr::new((*ip).into(), dest.port.get())]
                    }
                    xrustcore_net::Address::Domain(host) => {
                        match xrustcore_net::system_lookup(host, dest.port.get()).await {
                            Ok(addresses) => addresses,
                            Err(_) => continue,
                        }
                    }
                    xrustcore_net::Address::Unix(_) => continue,
                };
                if let Some(addr) = ips.into_iter().find(|a| {
                    self.allows(a)
                        && local.is_none_or(|l| l.is_ipv4() == a.is_ipv4())
                        && !addrs.contains(a)
                }) {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                return Err(InvalidMask("no usable REALM STUN servers"));
            }
            Ok(addrs)
        })
        .await
        .map_err(|_| TransportError::TimedOut(STUN_TIMEOUT))?
    }

    async fn start_mapping(
        &self,
        internal_port: i32,
    ) -> (Option<Arc<PortMapper>>, Option<PortMapSession>) {
        let Some(config) = self.port_mapping else {
            return (None, None);
        };
        let start = Instant::now();
        match PortMapper::new(internal_port, config).await {
            Ok(mapper) => {
                let mapper = Arc::new(mapper);
                tracing::debug!(
                    "[realm] [port mapping] [{}] gateway {}, external {:?}",
                    mapper.internal_port(),
                    mapper.gateway_type(),
                    mapper.external_addr(),
                );
                tracing::debug!(
                    "[realm] [port mapping] [{}] init success with {:?}",
                    mapper.internal_port(),
                    start.elapsed(),
                );
                let session = PortMapSession::start(mapper.clone());
                (Some(mapper), Some(session))
            }
            Err(e) => {
                tracing::warn!(
                    "[realm] [port mapping] [{internal_port}] init failed after {:?}: {e}",
                    start.elapsed(),
                );
                (None, None)
            }
        }
    }

    pub(super) async fn dial(
        &self,
        options: &DialOptions,
        connected: bool,
    ) -> Result<RealmDial, TransportError> {
        let local = options
            .source_ip
            .filter(|ip| !ip.is_unspecified())
            .map(|ip| SocketAddr::new(ip, 0));
        let mut servers = self.servers(local).await?;
        let first = servers[0];
        let ipv4 = first.is_ipv4();
        servers.retain(|addr| addr.is_ipv4() == ipv4);
        let socket = options.bind_udp_for_peer(first)?;
        let internal_port = i32::from(socket.local_addr()?.port());
        let (mapper, session) = self.start_mapping(internal_port).await;
        let result = async {
            let locals = discover(&socket, &servers, None, mapper.as_deref()).await?;
            let meta = PunchMetadata::random()?;
            let (nonce, obfs) = meta.to_hex();
            let result = self.http.connect(&locals, &nonce, &obfs).await?;
            let peers: Vec<SocketAddr> = serde_json::from_value(result["addresses"].clone())
                .map_err(|_| InvalidMask("invalid REALM connect response"))?;
            let peers = candidates(&locals, peers)?;
            let peer = timeout(TIMEOUT, punch(&socket, &meta, &peers))
                .await
                .map_err(|_| TransportError::TimedOut(TIMEOUT))??;
            if connected {
                socket.connect(peer).await?;
            }
            Ok::<_, TransportError>((socket, peer, meta))
        }
        .await;
        match result {
            Ok((socket, peer, meta)) => Ok(RealmDial {
                socket,
                peer,
                meta,
                port_map: session,
            }),
            Err(error) => {
                if let Some(session) = session {
                    session.shutdown().await;
                }
                Err(error)
            }
        }
    }

    pub(super) fn listen(self, socket: UdpSocket) -> Result<Listener, TransportError> {
        if !self.allows(&socket.local_addr()?) {
            return Err(InvalidMask("REALM listener IP family mismatch"));
        }
        let socket = Arc::new(socket);
        let (tx, inbox) = Inbox::new();
        let listener = Listener {
            socket: socket.clone(),
            inbox,
        };
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| InvalidMask("REALM requires Tokio"))?;
        handle.spawn(async move {
            let local_port = socket.local_addr().map(|addr| addr.port()).unwrap_or(0);
            let mapper = match self.port_mapping {
                None => None,
                Some(config) => {
                    let start = Instant::now();
                    let init = PortMapper::new(i32::from(local_port), config);
                    tokio::pin!(init);
                    let outcome = tokio::select! {
                        _ = tx.closed() => return,
                        result = &mut init => result,
                    };
                    match outcome {
                        Ok(mapper) => {
                            let mapper = Arc::new(mapper);
                            tracing::debug!(
                                "[realm] [port mapping] [{}] gateway {}, external {:?}",
                                mapper.internal_port(),
                                mapper.gateway_type(),
                                mapper.external_addr(),
                            );
                            tracing::debug!(
                                "[realm] [port mapping] [{}] init success with {:?}",
                                mapper.internal_port(),
                                start.elapsed(),
                            );
                            Some(mapper)
                        }
                        Err(e) => {
                            tracing::warn!(
                                "[realm] [port mapping] [{local_port}] init failed after {:?}: {e}",
                                start.elapsed(),
                            );
                            None
                        }
                    }
                }
            };
            let session = mapper.clone().map(PortMapSession::start);
            let (stun_tx, mut stun_rx) = mpsc::channel(16);
            let (events_tx, events_rx) = mpsc::channel(MAX_ACTIVE);
            let mut sid = None;
            tokio::select! {
                _ = tx.closed() => {}
                _ = read_loop(&socket, &tx, stun_tx, events_rx) => {}
                _ = self.signal(&socket, &mut stun_rx, events_tx, &mut sid, mapper.as_deref()) => {}
            }
            drop(socket);
            drop(tx);
            if let Some(id) = sid {
                self.http.deregister(&id).await;
            }
            if let Some(session) = session {
                session.shutdown().await;
            }
        });
        Ok(listener)
    }

    async fn signal(
        &self,
        socket: &UdpSocket,
        stun: &mut mpsc::Receiver<Binding>,
        events: mpsc::Sender<Attempt>,
        sid: &mut Option<String>,
        mapper: Option<&PortMapper>,
    ) {
        let mut backoff = 1;
        loop {
            let attempt = async {
                let servers = self.servers(Some(socket.local_addr()?)).await?;
                let locals = discover(socket, &servers, Some(stun), mapper).await?;
                let session = self.http.register(&locals).await?;
                *sid = Some(session.id.clone());
                backoff = 1;
                let (updates, addresses) = watch::channel(locals);
                tokio::select! {
                    result = self.heartbeats(socket, stun, &session, updates, mapper) => result,
                    result = self.events(&session, addresses, &events) => result,
                }
            };
            let _ = attempt.await;
            sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    }

    async fn heartbeats(
        &self,
        socket: &UdpSocket,
        stun: &mut mpsc::Receiver<Binding>,
        session: &Registration,
        addresses: watch::Sender<Vec<SocketAddr>>,
        mapper: Option<&PortMapper>,
    ) -> Result<(), TransportError> {
        let mut ttl = session.ttl;
        let mut last = Instant::now();
        let mut discovered = last;
        let mut last_external = mapper.and_then(PortMapper::external_addr);
        loop {
            sleep(ttl / 2).await;
            let mut update = None;
            let current_external = mapper.and_then(PortMapper::external_addr);
            let mut refreshed_external = None;
            let external_changed = current_external != last_external;
            if (discovered.elapsed() >= TIMEOUT || external_changed)
                && let Ok(servers) = self.servers(Some(socket.local_addr()?)).await
                && let Ok(locals) = discover(socket, &servers, Some(stun), mapper).await
            {
                discovered = Instant::now();
                refreshed_external = Some(current_external);
                if *addresses.borrow() != locals {
                    update = Some(locals);
                }
            }
            match self.http.heartbeat(&session.id, update.as_deref()).await {
                Ok(next) => {
                    if let Some(external) = refreshed_external {
                        last_external = external;
                    }
                    if let Some(new) = update {
                        addresses.send_replace(new);
                    }
                    last = Instant::now();
                    ttl = next;
                }
                Err(e @ TransportError::HttpStatus(401 | 404)) => return Err(e),
                Err(e) if last.elapsed() >= ttl => return Err(e),
                Err(_) => {}
            }
        }
    }

    async fn events(
        &self,
        session: &Registration,
        locals: watch::Receiver<Vec<SocketAddr>>,
        events: &mpsc::Sender<Attempt>,
    ) -> Result<(), TransportError> {
        let mut last = Instant::now();
        let mut backoff = 1;
        loop {
            match self.http.events(&session.id).await {
                Ok(mut stream) => {
                    while let Ok(value) = stream.next().await {
                        last = Instant::now();
                        backoff = 1;
                        let Ok(ev) = serde_json::from_value::<Event>(value) else {
                            continue;
                        };
                        let Ok(meta) = PunchMetadata::from_hex(&ev.nonce, &ev.obfs) else {
                            continue;
                        };
                        let addresses = locals.borrow().clone();
                        let Ok(peers) = candidates(&addresses, ev.addresses) else {
                            continue;
                        };
                        let _ = self.http.respond(&session.id, &ev.nonce, &addresses).await;
                        let _ = events.try_send(Attempt::new(meta, peers));
                    }
                }
                Err(e @ TransportError::HttpStatus(401 | 404)) => return Err(e),
                Err(_) => {}
            }
            if last.elapsed() > session.ttl {
                return Err(InvalidMask("REALM event stream lost"));
            }
            sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    }
}

pub(super) struct Listener {
    pub socket: Arc<UdpSocket>,
    pub inbox: Inbox,
}

async fn discover(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    mut queue: Option<&mut mpsc::Receiver<Binding>>,
    mapper: Option<&PortMapper>,
) -> Result<Vec<SocketAddr>, TransportError> {
    let deadline = Instant::now() + STUN_TIMEOUT;
    let mut pending = HashMap::new();
    for &server in servers {
        let request = Builder::new(BINDING)?;
        let id = request.id();
        let wire = request.finish(None, false)?;
        if matches!(
            timeout_at(deadline, socket.send_to(&wire, server)).await,
            Ok(Ok(_))
        ) {
            pending.insert(id, server);
        }
    }
    let mut result = Vec::new();
    let mut buf = [0; 1500];
    while !pending.is_empty() && Instant::now() < deadline {
        let recv = async {
            if let Some(ref mut rx) = queue {
                return Ok::<_, io::Error>(rx.recv().await);
            }
            let (n, from) = socket.recv_from(&mut buf).await?;
            Ok(Binding::parse(&buf[..n], from))
        };
        let Ok(ev) = timeout_at(deadline, recv).await else {
            break;
        };
        if let Some(ev) = ev?
            && pending.get(&ev.transaction) == Some(&ev.source)
            && ev.source.is_ipv4() == ev.mapped.is_ipv4()
        {
            pending.remove(&ev.transaction);
            result.push(ev.mapped);
        }
    }
    if let Some(mapper) = mapper
        && let Some(external) = mapper.external_addr()
    {
        result.push(external);
    }
    if result.is_empty() {
        return Err(InvalidMask("no REALM STUN bindings"));
    }
    result.sort_by_cached_key(SocketAddr::to_string);
    result.dedup();
    Ok(result)
}

// Extend a predictable group of symmetric NAT mappings by four ports, as
// in realm/stun.go. Bound both the input and the resulting fan-out.
fn candidates(
    locals: &[SocketAddr],
    mut peers: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, TransportError> {
    if peers.len() > MAX_CANDIDATES {
        return Err(InvalidMask("too many REALM candidates"));
    }
    peers.retain(|a| {
        a.port() != 0
            && !a.ip().is_unspecified()
            && !a.ip().is_multicast()
            && locals.iter().any(|b| b.is_ipv4() == a.is_ipv4())
    });
    peers.sort_unstable();
    peers.dedup();
    if peers.is_empty() {
        return Err(InvalidMask("empty REALM candidates"));
    }
    let mut groups = BTreeMap::<IpAddr, Vec<u16>>::new();
    for p in &peers {
        if p.is_ipv4() {
            groups.entry(p.ip()).or_default().push(p.port());
        }
    }
    for (ip, ports) in groups {
        if ports.len() < 2 || ports.windows(2).any(|p| p[1] - p[0] > 4) {
            continue;
        }
        let mut extra = 0;
        for port in ports[0]..=ports[ports.len() - 1].saturating_add(4) {
            if extra >= 32 || peers.len() == MAX_CANDIDATES {
                break;
            }
            if ports.binary_search(&port).is_err() {
                peers.push(SocketAddr::new(ip, port));
                extra += 1;
            }
        }
    }
    peers.sort_by_cached_key(SocketAddr::to_string);
    Ok(peers)
}

async fn hello(socket: &UdpSocket, meta: &PunchMetadata, peers: &[SocketAddr]) -> io::Result<()> {
    for peer in peers {
        let _ = socket.send_to(&meta.encode(PunchType::Hello)?, peer).await;
    }
    Ok(())
}

async fn punch(
    socket: &UdpSocket,
    meta: &PunchMetadata,
    peers: &[SocketAddr],
) -> io::Result<SocketAddr> {
    let mut buf = [0; 1058];
    let mut tick = interval(INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => hello(socket, meta, peers).await?,
            recv = socket.recv_from(&mut buf) => {
                let (n, source) = recv?;
                let Some(kind) = meta.decode(&buf[..n]) else { continue };
                if kind == PunchType::Hello {
                    socket.send_to(&meta.encode(PunchType::Ack)?, source).await?;
                }
                return Ok(source);
            }
        }
    }
}

async fn read_loop(
    socket: &UdpSocket,
    tx: &mpsc::Sender<Packet>,
    stun: mpsc::Sender<Binding>,
    mut events: mpsc::Receiver<Attempt>,
) -> io::Result<()> {
    let mut buf = vec![0; 65536];
    let mut attempts: Vec<Attempt> = Vec::new();
    let mut tick = interval(INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            Some(ev) = events.recv() => {
                if attempts.len() < MAX_ACTIVE && attempts.iter().all(|a| a.meta != ev.meta) {
                    attempts.push(ev);
                    tick.reset_immediately();
                }
            }
            _ = tick.tick(), if !attempts.is_empty() => {
                attempts.retain(|a| a.deadline > Instant::now());
                for a in &attempts {
                    if !a.done { hello(socket, &a.meta, &a.peers).await?; }
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let (n, source) = recv?;
                let packet = &buf[..n];
                if let Some(binding) = Binding::parse(packet, source) {
                    let _ = stun.try_send(binding);
                    continue;
                }
                if let Some((a, kind)) = attempts.iter_mut().find_map(|a| a.meta.decode(packet).map(|k| (a, k))) {
                    if kind == PunchType::Hello {
                        let _ = socket.send_to(&a.meta.encode(PunchType::Ack)?, source).await;
                    }
                    a.done = true;
                    continue;
                }
                let _ = tx.try_send((Bytes::copy_from_slice(packet), source));
            }
        }
    }
}
