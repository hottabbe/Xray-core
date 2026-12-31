//! XDNS sends one DNS question per uplink fragment. Downlink packets are
//! batched into replies to those questions or to subsequent client polls.

mod resolver;
#[cfg(test)]
mod tests;
mod wire;

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    time::Duration,
};

use super::BaseDialer;
use bytes::Bytes;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{self, Instant},
};
use xrustcore_dns::wire::{Message, Question};
use xrustcore_net::{Address, Destination};
use xrustcore_util::fill_random;

use super::{
    InvalidMask, TransportError, UDP_SIZE, XdnsConfig, XdnsDomain, XdnsResolver,
    udp::{Packet, Tunnel, client_addr},
};

pub use wire::Domain;

const TTL: Duration = Duration::from_secs(4);
const MAX_ACTIVE: usize = 4096;
const INITIAL: Duration = Duration::from_millis(500);
const MAX_DELAY: Duration = Duration::from_secs(10);

pub(super) struct Plan {
    env: xrustcore_util::PlatformEnv,
    domains: Vec<Domain>,
    resolvers: Vec<XdnsResolver>,
    extra: i32,
    uplink: usize,
}

impl Plan {
    pub(super) fn new(
        config: XdnsConfig,
        mtu: usize,
        env: &xrustcore_util::PlatformEnv,
    ) -> Result<Self, TransportError> {
        if !(1..=256).contains(&config.domains.len())
            || config.resolvers.len() > 64
            || !(0..=3).contains(&config.extra_poll)
            || mtu > UDP_SIZE
        {
            return Err(InvalidMask(
                "invalid XDNS domains, resolvers, extraPoll or MTU",
            ));
        }
        let domains = config
            .domains
            .iter()
            .map(Domain::new)
            .collect::<Result<Vec<_>, _>>()?;
        let uplink = domains
            .iter()
            .map(Domain::uplink_limit)
            .fold(UDP_SIZE, usize::min);
        if mtu > uplink {
            return Err(InvalidMask("XDNS domain too small for MTU"));
        }
        resolver::validate(&config.resolvers)?;
        Ok(Self {
            env: env.clone(),
            domains,
            resolvers: config.resolvers,
            extra: config.extra_poll,
            uplink,
        })
    }

    pub(super) async fn dial(
        self,
        dest: &Destination,
        options: &BaseDialer,
        packet: bool,
    ) -> Result<Tunnel, TransportError> {
        let mut id = [0; 8];
        fill_random(&mut id)?;
        id[0] &= 0xfc;
        let (incoming, responses) = mpsc::channel(256);
        let mut workers = JoinSet::new();
        let mut resolvers = Vec::new();
        for (index, c) in self.resolvers.into_iter().enumerate() {
            let tx = resolver::start(&mut workers, options, c, index, incoming.clone(), &self.env)
                .await?;
            resolvers.push(Resolver { tx, sends: 0 });
        }
        if resolvers.is_empty() {
            return Err(InvalidMask("empty XDNS resolvers"));
        }
        // The resolver may change between fragments. Keep one stable peer
        // for QUIC and the inner masks; the target is never resolved or dialled.
        let peer = match dest.address {
            Address::Ipv4(ip) => SocketAddr::new(ip.into(), dest.port.get()),
            Address::Ipv6(ip) => SocketAddr::new(ip.into(), dest.port.get()),
            Address::Domain(_) => {
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), dest.port.get())
            }
            _ => return Err(InvalidMask("invalid XDNS destination")),
        };
        let local = SocketAddr::new(
            if peer.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            },
            0,
        );
        let client = Client {
            id,
            domains: self.domains,
            resolvers,
            serial: 0,
            index: 0,
            pending: HashMap::new(),
            history: VecDeque::new(),
            extra: self.extra,
            peer,
        };
        Ok(Tunnel::spawn(
            local,
            Some(peer),
            1..=self.uplink,
            move |rx, out| async move {
                let _workers = workers;
                client.run(rx, out, responses, packet).await;
            },
        ))
    }

    pub(super) fn listen(self, socket: UdpSocket) -> Result<Tunnel, TransportError> {
        Ok(Tunnel::spawn(
            socket.local_addr()?,
            None,
            1..=UDP_SIZE,
            move |rx, out| {
                Server {
                    domains: self.domains,
                    fragments: Fragments::default(),
                    queues: HashMap::new(),
                    queued: 0,
                    waiting: None,
                }
                .run(socket, rx, out)
            },
        ))
    }
}

struct Resolver {
    tx: mpsc::Sender<Vec<u8>>,
    sends: u32,
}

struct Pending {
    question: Question,
    domain: usize,
    time: Instant,
}

struct Client {
    id: [u8; 8],
    domains: Vec<Domain>,
    resolvers: Vec<Resolver>,
    index: usize,
    serial: u8,
    extra: i32,
    peer: SocketAddr,
    pending: HashMap<(usize, u16), Pending>,
    history: VecDeque<((usize, u16), Instant)>,
}

impl Client {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let index = fastrand::usize(..self.domains.len());
        let queries = self.domains[index].queries(self.id, &mut self.serial, data)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        for mut msg in queries {
            let r = self.index;
            let sends = self.resolvers[r].sends.saturating_add(1);
            self.resolvers[r].sends = sends;
            for step in 1..self.resolvers.len() {
                let i = (r + step) % self.resolvers.len();
                if self.resolvers[i].sends < sends {
                    self.index = i;
                    break;
                }
            }
            while self.pending.contains_key(&(r, msg.header.id)) {
                msg.header.id = msg.header.id.wrapping_add(1);
            }
            let bytes = msg.to_bytes().map_err(io::Error::other)?;
            // UDP can have many requests in flight. Backpressure here also
            // bounds the work waiting on slower TCP/HTTPS resolvers.
            if !matches!(
                time::timeout_at(deadline, self.resolvers[r].tx.send(bytes)).await,
                Ok(Ok(()))
            ) {
                break;
            }
            // Unanswered fragments and Go's zero-length TXT timeouts must
            // never prevent fresh sends. Evict in send order, accounting for
            // a DNS ID which has already completed and been reused.
            if self.history.len() == MAX_ACTIVE
                && let Some((old, sent)) = self.history.pop_front()
                && self.pending.get(&old).is_some_and(|p| p.time == sent)
            {
                self.pending.remove(&old);
            }
            let key = (r, msg.header.id);
            let time = Instant::now();
            self.history.push_back((key, time));
            self.pending.insert(
                key,
                Pending {
                    question: msg.questions.remove(0),
                    domain: index,
                    time,
                },
            );
        }
        Ok(())
    }

    fn receive(
        &mut self,
        r: usize,
        data: &[u8],
        source: Option<SocketAddr>,
        out: &mpsc::Sender<Packet>,
    ) -> Option<()> {
        let msg = Message::parse(data).ok()?;
        let key = (r, msg.header.id);
        let pending = self.pending.get(&key)?;
        if !msg.header.is_response()
            || msg.questions.as_slice() != std::slice::from_ref(&pending.question)
        {
            return None;
        }
        let pending = self.pending.remove(&key)?;
        if pending.time.elapsed() > MAX_DELAY {
            return None;
        }
        let packets = self.domains[pending.domain].answers(msg)?;
        for packet in packets {
            let _ = out.try_send((packet.into(), source.unwrap_or(self.peer)));
        }
        self.resolvers[r].sends = 0;
        Some(())
    }

    async fn run(
        mut self,
        mut rx: mpsc::Receiver<Packet>,
        out: mpsc::Sender<Packet>,
        mut responses: mpsc::Receiver<resolver::Answer>,
        packet: bool,
    ) {
        let mut delay = INITIAL;
        let mut poll_at = None;
        loop {
            let data = tokio::select! {
                input = rx.recv() => {
                    let Some((data, _)) = input else { return };
                    data
                }
                response = responses.recv() => {
                    let Some((index, bytes, source)) = response else { return };
                    // Like Go resolver.Addr(), report the responder rather
                    // than the configured tunnel endpoint in packet mode.
                    let source = if packet { source } else { None };
                    if self.receive(index, &bytes, source, &out).is_none() { continue; }
                    delay = INITIAL;
                    let first = poll_at.is_none();
                    poll_at = Some(Instant::now() + delay);
                    if first { continue; }
                    Bytes::new()
                }
                _ = wait(poll_at) => {
                    delay = (delay * 2).min(MAX_DELAY);
                    poll_at = Some(Instant::now() + delay);
                    Bytes::new()
                }
            };
            if self.send(&data).await.is_err() {
                return;
            }
            for _ in 0..self.extra {
                if self.send(&[]).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn wait(until: Option<Instant>) {
    match until {
        Some(t) => time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

struct Assembly {
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
    count: usize,
    last: Instant,
}

#[derive(Default)]
struct Fragments(HashMap<([u8; 8], u8), Assembly>);

impl Fragments {
    fn feed(
        &mut self,
        client: [u8; 8],
        [serial, i, n]: [u8; 3],
        payload: Vec<u8>,
    ) -> Option<Vec<u8>> {
        if i >= n || n < 2 || payload.is_empty() {
            return None;
        }
        let key = (client, serial);
        if self.0.get(&key).is_some_and(|a| a.last.elapsed() >= TTL) {
            self.0.remove(&key);
        }
        if self.0.len() >= MAX_ACTIVE && !self.0.contains_key(&key) {
            return None;
        }
        let a = self.0.entry(key).or_insert_with(|| Assembly {
            parts: vec![None; n as usize],
            bytes: 0,
            count: 0,
            last: Instant::now(),
        });
        if a.parts.len() != n as usize
            || a.parts[i as usize].is_some()
            || a.bytes + payload.len() > UDP_SIZE
        {
            return None;
        }
        a.bytes += payload.len();
        a.parts[i as usize] = Some(payload);
        a.last = Instant::now();
        a.count += 1;
        if a.count != a.parts.len() {
            return None;
        }
        let a = self.0.remove(&key)?;
        let mut packet = Vec::with_capacity(a.bytes);
        for part in a.parts {
            packet.extend_from_slice(&part?);
        }
        Some(packet)
    }
}

struct Queue {
    packets: VecDeque<Bytes>,
    last: Instant,
}

struct Waiting {
    client: SocketAddr,
    resolver: SocketAddr,
    response: wire::Response,
    until: Instant,
}

struct Server {
    domains: Vec<Domain>,
    fragments: Fragments,
    queues: HashMap<SocketAddr, Queue>,
    queued: usize,
    waiting: Option<Waiting>,
}

impl Server {
    fn enqueue(&mut self, (data, peer): Packet) {
        if self.queued >= MAX_ACTIVE {
            return;
        }
        let queue = self.queues.entry(peer).or_insert_with(|| Queue {
            packets: VecDeque::new(),
            last: Instant::now(),
        });
        if queue.packets.len() < 128 {
            queue.last = Instant::now();
            queue.packets.push_back(data);
            self.queued += 1;
        }
    }

    fn batch(&mut self, client: SocketAddr, capacity: usize) -> Vec<u8> {
        let mut b = Vec::new();
        let Some(queue) = self.queues.get_mut(&client) else {
            return b;
        };
        queue.last = Instant::now();
        let mut last = None;
        while let Some(p) = queue.packets.front() {
            if b.len() + 2 + p.len() > capacity {
                // There is no downlink fragmentation in the wire protocol.
                if b.is_empty() {
                    queue.packets.pop_front();
                    self.queued -= 1;
                }
                break;
            }
            last = Some(b.len());
            b.extend_from_slice(&(p.len() as u16).to_be_bytes());
            b.extend_from_slice(p);
            queue.packets.pop_front();
            self.queued -= 1;
        }
        if let Some(i) = last {
            b[i] |= 0xc0;
        }
        if queue.packets.is_empty() {
            self.queues.remove(&client);
        }
        b
    }

    async fn reply(&mut self, socket: &UdpSocket) {
        if let Some(w) = self.waiting.take() {
            let data = self.batch(w.client, w.response.capacity);
            if let Ok(wire) = w.response.encode(&self.domains, &data) {
                let _ = socket.send_to(&wire, w.resolver).await;
            }
        }
    }

    async fn run(
        mut self,
        socket: UdpSocket,
        mut rx: mpsc::Receiver<Packet>,
        out: mpsc::Sender<Packet>,
    ) {
        let mut buf = vec![0; super::UDP_READ_SIZE];
        let mut gc = time::interval(TTL / 2);
        loop {
            tokio::select! {
                incoming = socket.recv_from(&mut buf) => {
                    let Ok((len, resolver)) = incoming else { return };
                    if len > UDP_SIZE { continue; }
                    let query = match wire::request(&self.domains, &buf[..len]) {
                        Ok(q) => q,
                        Err(error) => {
                            if !error.is_empty() { let _ = socket.send_to(&error, resolver).await; }
                            continue;
                        }
                    };
                    // Next question releases the previous long poll, even
                    // if it belongs to a different resolver or client.
                    self.reply(&socket).await;
                    let client = client_addr(query.client);
                    self.waiting = Some(Waiting { client, resolver, response: query.response,
                        until: Instant::now() + Duration::from_secs(1) });
                    let data = match query.fragment {
                        Some(fragment) => self.fragments.feed(query.client, fragment, query.payload),
                        None => Some(query.payload),
                    };
                    if let Some(data) = data && !data.is_empty() { let _ = out.try_send((data.into(), client)); }
                }
                packet = rx.recv() => {
                    let Some(packet) = packet else { return };
                    self.enqueue(packet);
                    for _ in 1..128 {
                        let Ok(p) = rx.try_recv() else { break };
                        self.enqueue(p);
                    }
                }
                _ = wait(self.waiting.as_ref().map(|w| w.until)) => self.reply(&socket).await,
                _ = gc.tick() => {
                    self.fragments.0.retain(|_, a| a.last.elapsed() < TTL);
                    self.queues.retain(|_, q| q.last.elapsed() < TTL);
                    self.queued = self.queues.values().map(|q| q.packets.len()).sum();
                }
            }
            if self
                .waiting
                .as_ref()
                .is_some_and(|w| self.queues.contains_key(&w.client))
            {
                self.reply(&socket).await;
            }
        }
    }
}
