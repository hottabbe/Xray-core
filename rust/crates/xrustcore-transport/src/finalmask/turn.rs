//! UDP TURN client. A connected relay socket pins the response source.
//! One task owns transactions, nonce changes and refreshes; application
//! data continues to flow during a control round trip.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use md5::{Digest, Md5};
use ring::hmac;
use tokio::{
    sync::{Notify, OnceCell, mpsc},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{
    BaseDialer, InvalidMask, TransportError, UnsupportedSetting,
    base::BaseUdp,
    proto::turn::{Config, Server},
    stun::{Builder, ERROR, Message, SUCCESS},
    udp::{Inbox, Packet},
};
use crate::{DialContext, MemoryStreamConfig};

mod packet;

#[cfg(test)]
mod tests;

const ALLOCATE: u16 = 3;
const REFRESH: u16 = 4;
const SEND: u16 = 0x16;
const DATA: u16 = 0x17;
const CREATE_PERMISSION: u16 = 8;
const CHANNEL_BIND: u16 = 9;
const USERNAME: u16 = 6;
const ERROR_CODE: u16 = 9;
const CHANNEL_NUMBER: u16 = 0x0c;
const LIFETIME: u16 = 0x0d;
const XOR_PEER: u16 = 0x12;
const PAYLOAD: u16 = 0x13;
const REALM: u16 = 0x14;
const NONCE: u16 = 0x15;
const XOR_RELAYED: u16 = 0x16;
const REQUESTED_TRANSPORT: u16 = 0x19;
const CHANNEL: u16 = 0x4000;
const MAX_PACKET: usize = 65_507 - 64;

/// Parse a Go TURN server entry, including the default UDP port (3478).
pub fn parse_turn_server(raw: &str) -> Result<Destination, TransportError> {
    const BAD: TransportError = InvalidMask("invalid TURN server");
    let s = raw.trim();
    if s.split_once(':').is_some_and(|(scheme, _)| {
        ["stun", "stuns", "turns"]
            .iter()
            .any(|name| scheme.eq_ignore_ascii_case(name))
    }) {
        return Err(BAD);
    }
    let s = if s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("turn:")) {
        s[5..].strip_prefix("//").unwrap_or(&s[5..])
    } else {
        s
    };
    let (address, query) = s.split_once('?').unwrap_or((s, ""));
    if query.split('&').any(|kv| {
        kv.strip_prefix("transport=")
            .is_some_and(|v| !v.eq_ignore_ascii_case("udp"))
    }) {
        return Err(UnsupportedSetting("TURN requires UDP"));
    }
    if address.contains(['/', '@']) || address.is_empty() {
        return Err(BAD);
    }
    let (host, port) = if address.parse::<IpAddr>().is_ok() || address.ends_with(']') {
        (address, 3478)
    } else if let Some((host, port)) = address.rsplit_once(':') {
        (host, port.parse::<u16>().map_err(|_| BAD)?)
    } else {
        (address, 3478)
    };
    if port == 0 || (host.contains(':') && host != address && !host.starts_with('[')) {
        return Err(BAD);
    }
    Ok(Destination::new(
        Network::Udp,
        Address::parse_host(host).map_err(|_| BAD)?,
        Port::new(port),
    )?)
}

pub(super) struct Plan {
    config: Config,
    timeout: Duration,
    idle: Duration,
    lifetime: u32,
}

impl Plan {
    pub(super) fn new(config: Config) -> Result<Self, TransportError> {
        if !(1..=16).contains(&config.servers.len()) {
            return Err(InvalidMask("TURN requires 1..16 servers"));
        }
        for s in &config.servers {
            parse_turn_server(&s.server)?;
            if !(1..=512).contains(&s.username.len()) || s.password.is_empty() {
                return Err(InvalidMask("TURN requires username and password"));
            }
        }
        Ok(Self {
            timeout: Duration::from_millis(if config.timeout <= 0 {
                5000
            } else {
                config.timeout.clamp(500, 30000) as u64
            }),
            lifetime: lifetime(config.lifetime),
            idle: Duration::from_secs(if config.idle <= 0 {
                300
            } else {
                config.idle.min(3600) as u64
            }),
            config,
        })
    }

    async fn allocate(
        &self,
        options: &BaseDialer,
        peer: Option<SocketAddr>,
    ) -> Result<(Control, SocketAddr), TransportError> {
        let mut last = InvalidMask("no TURN servers");
        for server in &self.config.servers {
            match timeout(self.timeout, Control::open(server, options, self, peer)).await {
                Ok(Ok(ok)) => return Ok(ok),
                Ok(Err(err)) => last = err,
                Err(_) => last = TransportError::TimedOut(self.timeout),
            }
        }
        Err(last)
    }

    pub(super) async fn dial(
        self,
        ctx: &DialContext,
        peer: SocketAddr,
        options: &BaseDialer,
    ) -> Result<Conn, TransportError> {
        if peer.port() == 0 || peer.ip().is_unspecified() {
            return Err(InvalidMask("invalid TURN peer"));
        }
        let entry = Entry::acquire(
            ctx,
            peer,
            options.socket_options().source_ip,
            self.config.clone(),
        )?;
        let shared = entry
            .link
            .get_or_try_init(|| async {
                let (control, local) = self.allocate(options, Some(peer)).await?;
                let shared = Arc::new(Link {
                    socket: control.socket.clone(),
                    local,
                    peer,
                    channel: AtomicBool::new(false),
                    bind: !self.config.disable_channel_bind,
                    sent: AtomicU32::new(0),
                    wake: Notify::new(),
                    subscribers: Mutex::new(Some(Vec::new())),
                });
                let guard = entry.clone();
                let link = shared.clone();
                let idle = self.idle;
                tokio::spawn(async move {
                    control.run(&link, idle).await;
                    link.subscribers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    drop(guard);
                });
                Ok::<_, TransportError>(shared)
            })
            .await?;
        let (tx, inbox) = Inbox::new();
        let mut guard = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let subscribers = guard
            .as_mut()
            .ok_or(InvalidMask("TURN allocation closed"))?;
        subscribers.retain(|tx| !tx.is_closed());
        if subscribers.len() >= 64 {
            return Err(InvalidMask("TURN subscriber limit"));
        }
        subscribers.push(tx);
        shared.wake.notify_one();
        Ok(Conn {
            link: shared.clone(),
            inbox,
        })
    }
}

// Keep allocations scoped to one owner and logical peer. A weak, bounded
// index cannot keep credentials or sockets alive past the idle deadline.
struct Entry {
    owner: Weak<MemoryStreamConfig>,
    tag: Option<String>,
    peer: SocketAddr,
    source_ip: Option<std::net::IpAddr>,
    config: Config,
    link: OnceCell<Arc<Link>>,
}

impl Entry {
    fn acquire(
        ctx: &DialContext,
        peer: SocketAddr,
        source_ip: Option<std::net::IpAddr>,
        config: Config,
    ) -> Result<Arc<Self>, TransportError> {
        static POOL: Mutex<Vec<Weak<Entry>>> = Mutex::new(Vec::new());
        let owner = Arc::downgrade(&ctx.stream_config);
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        pool.retain(|e| e.strong_count() > 0);
        if let Some(e) = pool.iter().filter_map(Weak::upgrade).find(|e| {
            e.owner.ptr_eq(&owner)
                && e.tag.as_deref() == ctx.proxy_tag()
                && e.peer == peer
                && e.source_ip == source_ip
                && e.config == config
        }) {
            return Ok(e);
        }
        if pool.len() >= 256 {
            return Err(InvalidMask("TURN allocation limit"));
        }
        let e = Arc::new(Self {
            owner,
            tag: ctx.proxy_tag().map(str::to_owned),
            peer,
            source_ip,
            config,
            link: OnceCell::new(),
        });
        pool.push(Arc::downgrade(&e));
        Ok(e)
    }
}

struct Link {
    socket: Arc<BaseUdp>,
    local: SocketAddr,
    peer: SocketAddr,
    channel: AtomicBool,
    bind: bool,
    sent: AtomicU32,
    wake: Notify,
    subscribers: Mutex<Option<Vec<mpsc::Sender<Packet>>>>,
}

trait Delivery: Sync {
    fn deliver(&self, packet: &[u8], binding: bool);
}

impl Delivery for Link {
    fn deliver(&self, packet: &[u8], binding: bool) {
        let channel = binding || self.channel.load(Ordering::Acquire);
        let data = if channel && packet.len() >= 4 && packet[..2] == CHANNEL.to_be_bytes() {
            let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            packet.get(4..4 + len)
        } else {
            Message::parse(packet).and_then(|m| {
                if m.kind != DATA || m.address(XOR_PEER) != Some(self.peer) {
                    return None;
                }
                m.get(PAYLOAD)
            })
        };
        if let Some(data) = data.filter(|p| p.len() <= MAX_PACKET)
            && let Some(sinks) = self
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
        {
            let data = Bytes::copy_from_slice(data);
            for tx in sinks {
                let _ = tx.try_send((data.clone(), self.peer));
            }
        }
    }
}

pub(super) struct Conn {
    link: Arc<Link>,
    pub inbox: Inbox,
}

impl Conn {
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.link.local
    }
    pub(super) fn socket(&self) -> &BaseUdp {
        &self.link.socket
    }

    fn encode(&self, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.inbox.closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if data.is_empty() {
            return Ok(None);
        }
        if data.len() > MAX_PACKET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let channel = self.link.channel.load(Ordering::Acquire).then_some(CHANNEL);
        Self::encode_for(data, self.link.peer, channel).map(Some)
    }

    fn encode_for(data: &[u8], peer: SocketAddr, channel: Option<u16>) -> io::Result<Vec<u8>> {
        let wire = if let Some(channel) = channel {
            let mut wire = Vec::with_capacity(4 + data.len().next_multiple_of(4));
            wire.extend(channel.to_be_bytes());
            wire.extend((data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
            wire.resize(wire.len().next_multiple_of(4), 0);
            wire
        } else {
            let mut b = Builder::new(SEND)?;
            b.add(PAYLOAD, data)?;
            b.address(XOR_PEER, peer)?;
            b.finish(None, true)?
        };
        Ok(wire)
    }

    fn sent(&self, written: usize, expected: usize) -> io::Result<()> {
        if written != expected {
            return Err(io::ErrorKind::WriteZero.into());
        }
        if self.link.bind && self.link.sent.fetch_add(1, Ordering::Relaxed) == 3 {
            self.link.wake.notify_one();
        }
        Ok(())
    }

    pub(super) async fn send(&self, data: &[u8]) -> io::Result<usize> {
        if let Some(wire) = self.encode(data)? {
            self.sent(self.socket().send(&wire).await?, wire.len())?;
        }
        Ok(data.len())
    }

    pub(super) fn try_send(&self, data: &[u8], noise: bool) -> io::Result<usize> {
        if let Some(wire) = self.encode(data)? {
            self.sent(self.socket().try_send(&wire, noise)?, wire.len())?;
        }
        Ok(data.len())
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.inbox.close();
        self.link.wake.notify_one();
    }
}

fn lifetime(seconds: i64) -> u32 {
    if seconds <= 0 {
        600
    } else {
        seconds.clamp(60, 3600) as u32
    }
}

struct Auth {
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: hmac::Key,
}

struct Control {
    socket: Arc<BaseUdp>,
    server: Server,
    peer: Option<SocketAddr>,
    channel: u16,
    allocated: bool,
    auth: Option<Auth>,
    timeout: Duration,
    lifetime: u32,
    buffer: Vec<u8>,
}

impl Drop for Control {
    fn drop(&mut self) {
        // Also release a dedicated PacketConn allocation on cancellation
        // or rollback, including during an in-flight permission request.
        if self.allocated
            && let Ok(wire) = self
                .request(REFRESH, 0)
                .and_then(|b| b.finish(self.auth.as_ref().map(|a| &a.key), true))
        {
            let _ = self.socket.try_send(&wire, false);
        }
    }
}

impl Control {
    async fn open(
        server: &Server,
        options: &BaseDialer,
        plan: &Plan,
        peer: Option<SocketAddr>,
    ) -> Result<(Self, SocketAddr), TransportError> {
        let socket = options
            .dial_udp(&parse_turn_server(&server.server)?)
            .await?;
        let mut control = Self {
            socket: Arc::new(socket),
            server: server.clone(),
            peer,
            channel: CHANNEL,
            allocated: false,
            auth: None,
            timeout: plan.timeout,
            lifetime: plan.lifetime,
            buffer: vec![0; 65536],
        };
        let relayed = control
            .call(ALLOCATE, None)
            .await?
            .ok_or(InvalidMask("missing TURN relay"))?;
        control.allocated = true;
        // PacketConn creates permissions on WriteTo. An unusable initial
        // candidate must not prevent a later DNS fallback from working.
        if peer.is_some() {
            control.call(CREATE_PERMISSION, None).await?;
        }
        Ok((control, relayed))
    }

    fn request(&self, method: u16, life: u32) -> io::Result<Builder> {
        let mut b = Builder::new(method)?;
        match method {
            ALLOCATE | REFRESH => {
                if method == ALLOCATE {
                    b.add(REQUESTED_TRANSPORT, &[17, 0, 0, 0])?;
                }
                b.add(LIFETIME, &life.to_be_bytes())?;
            }
            CREATE_PERMISSION | CHANNEL_BIND => {
                if method == CHANNEL_BIND {
                    b.add(CHANNEL_NUMBER, &((self.channel as u32) << 16).to_be_bytes())?;
                }
                b.address(XOR_PEER, self.peer.ok_or(io::ErrorKind::InvalidInput)?)?;
            }
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
        if let Some(auth) = &self.auth {
            b.add(USERNAME, self.server.username.as_bytes())?;
            b.add(REALM, &auth.realm)?;
            b.add(NONCE, &auth.nonce)?;
        }
        Ok(b)
    }

    fn challenge(&self, m: &Message<'_>) -> Result<Auth, TransportError> {
        let realm = m
            .get(REALM)
            .or_else(|| self.auth.as_ref().map(|a| a.realm.as_slice()))
            .filter(|s| (1..=763).contains(&s.len()))
            .ok_or(InvalidMask("missing TURN realm"))?;
        let nonce = m
            .get(NONCE)
            .filter(|s| (1..=763).contains(&s.len()))
            .ok_or(InvalidMask("missing TURN nonce"))?;
        let digest = Md5::new()
            .chain_update(&self.server.username)
            .chain_update(b":")
            .chain_update(realm)
            .chain_update(b":")
            .chain_update(&self.server.password)
            .finalize();
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &digest);
        Ok(Auth {
            key,
            realm: realm.to_vec(),
            nonce: nonce.to_vec(),
        })
    }

    async fn call(
        &mut self,
        method: u16,
        link: Option<&dyn Delivery>,
    ) -> Result<Option<SocketAddr>, TransportError> {
        let deadline = Instant::now() + self.timeout;
        'retry: for _ in 0..3 {
            let request = self.request(method, self.lifetime)?;
            let id = request.id();
            let wire = request.finish(self.auth.as_ref().map(|a| &a.key), true)?;
            let mut rto = Duration::from_millis(400);
            while Instant::now() < deadline {
                timeout_at(deadline, self.socket.send(&wire))
                    .await
                    .map_err(|_| TransportError::TimedOut(self.timeout))??;
                let next = deadline.min(Instant::now() + rto);
                rto = (rto * 2).min(Duration::from_secs(2));
                while Instant::now() < next {
                    let Ok(n) = timeout_at(next, self.socket.recv(&mut self.buffer)).await else {
                        break;
                    };
                    let packet = &self.buffer[..n?];
                    let Some(m) = Message::parse(packet).filter(|m| {
                        m.id == id && (m.kind == method | SUCCESS || m.kind == method | ERROR)
                    }) else {
                        if let Some(link) = link {
                            link.deliver(packet, method == CHANNEL_BIND);
                        }
                        continue;
                    };
                    if m.kind == method | ERROR {
                        let code = m.get(ERROR_CODE).and_then(|v| v.get(2..4));
                        if code == Some(&[4, 38]) || (method == ALLOCATE && code == Some(&[4, 1])) {
                            self.auth = Some(self.challenge(&m)?);
                            continue 'retry;
                        }
                        return Err(InvalidMask("TURN request rejected"));
                    }
                    if let Some(auth) = &self.auth
                        && !m.authenticated(&auth.key)
                    {
                        return Err(InvalidMask("bad TURN MESSAGE-INTEGRITY"));
                    }
                    if matches!(method, ALLOCATE | REFRESH) {
                        if let Some(v) = m.get(LIFETIME).and_then(|b| b.try_into().ok()) {
                            self.lifetime = lifetime(u32::from_be_bytes(v) as i64);
                        }
                        return Ok(m.address(XOR_RELAYED));
                    }
                    return Ok(None);
                }
            }
            return Err(TransportError::TimedOut(self.timeout));
        }
        Err(InvalidMask("TURN authentication failed"))
    }

    async fn run(mut self, link: &Link, idle: Duration) {
        let mut refresh = Instant::now() + Duration::from_secs((self.lifetime * 2 / 3).into());
        let mut permission = Instant::now() + Duration::from_secs(240);
        let mut bind = Instant::now();
        let mut release = None;
        let mut failures = 0;
        loop {
            let now = Instant::now();
            {
                let mut subs = link.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                let Some(list) = subs.as_mut() else { return };
                list.retain(|tx| !tx.is_closed());
                if !list.is_empty() {
                    release = None;
                } else if now >= *release.get_or_insert(now + idle) {
                    subs.take();
                    return;
                }
            }
            if now >= refresh {
                if self.call(REFRESH, Some(link)).await.is_err() {
                    failures += 1;
                    if failures == 3 {
                        return;
                    }
                    refresh = Instant::now() + Duration::from_secs(2);
                } else {
                    failures = 0;
                    refresh = Instant::now() + Duration::from_secs((self.lifetime * 2 / 3).into());
                }
                continue;
            }
            if now >= permission {
                if self.call(CREATE_PERMISSION, Some(link)).await.is_err() {
                    return;
                }
                permission = Instant::now() + Duration::from_secs(240);
                continue;
            }
            let mut next = refresh.min(permission);
            if let Some(release) = release {
                next = next.min(release);
            }
            if link.bind && link.sent.load(Ordering::Relaxed) >= 4 {
                if now >= bind {
                    let bound = self.call(CHANNEL_BIND, Some(link)).await.is_ok();
                    link.channel.store(bound, Ordering::Release);
                    bind = Instant::now() + Duration::from_secs(if bound { 240 } else { 30 });
                    continue;
                }
                next = next.min(bind);
            }
            tokio::select! {
                _ = link.wake.notified() => {}
                _ = sleep_until(next) => {}
                result = self.socket.recv(&mut self.buffer) => match result {
                    Ok(n) => link.deliver(&self.buffer[..n], link.channel.load(Ordering::Acquire)),
                    Err(_) => return,
                }
            }
        }
    }
}
