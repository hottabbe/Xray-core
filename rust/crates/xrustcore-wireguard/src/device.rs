use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use xrustcore_net::Address;
use zeroize::Zeroizing;

use crate::{
    AllowedIps, DeviceConfig, Error, PeerConfig, PublicKey, Result, SecretKey, Time,
    cookie::{Checker, Generator},
    ip::IpPacket,
    keys::Secret,
    noise::{Handshake, Incoming},
    session::{Indices, Keypair, Sessions, padded_len},
    timers::Timers,
    wire::{self, Message},
};

/// One complete UDP payload, including any Xray `reserved` bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram {
    pub dst: SocketAddr,
    pub bytes: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Send a handshake, cookie reply or the initiator's key confirmation.
    Transmit(Datagram),
    /// Authenticated IP packet, trimmed to its inner length and source-checked.
    Deliver {
        peer: PublicKey,
        packet: Vec<u8>,
    },
    Keepalive(PublicKey),
    /// The next handshake to this peer will use the returned cookie.
    Cookie(PublicKey),
}

struct Core {
    secret: SecretKey,
    public: PublicKey,
    mtu: usize,
    reserved: [u8; 3],
    routes: AllowedIps,
    indices: Indices,
}

impl Core {
    fn datagram(&self, dst: SocketAddr, mut bytes: Vec<u8>) -> Datagram {
        // proxy/wireguard/bind.go applies the override *after* MAC generation.
        bytes[1..4].copy_from_slice(&self.reserved);
        Datagram { dst, bytes }
    }
}

/// A single-owner, bidirectional WireGuard device. Does not perform I/O.
pub struct WireGuardDevice {
    core: Core,
    checker: Checker,
    peers: HashMap<PublicKey, Peer>,
    // At most one entry per peer, including during handshake retries.
    deadlines: BTreeSet<(Duration, PublicKey)>,
    is_client: bool,
}

impl WireGuardDevice {
    pub fn new(cfg: DeviceConfig) -> Result<Self> {
        cfg.validate()?;
        let public = cfg.secret_key.public_key();
        let mut core = Core {
            public,
            secret: cfg.secret_key,
            mtu: cfg.mtu,
            reserved: cfg.reserved,
            routes: AllowedIps::default(),
            indices: Indices::default(),
        };
        let mut peers = HashMap::with_capacity(cfg.peers.len());
        let mut deadlines = BTreeSet::new();
        for config in cfg.peers {
            let key = config.public_key;
            let shared = core.secret.dh(key)?;
            for &prefix in &config.allowed_ips {
                core.routes.insert(prefix, key);
            }
            let peer = Peer::new(config, shared);
            if let Some(deadline) = peer.deadline() {
                deadlines.insert((deadline, key));
            }
            peers.insert(key, peer);
        }
        Ok(Self {
            core,
            checker: Checker::new(public),
            peers,
            deadlines,
            is_client: cfg.is_client,
        })
    }

    /// Install a peer without replacing another peer's exact route or state.
    pub fn add_peer(&mut self, config: PeerConfig) -> Result<()> {
        let key = config.public_key;
        if self.peers.contains_key(&key) {
            return Err(Error::DuplicatePeer);
        }
        if key == self.core.public || self.peers.len() >= (1 << 16) {
            return Err(Error::Config("local peer key or too many peers"));
        }
        if self.is_client && config.endpoint.is_none() {
            return Err(Error::Endpoint);
        }
        config.validate_endpoint()?;
        if config.allowed_ips.is_empty() {
            return Err(Error::Config("empty allowed IPs"));
        }
        let mut seen = HashSet::new();
        for &prefix in &config.allowed_ips {
            if !seen.insert(prefix.network()) || self.core.routes.exact(prefix).is_some() {
                return Err(Error::DuplicatePeer);
            }
        }
        let shared = self.core.secret.dh(key)?;
        for &prefix in &config.allowed_ips {
            self.core.routes.insert(prefix, key);
        }
        let peer = Peer::new(config, shared);
        if let Some(deadline) = peer.deadline() {
            self.deadlines.insert((deadline, key));
        }
        self.peers.insert(key, peer);
        Ok(())
    }

    /// Revoke the peer, including pending and installed key indices.
    pub fn remove_peer(&mut self, key: PublicKey) -> bool {
        let Some(mut peer) = self.peers.remove(&key) else {
            return false;
        };
        if let Some(deadline) = peer.deadline() {
            self.deadlines.remove(&(deadline, key));
        }
        for &prefix in &peer.config.allowed_ips {
            self.core.routes.remove(prefix, key);
        }
        peer.cancel(&mut self.core);
        peer.sessions.clear(&mut self.core.indices);
        true
    }

    pub fn public_key(&self) -> PublicKey {
        self.core.public
    }

    pub fn peer_for_ip(&self, ip: IpAddr) -> Option<PublicKey> {
        self.core.routes.lookup(ip)
    }

    pub fn peer_config(&self, key: PublicKey) -> Option<&PeerConfig> {
        self.peers.get(&key).map(|p| &p.config)
    }

    pub fn endpoint(&self, key: PublicKey) -> Option<SocketAddr> {
        self.peers.get(&key)?.endpoint
    }

    /// Whether this peer has a confirmed key that can carry outgoing IP now.
    pub fn session_ready(&self, key: PublicKey, now: Time) -> bool {
        self.peers
            .get(&key)
            .is_some_and(|peer| peer.can_send(now.monotonic))
    }

    /// Set a resolved endpoint. Authenticated packets subsequently allow roaming.
    pub fn set_endpoint(&mut self, key: PublicKey, addr: SocketAddr) -> Result<()> {
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return Err(Error::Endpoint);
        }
        self.with_peer(key, |peer, _| {
            peer.endpoint = Some(addr);
            peer.learned_endpoint = false;
            peer.timers.endpoint_ready();
            Ok(())
        })
    }

    /// Replace the resolved addresses for a logical endpoint without undoing
    /// authenticated roaming. Only handshakes may use the fallback addresses.
    pub fn set_endpoint_candidates(
        &mut self,
        key: PublicKey,
        addresses: Vec<SocketAddr>,
    ) -> Result<()> {
        let Some(&first) = addresses.first() else {
            return Err(Error::Endpoint);
        };
        if addresses
            .iter()
            .any(|addr| addr.ip().is_unspecified() || addr.port() == 0)
        {
            return Err(Error::Endpoint);
        }
        self.with_peer(key, |peer, _| {
            if !peer.learned_endpoint {
                peer.endpoint = Some(first);
                peer.timers.endpoint_ready();
            }
            peer.candidates = addresses;
            Ok(())
        })
    }

    /// Additional destinations for an outgoing initiation, never for IP data.
    pub fn handshake_fallbacks(&self, packet: &Datagram) -> &[SocketAddr] {
        if packet.bytes.first() != Some(&1) {
            return &[];
        }
        let Some(index) = packet
            .bytes
            .get(4..8)
            .and_then(|bytes| bytes.try_into().ok())
        else {
            return &[];
        };
        self.core
            .indices
            .lookup(u32::from_le_bytes(index))
            .ok()
            .and_then(|key| self.peers.get(&key))
            .filter(|peer| peer.probe_candidates)
            .map_or(&[], |peer| &peer.candidates)
    }

    /// Require source-bound cookies before performing DH for either handshake
    /// type. Load detection and IP rate limiting belong to the socket driver.
    pub fn set_under_load(&mut self, under_load: bool) {
        self.checker.under_load = under_load;
    }

    fn with_peer<T>(
        &mut self,
        key: PublicKey,
        f: impl FnOnce(&mut Peer, &mut Core) -> Result<T>,
    ) -> Result<T> {
        let peer = self.peers.get_mut(&key).ok_or(Error::UnknownPeer)?;
        let before = peer.deadline();
        let result = f(peer, &mut self.core);
        let after = peer.deadline();
        if before != after {
            if let Some(at) = before {
                self.deadlines.remove(&(at, key));
            }
            if let Some(at) = after {
                self.deadlines.insert((at, key));
            }
        }
        result
    }

    /// Start a fresh exchange explicitly, observing the retry rate limit.
    pub fn initiate(&mut self, key: PublicKey, now: Time) -> Result<Datagram> {
        self.with_peer(key, |peer, core| peer.initiate(core, now))
    }

    /// Route an exact IP packet by destination. Without a usable session the
    /// packet is staged (16 packets / 65535 bytes per peer) and this returns
    /// the first initiation, or `None` if already waiting. `QueueFull` means
    /// the caller retains the packet. Failed exchanges discard staged data.
    pub fn encapsulate_ip(&mut self, packet: &[u8], now: Time) -> Result<Option<Datagram>> {
        self.encapsulate(packet, now, None)
    }

    /// Refuse to redirect an existing peer's flow when AllowedIPs change.
    pub fn encapsulate_for_peer(
        &mut self,
        key: PublicKey,
        packet: &[u8],
        now: Time,
    ) -> Result<Option<Datagram>> {
        self.encapsulate(packet, now, Some(key))
    }

    fn encapsulate(
        &mut self,
        packet: &[u8],
        now: Time,
        expected: Option<PublicKey>,
    ) -> Result<Option<Datagram>> {
        let ip = IpPacket::parse(packet)?;
        if ip.len != packet.len() {
            return Err(Error::Ip);
        }
        padded_len(packet.len(), self.core.mtu)?;
        let key = self.peer_for_ip(ip.destination).ok_or(Error::NotAllowed)?;
        if expected.is_some_and(|expected| key != expected) {
            return Err(Error::NotAllowed);
        }
        self.with_peer(key, |peer, core| {
            peer.end_expired_attempt(core, now.monotonic);
            peer.endpoint.ok_or(Error::Endpoint)?;
            if peer.can_send(now.monotonic) && peer.staged.is_empty() {
                return peer.send(core, packet, now.monotonic).map(Some);
            }
            if peer.staged.len() >= 16 || peer.staged_bytes + packet.len() > 65535 {
                return Err(Error::QueueFull);
            }
            let action = if peer.can_send(now.monotonic) {
                None
            } else {
                peer.start_or_wait(core, now)?
            };
            peer.staged.push_back(Zeroizing::new(packet.to_vec()));
            peer.staged_bytes += packet.len();
            Ok(action)
        })
    }

    /// Send staged data or an empty authenticated packet. Initiate if needed.
    pub fn keepalive(&mut self, key: PublicKey, now: Time) -> Result<Option<Datagram>> {
        self.with_peer(key, |peer, core| peer.send_next(core, now))
    }

    pub fn handle_udp_packet(
        &mut self,
        src: SocketAddr,
        packet: &[u8],
        now: Time,
    ) -> Result<Event> {
        let message = Message::parse_from_bind(packet)?;
        let sender = match &message {
            Message::Initiation(m) => Some(m.sender),
            Message::Response(m) => Some(m.sender),
            _ => None,
        };
        let at = now.monotonic;
        if let Some(sender) = sender
            && let Some(reply) = self.checker.check(packet, sender, src, at)?
        {
            return Ok(Event::Transmit(self.core.datagram(src, reply)));
        }
        match message {
            Message::Initiation(m) => {
                let incoming = Incoming::identify(&self.core.secret, self.core.public, &m)?;
                self.with_peer(incoming.remote, |peer, core| {
                    peer.respond(core, src, at, incoming, &m)
                })
            }
            Message::Response(m) => {
                let key = self.core.indices.lookup(m.receiver)?;
                self.with_peer(key, |peer, core| peer.finish(core, src, now, &m))
            }
            Message::CookieReply(m) => {
                let key = self.core.indices.lookup(m.receiver)?;
                self.with_peer(key, |peer, _| {
                    peer.cookies.consume(&m, at)?;
                    Ok(Event::Cookie(key))
                })
            }
            Message::Transport(m) => {
                let key = self.core.indices.lookup(m.receiver)?;
                self.with_peer(key, |peer, core| peer.receive(core, src, at, &m))
            }
        }
    }

    /// Absolute deadline in the driver's monotonic domain. Zero means ready.
    pub fn next_deadline(&self) -> Option<Duration> {
        self.deadlines.first().map(|(at, _)| *at)
    }

    /// Service due work until one datagram is produced or all timers are idle.
    pub fn poll_timeout(&mut self, now: Time) -> Result<Option<Datagram>> {
        while let Some(&(at, key)) = self.deadlines.first() {
            if at > now.monotonic {
                break;
            }
            if let Some(packet) = self.with_peer(key, |peer, core| peer.poll(core, now))? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }
}

struct Peer {
    config: PeerConfig,
    shared: Secret,
    endpoint: Option<SocketAddr>,
    learned_endpoint: bool,
    candidates: Vec<SocketAddr>,
    probe_candidates: bool,
    pending: Option<Handshake>,
    last_sent: Option<Duration>,
    last_received: Option<(Duration, [u8; 12])>,
    sessions: Sessions,
    cookies: Generator,
    timers: Timers,
    staged: VecDeque<Zeroizing<Vec<u8>>>,
    staged_bytes: usize,
}

impl Peer {
    fn new(config: PeerConfig, shared: Secret) -> Self {
        let endpoint = config.endpoint.as_ref().and_then(|ep| {
            let ip = match ep.address {
                Address::Ipv4(ip) => IpAddr::V4(ip),
                Address::Ipv6(ip) => IpAddr::V6(ip),
                _ => return None,
            };
            Some(SocketAddr::new(ip, ep.port.get()))
        });
        Self {
            timers: Timers::new(config.keep_alive, endpoint.is_some()),
            cookies: Generator::new(config.public_key),
            config,
            shared,
            endpoint,
            learned_endpoint: false,
            candidates: Vec::new(),
            probe_candidates: false,
            pending: None,
            last_sent: None,
            last_received: None,
            sessions: Sessions::default(),
            staged: VecDeque::new(),
            staged_bytes: 0,
        }
    }

    fn deadline(&self) -> Option<Duration> {
        if !self.staged.is_empty() && self.can_send(Duration::ZERO) {
            return Some(Duration::ZERO);
        }
        self.timers
            .deadline()
            .into_iter()
            .chain(self.sessions.expiry())
            .min()
    }

    fn cancel(&mut self, core: &mut Core) {
        if let Some(old) = self.pending.take() {
            core.indices.remove(old.index);
        }
        self.timers.stop_attempt();
    }

    fn end_expired_attempt(&mut self, core: &mut Core, now: Duration) {
        if self.timers.timed_out(now) {
            self.cancel(core);
            self.staged.clear();
            self.staged_bytes = 0;
        }
    }

    fn start_or_wait(&mut self, core: &mut Core, now: Time) -> Result<Option<Datagram>> {
        self.endpoint.ok_or(Error::Endpoint)?;
        self.timers.request(now.monotonic);
        if self.timers.due(now.monotonic) {
            return self.initiate(core, now).map(Some);
        }
        Ok(None)
    }

    fn initiate(&mut self, core: &mut Core, now: Time) -> Result<Datagram> {
        let dst = self.endpoint.ok_or(Error::Endpoint)?;
        let at = now.monotonic;
        self.end_expired_attempt(core, at);
        self.timers.check_rate(at)?;
        let (timestamp, sent) = now.timestamp(self.last_sent)?;
        let index = core.indices.fresh()?;
        let (pending, mut packet) = Handshake::initiate(
            core.public,
            self.config.public_key,
            &self.shared,
            index,
            SecretKey::generate()?,
            timestamp,
        )?;
        self.timers.initiated(at)?;
        self.cookies.sign(&mut packet, index, at);
        // Keep a healthy learned endpoint on rekey. Only bootstrap and
        // unanswered exchanges fan out to configured DNS candidates.
        self.probe_candidates = !self.learned_endpoint || self.pending.is_some();
        if let Some(old) = self.pending.replace(pending) {
            core.indices.remove(old.index);
        }
        core.indices.insert(index, self.config.public_key);
        self.last_sent = Some(sent);
        Ok(core.datagram(dst, packet))
    }

    fn respond(
        &mut self,
        core: &mut Core,
        src: SocketAddr,
        at: Duration,
        incoming: Incoming,
        msg: &wire::Initiation<'_>,
    ) -> Result<Event> {
        let (timestamp, authenticated) = incoming.authenticate(&self.shared, msg)?;
        if timestamp == [0; 12] {
            return Err(Error::Replay);
        }
        if let Some((last, previous)) = self.last_received {
            if timestamp <= previous {
                return Err(Error::Replay);
            }
            if at.saturating_sub(last) <= Duration::from_millis(20) {
                return Err(Error::RateLimited);
            }
        }
        let index = core.indices.fresh()?;
        let (keys, mut packet) = authenticated.respond(
            msg,
            &self.config.pre_shared_key,
            index,
            SecretKey::generate()?,
        )?;
        self.cookies.sign(&mut packet, index, at);
        self.last_received = Some((at, timestamp));
        self.endpoint = Some(src);
        self.learned_endpoint = true;
        self.timers.responded(at);
        core.indices.insert(index, self.config.public_key);
        self.sessions.install(
            Keypair::new(index, msg.sender, keys, false, at),
            &mut core.indices,
        );
        Ok(Event::Transmit(core.datagram(src, packet)))
    }

    fn finish(
        &mut self,
        core: &mut Core,
        src: SocketAddr,
        now: Time,
        msg: &wire::Response<'_>,
    ) -> Result<Event> {
        let at = now.monotonic;
        self.end_expired_attempt(core, at);
        let pending = self.pending.as_ref().ok_or(Error::UnknownPeer)?;
        let keys = pending.finish(&core.secret, &self.config.pre_shared_key, msg)?;
        // The pending index becomes the initiator's current key index.
        self.pending = None;
        self.sessions.install(
            Keypair::new(msg.receiver, msg.sender, keys, true, at),
            &mut core.indices,
        );
        self.timers.stop_attempt();
        self.timers.received(at, false);
        self.endpoint = Some(src);
        self.learned_endpoint = true;
        // Confirm even if no IP packets are staged.
        self.flush_one(core, at).map(Event::Transmit)
    }

    fn receive(
        &mut self,
        core: &mut Core,
        src: SocketAddr,
        at: Duration,
        msg: &wire::Transport<'_>,
    ) -> Result<Event> {
        let (mut packet, confirmed) = self.sessions.open(msg, at, &mut core.indices)?;
        if confirmed {
            self.cancel(core);
        }
        self.endpoint = Some(src);
        self.learned_endpoint = true;
        self.timers.received(at, !packet.is_empty());
        if self
            .sessions
            .current
            .as_ref()
            .is_some_and(|k| k.rekey_after_receive(at))
        {
            self.timers.request(at);
        }
        let peer = self.config.public_key;
        if packet.is_empty() {
            return Ok(Event::Keepalive(peer));
        }
        let ip = IpPacket::parse(&packet)?;
        if core.routes.lookup(ip.source) != Some(peer) {
            return Err(Error::NotAllowed);
        }
        packet.truncate(ip.len);
        Ok(Event::Deliver { peer, packet })
    }

    fn can_send(&self, at: Duration) -> bool {
        self.sessions
            .current
            .as_ref()
            .is_some_and(|key| key.can_send(at))
    }

    fn send(&mut self, core: &Core, data: &[u8], at: Duration) -> Result<Datagram> {
        let dst = self.endpoint.ok_or(Error::Endpoint)?;
        let key = self.sessions.current.as_mut().ok_or(Error::Expired)?;
        let bytes = key.seal(data, core.mtu, at)?;
        self.timers.sent(at, !data.is_empty());
        if key.rekey_after_send(at) {
            self.timers.request(at);
        }
        Ok(core.datagram(dst, bytes))
    }

    fn flush_one(&mut self, core: &Core, at: Duration) -> Result<Datagram> {
        while let Some(data) = self.staged.pop_front() {
            self.staged_bytes -= data.len();
            let ip = IpPacket::parse(&data)?;
            if core.routes.lookup(ip.destination) == Some(self.config.public_key) {
                return self.send(core, &data, at);
            }
        }
        self.send(core, &[], at)
    }

    fn send_next(&mut self, core: &mut Core, now: Time) -> Result<Option<Datagram>> {
        self.end_expired_attempt(core, now.monotonic);
        if self.can_send(now.monotonic) {
            return self.flush_one(core, now.monotonic).map(Some);
        }
        self.start_or_wait(core, now)
    }

    fn poll(&mut self, core: &mut Core, now: Time) -> Result<Option<Datagram>> {
        let at = now.monotonic;
        self.sessions.expire(at, &mut core.indices);
        self.end_expired_attempt(core, at);
        let keepalive = self.timers.poll(at);
        if self.timers.due(at) {
            return self.initiate(core, now).map(Some);
        }
        if keepalive || !self.staged.is_empty() {
            let another = keepalive && self.timers.needs_another() && self.staged.is_empty();
            let result = self.send_next(core, now)?;
            if another {
                self.timers.schedule_another(at);
            }
            return Ok(result);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{noise::SessionKeys, vectors::hex};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};

    #[test]
    fn message_rekey_uses_old_session_until_hard_limit() {
        let mut cfg = DeviceConfig::new(SecretKey::from_bytes([1; 32]).unwrap());
        let remote = SecretKey::from_bytes([2; 32]).unwrap().public_key();
        let mut peer = PeerConfig::new(remote);
        peer.allowed_ips.push("10.0.0.2/32".parse().unwrap());
        peer.endpoint = Some("udp:192.0.2.2:51820".parse().unwrap());
        cfg.peers.push(peer);
        let mut device = WireGuardDevice::new(cfg).unwrap();
        let keys = SessionKeys {
            send: ChaCha20Poly1305::new(&[8; 32].into()),
            receive: ChaCha20Poly1305::new(&[9; 32].into()),
        };
        let mut key = Keypair::new(1, 2, keys, true, Duration::ZERO);
        key.set_test_counter(1 << 60);
        device
            .with_peer(remote, |peer, core| {
                core.indices.insert(1, remote);
                peer.sessions.install(key, &mut core.indices);
                Ok(())
            })
            .unwrap();
        let now = Time {
            monotonic: Duration::ZERO,
            unix: Duration::ZERO,
        };
        let ip = hex::<21>("4500001500000000400100000a0000010a0000022a");
        let sent = device.encapsulate_ip(&ip, now).unwrap().unwrap();
        assert_eq!(&sent.bytes[8..16], &(1_u64 << 60).to_le_bytes());
        let init = device.poll_timeout(now).unwrap().unwrap();
        assert!(matches!(
            Message::parse(&init.bytes),
            Ok(Message::Initiation(_))
        ));
        assert_eq!(
            device.encapsulate_ip(&ip, now).unwrap().unwrap().bytes[0],
            4
        );
        let peer = device.peers.get_mut(&remote).unwrap();
        peer.sessions
            .current
            .as_mut()
            .unwrap()
            .set_test_counter(u64::MAX - 8192);
        assert_eq!(device.encapsulate_ip(&ip, now), Ok(None));
        assert_eq!(device.peers[&remote].staged.len(), 1);
        assert_eq!(device.poll_timeout(now), Ok(None));
    }
}
