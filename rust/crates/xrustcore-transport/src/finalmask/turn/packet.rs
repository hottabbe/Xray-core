//! A PacketConn needs one allocation across all destinations. Keep it
//! separate from pooled, connected QUIC subscribers: those must never see
//! another peer's datagrams. Only writes create permission/channel state.

use std::collections::HashMap;

use super::super::udp::{Completion, Tunnel};
use super::*;

const RENEW: Duration = Duration::from_secs(240);
const MAX_ROUTES: usize = 1024;

struct Route {
    used: Instant,
    channel: Option<u16>,
    sent: u32,
    bind_at: Instant,
}

impl Route {
    fn new() -> Self {
        Self {
            used: Instant::now(),
            channel: None,
            sent: 0,
            bind_at: Instant::now(),
        }
    }
}

struct Relay {
    inbox: mpsc::Sender<Packet>,
    routes: HashMap<SocketAddr, Route>,
    channels: HashMap<u16, SocketAddr>,
    next: u16,
}

impl Delivery for Relay {
    fn deliver(&self, packet: &[u8], _: bool) {
        let Some((data, addr)) = self.decode(packet) else {
            return;
        };
        if data.len() <= MAX_PACKET && !addr.ip().is_unspecified() && addr.port() != 0 {
            let _ = self.inbox.try_send((Bytes::copy_from_slice(data), addr));
        }
    }
}

impl Relay {
    fn decode<'a>(&self, packet: &'a [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let id = u16::from_be_bytes(packet.get(..2)?.try_into().ok()?);
        if let Some(&peer) = self.channels.get(&id) {
            let size = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?) as usize;
            return Some((packet.get(4..4 + size)?, peer));
        }
        let m = Message::parse(packet)?;
        if m.kind != DATA {
            return None;
        }
        // TURN permissions cover an IP, not a port. A NAT rebinding may
        // arrive as a Data indication even when the old port has a channel.
        Some((m.get(PAYLOAD)?, m.address(XOR_PEER)?))
    }

    async fn send(&mut self, control: &mut Control, (data, peer): Packet) -> io::Result<()> {
        if data.len() > MAX_PACKET || peer.port() == 0 || peer.ip().is_unspecified() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if data.is_empty() {
            return Ok(());
        }
        if !self.routes.contains_key(&peer) {
            if self.routes.len() >= MAX_ROUTES {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            control.peer = Some(peer);
            control
                .call(CREATE_PERMISSION, Some(self))
                .await
                .map_err(io::Error::other)?;
            self.routes.insert(peer, Route::new());
        }
        let route = self.routes.get_mut(&peer).unwrap();
        let wire = Conn::encode_for(&data, peer, route.channel)?;
        if control.socket.send(&wire).await? != wire.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        route.used = Instant::now();
        route.sent = route.sent.saturating_add(1);
        Ok(())
    }

    async fn bind(&mut self, control: &mut Control, peer: SocketAddr) {
        let r = &self.routes[&peer];
        if r.sent < 4 || r.bind_at > Instant::now() || self.next > 0x7fff {
            return;
        }
        // Never reuse a number for another address during this allocation:
        // late ChannelData must not acquire a different source.
        let channel = r.channel.unwrap_or(self.next);
        if r.channel.is_none() {
            self.next += 1;
        }
        self.channels.insert(channel, peer);
        control.peer = Some(peer);
        control.channel = channel;
        let bound = control.call(CHANNEL_BIND, Some(self)).await.is_ok();
        let r = self.routes.get_mut(&peer).unwrap();
        if bound {
            r.channel = Some(channel);
            r.bind_at = Instant::now() + RENEW;
        } else {
            self.channels.remove(&channel);
            r.channel = None;
            r.bind_at = Instant::now() + Duration::from_secs(30);
        }
    }

    async fn run(
        mut self,
        mut control: Control,
        bind: bool,
        mut requests: mpsc::Receiver<(Packet, Completion)>,
    ) {
        let mut refresh = Instant::now() + Duration::from_secs((control.lifetime * 2 / 3).into());
        let mut renew = Instant::now() + RENEW;
        let mut failures = 0;
        loop {
            tokio::select! {
                _ = sleep_until(refresh) => {
                    if control.call(REFRESH, Some(&self)).await.is_err() {
                        failures += 1;
                        if failures == 3 { return; }
                        refresh = Instant::now() + Duration::from_secs(2);
                    } else {
                        failures = 0;
                        refresh = Instant::now() + Duration::from_secs((control.lifetime * 2 / 3).into());
                    }
                }
                _ = sleep_until(renew) => {
                    renew = Instant::now() + RENEW;
                    for peer in self.routes.keys().copied().collect::<Vec<_>>() {
                        control.peer = Some(peer);
                        if self.routes[&peer].used.elapsed() >= Duration::from_secs(600)
                            || control.call(CREATE_PERMISSION, Some(&self)).await.is_err()
                        {
                            self.routes.remove(&peer);
                            self.channels.retain(|_, addr| *addr != peer);
                        } else if bind {
                            self.bind(&mut control, peer).await;
                        }
                    }
                }
                result = control.socket.recv(&mut control.buffer) => {
                    let Ok(n) = result else { return };
                    self.deliver(&control.buffer[..n], false);
                }
                request = requests.recv() => {
                    let Some((packet, Completion::Report(done))) = request else { return };
                    let size = packet.0.len();
                    let peer = packet.1;
                    let result = self.send(&mut control, packet).await;
                    let try_bind = bind && result.is_ok() && self.routes.contains_key(&peer);
                    let _ = done.send(result.map(|()| size));
                    if try_bind {
                        self.bind(&mut control, peer).await;
                    }
                }
            }
        }
    }
}

impl Plan {
    pub(in super::super) async fn dial_packet(
        self,
        options: &BaseDialer,
    ) -> Result<Tunnel, TransportError> {
        let (control, local) = self.allocate(options, None).await?;
        Ok(Tunnel::spawn_proxy(local, None, move |requests, inbox| {
            Relay {
                inbox,
                routes: HashMap::new(),
                channels: HashMap::new(),
                next: CHANNEL,
            }
            .run(control, !self.config.disable_channel_bind, requests)
        }))
    }
}
