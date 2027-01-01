//! Single-owner userspace TCP/IP stack engine.

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use crate::{
    async_stack::TunPacket,
    config::{Config, Mode},
    egress::{Egress, OutgoingPacket},
    error::{Error, PacketError, Result},
    icmp::{
        build_echo_reply, build_icmpv4_port_unreachable, build_icmpv6_port_unreachable,
        parse_icmp_echo, parse_icmp_error,
    },
    ip::{
        IPV4_HEADER, IPV6_HEADER, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, Reassembler,
        addresses_allowed, ipv4_header_checksum_valid, parse_ip_packet, verify_transport_payload,
        write_ipv4_header, write_ipv6_header,
    },
    rng::Rng,
    stream::{
        IncomingTcp, IncomingUdp, StreamIo, TcpStream, UdpFlow, UdpFlowIo, UdpSocket, UdpSocketIo,
        WakeSender,
    },
    tcp::{TCP_ACK, TCP_RST, TCP_SYN, TcpFlags, parse_stack_segment},
    tcp_conn::{TcpConn, refuse},
    udp::parse_udp_datagram,
    virtio::VirtioNetHdr,
};

type FlowKey = (SocketAddr, SocketAddr);

struct UdpFlowEntry {
    io: Arc<UdpFlowIo>,
    idle_deadline: Duration,
}

struct QuotedTcp {
    remote: SocketAddr,
    local: SocketAddr,
    seq: u32,
}

fn parse_quoted_tcp(quoted: &[u8]) -> Option<QuotedTcp> {
    match quoted.first().map(|byte| byte >> 4) {
        Some(4) => {
            if quoted.len() < IPV4_HEADER {
                return None;
            }
            let ihl = usize::from(quoted[0] & 0x0f) * 4;
            if ihl < IPV4_HEADER || quoted.len() < ihl + 8 || quoted[9] != PROTO_TCP {
                return None;
            }
            let source = Ipv4Addr::new(quoted[12], quoted[13], quoted[14], quoted[15]);
            let destination = Ipv4Addr::new(quoted[16], quoted[17], quoted[18], quoted[19]);
            let tcp = &quoted[ihl..];
            let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            Some(QuotedTcp {
                remote: SocketAddr::new(IpAddr::V4(destination), destination_port),
                local: SocketAddr::new(IpAddr::V4(source), source_port),
                seq,
            })
        }
        Some(6) => {
            if quoted.len() < IPV6_HEADER + 8 || quoted[6] != PROTO_TCP {
                return None;
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&quoted[8..24]).ok()?);
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&quoted[24..40]).ok()?);
            let tcp = &quoted[IPV6_HEADER..];
            let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            Some(QuotedTcp {
                remote: SocketAddr::new(IpAddr::V6(destination), destination_port),
                local: SocketAddr::new(IpAddr::V6(source), source_port),
                seq,
            })
        }
        _ => None,
    }
}

fn synthetic_quote(
    version: u8,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    payload: &[u8],
) -> Vec<u8> {
    let quote_len = payload.len().min(8);
    match (version, source, destination) {
        (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = (20 + payload.len()).min(usize::from(u16::MAX)) as u16;
            let mut header = [0u8; IPV4_HEADER];
            write_ipv4_header(&mut header, src, dst, protocol, total, 64, 0, 0, false);
            let mut packet = Vec::with_capacity(IPV4_HEADER + quote_len);
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&payload[..quote_len]);
            packet
        }
        (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
            let payload_len = payload.len().min(usize::from(u16::MAX)) as u16;
            let mut header = [0u8; IPV6_HEADER];
            write_ipv6_header(&mut header, src, dst, protocol, payload_len, 64);
            let mut packet = Vec::with_capacity(IPV6_HEADER + quote_len);
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&payload[..quote_len]);
            packet
        }
        _ => Vec::new(),
    }
}

fn normalize_socket(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => address,
        },
        SocketAddr::V4(_) => address,
    }
}

/// Single-owner userspace TCP/IP stack core.
///
/// Feed it IP packets with [`Engine::input_packet`], advance timers and
/// user-side activity with [`Engine::poll`], and drain outgoing IP packets
/// with [`Engine::poll_transmit`]. No background task is required; the async
/// [`crate::Stack`] wraps this engine in a Tokio driver.
pub struct Engine {
    config: Config,
    egress: Egress,
    reassembler: Reassembler,
    conns: HashMap<FlowKey, TcpConn>,
    // Passive opens have no user queues to poll. Index their deadlines so
    // ordinary packet processing need not scan up to 65,535 waiting SYNs.
    passive_opens: HashMap<FlowKey, (TcpConn, Duration)>,
    syn_timers: BTreeSet<(Duration, FlowKey)>,
    active_opens: usize,
    sockets: HashMap<u16, Arc<UdpSocketIo>>,
    socket_activity: HashMap<u16, Duration>,
    flows: HashMap<SocketAddr, UdpFlowEntry>,
    accept_tcp: VecDeque<IncomingTcp>,
    accept_udp: VecDeque<IncomingUdp>,
    wake: Option<WakeSender>,
    next_conn_id: u64,
    now: Duration,
}

impl Engine {
    /// Builds a stack engine after validating the configuration.
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        let rng = Rng::new(config.random_seed);
        let reassembler = Reassembler::new(config.max_fragments, config.fragment_timeout);
        Ok(Self {
            config,
            egress: Egress::new(rng),
            reassembler,
            conns: HashMap::new(),
            passive_opens: HashMap::new(),
            syn_timers: BTreeSet::new(),
            active_opens: 0,
            sockets: HashMap::new(),
            socket_activity: HashMap::new(),
            flows: HashMap::new(),
            accept_tcp: VecDeque::new(),
            accept_udp: VecDeque::new(),
            wake: None,
            next_conn_id: 1,
            now: Duration::ZERO,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Attaches the driver wake channel cloned into new TCP/UDP handles.
    pub(crate) fn set_wake(&mut self, wake: WakeSender) {
        self.wake = Some(wake);
    }

    pub fn now(&self) -> Duration {
        self.now
    }

    /// Drains one outgoing IP packet.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.poll_outgoing().map(|packet| packet.bytes)
    }

    pub(crate) fn poll_outgoing(&mut self) -> Option<OutgoingPacket> {
        self.egress.poll_transmit()
    }

    /// Number of outgoing IP packets queued.
    pub fn transmit_len(&self) -> usize {
        self.egress.transmit_len()
    }

    pub fn tcp_connection_count(&self) -> usize {
        self.conns.len() + self.passive_opens.len()
    }

    pub fn udp_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn udp_socket_count(&self) -> usize {
        self.sockets.len()
    }

    pub fn pending_tcp_accepts(&self) -> usize {
        self.accept_tcp.len()
    }

    pub fn pending_udp_accepts(&self) -> usize {
        self.accept_udp.len()
    }

    pub fn fragment_count(&self) -> usize {
        self.reassembler.len()
    }

    /// Feeds one raw IPv4/IPv6 packet into the stack. Malformed packets return
    /// an error and are otherwise ignored; policy drops return `Ok(())`.
    pub fn input_packet(
        &mut self,
        packet: &[u8],
        now: Duration,
    ) -> std::result::Result<(), PacketError> {
        self.now = now;
        let parsed = parse_ip_packet(packet)?;
        if parsed.ttl == 0 {
            return Ok(());
        }
        if !addresses_allowed(parsed.source, parsed.destination) {
            return Ok(());
        }
        if self.config.mode == Mode::Remote && self.config.is_local_address(parsed.source) {
            // A packet whose source is this stack's own address would loop.
            return Ok(());
        }
        let verify = self.config.verify_checksums;
        if parsed.version == 4 && verify {
            match ipv4_header_checksum_valid(packet) {
                Ok(true) => {}
                _ => return Err(PacketError::Checksum),
            }
        }
        let (protocol, payload, source, destination) = if parsed.fragment.is_some() {
            // Reassembly always verifies the transport checksum, as in Go.
            let Some(reassembled) = self.reassembler.add(&parsed, now)? else {
                return Ok(());
            };
            if !verify_transport_payload(
                parsed.version,
                reassembled.source,
                reassembled.destination,
                reassembled.protocol,
                &reassembled.payload,
            ) {
                return Err(PacketError::Checksum);
            }
            (
                reassembled.protocol,
                std::borrow::Cow::Owned(reassembled.payload),
                reassembled.source,
                reassembled.destination,
            )
        } else {
            if verify && !parsed.verify_transport() {
                return Err(PacketError::Checksum);
            }
            (
                parsed.protocol,
                std::borrow::Cow::Borrowed(parsed.payload),
                parsed.source,
                parsed.destination,
            )
        };
        match protocol {
            PROTO_TCP => self.handle_tcp(source, destination, &payload, now),
            PROTO_UDP => self.handle_udp(parsed.version, source, destination, &payload, now),
            PROTO_ICMP | PROTO_ICMPV6 => {
                self.handle_icmp(protocol, source, destination, &payload, now)
            }
            _ => Ok(()),
        }
    }

    /// Feeds one packet that may carry a virtio-net header (TSO/GSO or
    /// checksum offload). GSO superpackets are segmented into ordinary IP
    /// packets with complete checksums before entering the stack. Returns the
    /// number of IP packets processed.
    pub fn input_tun_packet(
        &mut self,
        packet: &TunPacket,
        now: Duration,
    ) -> std::result::Result<usize, PacketError> {
        match &packet.header {
            Some(header) => self.input_vnet_data(header, &packet.payload, now),
            None => {
                self.input_packet(&packet.payload, now)?;
                Ok(1)
            }
        }
    }

    /// Parses a raw `virtio_net_hdr` (10 or 12 bytes) followed by an IP
    /// packet/GSO superpacket and feeds it into the engine. Returns the number
    /// of processed IP packets.
    pub fn input_vnet_frame(
        &mut self,
        frame: &[u8],
        header_len: usize,
        now: Duration,
    ) -> std::result::Result<usize, PacketError> {
        let (header, payload) = VirtioNetHdr::parse_prefix(frame, header_len)?;
        self.input_vnet_data(&header, payload, now)
    }

    /// Feeds an explicit virtio-net header and payload into the engine.
    pub fn input_vnet_packet(
        &mut self,
        header: &VirtioNetHdr,
        payload: &[u8],
        now: Duration,
    ) -> std::result::Result<usize, PacketError> {
        self.input_vnet_data(header, payload, now)
    }

    fn input_vnet_data(
        &mut self,
        header: &VirtioNetHdr,
        payload: &[u8],
        now: Duration,
    ) -> std::result::Result<usize, PacketError> {
        let segments = header.segment_payload(payload)?;
        let count = segments.len();
        for segment in &segments {
            self.input_packet(segment, now)?;
        }
        Ok(count)
    }

    fn take_tcp(&mut self, key: FlowKey) -> Option<TcpConn> {
        if let Some(conn) = self.conns.remove(&key) {
            self.active_opens -= usize::from(conn.is_half_open());
            return Some(conn);
        }
        let (conn, deadline) = self.passive_opens.remove(&key)?;
        self.syn_timers.remove(&(deadline, key));
        Some(conn)
    }

    fn store_tcp(&mut self, key: FlowKey, conn: TcpConn) {
        if conn.dead {
            return;
        }
        if conn.incoming && conn.is_half_open() {
            let deadline = conn.next_deadline(&self.config).expect("pending SYN timer");
            self.passive_opens.insert(key, (conn, deadline));
            self.syn_timers.insert((deadline, key));
        } else {
            self.active_opens += usize::from(conn.is_half_open());
            self.conns.insert(key, conn);
        }
    }

    fn handle_tcp(
        &mut self,
        source: IpAddr,
        destination: IpAddr,
        payload: &[u8],
        now: Duration,
    ) -> std::result::Result<(), PacketError> {
        let seg = parse_stack_segment(payload)?;
        let remote = SocketAddr::new(source, seg.source_port);
        let local = SocketAddr::new(destination, seg.destination_port);
        let key = (remote, local);

        if let Some(mut conn) = self.take_tcp(key) {
            let outcome = conn.input(&self.config, &mut self.egress, &seg, now);
            if outcome == (crate::tcp_conn::InputOutcome::ReopenSyn) {
                // Old connection was aborted; fall through to open a new one.
            } else {
                if conn.newly_established {
                    conn.newly_established = false;
                    if conn.incoming {
                        if self.accept_tcp.len() >= self.config.max_accept_backlog {
                            conn.reject_incoming(&self.config, &mut self.egress, now);
                        } else {
                            let incoming = IncomingTcp {
                                source: conn.remote,
                                destination: conn.local,
                                stream: TcpStream::from_io(conn.io.clone()),
                            };
                            self.accept_tcp.push_back(incoming);
                        }
                    }
                }
                self.store_tcp(key, conn);
                return Ok(());
            }
        }

        let syn_only = seg.flags.bits() & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN;
        if syn_only && self.config.accept_incoming {
            if self.passive_opens.len() + self.active_opens
                >= self
                    .config
                    .max_handshakes
                    .min(crate::DEFAULT_MAX_HANDSHAKES)
            {
                return Ok(());
            }
            let id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            let io = Arc::new(StreamIo::new(
                id,
                local,
                remote,
                self.config.max_send_buffer,
                self.wake.clone(),
            ));
            let mut conn =
                TcpConn::new_incoming(io, local, remote, &self.config, self.egress.rng_mut(), now);
            conn.accept_syn(&self.config, &mut self.egress, &seg, now);
            self.store_tcp(key, conn);
        } else if !seg.flags.contains(TcpFlags(TCP_RST)) {
            refuse(&self.config, &mut self.egress, local, remote, &seg);
        }
        Ok(())
    }

    fn handle_udp(
        &mut self,
        version: u8,
        source: IpAddr,
        destination: IpAddr,
        payload: &[u8],
        now: Duration,
    ) -> std::result::Result<(), PacketError> {
        let datagram = parse_udp_datagram(payload)?;
        let remote = SocketAddr::new(source, datagram.source_port);
        let local = SocketAddr::new(destination, datagram.destination_port);
        if self.config.reject_udp_443
            && self.config.accept_incoming
            && datagram.destination_port == 443
        {
            // Go's writeICMPPortUnreachable only handles IPv4; IPv6 UDP/443
            // is dropped without an ICMPv6 reply and without the event log.
            if let (IpAddr::V4(src), IpAddr::V4(dst)) = (source, destination) {
                let quote = synthetic_quote(version, source, destination, PROTO_UDP, payload);
                if let Ok(error) = build_icmpv4_port_unreachable(dst, src, &quote)
                    && self
                        .egress
                        .write_ip(
                            &self.config,
                            PROTO_ICMP,
                            destination,
                            source,
                            &error[IPV4_HEADER..],
                        )
                        .is_ok()
                {
                    self.egress.mark_reject_udp_443();
                }
                if let Some(event) = &self.config.reject_udp_443_event {
                    event.emit();
                }
            }
            return Ok(());
        }

        let socket = self
            .sockets
            .get(&local.port())
            .filter(|_| self.config.is_local_address(destination))
            .cloned();
        if let Some(socket) = socket {
            if !socket.is_closed() {
                let _ = socket.push_rx(remote, datagram.payload.to_vec());
                self.socket_activity.insert(local.port(), now);
            }
            return Ok(());
        }

        if self.config.accept_incoming {
            if datagram.payload.len() > self.config.max_udp_queue_bytes {
                return Ok(());
            }
            let existing_finished = self
                .flows
                .get(&remote)
                .is_some_and(|entry| entry.io.is_closed() || now >= entry.idle_deadline);
            if existing_finished && let Some(entry) = self.flows.remove(&remote) {
                entry.io.close_by_stack();
            }
            if let Some(entry) = self.flows.get_mut(&remote) {
                let _ = entry.io.push_rx(local, datagram.payload.to_vec());
                entry.idle_deadline = now + self.config.udp_idle_timeout;
                return Ok(());
            }
            if self.accept_udp.len() >= self.config.max_accept_backlog {
                self.accept_udp
                    .retain(|incoming| !incoming.flow.is_closed());
            }
            if self.flows.len() >= self.config.max_udp_flows
                || self.accept_udp.len() >= self.config.max_accept_backlog
            {
                return Ok(());
            }
            let io = Arc::new(UdpFlowIo::new(
                self.config.max_udp_queue,
                self.config.max_udp_queue_bytes,
                self.wake.clone(),
            ));
            let _ = io.push_rx(local, datagram.payload.to_vec());
            let flow = UdpFlow::new(io.clone(), remote, local);
            self.flows.insert(
                remote,
                UdpFlowEntry {
                    io,
                    idle_deadline: now + self.config.udp_idle_timeout,
                },
            );
            self.accept_udp.push_back(IncomingUdp {
                source: remote,
                destination: local,
                flow,
            });
            return Ok(());
        }

        if self.config.icmp_port_unreachable && self.config.is_local_address(destination) {
            let quote = synthetic_quote(version, source, destination, PROTO_UDP, payload);
            let packet = match (version, source, destination) {
                (4, IpAddr::V4(src), IpAddr::V4(dst)) => {
                    build_icmpv4_port_unreachable(dst, src, &quote).ok()
                }
                (6, IpAddr::V6(src), IpAddr::V6(dst)) => {
                    build_icmpv6_port_unreachable(dst, src, &quote).ok()
                }
                _ => None,
            };
            if let Some(packet) = packet {
                self.egress.push_packet(packet);
            }
        }
        Ok(())
    }

    fn handle_icmp(
        &mut self,
        protocol: u8,
        source: IpAddr,
        destination: IpAddr,
        payload: &[u8],
        now: Duration,
    ) -> std::result::Result<(), PacketError> {
        let icmpv6 = protocol == PROTO_ICMPV6;
        if payload.len() < 8 {
            return Err(PacketError::Truncated);
        }
        if let Some(error) = parse_icmp_error(payload, icmpv6) {
            if let Some(quoted) = parse_quoted_tcp(error.quoted)
                && let Some(mut conn) = self.take_tcp((quoted.remote, quoted.local))
            {
                if let Some(mtu) = error.mtu() {
                    conn.shrink(&self.config, &mut self.egress, quoted.seq, mtu, now);
                } else if error.is_unreachable() {
                    conn.unreachable(quoted.seq);
                }
                self.store_tcp((quoted.remote, quoted.local), conn);
            }
            return Ok(());
        }
        let Some(echo) = parse_icmp_echo(payload, icmpv6)? else {
            return Ok(());
        };
        if echo.reply {
            return Ok(());
        }
        if !self.config.accept_incoming && !self.config.is_local_address(destination) {
            return Ok(());
        }
        let reply = build_echo_reply(destination, source, payload, icmpv6)?;
        let proto = if icmpv6 { PROTO_ICMPV6 } else { PROTO_ICMP };
        let _ = self
            .egress
            .write_ip(&self.config, proto, destination, source, &reply);
        Ok(())
    }

    /// Advances user-side queues, sends pending data and fires expired timers.
    pub fn poll(&mut self, now: Duration) {
        self.now = now;
        self.reassembler.expire(now);
        self.poll_udp_sockets(now);
        self.poll_udp_flows(now);
        self.poll_tcp(now);
    }

    fn poll_udp_sockets(&mut self, now: Duration) {
        let ports: Vec<u16> = self.sockets.keys().copied().collect();
        let mut remove_ports = Vec::new();
        for port in ports {
            let Some(socket) = self.sockets.get(&port).cloned() else {
                continue;
            };
            if socket.is_closed() {
                remove_ports.push(port);
                continue;
            }
            let tx = socket.take_tx();
            let mut active = false;
            for (target, data) in tx {
                active = true;
                if let Ok(local_ip) = self.config.source_for(target.ip()) {
                    let source = SocketAddr::new(local_ip, port);
                    let _ = self.egress.write_udp(&self.config, &data, source, target);
                }
            }
            let activity = if active {
                self.socket_activity.insert(port, now);
                now
            } else {
                *self.socket_activity.get(&port).unwrap_or(&now)
            };
            if let Some(timeout) = self.config.udp_socket_idle_timeout
                && now.saturating_sub(activity) >= timeout
            {
                socket.close_by_stack();
                remove_ports.push(port);
            }
        }
        for port in remove_ports {
            self.sockets.remove(&port);
            self.socket_activity.remove(&port);
        }
    }

    fn poll_udp_flows(&mut self, now: Duration) {
        let keys: Vec<SocketAddr> = self.flows.keys().copied().collect();
        for source in keys {
            let Some(entry) = self.flows.get(&source) else {
                continue;
            };
            if entry.io.is_closed() {
                if let Some(entry) = self.flows.remove(&source) {
                    entry.io.close_by_stack();
                }
                continue;
            }
            let tx = entry.io.take_tx();
            let mut active = false;
            for (from, data) in tx {
                active = true;
                if from.ip().is_ipv4() != source.ip().is_ipv4() || from.port() == 0 {
                    continue;
                }
                let _ = self.egress.write_udp(&self.config, &data, from, source);
            }
            if active && let Some(entry) = self.flows.get_mut(&source) {
                entry.idle_deadline = now + self.config.udp_idle_timeout;
            }
            let expired = self
                .flows
                .get(&source)
                .is_some_and(|entry| now >= entry.idle_deadline);
            if expired && let Some(entry) = self.flows.remove(&source) {
                entry.io.close_by_stack();
            }
        }
    }

    fn poll_tcp(&mut self, now: Duration) {
        self.conns.retain(|_, conn| {
            conn.poll(&self.config, &mut self.egress, now);
            if conn.dead {
                self.active_opens -= usize::from(conn.is_half_open());
            }
            !conn.dead
        });
        while let Some(&(deadline, key)) = self.syn_timers.first()
            && deadline <= now
        {
            let mut conn = self.take_tcp(key).expect("indexed passive open");
            conn.poll(&self.config, &mut self.egress, now);
            self.store_tcp(key, conn);
        }
    }

    /// Earliest timer deadline, or `None` when nothing is armed.
    pub fn next_deadline(&self) -> Option<Duration> {
        let mut best = self.syn_timers.first().map(|(deadline, _)| *deadline);
        let mut consider = |candidate: Option<Duration>| {
            if let Some(candidate) = candidate {
                best = Some(best.map_or(candidate, |current| current.min(candidate)));
            }
        };
        for conn in self.conns.values() {
            consider(conn.next_deadline(&self.config));
        }
        for entry in self.flows.values() {
            consider(Some(entry.idle_deadline));
        }
        consider(self.reassembler.next_deadline());
        if let Some(timeout) = self.config.udp_socket_idle_timeout {
            for (port, activity) in &self.socket_activity {
                if self.sockets.contains_key(port) {
                    consider(Some(activity.saturating_add(timeout)));
                }
            }
        }
        best
    }

    /// Opens an active TCP connection. The returned stream starts connecting;
    /// drive [`Engine::poll`] and [`Engine::input_packet`] until
    /// [`TcpStream::connect_result`] reports the SYN-ACK outcome (or use the
    /// async [`crate::Stack::dial_tcp`]).
    pub fn dial_tcp(&mut self, target: SocketAddr, now: Duration) -> Result<TcpStream> {
        self.now = now;
        let target = normalize_socket(target);
        if target.ip().is_loopback() || target.ip().is_unspecified() || target.ip().is_multicast() {
            return Err(Error::Loop);
        }
        let local_ip = self.config.source_for(target.ip())?;
        let start = self.egress.rng_mut().next_u32() & 0x7fff;
        let mut chosen = None;
        for offset in 0..0x8000u32 {
            let port = 0x8000u16 + (((start + offset) & 0x7fff) as u16);
            let local = SocketAddr::new(local_ip, port);
            if !self.conns.contains_key(&(target, local))
                && !self.passive_opens.contains_key(&(target, local))
            {
                chosen = Some(local);
                break;
            }
        }
        let local = chosen.ok_or(Error::PortExhausted)?;
        let id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1);
        let io = Arc::new(StreamIo::new(
            id,
            local,
            target,
            self.config.max_send_buffer,
            self.wake.clone(),
        ));
        let mut conn = TcpConn::new_outgoing(
            io.clone(),
            local,
            target,
            &self.config,
            self.egress.rng_mut(),
            now,
        );
        conn.open(&self.config, &mut self.egress, now);
        self.store_tcp((target, local), conn);
        Ok(TcpStream::from_io(io))
    }

    /// Returns the next established incoming TCP connection, if any.
    pub fn accept_tcp(&mut self) -> Option<IncomingTcp> {
        self.accept_tcp.pop_front()
    }

    /// Opens a UDP socket on a fresh ephemeral port of all local addresses.
    pub fn dial_udp(&mut self, now: Duration) -> Result<UdpSocket> {
        self.now = now;
        let Some(first) = self.config.local_addresses.first().map(|p| p.address()) else {
            return Err(Error::NoAddress);
        };
        let start = self.egress.rng_mut().next_u32() & 0x7fff;
        let mut chosen = None;
        for offset in 0..0x8000u32 {
            let port = 0x8000u16 + (((start + offset) & 0x7fff) as u16);
            if !self.sockets.contains_key(&port) {
                chosen = Some(port);
                break;
            }
        }
        let port = chosen.ok_or(Error::PortExhausted)?;
        let local_addresses: Vec<IpAddr> = self
            .config
            .local_addresses
            .iter()
            .map(|prefix| prefix.address())
            .collect();
        let io = Arc::new(UdpSocketIo::new(
            port,
            SocketAddr::new(first, port),
            local_addresses,
            self.config.routes.clone(),
            self.config.max_udp_queue,
            self.config.max_udp_queue_bytes,
            self.wake.clone(),
        ));
        self.sockets.insert(port, io.clone());
        self.socket_activity.insert(port, now);
        Ok(UdpSocket::from_io(io))
    }

    /// Returns the next incoming full-cone UDP flow, if any.
    pub fn accept_udp(&mut self) -> Option<IncomingUdp> {
        while let Some(incoming) = self.accept_udp.pop_front() {
            if !incoming.flow.is_closed() {
                return Some(incoming);
            }
        }
        None
    }

    /// Stops the engine: resets active TCP connections, closes sockets/flows
    /// and fails pending accepts. The engine must not be used afterwards.
    pub fn shutdown(&mut self, now: Duration) {
        self.now = now;
        // Discard ordinary output; only the connection resets are sent on
        // shutdown, while the packet device is still available.
        self.egress.clear();
        for (_, mut conn) in self.conns.drain() {
            conn.shutdown(&self.config, &mut self.egress, now);
        }
        for (_, (mut conn, _)) in self.passive_opens.drain() {
            conn.shutdown(&self.config, &mut self.egress, now);
        }
        self.syn_timers.clear();
        self.active_opens = 0;
        for (_, socket) in self.sockets.drain() {
            socket.close_by_stack();
        }
        self.socket_activity.clear();
        for (_, entry) in self.flows.drain() {
            entry.io.close_by_stack();
        }
        self.accept_tcp.clear();
        self.accept_udp.clear();
    }
}
