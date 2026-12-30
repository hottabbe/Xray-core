#![allow(unreachable_pub)]
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};

use xrustcore_tun::{
    icmp::{build_echo_reply, parse_icmp_echo},
    ip::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, build_ip_packet, parse_ip_packet},
    tcp::{
        TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpFlags, TcpOptions, TcpSegment,
        build_tcp_segment, parse_tcp_segment,
    },
    udp::{build_udp_datagram, parse_udp_datagram},
};

pub const SYN: u8 = TCP_SYN;
pub const ACK: u8 = TCP_ACK;
pub const FIN: u8 = TCP_FIN;
pub const RST: u8 = TCP_RST;
pub const PSH: u8 = TCP_PSH;

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn tcp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let segment = build_tcp_segment(
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port(),
        seq,
        ack,
        TcpFlags(flags),
        window,
        options,
        payload,
    )
    .unwrap();
    build_ip_packet(source.ip(), destination.ip(), PROTO_TCP, &segment).unwrap()
}

pub fn udp_packet(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let segment = build_udp_datagram(
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port(),
        payload,
    )
    .unwrap();
    build_ip_packet(source.ip(), destination.ip(), PROTO_UDP, &segment).unwrap()
}

pub fn icmp_echo_packet(
    source: IpAddr,
    destination: IpAddr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let is_v6 = source.is_ipv6();
    let (proto, request) = if is_v6 {
        (PROTO_ICMPV6, 128u8)
    } else {
        (PROTO_ICMP, 8u8)
    };
    let mut message = vec![request, 0, 0, 0];
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    let checksum = if is_v6 {
        match (source, destination) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                xrustcore_tun::checksum::transport_checksum_v6(src, dst, proto, &message)
            }
            _ => unreachable!(),
        }
    } else {
        xrustcore_tun::checksum::internet_checksum(&message)
    };
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    build_ip_packet(source, destination, proto, &message).unwrap()
}

pub fn icmp_error_packet(source: IpAddr, destination: IpAddr, error_message: &[u8]) -> Vec<u8> {
    let proto = if source.is_ipv6() {
        PROTO_ICMPV6
    } else {
        PROTO_ICMP
    };
    let mut message = error_message.to_vec();
    let checksum = if source.is_ipv6() {
        match (source, destination) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                xrustcore_tun::checksum::transport_checksum_v6(src, dst, proto, &message)
            }
            _ => unreachable!(),
        }
    } else {
        xrustcore_tun::checksum::internet_checksum(&message)
    };
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    build_ip_packet(source, destination, proto, &message).unwrap()
}

/// Parsed outgoing TCP segment with IP metadata.
#[derive(Clone, Debug)]
pub struct OutSegment {
    pub version: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: TcpOptions,
    pub options_raw: Vec<u8>,
    pub payload: Vec<u8>,
    pub packet: Vec<u8>,
}

pub fn parse_tcp_out(packet: &[u8]) -> OutSegment {
    let ip = parse_ip_packet(packet).expect("IP packet");
    assert_eq!(ip.protocol, PROTO_TCP);
    assert!(ip.verify_transport(), "bad TCP checksum");
    if ip.version == 4 {
        assert!(
            xrustcore_tun::ip::ipv4_header_checksum_valid(packet).unwrap(),
            "bad IPv4 header checksum"
        );
        let flags = u16::from_be_bytes([packet[6], packet[7]]);
        assert!(flags & 0x4000 != 0, "TCP IPv4 packet must have DF set");
    }
    let seg: TcpSegment<'_> = parse_tcp_segment(ip.payload).expect("TCP segment");
    OutSegment {
        version: ip.version,
        source: SocketAddr::new(ip.source, seg.source_port),
        destination: SocketAddr::new(ip.destination, seg.destination_port),
        seq: seg.seq,
        ack: seg.ack,
        flags: seg.flags.bits(),
        window: seg.window,
        options: seg.options.clone(),
        options_raw: seg.options_raw.to_vec(),
        payload: seg.payload.to_vec(),
        packet: packet.to_vec(),
    }
}

pub fn parse_udp_out(packet: &[u8]) -> (u8, SocketAddr, SocketAddr, Vec<u8>) {
    let ip = parse_ip_packet(packet).expect("IP packet");
    assert_eq!(ip.protocol, PROTO_UDP);
    assert!(ip.verify_transport(), "bad UDP checksum");
    if ip.version == 4 {
        assert!(xrustcore_tun::ip::ipv4_header_checksum_valid(packet).unwrap());
    }
    let udp = parse_udp_datagram(ip.payload).expect("UDP datagram");
    (
        ip.version,
        SocketAddr::new(ip.source, udp.source_port),
        SocketAddr::new(ip.destination, udp.destination_port),
        udp.payload.to_vec(),
    )
}

pub fn parse_echo_reply(packet: &[u8], icmpv6: bool) -> (IpAddr, IpAddr, u16, u16, Vec<u8>) {
    let ip = parse_ip_packet(packet).expect("IP packet");
    assert!(ip.verify_transport());
    let echo = parse_icmp_echo(ip.payload, icmpv6)
        .unwrap()
        .expect("echo message");
    assert!(echo.reply);
    (
        ip.source,
        ip.destination,
        echo.identifier,
        echo.sequence,
        echo.payload.to_vec(),
    )
}

pub fn echo_reply_from_request(packet: &[u8]) -> Vec<u8> {
    let ip = parse_ip_packet(packet).unwrap();
    let icmpv6 = ip.protocol == PROTO_ICMPV6;
    let reply = build_echo_reply(ip.destination, ip.source, ip.payload, icmpv6).unwrap();
    build_ip_packet(ip.destination, ip.source, ip.protocol, &reply).unwrap()
}

use std::time::Duration;
use xrustcore_tun::{Config, Engine};

/// Two engines connected by a deterministic simulated link that can drop,
/// duplicate and swap adjacent outgoing packets, advancing simulated time to
/// the next timer deadline whenever no packet is in flight.
pub struct LinkSim {
    pub a: Engine,
    pub b: Engine,
    pub now: Duration,
    pub drop_every: usize,
    pub dup_every: usize,
    pub reorder_every: usize,
    counters: [usize; 2],
    held: [Option<Vec<u8>>; 2],
    pub packets: usize,
}

impl LinkSim {
    pub fn new(a: Engine, b: Engine) -> Self {
        Self {
            a,
            b,
            now: Duration::ZERO,
            drop_every: 0,
            dup_every: 0,
            reorder_every: 0,
            counters: [0; 2],
            held: [None, None],
            packets: 0,
        }
    }

    pub fn lossy(drop_every: usize, dup_every: usize, reorder_every: usize) -> Self {
        let mut sim = Self::new(
            Engine::new(
                Config::local()
                    .address("10.0.0.1".parse().unwrap())
                    .seed(11)
                    .mtu(600)
                    .receive_window(16 * 1024)
                    .max_send_buffer(96 * 1024),
            )
            .unwrap(),
            Engine::new(
                Config::local()
                    .address("10.0.0.2".parse().unwrap())
                    .seed(22)
                    .mtu(600)
                    .receive_window(16 * 1024)
                    .max_send_buffer(96 * 1024),
            )
            .unwrap(),
        );
        sim.drop_every = drop_every;
        sim.dup_every = dup_every;
        sim.reorder_every = reorder_every;
        sim
    }

    fn deliver(&mut self, direction: usize, packet: Vec<u8>) {
        self.packets += 1;
        let target = if direction == 0 {
            &mut self.b
        } else {
            &mut self.a
        };
        let _ = target.input_packet(&packet, self.now);
    }

    fn route(&mut self, direction: usize, packet: Vec<u8>) {
        self.counters[direction] += 1;
        let n = self.counters[direction];
        if self.drop_every > 0 && n.is_multiple_of(self.drop_every) {
            return;
        }
        let duplicate = self.dup_every > 0 && n.is_multiple_of(self.dup_every);
        let reorder = self.reorder_every > 0
            && n.is_multiple_of(self.reorder_every)
            && self.held[direction].is_none();
        if reorder {
            self.held[direction] = Some(packet);
            return;
        }
        // Deliver the newer packet first, then the held older one (swap).
        let held = self.held[direction].take();
        if duplicate {
            self.deliver(direction, packet.clone());
        }
        self.deliver(direction, packet);
        if let Some(held) = held {
            self.deliver(direction, held);
        }
    }

    /// Pumps packets and timers until no immediate work remains, advancing
    /// simulated time to the next deadline. Returns false when idle forever.
    pub fn step(&mut self) -> bool {
        self.a.poll(self.now);
        self.b.poll(self.now);
        let mut moved = false;
        for _ in 0..100_000 {
            let mut any = false;
            while let Some(packet) = self.a.poll_transmit() {
                any = true;
                moved = true;
                self.route(0, packet);
            }
            while let Some(packet) = self.b.poll_transmit() {
                any = true;
                moved = true;
                self.route(1, packet);
            }
            for direction in 0..2 {
                if let Some(packet) = self.held[direction].take() {
                    any = true;
                    moved = true;
                    self.deliver(direction, packet);
                }
            }
            if !any {
                break;
            }
            self.a.poll(self.now);
            self.b.poll(self.now);
        }
        if moved {
            return true;
        }
        let da = self.a.next_deadline();
        let db = self.b.next_deadline();
        let deadline = match (da, db) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        if let Some(deadline) = deadline
            && deadline > self.now
        {
            self.now = deadline;
            return true;
        }
        false
    }

    pub fn run_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        for _ in 0..2_000_000 {
            if done(self) {
                return true;
            }
            if !self.step() {
                return done(self);
            }
        }
        false
    }
}
