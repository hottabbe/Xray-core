mod common;

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use common::*;
use xrustcore_tun::{
    Config, Engine, PacketError,
    checksum::transport_checksum_v4,
    icmp::{build_echo_reply, parse_icmp_error},
    ip::{PROTO_ICMP, PROTO_UDP, Reassembler, build_ip_packet, parse_ip_packet, write_ipv4_header},
};

fn drain(engine: &mut Engine) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(packet) = engine.poll_transmit() {
        out.push(packet);
    }
    out
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(17) as u8).wrapping_add(seed))
        .collect()
}

#[test]
fn icmp_echo_v4_v6_and_large_fragmented_reply() {
    for (src, dst, v6) in [
        (
            "10.0.0.1".parse::<IpAddr>().unwrap(),
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            false,
        ),
        (
            "fd00::1".parse::<IpAddr>().unwrap(),
            "fd00::2".parse::<IpAddr>().unwrap(),
            true,
        ),
    ] {
        let mut engine = Engine::new(Config::local().seed(5).mtu(600)).unwrap();
        let small = icmp_echo_packet(src, dst, 0x1234, 7, b"ping");
        engine
            .input_packet(&small, Duration::from_millis(1))
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let (reply_src, reply_dst, id, seq, payload) = parse_echo_reply(&out[0], v6);
        assert_eq!(reply_src, dst);
        assert_eq!(reply_dst, src);
        assert_eq!(id, 0x1234);
        assert_eq!(seq, 7);
        assert_eq!(payload, b"ping");

        // An echo reply (not request) is ignored.
        let request_ip = parse_ip_packet(&small).unwrap();
        let reply_message = build_echo_reply(
            request_ip.destination,
            request_ip.source,
            request_ip.payload,
            v6,
        )
        .unwrap();
        let reply_packet = build_ip_packet(
            request_ip.destination,
            request_ip.source,
            request_ip.protocol,
            &reply_message,
        )
        .unwrap();
        engine
            .input_packet(&reply_packet, Duration::from_millis(2))
            .unwrap();
        assert!(drain(&mut engine).is_empty());

        // Large echo payload is fragmented on the way out and reassembles.
        let big = pattern(1500, 3);
        let request = icmp_echo_packet(src, dst, 0xabcd, 9, &big);
        engine
            .input_packet(&request, Duration::from_millis(3))
            .unwrap();
        let out = drain(&mut engine);
        assert!(out.len() > 1, "reply must be fragmented");
        let mut reassembler = Reassembler::default();
        let mut whole = None;
        for fragment in out {
            assert!(fragment.len() <= 600);
            let parsed = parse_ip_packet(&fragment).unwrap();
            await_fragment(&mut reassembler, &fragment, parsed, &mut whole);
        }
        let done = whole.expect("reassembled reply");
        assert_eq!(done.protocol, if v6 { 58 } else { 1 });
        let packet =
            build_ip_packet(done.source, done.destination, done.protocol, &done.payload).unwrap();
        let (reply_src, reply_dst, id, seq, payload) = parse_echo_reply(&packet, v6);
        assert_eq!(reply_src, dst);
        assert_eq!(reply_dst, src);
        assert_eq!(id, 0xabcd);
        assert_eq!(seq, 9);
        assert_eq!(payload, big);
    }
}

fn await_fragment(
    reassembler: &mut Reassembler,
    original: &[u8],
    parsed: xrustcore_tun::ip::IpPacket<'_>,
    out: &mut Option<xrustcore_tun::ip::Reassembled>,
) {
    let now = Duration::from_secs(1);
    let _ = original;
    match reassembler.add(&parsed, now).unwrap() {
        Some(done) => *out = Some(done),
        None => assert!(reassembler.len() <= 64),
    }
}

#[test]
fn icmp_echo_ignores_unowned_and_invalid_packets() {
    // Dial-only stack answers echo only for configured local addresses.
    let mut engine = Engine::new(
        Config::local()
            .accept_incoming(false)
            .address("10.0.0.2".parse().unwrap())
            .address("fd00::2".parse().unwrap())
            .seed(1),
    )
    .unwrap();
    for (src, dst, v6) in [
        (
            "10.0.0.1".parse::<IpAddr>().unwrap(),
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            false,
        ),
        (
            "fd00::1".parse::<IpAddr>().unwrap(),
            "fd00::2".parse::<IpAddr>().unwrap(),
            true,
        ),
    ] {
        let good = icmp_echo_packet(src, dst, 1, 1, b"ok");
        engine
            .input_packet(&good, Duration::from_millis(1))
            .unwrap();
        assert_eq!(drain(&mut engine).len(), 1);
        let other: IpAddr = if v6 {
            "fd00::3".parse().unwrap()
        } else {
            "10.0.0.3".parse().unwrap()
        };
        let wrong_dst = icmp_echo_packet(src, other, 1, 2, b"no");
        engine
            .input_packet(&wrong_dst, Duration::from_millis(2))
            .unwrap();
        assert!(drain(&mut engine).is_empty());

        // Loopback and multicast destinations are dropped.
        let loopback: IpAddr = if v6 {
            "::1".parse().unwrap()
        } else {
            "127.0.0.1".parse().unwrap()
        };
        let multicast: IpAddr = if v6 {
            "ff02::1".parse().unwrap()
        } else {
            "224.0.0.1".parse().unwrap()
        };
        for bad_dst in [loopback, multicast] {
            let packet = icmp_echo_packet(src, bad_dst, 1, 3, b"no");
            engine
                .input_packet(&packet, Duration::from_millis(3))
                .unwrap();
        }
        assert!(drain(&mut engine).is_empty());

        // Damaged checksum is rejected when verification is on.
        let mut damaged = good.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(
            engine.input_packet(&damaged, Duration::from_millis(4)),
            Err(PacketError::Checksum)
        );
        // Truncated ICMP message is an error without reply.
        let ip = parse_ip_packet(&good).unwrap();
        let mut short_message = vec![if v6 { 128u8 } else { 8u8 }, 0, 0, 0];
        let checksum = if v6 {
            match (ip.source, ip.destination) {
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    xrustcore_tun::checksum::transport_checksum_v6(src, dst, 58, &short_message)
                }
                _ => unreachable!(),
            }
        } else {
            xrustcore_tun::checksum::internet_checksum(&short_message)
        };
        short_message[2..4].copy_from_slice(&checksum.to_be_bytes());
        let short =
            build_ip_packet(ip.source, ip.destination, ip.protocol, &short_message).unwrap();
        assert_eq!(
            engine.input_packet(&short, Duration::from_millis(5)),
            Err(PacketError::Truncated)
        );
        assert!(drain(&mut engine).is_empty());
    }
}

#[test]
fn closed_udp_port_icmp_error_and_hray_reject443() {
    // Hray hray.icmp.reject443 test vector.
    let mut engine = Engine::new(
        Config::local()
            .accept_incoming(true)
            .reject_udp_443(true)
            .seed(1),
    )
    .unwrap();
    let src = addr("10.0.0.2:12345");
    let dst = addr("149.154.167.35:443");
    engine
        .input_packet(
            &udp_packet(src, dst, &[1, 2, 3, 4, 5, 6, 7, 8]),
            Duration::from_millis(1),
        )
        .unwrap();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let ip = parse_ip_packet(&out[0]).unwrap();
    assert_eq!(ip.version, 4);
    assert_eq!(ip.protocol, PROTO_ICMP);
    assert_eq!(ip.source, dst.ip());
    assert_eq!(ip.destination, src.ip());
    assert!(ip.verify_transport());
    let error = parse_icmp_error(ip.payload, false).unwrap();
    assert_eq!((error.icmp_type, error.code), (3, 3));
    assert!(error.is_unreachable());
    assert_eq!(error.quoted.len(), 28);
    assert_eq!(&error.quoted[..10], &[0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17]);
    assert_eq!(
        xrustcore_tun::checksum::internet_checksum(&error.quoted[..20]),
        0
    );
    assert_eq!(&error.quoted[12..16], &[10, 0, 0, 2]);
    assert_eq!(&error.quoted[16..20], &[149, 154, 167, 35]);
    assert_eq!(
        u16::from_be_bytes([error.quoted[20], error.quoted[21]]),
        12345
    );
    assert_eq!(
        u16::from_be_bytes([error.quoted[22], error.quoted[23]]),
        443
    );
    assert!(engine.accept_udp().is_none());

    // Hray hray.udp443.icmp event fires once per rejected IPv4 packet and
    // mirrors Go's IPv4-only helper: IPv6 UDP/443 is dropped without ICMP or
    // an event, and other ports do not emit it.
    let events = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = events.clone();
    let mut engine = Engine::new(
        Config::local()
            .accept_incoming(true)
            .reject_udp_443(true)
            .reject_udp_443_event(xrustcore_tun::Reject443Event::new(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }))
            .seed(11),
    )
    .unwrap();
    let mut last_id: Option<u16> = None;
    for port in 12_345..12_425 {
        engine
            .input_packet(
                &udp_packet(SocketAddr::new(src.ip(), port), dst, b"x"),
                Duration::from_millis(1),
            )
            .unwrap();
        let packets = drain(&mut engine);
        assert_eq!(packets.len(), 1);
        let response = &packets[0];
        let id = u16::from_be_bytes(response[4..6].try_into().unwrap());
        if let Some(previous) = last_id {
            assert_eq!(id, previous.wrapping_add(1));
        }
        last_id = Some(id);
        assert_eq!(&response[48..50], &port.to_be_bytes());
    }
    assert_eq!(events.load(std::sync::atomic::Ordering::SeqCst), 80);
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.2:12345"), addr("149.154.167.35:8443"), b"x"),
            Duration::from_millis(2),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty());
    assert_eq!(events.load(std::sync::atomic::Ordering::SeqCst), 80);
    engine
        .input_packet(
            &udp_packet(addr("[fd00::2]:12345"), addr("[2001:db8::1]:443"), b"x"),
            Duration::from_millis(3),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty());
    assert_eq!(events.load(std::sync::atomic::Ordering::SeqCst), 80);

    // Closed port on a configured local address in dial-only mode.
    for (local, remote, target, v6) in [
        (
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            "10.0.0.1".parse::<IpAddr>().unwrap(),
            addr("10.0.0.2:9999"),
            false,
        ),
        (
            "fd00::2".parse::<IpAddr>().unwrap(),
            "fd00::1".parse::<IpAddr>().unwrap(),
            addr("[fd00::2]:9999"),
            true,
        ),
    ] {
        let mut engine = Engine::new(
            Config::local()
                .accept_incoming(false)
                .address(local)
                .seed(2),
        )
        .unwrap();
        let src = SocketAddr::new(remote, 4321);
        let original = udp_packet(src, target, b"closed");
        engine
            .input_packet(&original, Duration::from_millis(1))
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let ip = parse_ip_packet(&out[0]).unwrap();
        assert_eq!(ip.protocol, if v6 { 58 } else { 1 });
        assert_eq!(ip.source, local);
        assert_eq!(ip.destination, remote);
        assert!(ip.verify_transport());
        let error = parse_icmp_error(ip.payload, v6).unwrap();
        assert!(error.is_unreachable());
        assert_eq!(error.code, if v6 { 4 } else { 3 });
        let header_len = if v6 { 40 } else { 20 };
        assert_eq!(&error.quoted[..header_len], &original[..header_len]);
    }

    // The Go dial-only default drops packets to unbound ports silently.
    let mut engine = Engine::new(
        Config::remote()
            .address("10.0.0.2".parse::<IpAddr>().unwrap())
            .seed(3),
    )
    .unwrap();
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.1:1"), addr("10.0.0.2:2"), b"x"),
            Duration::from_millis(1),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty());
}

#[test]
fn expired_or_closed_udp_flow_does_not_consume_a_replacement_accept_slot() {
    let mut engine = Engine::new(
        Config::local()
            .max_udp_flows(1)
            .max_accept_backlog(1)
            .udp_idle_timeout(Duration::from_secs(1)),
    )
    .unwrap();
    let source = addr("10.0.0.2:1234");
    let first = addr("10.0.0.3:53");
    let next = addr("10.0.0.4:53");
    engine
        .input_packet(&udp_packet(source, first, b"expired"), Duration::ZERO)
        .unwrap();
    // Input can win the actor's race with the idle timer.
    let now = Duration::from_secs(1);
    engine
        .input_packet(&udp_packet(source, next, b"new"), now)
        .unwrap();
    let old = engine.accept_udp().unwrap();
    assert_eq!(old.destination, next);
    assert_eq!(old.flow.try_recv().unwrap().data, b"new");
    old.flow.close();

    engine
        .input_packet(&udp_packet(source, first, b"reopened"), now)
        .unwrap();
    let active = engine.accept_udp().unwrap();
    drop(old);
    engine.poll(now);
    assert_eq!(engine.udp_flow_count(), 1);
    assert_eq!(active.destination, first);
    assert_eq!(active.flow.try_recv().unwrap().data, b"reopened");
}

#[test]
fn udp_datagrams_that_cannot_fit_never_open_a_flow_or_wait_for_queue_space() {
    let remote = addr("10.0.0.1:1234");
    let target = addr("10.0.0.2:53");
    let mut engine =
        Engine::new(Config::local().address(target.ip()).max_udp_queue_bytes(4)).unwrap();
    engine
        .input_packet(&udp_packet(remote, target, b"large"), Duration::ZERO)
        .unwrap();
    assert_eq!(engine.udp_flow_count(), 0);
    engine
        .input_packet(&udp_packet(remote, target, b"fits"), Duration::ZERO)
        .unwrap();
    let flow = engine.accept_udp().unwrap().flow;
    assert_eq!(
        flow.try_send(b"large").unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
    );
    assert_eq!(flow.try_send(b"fits").unwrap(), 4);

    let socket = engine.dial_udp(Duration::ZERO).unwrap();
    assert_eq!(
        socket.try_send_to(b"large", remote).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
    );
    assert_eq!(socket.try_send_to(b"fits", remote).unwrap(), 4);

    let mut engine = Engine::new(Config::local().address(target.ip())).unwrap();
    let socket = engine.dial_udp(Duration::ZERO).unwrap();
    let mut payload = vec![0; 65_507];
    assert_eq!(
        socket.try_send_to(&payload, remote).unwrap(),
        payload.len(),
        "largest IPv4 UDP payload fits with fragmentation",
    );
    payload.push(0);
    assert_eq!(
        socket.try_send_to(&payload, remote).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
    );
    engine.poll(Duration::ZERO);
    assert!(drain(&mut engine).len() > 1);
}

#[test]
fn udp_full_cone_multi_client_fragmentation_and_expiry_v4() {
    let client_a = Engine::new(
        Config::remote()
            .address("10.0.0.1".parse().unwrap())
            .seed(1)
            .mtu(600),
    )
    .unwrap();
    let server = Engine::new(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(2)
            .mtu(600)
            .udp_idle_timeout(Duration::from_millis(500)),
    )
    .unwrap();
    let mut sim = LinkSim::new(client_a, server);
    let socket1 = sim.a.dial_udp(sim.now).unwrap();
    let socket2 = sim.a.dial_udp(sim.now).unwrap();
    assert_eq!(socket1.local_addr().ip().to_string(), "10.0.0.1");
    assert_eq!(socket2.local_addr().ip().to_string(), "10.0.0.1");
    assert_ne!(socket1.port(), socket2.port());
    assert!(socket1.port() >= 32768);
    assert_eq!(sim.a.udp_socket_count(), 2);

    let server_addr = addr("10.0.0.2:53");
    assert_eq!(socket1.try_send_to(b"hello", server_addr).unwrap(), 5);
    assert!(sim.run_until(|sim| sim.b.pending_udp_accepts() > 0));
    let incoming = sim.b.accept_udp().expect("udp flow");
    assert_eq!(incoming.source, socket1.local_addr());
    assert_eq!(incoming.destination, server_addr);
    let datagram = incoming.flow.try_recv().unwrap();
    assert_eq!(datagram.data, b"hello");
    assert_eq!(datagram.destination, server_addr);

    // Reply from original destination goes to the right socket only.
    assert_eq!(incoming.flow.try_send(b"pong").unwrap(), 4);
    assert!(sim.run_until(|_| socket1.pending_datagrams() > 0));
    let (data, from) = socket1.try_recv_from().unwrap();
    assert_eq!(data, b"pong");
    assert_eq!(from, server_addr);
    assert!(socket2.try_recv_from().unwrap_err().kind() == std::io::ErrorKind::WouldBlock);

    // Full-cone reply from a different source address reaches the same flow/socket.
    let alt: SocketAddr = "10.0.0.3:5353".parse().unwrap();
    assert_eq!(incoming.flow.try_send_from(b"alt", alt).unwrap(), 3);
    assert!(sim.run_until(|_| socket1.pending_datagrams() > 0));
    let (data, from) = socket1.try_recv_from().unwrap();
    assert_eq!(data, b"alt");
    assert_eq!(from, alt);

    // The same client source talking to another destination stays in one flow
    // and reports the original destination per datagram.
    let other_dst = addr("10.0.0.4:9999");
    assert_eq!(socket1.try_send_to(b"other", other_dst).unwrap(), 5);
    assert!(sim.run_until(|_| incoming.flow.pending_datagrams() > 0));
    let datagram = incoming.flow.try_recv().unwrap();
    assert_eq!(datagram.data, b"other");
    assert_eq!(datagram.destination, other_dst);
    // Default reply still uses the flow's first destination.
    assert_eq!(incoming.flow.try_send(b"from-default").unwrap(), 12);
    assert!(sim.run_until(|_| socket1.pending_datagrams() > 0));
    let (data, from) = socket1.try_recv_from().unwrap();
    assert_eq!(data, b"from-default");
    assert_eq!(from, server_addr);

    // A second client socket gets its own flow.
    assert_eq!(socket2.try_send_to(b"second", server_addr).unwrap(), 6);
    assert!(sim.run_until(|sim| sim.b.pending_udp_accepts() > 0));
    let incoming2 = sim.b.accept_udp().unwrap();
    assert_eq!(incoming2.source, socket2.local_addr());
    assert_eq!(incoming2.flow.try_recv().unwrap().data, b"second");
    assert_eq!(incoming2.flow.try_send(b"two").unwrap(), 3);
    assert!(sim.run_until(|_| socket2.pending_datagrams() > 0));
    let (data, from) = socket2.try_recv_from().unwrap();
    assert_eq!(data, b"two");
    assert_eq!(from, server_addr);
    assert!(socket1.try_recv_from().unwrap_err().kind() == std::io::ErrorKind::WouldBlock);

    // Large datagram from the server is fragmented and reassembled by the client.
    let big = pattern(3000, 4);
    assert_eq!(incoming.flow.try_send(&big).unwrap(), big.len());
    assert!(sim.run_until(|_| socket1.pending_datagrams() > 0));
    let (data, from) = socket1.try_recv_from().unwrap();
    assert_eq!(data, big);
    assert_eq!(from, server_addr);

    // Large datagram from the client to the server is fragmented the same way.
    let big_request = pattern(2500, 9);
    assert_eq!(
        socket1.try_send_to(&big_request, server_addr).unwrap(),
        big_request.len()
    );
    assert!(sim.run_until(|_| incoming.flow.pending_datagrams() > 0));
    assert_eq!(incoming.flow.try_recv().unwrap().data, big_request);

    // Idle expiry closes both accepted flows and frees the table.
    let start = sim.now;
    assert!(sim.run_until(|sim| sim.b.udp_flow_count() == 0));
    assert!(sim.now >= start + Duration::from_millis(500));
    assert!(incoming.flow.try_recv().is_err());
    assert!(incoming2.flow.try_recv().is_err());
    // A new datagram from the same source opens a fresh flow.
    assert_eq!(socket1.try_send_to(b"again", server_addr).unwrap(), 5);
    assert!(sim.run_until(|sim| sim.b.pending_udp_accepts() > 0));
    let fresh = sim.b.accept_udp().unwrap();
    assert_eq!(fresh.flow.try_recv().unwrap().data, b"again");
    assert_eq!(sim.a.udp_socket_count(), 2);
}

#[test]
fn udp_full_cone_fragmentation_v6_and_socket_idle_expiry() {
    let client = Engine::new(
        Config::remote()
            .address("fd00::1".parse().unwrap())
            .seed(7)
            .mtu(1280)
            .udp_socket_idle_timeout(Some(Duration::from_millis(600))),
    )
    .unwrap();
    let server = Engine::new(
        Config::local()
            .address("fd00::2".parse().unwrap())
            .seed(8)
            .mtu(1280),
    )
    .unwrap();
    let mut sim = LinkSim::new(client, server);
    let socket = sim.a.dial_udp(sim.now).unwrap();
    let target = addr("[fd00::2]:53");
    let big = pattern(3000, 1);
    assert_eq!(socket.try_send_to(&big, target).unwrap(), big.len());
    assert!(sim.run_until(|sim| sim.b.pending_udp_accepts() > 0));
    let incoming = sim.b.accept_udp().unwrap();
    assert_eq!(incoming.source, socket.local_addr());
    assert_eq!(incoming.flow.try_recv().unwrap().data, big);
    let alt: SocketAddr = "[fd00::3]:5353".parse().unwrap();
    let reply = pattern(2800, 2);
    assert_eq!(
        incoming.flow.try_send_from(&reply, alt).unwrap(),
        reply.len()
    );
    assert!(sim.run_until(|_| socket.pending_datagrams() > 0));
    let (data, from) = socket.try_recv_from().unwrap();
    assert_eq!(data, reply);
    assert_eq!(from, alt);

    // Socket idle expiry is opt-in and closes the dialed socket.
    assert!(sim.run_until(|sim| sim.a.udp_socket_count() == 0));
    let error = socket.try_recv_from().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

#[test]
fn pmtu_shrinks_mss_v4_options_and_v6_minimum() {
    // IPv4 with IP options inside the quoted packet and MTU below the IPv4 minimum.
    let remote = addr("10.0.0.2:80");
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(42),
    )
    .unwrap();
    let stream = engine.dial_tcp(remote, Duration::ZERO).unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    engine
        .input_packet(
            &tcp_packet(
                remote,
                syn.source,
                500,
                syn.seq + 1,
                SYN | ACK,
                0xffff,
                &[],
                &[],
            ),
            Duration::from_millis(1),
        )
        .unwrap();
    let _ = drain(&mut engine);
    assert_eq!(stream.connect_result(), Some(Ok(())));
    let data = pattern(3000, 6);
    assert_eq!(stream.try_write(&data).unwrap(), 3000);
    engine.poll(Duration::from_millis(2));
    let out = drain(&mut engine);
    assert_eq!(out.len(), 3);
    let first = parse_tcp_out(&out[0]);
    assert_eq!(first.payload.len(), 1460);
    let base = first.seq;

    // Truncated/wrong ICMP messages are ignored.
    let mut message = vec![3u8, 4, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(&first.packet[..20 + 8]);
    for size in [4usize, 8, 16, message.len() - 1] {
        let icmp = icmp_error_packet(remote.ip(), syn.source.ip(), &message[..size]);
        let result = engine.input_packet(&icmp, Duration::from_millis(3));
        assert!(result.is_ok() || result == Err(PacketError::Truncated));
    }
    let mut wrong_seq = message.clone();
    let seq_at = 8 + 20 + 4;
    wrong_seq[seq_at] ^= 1;
    engine
        .input_packet(
            &icmp_error_packet(remote.ip(), syn.source.ip(), &wrong_seq),
            Duration::from_millis(4),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty());

    // Quoted IPv4 header with 4 bytes of options (IHL = 6) and MTU 100 clamps
    // to the IPv4 minimum 576: MSS = 576 - 20 - 20 = 536.
    let mut quote = first.packet[..20].to_vec();
    quote[0] = 0x46;
    quote.extend_from_slice(&[1, 1, 1, 1]);
    quote.extend_from_slice(&first.packet[20..28]);
    let mut message = vec![3u8, 4, 0, 0, 0, 0, 0, 100];
    message.extend_from_slice(&quote);
    engine
        .input_packet(
            &icmp_error_packet(remote.ip(), syn.source.ip(), &message),
            Duration::from_millis(5),
        )
        .unwrap();
    let out = drain(&mut engine);
    assert!(!out.is_empty());
    assert!(
        out.iter()
            .all(|packet| parse_tcp_out(packet).payload.len() <= 536)
    );
    let first_retransmit = parse_tcp_out(&out[0]);
    assert_eq!(first_retransmit.seq, base);
    assert_eq!(first_retransmit.payload.len(), 536);
    // ACK each retransmitted segment; remaining data follows with the new MSS.
    let mut received = Vec::new();
    let mut acked = base;
    let mut pending = out;
    let mut now = Duration::from_millis(6);
    loop {
        let batch = std::mem::take(&mut pending);
        let mut next = Vec::new();
        for packet in batch {
            let seg = parse_tcp_out(&packet);
            assert_eq!(seg.seq, acked);
            assert!(seg.payload.len() <= 536);
            acked += seg.payload.len() as u32;
            received.extend_from_slice(&seg.payload);
            engine
                .input_packet(
                    &tcp_packet(remote, syn.source, 501, acked, ACK, 0xffff, &[], &[]),
                    now,
                )
                .unwrap();
            now += Duration::from_millis(1);
            engine.poll(now);
            next.extend(drain(&mut engine));
        }
        pending.extend(next);
        if received.len() >= data.len() {
            break;
        }
        if !pending.is_empty() {
            continue;
        }
        assert!(
            sim_advance(&mut engine, &mut now),
            "timed out waiting for data"
        );
        engine.poll(now);
        pending.extend(drain(&mut engine));
    }
    assert_eq!(received, data);

    // IPv6 minimum clamp: 1280 - 40 - 20 = 1220.
    let local6: IpAddr = "fd00::1".parse().unwrap();
    let remote6 = addr("[fd00::2]:80");
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.1".parse::<IpAddr>().unwrap())
            .address(local6)
            .seed(43),
    )
    .unwrap();
    let stream = engine.dial_tcp(remote6, Duration::ZERO).unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    let syn_ip = parse_ip_packet(&syn.packet).unwrap();
    assert_eq!(syn_ip.version, 6);
    engine
        .input_packet(
            &tcp_packet(
                remote6,
                syn.source,
                500,
                syn.seq + 1,
                SYN | ACK,
                0xffff,
                &[],
                &[],
            ),
            Duration::from_millis(1),
        )
        .unwrap();
    let _ = drain(&mut engine);
    assert_eq!(stream.connect_result(), Some(Ok(())));
    assert_eq!(stream.try_write(&pattern(3000, 2)).unwrap(), 3000);
    engine.poll(Duration::from_millis(2));
    let out = drain(&mut engine);
    let first = parse_tcp_out(&out[0]);
    let mut message = vec![2u8, 0, 0, 0, 0, 0, 0, 100]; // MTU 100 (u32)
    message.extend_from_slice(&first.packet[..40 + 8]);
    engine
        .input_packet(
            &icmp_error_packet(remote6.ip(), local6, &message),
            Duration::from_millis(3),
        )
        .unwrap();
    let out = drain(&mut engine);
    assert!(!out.is_empty());
    let retransmit = parse_tcp_out(&out[0]);
    assert_eq!(retransmit.seq, first.seq);
    assert_eq!(retransmit.payload.len(), 1280 - 40 - 20);
}

fn sim_advance(engine: &mut Engine, now: &mut Duration) -> bool {
    if let Some(deadline) = engine.next_deadline()
        && deadline > *now
    {
        *now = deadline;
        return true;
    }
    false
}

#[test]
fn checksums_zero_udp_padding_and_policy_drops() {
    // TCP with damaged checksum is rejected; good SYN accepted.
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(90)).unwrap();
    let syn = tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]);
    let mut damaged = syn.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(
        engine.input_packet(&damaged, Duration::from_millis(1)),
        Err(PacketError::Checksum)
    );
    assert!(drain(&mut engine).is_empty());
    engine.input_packet(&syn, Duration::from_millis(2)).unwrap();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let synack = parse_tcp_out(&out[0]);
    assert_eq!(synack.flags, SYN | ACK);
    engine.shutdown(Duration::from_millis(3));

    // UDP IPv4 zero checksum is accepted, IPv6 zero checksum is rejected.
    let mut engine = Engine::new(Config::local().seed(91)).unwrap();
    let v4_zero = raw_udp_v4_zero_checksum(addr("10.0.0.1:1111"), addr("10.0.0.2:53"), b"zero");
    engine
        .input_packet(&v4_zero, Duration::from_millis(1))
        .unwrap();
    assert!(engine.pending_udp_accepts() >= 1);

    let mut engine = Engine::new(Config::local().seed(92)).unwrap();
    let v6_zero = raw_udp_v6_zero_checksum(addr("[fd00::1]:1111"), addr("[fd00::2]:53"), b"abc");
    assert_eq!(
        engine.input_packet(&v6_zero, Duration::from_millis(1)),
        Err(PacketError::Checksum)
    );
    assert_eq!(engine.pending_udp_accepts(), 0);

    // UDP over IPv4 with IP-level padding beyond the UDP length and a checksum
    // over the UDP length only is accepted with the payload intact.
    let mut engine = Engine::new(Config::local().seed(93)).unwrap();
    let source: SocketAddr = "10.0.0.1:2222".parse().unwrap();
    let target: SocketAddr = "10.0.0.2:53".parse().unwrap();
    let payload = b"pad";
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&target.port().to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let (IpAddr::V4(s), IpAddr::V4(d)) = (source.ip(), target.ip()) else {
        unreachable!()
    };
    let checksum = transport_checksum_v4(s, d, PROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    let mut padded = udp.clone();
    padded.extend_from_slice(&[0, 0, 0, 0]);
    let mut ip_packet = vec![0u8; 20 + padded.len()];
    let mut header = [0u8; 20];
    write_ipv4_header(
        &mut header,
        s,
        d,
        PROTO_UDP,
        (20 + padded.len()) as u16,
        64,
        0,
        0,
        false,
    );
    ip_packet[..20].copy_from_slice(&header);
    ip_packet[20..].copy_from_slice(&padded);
    engine
        .input_packet(&ip_packet, Duration::from_millis(1))
        .unwrap();
    let incoming = engine.accept_udp().expect("padded udp");
    assert_eq!(incoming.flow.try_recv().unwrap().data, payload);

    // Damaged UDP is rejected.
    let mut engine = Engine::new(Config::local().seed(94)).unwrap();
    let mut damaged = udp_packet(source, target, b"abc");
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(
        engine.input_packet(&damaged, Duration::from_millis(1)),
        Err(PacketError::Checksum)
    );

    // Multicast/loopback/unspecified/IPv4-mapped destinations never open flows.
    let mut engine = Engine::new(Config::local().seed(95)).unwrap();
    let many = [
        "224.0.0.251:5353",
        "239.255.255.250:1900",
        "255.255.255.255:67",
        "127.0.0.1:53",
        "0.0.0.0:53",
    ];
    for target in many {
        let packet = udp_packet(addr("10.0.0.1:1234"), addr(target), b"x");
        let _ = engine.input_packet(&packet, Duration::from_millis(1));
        assert_eq!(engine.pending_udp_accepts(), 0);
        assert!(drain(&mut engine).is_empty());
    }
    let v6_many = [
        "[ff02::fb]:5353",
        "[::1]:53",
        "[::]:53",
        "[::ffff:10.0.0.2]:53",
    ];
    for target in v6_many {
        let packet = udp_packet(addr("[fd00::1]:1234"), addr(target), b"x");
        let _ = engine.input_packet(&packet, Duration::from_millis(1));
        assert_eq!(engine.pending_udp_accepts(), 0);
        assert!(drain(&mut engine).is_empty());
    }
    // A normal unicast packet still opens a flow.
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.1:1234"), addr("10.0.0.2:53"), b"ok"),
            Duration::from_millis(2),
        )
        .unwrap();
    assert_eq!(engine.pending_udp_accepts(), 1);
}

fn raw_udp_v4_zero_checksum(source: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&target.port().to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let (IpAddr::V4(s), IpAddr::V4(d)) = (source.ip(), target.ip()) else {
        unreachable!()
    };
    let mut packet = vec![0u8; 20 + udp.len()];
    let mut header = [0u8; 20];
    write_ipv4_header(
        &mut header,
        s,
        d,
        PROTO_UDP,
        (20 + udp.len()) as u16,
        64,
        0,
        0,
        false,
    );
    packet[..20].copy_from_slice(&header);
    packet[20..].copy_from_slice(&udp);
    packet
}

fn raw_udp_v6_zero_checksum(source: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&target.port().to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    build_ip_packet(source.ip(), target.ip(), PROTO_UDP, &udp).unwrap()
}

#[test]
fn engine_fuzz_inputs_do_not_panic_and_recover() {
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.2".parse::<IpAddr>().unwrap())
            .seed(123),
    )
    .unwrap();
    let mut state = 0x243f_6a88_85a3_08d3u64;
    for len in 0..300usize {
        for _ in 0..4 {
            let mut bytes = vec![0u8; len];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let _ = engine.input_packet(&bytes, Duration::from_millis(1));
            engine.poll(Duration::from_millis(1));
            let _ = drain(&mut engine);
        }
    }
    // The engine still works after fuzzing.
    let echo = icmp_echo_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        1,
        1,
        b"alive",
    );
    engine
        .input_packet(&echo, Duration::from_millis(2))
        .unwrap();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let (_, _, _, _, payload) = parse_echo_reply(&out[0], false);
    assert_eq!(payload, b"alive");
    assert_eq!(engine.udp_flow_count(), 0);
}

#[test]
fn udp_flow_limit_and_ttl_zero_drop() {
    let mut engine = Engine::new(
        Config::local()
            .seed(96)
            .max_udp_flows(1)
            .idle_timeout(Some(Duration::from_secs(30))),
    )
    .unwrap();
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.1:1111"), addr("10.0.0.2:53"), b"first"),
            Duration::from_millis(1),
        )
        .unwrap();
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.1:1111"), addr("10.0.0.2:53"), b"second"),
            Duration::from_millis(2),
        )
        .unwrap();
    engine
        .input_packet(
            &udp_packet(addr("10.0.0.3:2222"), addr("10.0.0.2:53"), b"third"),
            Duration::from_millis(3),
        )
        .unwrap();
    assert_eq!(engine.udp_flow_count(), 1);
    assert_eq!(engine.pending_udp_accepts(), 1);
    let incoming = engine.accept_udp().unwrap();
    assert_eq!(incoming.flow.try_recv().unwrap().data, b"first");
    assert_eq!(incoming.flow.try_recv().unwrap().data, b"second");
    assert!(incoming.flow.try_recv().is_err());

    // A packet with TTL 0 is dropped without creating a flow or reply.
    let mut engine = Engine::new(Config::local().seed(97)).unwrap();
    let mut packet = udp_packet(addr("10.0.0.1:1"), addr("10.0.0.2:53"), b"ttl");
    packet[8] = 0;
    let mut header = [0u8; 20];
    header.copy_from_slice(&packet[..20]);
    header[10..12].fill(0);
    let checksum = xrustcore_tun::checksum::internet_checksum(&header);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    engine
        .input_packet(&packet, Duration::from_millis(1))
        .unwrap();
    assert_eq!(engine.pending_udp_accepts(), 0);
    assert_eq!(engine.udp_flow_count(), 0);
    let echo = icmp_echo_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        1,
        1,
        b"ttl",
    );
    let mut echo_ttl0 = echo.clone();
    echo_ttl0[8] = 0;
    let mut header = [0u8; 20];
    header.copy_from_slice(&echo_ttl0[..20]);
    header[10..12].fill(0);
    let checksum = xrustcore_tun::checksum::internet_checksum(&header);
    echo_ttl0[10..12].copy_from_slice(&checksum.to_be_bytes());
    engine
        .input_packet(&echo_ttl0, Duration::from_millis(2))
        .unwrap();
    assert!(drain(&mut engine).is_empty());
}

#[test]
fn fragment_reassembly_deadline_expires_bounded_state() {
    let mut engine = Engine::new(
        Config::local()
            .seed(98)
            .fragment_timeout(Duration::from_millis(100)),
    )
    .unwrap();
    let payload = pattern(200, 1);
    let request = icmp_echo_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        1,
        1,
        &payload,
    );
    let fragments = xrustcore_tun::ip::fragment_packet(&request, 80, None).unwrap();
    assert!(fragments.len() > 1);
    engine
        .input_packet(&fragments[0], Duration::from_millis(10))
        .unwrap();
    assert_eq!(engine.fragment_count(), 1);
    let deadline = engine.next_deadline().expect("fragment expiry timer");
    assert_eq!(deadline, Duration::from_millis(110));
    engine.poll(deadline);
    assert_eq!(engine.fragment_count(), 0);
    assert!(engine.next_deadline().is_none());
}
