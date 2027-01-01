mod common;

use std::{net::SocketAddr, time::Duration};

use common::*;
use xrustcore_tun::{Config, Engine, Error};

fn drain(engine: &mut Engine) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(packet) = engine.poll_transmit() {
        out.push(packet);
    }
    out
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(31) as u8).wrapping_add(seed))
        .collect()
}

fn echo_transfer(sim: &mut LinkSim, target: SocketAddr, data: &[u8]) {
    let client = sim.a.dial_tcp(target, sim.now).unwrap();
    assert!(
        sim.run_until(|sim| client.connect_result().is_some() || sim.a.tcp_connection_count() == 0)
    );
    assert_eq!(client.connect_result(), Some(Ok(())));
    let incoming = sim.b.accept_tcp().expect("server accepted");
    let server = incoming.stream;
    let mut sent = 0usize;
    let mut server_got = Vec::new();
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let mut guard = 0u64;
    while received.len() < data.len() {
        while sent < data.len() {
            match client.try_write(&data[sent..]) {
                Ok(0) => break,
                Ok(n) => sent += n,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("client write: {error}"),
            }
        }
        loop {
            match server.try_read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    server_got.extend_from_slice(&buf[..n]);
                    let mut offset = 0;
                    while offset < n {
                        match server.try_write(&buf[offset..n]) {
                            Ok(0) => break,
                            Ok(written) => offset += written,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(error) => panic!("server write: {error}"),
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("server read: {error}"),
            }
        }
        loop {
            match client.try_read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("client read: {error}"),
            }
        }
        if received.len() >= data.len() {
            break;
        }
        if !sim.step() {
            panic!(
                "stalled at {:?}: sent={} server={} received={}",
                sim.now,
                sent,
                server_got.len(),
                received.len()
            );
        }
        guard += 1;
        assert!(guard < 2_000_000, "transfer took too many simulation steps");
    }
    assert_eq!(received, data);
    assert_eq!(server_got, data);
    client.close();
    server.close();
    let closed =
        sim.run_until(|sim| sim.a.tcp_connection_count() == 0 && sim.b.tcp_connection_count() == 0);
    assert!(
        closed,
        "connections not closed at {:?}: a={} b={}",
        sim.now,
        sim.a.tcp_connection_count(),
        sim.b.tcp_connection_count()
    );
}

#[test]
fn lossy_duplicated_reordered_echo_v4() {
    let mut sim = LinkSim::lossy(17, 29, 11);
    let data = pattern(64 * 1024, 5);
    echo_transfer(&mut sim, addr("10.0.0.2:80"), &data);
    assert!(sim.packets > 100);
}

#[test]
fn lossy_duplicated_reordered_echo_v6_with_timestamps() {
    let mut sim = LinkSim::new(
        Engine::new(
            Config::remote()
                .accept_incoming(false)
                .address("fd00::1".parse().unwrap())
                .seed(33)
                .mtu(1280)
                .receive_window(16 * 1024)
                .max_send_buffer(96 * 1024)
                .idle_timeout(Some(Duration::from_secs(300))),
        )
        .unwrap(),
        Engine::new(
            Config::local()
                .address("fd00::2".parse().unwrap())
                .seed(44)
                .mtu(1280)
                .receive_window(16 * 1024)
                .max_send_buffer(96 * 1024)
                .idle_timeout(Some(Duration::from_secs(300))),
        )
        .unwrap(),
    );
    sim.drop_every = 23;
    sim.dup_every = 37;
    sim.reorder_every = 13;
    let data = pattern(32 * 1024, 9);
    echo_transfer(&mut sim, addr("[fd00::2]:80"), &data);
}

#[test]
fn tcp_timestamps_echo_and_pmtu_shrink_go_semantics() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut server = Engine::new(
        Config::local()
            .seed(55)
            .timestamps(true)
            .rto_initial(Duration::from_millis(100)),
    )
    .unwrap();
    fn stamped(value: u32, echo: u32, extra: &[u8]) -> Vec<u8> {
        let mut options = vec![1, 1, 8, 10];
        options.extend_from_slice(&value.to_be_bytes());
        options.extend_from_slice(&echo.to_be_bytes());
        options.extend_from_slice(extra);
        while options.len() % 4 != 0 {
            options.push(0);
        }
        options
    }
    let mut syn_options = vec![1, 1, 8, 10];
    syn_options.extend_from_slice(&100u32.to_be_bytes());
    syn_options.extend_from_slice(&0u32.to_be_bytes());
    syn_options.extend_from_slice(&[2, 4, 5, 0xb4, 4, 2, 0, 0]);
    server
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &syn_options, &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut server)[0]);
    assert_eq!(synack.flags, SYN | ACK);
    assert_eq!(synack.ack, 1001);
    assert_eq!(&synack.options_raw[..4], &[1, 1, 8, 10]);
    let own_ts = u32::from_be_bytes(synack.options_raw[4..8].try_into().unwrap());
    let echo = u32::from_be_bytes(synack.options_raw[8..12].try_into().unwrap());
    assert_eq!(echo, 100);
    assert_eq!(&synack.options_raw[12..], &[2, 4, 5, 0xb4, 1, 1, 4, 2]);
    assert_eq!(synack.options.timestamps, Some((own_ts, 100)));
    let server_base = synack.seq.wrapping_add(1);
    let options = stamped(101, own_ts, &[]);
    server
        .input_packet(
            &tcp_packet(src, dst, 1001, server_base, ACK, 0xffff, &options, &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = server.accept_tcp().expect("accepted");
    let mut now = Duration::from_millis(2);
    assert_eq!(accepted.stream.try_write(&vec![7u8; 1500]).unwrap(), 1500);
    server.poll(now);
    now += Duration::from_millis(3);
    let out = drain(&mut server);
    assert_eq!(out.len(), 2);
    let first = parse_tcp_out(&out[0]);
    let second = parse_tcp_out(&out[1]);
    let room = 1500 - 20 - 20 - 12;
    assert_eq!(first.payload.len(), room);
    assert_eq!(second.payload.len(), 1500 - room);
    assert_eq!(first.options_raw.len(), 12);
    assert_eq!(second.options_raw.len(), 12);
    let (tsval, tsecr) = first.options.timestamps.expect("timestamp");
    assert_eq!(tsecr, 101);
    assert!(tsval.wrapping_sub(own_ts) > 0);
    assert_eq!(first.seq, server_base);
    assert_eq!(second.seq, server_base + room as u32);
    assert_eq!(first.flags, ACK);
    assert_eq!(second.flags, ACK | PSH);

    // ICMPv4 fragmentation needed quoting the first segment with MTU 1000.
    let mut message = vec![3u8, 4, 0, 0, 0, 0, 0x03, 0xe8];
    message.extend_from_slice(&first.packet[..20 + 8]);
    let icmp = icmp_error_packet(src.ip(), dst.ip(), &message);
    server.input_packet(&icmp, now).unwrap();
    now += Duration::from_millis(1);
    let out = drain(&mut server);
    assert_eq!(out.len(), 1, "shrunk retransmission");
    let shrunk = parse_tcp_out(&out[0]);
    assert_eq!(shrunk.seq, server_base);
    assert_eq!(shrunk.payload.len(), 1000 - 20 - 20 - 12);
    assert_eq!(shrunk.options.timestamps.unwrap().1, 101);

    // Peer acknowledges all 1500 bytes; no more retransmissions.
    let ack_options = stamped(102, own_ts, &[]);
    server
        .input_packet(
            &tcp_packet(
                src,
                dst,
                1001,
                server_base + 1500,
                ACK,
                0xffff,
                &ack_options,
                &[],
            ),
            now,
        )
        .unwrap();
    server.poll(now);
    assert!(drain(&mut server).is_empty());
}

#[test]
fn zero_window_and_window_update() {
    let client = Engine::new(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(1)
            .mtu(600)
            .receive_window(64 * 1024)
            .max_send_buffer(16 * 1024),
    )
    .unwrap();
    let server = Engine::new(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .seed(2)
            .mtu(600)
            .receive_window(2048)
            .max_send_buffer(16 * 1024),
    )
    .unwrap();
    let mut sim = LinkSim::new(client, server);
    let stream = sim.a.dial_tcp(addr("10.0.0.2:80"), sim.now).unwrap();
    assert!(sim.run_until(|_| stream.connect_result().is_some()));
    assert_eq!(stream.connect_result(), Some(Ok(())));
    let incoming = sim.b.accept_tcp().unwrap();
    let server_stream = incoming.stream;
    let data = pattern(6000, 3);
    assert_eq!(stream.try_write(&data).unwrap(), data.len());
    while sim.now < Duration::from_millis(2500) {
        assert!(sim.step(), "timers armed while data waits");
    }
    let mut buf = vec![0u8; 8192];
    let n = server_stream.try_read(&mut buf).unwrap();
    assert!(n > 2000 && n <= 2048, "window cap: {n}");
    let mut received = buf[..n].to_vec();
    let mut guard = 0;
    while received.len() < data.len() {
        loop {
            match server_stream.try_read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("server read: {error}"),
            }
        }
        if received.len() >= data.len() {
            break;
        }
        assert!(
            sim.step(),
            "stalled at {:?}, received {}",
            sim.now,
            received.len()
        );
        guard += 1;
        assert!(guard < 100_000);
    }
    assert_eq!(received, data);
    stream.close();
    server_stream.close();
    assert!(sim.run_until(|sim| {
        sim.a.tcp_connection_count() == 0 && sim.b.tcp_connection_count() == 0
    }));
}

#[test]
fn zero_window_probe_waits_until_all_outstanding_bytes_are_acked() {
    let src = addr("10.0.0.1:1001");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(31).rto_min(Duration::from_secs(2))).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 4, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let base = parse_tcp_out(&drain(&mut engine)[0]).seq.wrapping_add(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 4, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let stream = engine.accept_tcp().unwrap().stream;
    stream.try_write(b"abcdmore").unwrap();
    engine.poll(Duration::from_millis(2));
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"abcd");

    let closed = tcp_packet(src, dst, 1001, base, ACK, 0, &[], &[]);
    let now = Duration::from_millis(3);
    engine.input_packet(&closed, now).unwrap();
    engine.poll(now);
    engine.poll(Duration::from_millis(1100));
    assert!(drain(&mut engine).is_empty());

    let ack = base.wrapping_add(4);
    let now = Duration::from_millis(1101);
    engine
        .input_packet(&tcp_packet(src, dst, 1001, ack, ACK, 0, &[], &[]), now)
        .unwrap();
    engine.poll(now);
    engine.poll(now + Duration::from_secs(1));
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let probe = parse_tcp_out(&out[0]);
    assert_eq!(probe.seq, ack.wrapping_sub(1));
    assert_eq!(probe.flags, ACK);
    assert!(probe.payload.is_empty());

    let now = now + Duration::from_millis(1001);
    engine
        .input_packet(&tcp_packet(src, dst, 1001, ack, ACK, 4, &[], &[]), now)
        .unwrap();
    engine.poll(now);
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"more");
}

#[test]
fn adaptive_rto_uses_go_tick_rounding_and_caps_backoff() {
    let src = addr("10.0.0.1:1001");
    let dst = addr("10.0.0.2:80");
    let mut engine =
        Engine::new(Config::local().seed(32).rto_max(Duration::from_millis(600))).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 65535, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let base = parse_tcp_out(&drain(&mut engine)[0]).seq.wrapping_add(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 65535, &[], &[]),
            Duration::from_millis(125),
        )
        .unwrap();
    let stream = engine.accept_tcp().unwrap().stream;
    stream.try_write(b"in flight").unwrap();
    let start = Duration::from_millis(126);
    engine.poll(start);
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"in flight");

    // RTT=125ms and RTTVAR=62.5ms: floor(375/100) + 2 = 5 ticks.
    // The following retry backs off to the configured upper bound: 6 ticks.
    for tick in 1..=11 {
        let deadline = start + Duration::from_millis(100 * tick);
        assert_eq!(engine.next_deadline(), Some(deadline));
        engine.poll(deadline);
        let out = drain(&mut engine);
        if matches!(tick, 5 | 11) {
            assert_eq!(out.len(), 1);
            let retry = parse_tcp_out(&out[0]);
            assert_eq!(retry.seq, base);
            assert_eq!(retry.payload, b"in flight");
        } else {
            assert!(out.is_empty(), "unexpected send at tick {tick}");
        }
    }
}

#[test]
fn tcp_idle_is_owned_by_the_relay() {
    let timeout = Duration::from_millis(500);
    let mut sim = LinkSim::new(
        Engine::new(
            Config::local()
                .address("10.0.0.1".parse().unwrap())
                .seed(1)
                .idle_timeout(Some(timeout)),
        )
        .unwrap(),
        Engine::new(
            Config::local()
                .address("10.0.0.2".parse().unwrap())
                .seed(2)
                .idle_timeout(Some(timeout)),
        )
        .unwrap(),
    );
    let client = sim.a.dial_tcp(addr("10.0.0.2:80"), sim.now).unwrap();
    assert!(sim.run_until(|_| client.connect_result().is_some()));
    assert_eq!(client.connect_result(), Some(Ok(())));
    let incoming = sim.b.accept_tcp().unwrap();
    sim.now += Duration::from_secs(300);
    sim.a.poll(sim.now);
    sim.b.poll(sim.now);
    assert!(drain(&mut sim.a).is_empty());
    assert!(drain(&mut sim.b).is_empty());
    assert_eq!(client.try_write(b"still open").unwrap(), 10);
    let mut received = [0; 10];
    assert!(sim.run_until(|_| incoming.stream.try_read(&mut received).is_ok()));
    assert_eq!(&received, b"still open");
}

#[test]
fn established_loss_retries_in_go_ticks_and_recovers_after_three_minutes() {
    let peer = addr("10.0.0.1:1234");
    let local = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(42)).unwrap();
    engine
        .input_packet(
            &tcp_packet(peer, local, 100, 0, SYN, 8192, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let seq = parse_tcp_out(&drain(&mut engine)[0]).seq + 1;
    let start = Duration::from_millis(1);
    let ack = |engine: &mut Engine, seq, now| {
        engine
            .input_packet(&tcp_packet(peer, local, 101, seq, ACK, 8192, &[], &[]), now)
            .unwrap();
    };
    ack(&mut engine, seq, start);
    let stream = engine.accept_tcp().unwrap().stream;
    stream.try_write(b"x").unwrap();
    engine.poll(start);
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"x");
    let mut retries = Vec::new();
    let mut now = start;
    for tick in 1..=1861 {
        now = start + Duration::from_millis(tick * 100);
        assert_eq!(engine.next_deadline(), Some(now));
        engine.poll(now);
        for packet in drain(&mut engine) {
            let retry = parse_tcp_out(&packet);
            assert_eq!(retry.seq, seq);
            assert_eq!(retry.payload, b"x");
            retries.push(tick);
        }
    }
    assert_eq!(&retries[..5], &[3, 9, 21, 41, 61]);
    assert_eq!(&retries[31..34], &[601, 621, 661]);
    assert_eq!(&retries[46..49], &[1181, 1221, 1301]);
    assert_eq!(&retries[54..], &[1781, 1861]);

    // ACK progress resets the outage budget, but the next segment initially
    // keeps the backed-off RTO. A new RTT sample restores the short RTO.
    ack(&mut engine, seq + 1, now);
    stream.try_write(b"y").unwrap();
    engine.poll(now);
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"y");
    let tick = Duration::from_millis(100);
    for _ in 0..10 {
        now += tick;
        engine.poll(now);
        assert!(drain(&mut engine).is_empty());
    }
    // Finish this sample after a second, then leave the following segment
    // unacknowledged. Its first retry uses the newly sampled RTO.
    ack(&mut engine, seq + 2, now);
    stream.try_write(b"z").unwrap();
    engine.poll(now);
    assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).payload, b"z");
    let mut retry_at = None;
    for offset in 1..=60 {
        engine.poll(now + tick * offset);
        if !drain(&mut engine).is_empty() {
            retry_at = Some(offset);
            break;
        }
    }
    assert_eq!(retry_at, Some(13));
}

#[test]
fn established_loss_budget_excludes_suspension_and_aborts_without_rst() {
    let peer = addr("10.0.0.1:1234");
    let local = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(42)).unwrap();
    engine
        .input_packet(
            &tcp_packet(peer, local, 100, 0, SYN, 8192, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let seq = parse_tcp_out(&drain(&mut engine)[0]).seq + 1;
    let start = Duration::from_millis(1);
    engine
        .input_packet(
            &tcp_packet(peer, local, 101, seq, ACK, 8192, &[], &[]),
            start,
        )
        .unwrap();
    let stream = engine.accept_tcp().unwrap().stream;
    engine
        .input_packet(
            &tcp_packet(peer, local, 101, seq, ACK, 8192, &[], b"readable"),
            start,
        )
        .unwrap();
    stream.try_write(b"x").unwrap();
    engine.poll(start);
    drain(&mut engine);

    let after_suspend = start + Duration::from_secs(3600);
    engine.poll(after_suspend);
    assert!(drain(&mut engine).is_empty()); // just one tick
    let mut retries = 0;
    for tick in 2..2501 {
        engine.poll(after_suspend + Duration::from_millis((tick - 1) * 100));
        retries += drain(&mut engine).len();
        assert_eq!(engine.tcp_connection_count(), 1);
    }
    assert_eq!(retries, 59);
    engine.poll(after_suspend + Duration::from_secs(250));
    assert!(drain(&mut engine).is_empty());
    assert_eq!(engine.tcp_connection_count(), 0);
    let mut received = [0; 8];
    assert_eq!(stream.try_read(&mut received).unwrap(), received.len());
    assert_eq!(&received, b"readable");
    assert_eq!(
        stream.try_read(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(
        stream.try_write(b"x").unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[test]
fn dial_timeout_refused_unreachable_and_cancel() {
    let local = "10.0.0.1".parse().unwrap();
    let target = addr("10.0.0.2:80");

    // Timeout: initial SYN + 2 retransmits with exponential backoff.
    let mut engine = Engine::new(
        Config::local()
            .address(local)
            .seed(7)
            .rto_initial(Duration::from_millis(100))
            .rto_min(Duration::from_millis(50))
            .syn_retries(2),
    )
    .unwrap();
    let stream = engine.dial_tcp(target, Duration::ZERO).unwrap();
    let mut syns = Vec::new();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let syn = parse_tcp_out(&out[0]);
    assert_eq!(syn.flags, SYN);
    let syn_seq = syn.seq;
    syns.push(syn.seq);
    let mut deadlines = Vec::new();
    loop {
        let deadline = engine.next_deadline().expect("SYN timer");
        deadlines.push(deadline);
        engine.poll(deadline);
        let out = drain(&mut engine);
        if stream.connect_result().is_some() {
            assert!(out.is_empty());
            break;
        }
        assert_eq!(out.len(), 1);
        let retransmit = parse_tcp_out(&out[0]);
        assert_eq!(retransmit.flags, SYN);
        assert_eq!(retransmit.seq, syn_seq);
        syns.push(retransmit.seq);
    }
    assert_eq!(syns.len(), 3);
    assert_eq!(
        deadlines,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(300),
            Duration::from_millis(700)
        ]
    );
    assert_eq!(stream.connect_result(), Some(Err(Error::Timeout)));
    assert_eq!(engine.tcp_connection_count(), 0);

    // Connection refused by RST|ACK.
    let mut engine = Engine::new(Config::local().address(local).seed(8)).unwrap();
    let stream = engine.dial_tcp(target, Duration::ZERO).unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    engine
        .input_packet(
            &tcp_packet(target, syn.source, 0, syn.seq + 1, RST | ACK, 0, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    engine.poll(Duration::from_millis(1));
    assert_eq!(stream.connect_result(), Some(Err(Error::Refused)));
    assert_eq!(engine.tcp_connection_count(), 0);

    // Destination unreachable quoted SYN (matching seq) aborts; another SYN does not.
    for (local, remote, target) in [
        (
            "10.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "10.0.0.2".parse::<std::net::IpAddr>().unwrap(),
            addr("10.0.0.2:80"),
        ),
        (
            "fd00::1".parse::<std::net::IpAddr>().unwrap(),
            "fd00::2".parse::<std::net::IpAddr>().unwrap(),
            addr("[fd00::2]:80"),
        ),
    ] {
        let mut engine = Engine::new(
            Config::local()
                .address("10.0.0.1".parse().unwrap())
                .address("fd00::1".parse().unwrap())
                .seed(9),
        )
        .unwrap();
        let stream = engine.dial_tcp(target, Duration::ZERO).unwrap();
        let packet = drain(&mut engine).pop().unwrap();
        let syn = parse_tcp_out(&packet);
        let ip_header_len = if local.is_ipv4() { 20 } else { 40 };
        let mut message = if local.is_ipv4() {
            vec![3u8, 1, 0, 0, 0, 0, 0, 0]
        } else {
            vec![1u8, 0, 0, 0, 0, 0, 0, 0]
        };
        message.extend_from_slice(&packet[..ip_header_len + 8]);
        // Wrong sequence in the quote must be ignored.
        let mut wrong = message.clone();
        let seq_at = 8 + ip_header_len + 4;
        wrong[seq_at] ^= 0x40;
        let icmp = icmp_error_packet(remote, local, &wrong);
        engine
            .input_packet(&icmp, Duration::from_millis(1))
            .unwrap();
        engine.poll(Duration::from_millis(1));
        assert!(stream.connect_result().is_none());
        let icmp = icmp_error_packet(remote, local, &message);
        engine
            .input_packet(&icmp, Duration::from_millis(2))
            .unwrap();
        engine.poll(Duration::from_millis(2));
        assert_eq!(stream.connect_result(), Some(Err(Error::Unreachable)));
        assert_eq!(engine.tcp_connection_count(), 0);
        let _ = syn;
    }

    // Cancelling a dial removes the SYN and refuses a late SYN-ACK with RST.
    let mut engine = Engine::new(Config::local().address(local).seed(10)).unwrap();
    let stream = engine.dial_tcp(target, Duration::ZERO).unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    drop(stream);
    engine.poll(Duration::from_millis(1));
    assert_eq!(engine.tcp_connection_count(), 0);
    engine
        .input_packet(
            &tcp_packet(
                target,
                syn.source,
                1000,
                syn.seq + 1,
                SYN | ACK,
                0xffff,
                &[],
                &[],
            ),
            Duration::from_millis(2),
        )
        .unwrap();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let rst = parse_tcp_out(&out[0]);
    assert_eq!(rst.flags, RST);
    assert_eq!(rst.seq, syn.seq + 1);
}

#[test]
fn tcp_reset_validation_and_abort() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(77)).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let server_next = synack.seq + 1;
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next, ACK, 0x8000, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = engine.accept_tcp().unwrap();
    // An out-of-window old RST is ignored.
    engine
        .input_packet(
            &tcp_packet(
                src,
                dst,
                1001u32.wrapping_sub(1_000_000),
                server_next,
                RST,
                0,
                &[],
                &[],
            ),
            Duration::from_millis(2),
        )
        .unwrap();
    engine.poll(Duration::from_millis(2));
    assert_eq!(engine.tcp_connection_count(), 1);
    assert!(drain(&mut engine).is_empty());
    // An in-window RST aborts with ConnectionReset and no response.
    engine
        .input_packet(
            &tcp_packet(src, dst, 1010, server_next, RST, 0, &[], &[]),
            Duration::from_millis(3),
        )
        .unwrap();
    engine.poll(Duration::from_millis(3));
    assert_eq!(engine.tcp_connection_count(), 0);
    assert!(drain(&mut engine).is_empty());
    let mut buf = [0u8; 4];
    let error = accepted.stream.try_read(&mut buf).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);

    // Local abort sends RST|ACK.
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .seed(78),
    )
    .unwrap();
    let stream = engine
        .dial_tcp(addr("10.0.0.2:80"), Duration::ZERO)
        .unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    engine
        .input_packet(
            &tcp_packet(
                addr("10.0.0.2:80"),
                syn.source,
                1000,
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
    stream.abort();
    engine.poll(Duration::from_millis(2));
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let rst = parse_tcp_out(&out[0]);
    assert_eq!(rst.flags, RST | ACK);
    assert_eq!(engine.tcp_connection_count(), 0);
    let mut buf = [0u8; 4];
    assert_eq!(
        stream.try_read(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
}

#[test]
fn unrouted_and_looping_dial_errors() {
    let mut engine = Engine::new(Config::local().seed(1)).unwrap();
    assert_eq!(
        engine
            .dial_tcp(addr("10.0.0.2:80"), Duration::ZERO)
            .unwrap_err(),
        Error::NoAddress
    );
    assert_eq!(
        engine.dial_udp(Duration::ZERO).err(),
        Some(Error::NoAddress)
    );
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.1".parse().unwrap())
            .route(xrustcore_tun::Route::new("10.0.0.0/8".parse().unwrap()))
            .seed(1),
    )
    .unwrap();
    assert_eq!(
        engine.dial_tcp(addr("10.0.0.1:80"), Duration::ZERO).err(),
        Some(Error::Loop)
    );
    assert_eq!(
        engine
            .dial_tcp(addr("192.168.1.1:80"), Duration::ZERO)
            .err(),
        Some(Error::NoRoute)
    );
    assert_eq!(
        engine.dial_tcp(addr("127.0.0.1:80"), Duration::ZERO).err(),
        Some(Error::Loop)
    );
}

#[test]
fn linger_timeout_sends_rst_and_forgets() {
    let src = addr("10.0.0.1:1001");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(
        Config::local()
            .seed(61)
            .idle_timeout(None)
            .linger_timeout(Duration::from_millis(100)),
    )
    .unwrap();
    let mut now = Duration::ZERO;
    engine
        .input_packet(&tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]), now)
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let server_next = synack.seq + 1;
    now += Duration::from_millis(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next, ACK, 0xffff, &[], &[]),
            now,
        )
        .unwrap();
    let accepted = engine.accept_tcp().unwrap();
    accepted.stream.close();
    now += Duration::from_millis(1);
    engine.poll(now);
    let fin = parse_tcp_out(&drain(&mut engine)[0]);
    assert_eq!(fin.flags, FIN | ACK);
    assert_eq!(fin.seq, server_next);
    // Peer acknowledges FIN but never sends its own FIN.
    now += Duration::from_millis(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next + 1, ACK, 0xffff, &[], &[]),
            now,
        )
        .unwrap();
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    assert_eq!(engine.tcp_connection_count(), 1);
    let deadline = engine.next_deadline().expect("linger timer");
    assert!(deadline >= now + Duration::from_millis(100));
    now = deadline;
    engine.poll(now);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let rst = parse_tcp_out(&out[0]);
    assert_eq!(rst.flags, RST | ACK);
    assert_eq!(rst.seq, server_next + 1);
    assert_eq!(engine.tcp_connection_count(), 0);
}

#[test]
fn keepalive_probes_when_idle() {
    let src = addr("10.0.0.1:1002");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(
        Config::local()
            .seed(62)
            .idle_timeout(None)
            .keepalive(Some(Duration::from_millis(100))),
    )
    .unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let server_next = synack.seq + 1;
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next, ACK, 0x8000, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let _accepted = engine.accept_tcp().unwrap();
    let first = engine.next_deadline().expect("keepalive timer");
    assert!(first <= Duration::from_millis(101));
    assert!(first >= Duration::from_millis(100));
    engine.poll(first);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let probe = parse_tcp_out(&out[0]);
    assert_eq!(probe.flags, ACK);
    assert_eq!(probe.seq, server_next - 1);
    assert_eq!(probe.ack, 1001);
    assert!(probe.payload.is_empty());
    let second = engine.next_deadline().expect("next keepalive");
    assert_eq!(second, first + Duration::from_millis(100));
    engine.poll(second);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    assert_eq!(parse_tcp_out(&out[0]).seq, server_next - 1);
}

#[test]
fn fast_retransmit_after_three_dup_acks_without_sack() {
    let src = addr("10.0.0.1:1003");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(63)).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[2, 4, 0, 100], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let base = synack.seq + 1;
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 0xffff, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = engine.accept_tcp().unwrap();
    assert!(!synack.options.sack_permitted);
    let data = pattern(450, 1);
    assert_eq!(accepted.stream.try_write(&data).unwrap(), 450);
    let mut now = Duration::from_millis(2);
    engine.poll(now);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 5);
    // Peer acknowledges the first segment.
    now += Duration::from_millis(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base + 100, ACK, 0xffff, &[], &[]),
            now,
        )
        .unwrap();
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    // Three duplicate ACKs trigger fast retransmit without SACK.
    for _ in 0..3 {
        now += Duration::from_millis(1);
        engine
            .input_packet(
                &tcp_packet(src, dst, 1001, base + 100, ACK, 0xffff, &[], &[]),
                now,
            )
            .unwrap();
        engine.poll(now);
    }
    let out = drain(&mut engine);
    assert!(!out.is_empty());
    let retransmit = parse_tcp_out(&out[0]);
    assert_eq!(retransmit.seq, base + 100);
    assert_eq!(retransmit.payload, data[100..200]);
}

#[test]
fn small_writes_are_coalesced() {
    let src = addr("10.0.0.1:1004");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(64)).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let base = synack.seq + 1;
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 0xffff, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = engine.accept_tcp().unwrap();
    assert_eq!(accepted.stream.try_write(b"a").unwrap(), 1);
    assert_eq!(accepted.stream.try_write(b"b").unwrap(), 1);
    assert_eq!(accepted.stream.try_write(b"c").unwrap(), 1);
    engine.poll(Duration::from_millis(2));
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let seg = parse_tcp_out(&out[0]);
    assert_eq!(seg.flags, ACK | PSH);
    assert_eq!(seg.payload, b"abc");
}

#[test]
fn lpm_routes_select_tcp_and_udp_source_addresses() {
    use xrustcore_tun::{IpPrefix, Route};
    let mut engine = Engine::new(
        Config::local()
            .address("10.0.0.2".parse().unwrap())
            .address("10.0.0.3".parse().unwrap())
            .address("fd00::2".parse().unwrap())
            .route(Route::new("10.0.0.0/8".parse().unwrap()))
            .route(
                Route::new("10.1.0.0/16".parse().unwrap()).via_source("10.0.0.3".parse().unwrap()),
            )
            .route(
                Route::new("10.2.0.0/16".parse().unwrap()).via_source("10.0.0.2".parse().unwrap()),
            )
            .seed(70),
    )
    .unwrap();
    let _stream = engine
        .dial_tcp(addr("10.1.2.3:80"), Duration::ZERO)
        .unwrap();
    let syn = parse_tcp_out(&drain(&mut engine)[0]);
    assert_eq!(syn.source.ip().to_string(), "10.0.0.3");
    assert_eq!(
        engine
            .dial_tcp(addr("192.168.1.1:80"), Duration::ZERO)
            .err(),
        Some(Error::NoRoute)
    );
    // UDP socket uses the same LPM source selection for outgoing datagrams.
    let socket = engine.dial_udp(Duration::ZERO).unwrap();
    assert_eq!(socket.local_addr().ip().to_string(), "10.0.0.2");
    assert_eq!(
        socket
            .try_send_to(b"a", addr("192.168.1.1:53"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(socket.try_send_to(b"one", addr("10.1.0.1:53")).unwrap(), 3);
    assert_eq!(socket.try_send_to(b"two", addr("10.2.0.1:53")).unwrap(), 3);
    engine.poll(Duration::from_millis(1));
    let out = drain(&mut engine);
    assert_eq!(out.len(), 2);
    let (_, src1, dst1, data1) = parse_udp_out(&out[0]);
    assert_eq!(src1.ip().to_string(), "10.0.0.3");
    assert_eq!(dst1, addr("10.1.0.1:53"));
    assert_eq!(data1, b"one");
    let (_, src2, dst2, data2) = parse_udp_out(&out[1]);
    assert_eq!(src2.ip().to_string(), "10.0.0.2");
    assert_eq!(dst2, addr("10.2.0.1:53"));
    assert_eq!(data2, b"two");
    let _ = IpPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap();
}

#[test]
fn remote_mode_drops_looped_source_and_accept_limits_apply() {
    let mut engine = Engine::new(
        Config::remote()
            .accept_incoming(true)
            .address("10.0.0.2".parse().unwrap())
            .seed(71),
    )
    .unwrap();
    let looped = tcp_packet(
        addr("10.0.0.2:1234"),
        addr("10.0.0.1:80"),
        10,
        0,
        SYN,
        0xffff,
        &[],
        &[],
    );
    engine
        .input_packet(&looped, Duration::from_millis(1))
        .unwrap();
    assert!(drain(&mut engine).is_empty());
    assert_eq!(engine.tcp_connection_count(), 0);
    let valid = tcp_packet(
        addr("10.0.0.3:1234"),
        addr("10.0.0.1:80"),
        10,
        0,
        SYN,
        0xffff,
        &[],
        &[],
    );
    engine
        .input_packet(&valid, Duration::from_millis(2))
        .unwrap();
    assert_eq!(drain(&mut engine).len(), 1);

    // Max one half-open handshake: the second SYN is dropped silently.
    let mut engine = Engine::new(
        Config::local()
            .max_handshakes(1)
            .max_accept_backlog(1)
            .idle_timeout(None)
            .seed(72),
    )
    .unwrap();
    let dst = addr("10.0.0.2:80");
    let p1 = addr("10.0.0.1:2001");
    let p2 = addr("10.0.0.1:2002");
    engine
        .input_packet(
            &tcp_packet(p1, dst, 100, 0, SYN, 0x8000, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let synack1 = parse_tcp_out(&drain(&mut engine)[0]);
    engine
        .input_packet(
            &tcp_packet(p2, dst, 500, 0, SYN, 0x8000, &[], &[]),
            Duration::from_millis(2),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty());
    // Establish the first; another SYN now succeeds but its final ACK overflows
    // the accept backlog and is reset.
    engine
        .input_packet(
            &tcp_packet(p1, dst, 101, synack1.seq + 1, ACK, 0x8000, &[], &[]),
            Duration::from_millis(3),
        )
        .unwrap();
    engine
        .input_packet(
            &tcp_packet(p2, dst, 500, 0, SYN, 0x8000, &[], &[]),
            Duration::from_millis(4),
        )
        .unwrap();
    let synack2 = parse_tcp_out(&drain(&mut engine)[0]);
    engine
        .input_packet(
            &tcp_packet(p2, dst, 501, synack2.seq + 1, ACK, 0x8000, &[], &[]),
            Duration::from_millis(5),
        )
        .unwrap();
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let reset = parse_tcp_out(&out[0]);
    assert_eq!(reset.flags, RST | ACK);
    assert_eq!(engine.pending_tcp_accepts(), 1);
    let accepted = engine.accept_tcp().unwrap();
    assert_eq!(accepted.source, p1);
    assert!(engine.accept_tcp().is_none());
    assert_eq!(engine.tcp_connection_count(), 1);
}

#[test]
fn incoming_handshakes_are_bounded_at_the_go_ceiling() {
    let default = Config::local();
    assert_eq!(default.max_handshakes, 65_535);
    let mut engine = Engine::new(default.max_handshakes(usize::MAX).syn_retries(0)).unwrap();
    let dst = addr("10.0.0.2:80");
    let syn = |engine: &mut Engine, peer| {
        engine
            .input_packet(
                &tcp_packet(peer, dst, 100, 0, SYN, 8192, &[], &[]),
                Duration::ZERO,
            )
            .unwrap();
        engine.poll(Duration::ZERO);
        engine.poll_transmit().is_some()
    };
    for port in 1..=u16::MAX {
        assert!(syn(
            &mut engine,
            SocketAddr::new("10.0.0.1".parse().unwrap(), port)
        ));
    }
    let one_more = addr("10.0.0.3:1234");
    assert!(!syn(&mut engine, one_more));
    assert_eq!(engine.tcp_connection_count(), 65_535);
    engine
        .input_packet(
            &tcp_packet(addr("10.0.0.1:1"), dst, 101, 0, RST, 0, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    assert!(syn(&mut engine, one_more));
    assert_eq!(engine.tcp_connection_count(), 65_535);
    engine.poll(engine.next_deadline().unwrap());
    assert_eq!(engine.tcp_connection_count(), 0);
    assert!(engine.poll_transmit().is_none());
    assert!(engine.next_deadline().is_none());
}

#[test]
fn delayed_ack_timer_fires_when_reader_is_idle() {
    let src = addr("10.0.0.1:1005");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(65)).unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let server_next = synack.seq + 1;
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next, ACK, 0xffff, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let _accepted = engine.accept_tcp().unwrap();
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, server_next, ACK, 0x8000, &[], b"abc"),
            Duration::from_millis(2),
        )
        .unwrap();
    assert!(drain(&mut engine).is_empty(), "ACK must be delayed");
    let deadline = engine.next_deadline().expect("delayed ACK timer");
    assert_eq!(deadline, Duration::from_millis(102));
    engine.poll(deadline);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let ack = parse_tcp_out(&out[0]);
    assert_eq!(ack.flags, ACK);
    assert_eq!(ack.ack, 1004);
    assert_eq!(ack.seq, server_next);
    // No repeated ACK after the timer fired.
    assert!(engine.next_deadline().is_none());
    engine.poll(Duration::from_millis(200));
    assert!(drain(&mut engine).is_empty());
}

#[test]
fn syn_after_close_reopens_on_local_stack_but_not_tunnel_mode() {
    for remote in [false, true] {
        let src = addr("10.0.0.1:1006");
        let dst = addr("10.0.0.2:80");
        let mut config = Config::local()
            .seed(66)
            .idle_timeout(None)
            .linger_timeout(Duration::from_secs(30));
        if remote {
            config = config
                .mode(xrustcore_tun::Mode::Remote)
                .accept_incoming(true);
        }
        let mut engine = Engine::new(config).unwrap();
        engine
            .input_packet(
                &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, &[], &[]),
                Duration::ZERO,
            )
            .unwrap();
        let synack = parse_tcp_out(&drain(&mut engine)[0]);
        let server_next = synack.seq + 1;
        engine
            .input_packet(
                &tcp_packet(src, dst, 1001, server_next, ACK, 0xffff, &[], &[]),
                Duration::from_millis(1),
            )
            .unwrap();
        let first = engine.accept_tcp().unwrap();
        first.stream.close();
        engine.poll(Duration::from_millis(2));
        let fin = parse_tcp_out(&drain(&mut engine)[0]);
        assert_eq!(fin.flags, FIN | ACK);
        // Peer ACKs the FIN but does not send its own; then reuses the 4-tuple
        // with a fresh SYN.
        engine
            .input_packet(
                &tcp_packet(src, dst, 1001, fin.seq + 1, ACK, 0xffff, &[], &[]),
                Duration::from_millis(3),
            )
            .unwrap();
        engine
            .input_packet(
                &tcp_packet(src, dst, 2000, 0, SYN, 0xffff, &[], &[]),
                Duration::from_millis(4),
            )
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let answer = parse_tcp_out(&out[0]);
        if remote {
            assert_eq!(answer.flags, ACK);
            assert_eq!(answer.ack, 1001);
            assert_eq!(engine.pending_tcp_accepts(), 0);
            assert_eq!(engine.tcp_connection_count(), 1);
        } else {
            assert_eq!(answer.flags, SYN | ACK);
            assert_eq!(answer.ack, 2001);
            engine
                .input_packet(
                    &tcp_packet(src, dst, 2001, answer.seq + 1, ACK, 0xffff, &[], &[]),
                    Duration::from_millis(5),
                )
                .unwrap();
            let second = engine.accept_tcp().expect("reopened connection");
            assert_eq!(second.source, src);
            assert_eq!(second.destination, dst);
            assert_eq!(engine.tcp_connection_count(), 1);
        }
    }
}
