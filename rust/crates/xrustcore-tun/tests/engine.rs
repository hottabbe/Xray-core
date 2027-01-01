mod common;

use std::time::Duration;

use common::*;
use xrustcore_tun::{Config, Engine};

fn drain(engine: &mut Engine) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(packet) = engine.poll_transmit() {
        out.push(packet);
    }
    out
}

#[test]
fn sack_retransmits_across_sequence_wrap_and_retries_a_lost_head_once() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    // This seed places the passive ISN five bytes before the sequence wraps.
    let mut engine = Engine::new(Config::local().seed(0x6b8e_d1c9_e1c4_d1f5)).unwrap();
    engine
        .input_packet(
            &tcp_packet(
                src,
                dst,
                1000,
                0,
                SYN,
                65535,
                &[2, 4, 0, 1, 4, 2, 0, 0],
                &[],
            ),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let base = synack.seq.wrapping_add(1);
    assert_eq!(base, u32::MAX - 4);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 65535, &[], &[]),
            Duration::from_millis(10),
        )
        .unwrap();
    let stream = engine.accept_tcp().unwrap().stream;
    let data: Vec<u8> = (0..96).collect();
    assert_eq!(stream.try_write(&data).unwrap(), data.len());
    engine.poll(Duration::from_millis(11));
    let sent = drain(&mut engine);
    assert_eq!(sent.len(), 2);
    assert_eq!(parse_tcp_out(&sent[0]).payload, data[..48], "Go MSS floor");
    let tail = parse_tcp_out(&sent[1]);
    let sack = xrustcore_tun::tcp::encode_sack_option(&[(tail.seq, tail.seq + 48)]).unwrap();
    let duplicate = tcp_packet(src, dst, 1001, base, ACK, 65535, &sack, &[]);
    for (millis, expected) in [(12, 1), (50, 1), (80, 0)] {
        engine
            .input_packet(&duplicate, Duration::from_millis(millis))
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), expected, "at {millis}ms");
        if let Some(packet) = out.first() {
            let retransmit = parse_tcp_out(packet);
            assert_eq!(retransmit.seq, base);
            assert_eq!(retransmit.payload, data[..48]);
        }
    }
}

#[test]
fn out_of_order_fin_waits_for_missing_data_inside_the_receive_window() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(77).receive_window(32)).unwrap();
    let peer = u32::MAX - 3;
    engine
        .input_packet(
            &tcp_packet(src, dst, peer - 1, 0, SYN, 65535, &[], &[]),
            Duration::ZERO,
        )
        .unwrap();
    let base = parse_tcp_out(&drain(&mut engine)[0]).seq.wrapping_add(1);
    let now = Duration::from_millis(1);
    engine
        .input_packet(&tcp_packet(src, dst, peer, base, ACK, 65535, &[], &[]), now)
        .unwrap();
    let stream = engine.accept_tcp().unwrap().stream;
    for fin_seq in [peer.wrapping_add(6), peer.wrapping_add(33)] {
        engine
            .input_packet(
                &tcp_packet(src, dst, fin_seq, base, FIN | ACK, 65535, &[], &[]),
                now,
            )
            .unwrap();
        assert_eq!(parse_tcp_out(&drain(&mut engine)[0]).ack, peer);
    }
    engine
        .input_packet(
            &tcp_packet(src, dst, peer, base, ACK, 65535, &[], b"012345"),
            now,
        )
        .unwrap();
    assert_eq!(
        parse_tcp_out(&drain(&mut engine)[0]).ack,
        peer.wrapping_add(7)
    );
    let mut read = [0; 8];
    assert_eq!(stream.try_read(&mut read).unwrap(), 6);
    assert_eq!(&read[..6], b"012345");
    assert_eq!(stream.try_read(&mut read).unwrap(), 0);
}

#[test]
fn server_handshake_options_and_half_close_go_golden() {
    let cases: [(&str, &str, &[u8], &[u8]); 5] = [
        ("10.0.0.1:1234", "10.0.0.2:80", &[], &[2, 4, 5, 0xb4]),
        (
            "10.0.0.1:1234",
            "10.0.0.2:80",
            &[2, 4, 2, 0, 4, 2, 1, 3, 3, 7, 0, 0],
            &[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5],
        ),
        (
            "[fd00::1]:1234",
            "[fd00::2]:80",
            &[2, 4, 5, 0xa0, 1, 3, 3, 7],
            &[2, 4, 5, 0xa0, 1, 3, 3, 5],
        ),
        (
            "10.0.0.1:1234",
            "10.0.0.2:80",
            &[2, 4, 5, 0xb4, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0],
            &[2, 4, 5, 0xb4],
        ),
        (
            "10.0.0.1:1234",
            "10.0.0.2:80",
            // Ignore the short MSS, take the SACK and WS, then stop at
            // the truncated timestamp without throwing away the SYN.
            &[2, 3, 0, 4, 2, 3, 3, 30, 8, 10, 0, 0],
            &[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5],
        ),
    ];
    for (index, (src, dst, options, expected)) in cases.into_iter().enumerate() {
        let src = addr(src);
        let dst = addr(dst);
        let mut engine = Engine::new(Config::local().seed(100 + index as u64)).unwrap();
        engine
            .input_packet(
                &tcp_packet(src, dst, 1000, 0, SYN, 0xffff, options, &[]),
                Duration::ZERO,
            )
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1, "case {index}");
        let synack = parse_tcp_out(&out[0]);
        assert_eq!(synack.source, dst);
        assert_eq!(synack.destination, src);
        assert_eq!(synack.version, if src.is_ipv4() { 4 } else { 6 });
        assert_eq!(synack.flags, SYN | ACK);
        assert_eq!(synack.ack, 1001);
        assert_eq!(synack.window, 0xffff);
        assert_eq!(synack.options_raw, expected, "case {index}");
        let server_seq = synack.seq;
        let server_next = server_seq.wrapping_add(1);

        engine
            .input_packet(
                &tcp_packet(src, dst, 1001, server_next, ACK, 0xffff, &[], &[]),
                Duration::from_millis(1),
            )
            .unwrap();
        let accepted = engine.accept_tcp().expect("accepted");
        assert_eq!(accepted.source, src);
        assert_eq!(accepted.destination, dst);
        assert_eq!(accepted.stream.remote_addr(), src);
        assert_eq!(accepted.stream.local_addr(), dst);
        assert_eq!(engine.tcp_connection_count(), 1);

        // Peer sends abc + FIN; server acknowledges at once and reads data + EOF.
        engine
            .input_packet(
                &tcp_packet(
                    src,
                    dst,
                    1001,
                    server_next,
                    ACK | PSH | FIN,
                    0xffff,
                    &[],
                    b"abc",
                ),
                Duration::from_millis(2),
            )
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1, "case {index}: fin ack");
        let ack = parse_tcp_out(&out[0]);
        assert_eq!(ack.flags, ACK);
        assert_eq!(ack.ack, 1005);
        assert_eq!(ack.seq, server_next);
        let mut buf = [0u8; 16];
        assert_eq!(accepted.stream.try_read(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(accepted.stream.try_read(&mut buf).unwrap(), 0);
        engine.poll(Duration::from_millis(3));
        assert!(drain(&mut engine).is_empty());

        // Server writes while the peer half is still open.
        assert_eq!(accepted.stream.try_write(b"def").unwrap(), 3);
        engine.poll(Duration::from_millis(4));
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let data = parse_tcp_out(&out[0]);
        assert_eq!(data.flags, ACK | PSH);
        assert_eq!(data.seq, server_next);
        assert_eq!(data.ack, 1005);
        assert_eq!(data.payload, b"def");

        // Close sends FIN after queued data.
        accepted.stream.close();
        engine.poll(Duration::from_millis(5));
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let fin = parse_tcp_out(&out[0]);
        assert_eq!(fin.flags, FIN | ACK);
        assert_eq!(fin.seq, server_next + 3);
        assert_eq!(fin.ack, 1005);

        // Peer acknowledges data + FIN, then its own FIN is already received:
        // connection is forgotten.
        engine
            .input_packet(
                &tcp_packet(src, dst, 1005, server_next + 4, ACK, 65535, &[], &[]),
                Duration::from_millis(6),
            )
            .unwrap();
        assert!(drain(&mut engine).is_empty());
        engine.poll(Duration::from_millis(7));
        assert_eq!(engine.tcp_connection_count(), 0, "case {index}");

        // A late ACK for the forgotten connection is refused with RST(seq=ack).
        engine
            .input_packet(
                &tcp_packet(src, dst, 1005, server_next + 4, ACK, 0xffff, &[], &[]),
                Duration::from_millis(8),
            )
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let rst = parse_tcp_out(&out[0]);
        assert_eq!(rst.flags, RST);
        assert_eq!(rst.seq, server_next + 4);
    }
}

#[test]
fn dial_syn_and_ack_go_golden_v4_v6() {
    type Case<'a> = (&'a str, &'a str, &'a [u8], &'a [u8], u16);
    let cases: [Case<'_>; 2] = [
        (
            "10.0.0.1:80",
            "10.0.0.2",
            &[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5],
            &[2, 4, 2, 0, 4, 2, 1, 3, 3, 7, 0, 0],
            8192,
        ),
        (
            "[fd00::1]:80",
            "fd00::2",
            &[2, 4, 5, 0xa0, 1, 1, 4, 2, 1, 3, 3, 5],
            &[],
            65535,
        ),
    ];
    for (index, (remote, local, expected_syn, synack_options, expected_window)) in
        cases.into_iter().enumerate()
    {
        let remote = addr(remote);
        let local_ip: std::net::IpAddr = local.parse().unwrap();
        let mut engine = Engine::new(
            Config::local()
                .address("10.0.0.2".parse().unwrap())
                .address("fd00::2".parse().unwrap())
                .seed(200 + index as u64),
        )
        .unwrap();
        let stream = engine.dial_tcp(remote, Duration::ZERO).unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let syn = parse_tcp_out(&out[0]);
        assert_eq!(syn.flags, SYN);
        assert_eq!(syn.window, 0xffff);
        assert_eq!(syn.source.ip(), local_ip);
        assert!(syn.source.port() >= 32768);
        assert_eq!(syn.destination, remote);
        assert_eq!(syn.options_raw, expected_syn, "case {index}");
        assert!(stream.connect_result().is_none());

        // Peer answers SYN-ACK.
        engine
            .input_packet(
                &tcp_packet(
                    remote,
                    syn.source,
                    1000,
                    syn.seq.wrapping_add(1),
                    SYN | ACK,
                    65535,
                    synack_options,
                    &[],
                ),
                Duration::from_millis(2),
            )
            .unwrap();
        engines_ack(&mut engine, |ack| {
            assert_eq!(ack.flags, ACK);
            assert_eq!(ack.seq, syn.seq.wrapping_add(1));
            assert_eq!(ack.ack, 1001);
            assert_eq!(ack.window, expected_window, "case {index}");
            assert!(ack.options_raw.is_empty());
        });
        assert_eq!(stream.connect_result(), Some(Ok(())));

        assert_eq!(stream.try_write(b"abc").unwrap(), 3);
        engine.poll(Duration::from_millis(4));
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let data = parse_tcp_out(&out[0]);
        assert_eq!(data.flags, ACK | PSH);
        assert_eq!(data.seq, syn.seq.wrapping_add(1));
        assert_eq!(data.payload, b"abc");
        let client_next = data.seq.wrapping_add(3);
        // Peer acks the data (ACK for another SYN-like unreachable is ignored below).
        engine
            .input_packet(
                &tcp_packet(remote, syn.source, 1001, client_next, ACK, 65535, &[], &[]),
                Duration::from_millis(5),
            )
            .unwrap();
        assert!(drain(&mut engine).is_empty());

        // Peer sends data; reader consumption triggers the delayed ACK.
        engine
            .input_packet(
                &tcp_packet(
                    remote,
                    syn.source,
                    1001,
                    client_next,
                    ACK | PSH,
                    65535,
                    &[],
                    b"def",
                ),
                Duration::from_millis(6),
            )
            .unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(stream.try_read(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"def");
        engine.poll(Duration::from_millis(7));
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let ack = parse_tcp_out(&out[0]);
        assert_eq!(ack.flags, ACK);
        assert_eq!(ack.ack, 1004);

        // Close: FIN, peer ACK and FIN, connection forgotten.
        stream.close();
        engine.poll(Duration::from_millis(8));
        let out = drain(&mut engine);
        let fin = parse_tcp_out(&out[0]);
        assert_eq!(fin.flags, FIN | ACK);
        assert_eq!(fin.seq, client_next);
        let client_after_fin = client_next.wrapping_add(1);
        engine
            .input_packet(
                &tcp_packet(
                    remote,
                    syn.source,
                    1004,
                    client_after_fin,
                    FIN | ACK,
                    65535,
                    &[],
                    &[],
                ),
                Duration::from_millis(9),
            )
            .unwrap();
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let fin_ack = parse_tcp_out(&out[0]);
        assert_eq!(fin_ack.flags, ACK);
        assert_eq!(fin_ack.ack, 1005);
        engine.poll(Duration::from_millis(10));
        assert_eq!(engine.tcp_connection_count(), 0, "case {index}");
    }
}

fn engines_ack(engine: &mut Engine, check: impl FnOnce(OutSegment)) {
    let out = drain(engine);
    assert_eq!(out.len(), 1);
    check(parse_tcp_out(&out[0]));
}

#[test]
fn out_of_order_reassembly_and_sack_go_golden() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(Config::local().seed(300)).unwrap();
    engine
        .input_packet(
            &tcp_packet(
                src,
                dst,
                1000,
                0,
                SYN,
                0xffff,
                &[2, 4, 5, 0xb4, 4, 2, 0, 0],
                &[],
            ),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let base = 1001u32;
    let server_next = synack.seq.wrapping_add(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, base, server_next, ACK, 0xffff, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = engine.accept_tcp().expect("accepted");
    let mut now = Duration::from_millis(2);
    let mut send_and_check_sack = |payload: &[u8], seq: u32, expected_ack: u32, blocks: &[u32]| {
        engine
            .input_packet(
                &tcp_packet(src, dst, seq, server_next, ACK, 0x8000, &[], payload),
                now,
            )
            .unwrap();
        now += Duration::from_millis(1);
        let out = drain(&mut engine);
        assert_eq!(out.len(), 1);
        let ack = parse_tcp_out(&out[0]);
        assert_eq!(ack.flags, ACK);
        assert_eq!(ack.ack, expected_ack);
        let mut expected = Vec::new();
        if !blocks.is_empty() {
            expected.extend_from_slice(&[1u8, 1, 5, (2 + 4 * blocks.len()) as u8]);
            for edge in blocks {
                expected.extend_from_slice(&edge.to_be_bytes());
            }
        }
        assert_eq!(ack.options_raw, expected);
    };

    // "abc" is lost; "ghi", then "mno", then "def" arrive out of order.
    send_and_check_sack(b"ghi", base + 6, base, &[base + 6, base + 9]);
    send_and_check_sack(
        b"mno",
        base + 12,
        base,
        &[base + 12, base + 15, base + 6, base + 9],
    );
    send_and_check_sack(
        b"def",
        base + 3,
        base,
        &[base + 3, base + 9, base + 12, base + 15],
    );
    // Duplicate overlapping segment changes nothing.
    send_and_check_sack(
        b"defg",
        base + 3,
        base,
        &[base + 3, base + 9, base + 12, base + 15],
    );
    // Filling the hole advances the cumulative ACK and leaves one SACK block.
    send_and_check_sack(b"abc", base, base + 9, &[base + 12, base + 15]);
    let mut received = Vec::new();
    let mut buf = [0u8; 32];
    loop {
        match accepted.stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("read failed: {error}"),
        }
    }
    assert_eq!(received, b"abcdefghi");
    // Next in-order segment merges the held "mno" and is acknowledged without SACK.
    send_and_check_sack(b"jklm", base + 9, base + 15, &[]);
    received.clear();
    loop {
        match accepted.stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("read failed: {error}"),
        }
    }
    assert_eq!(received, b"jklmno");
}

#[test]
fn retransmit_on_sack_loss_and_rto() {
    let src = addr("10.0.0.1:1234");
    let dst = addr("10.0.0.2:80");
    let mut engine = Engine::new(
        Config::local()
            .seed(400)
            .rto_initial(Duration::from_millis(100))
            .rto_min(Duration::from_millis(50)),
    )
    .unwrap();
    engine
        .input_packet(
            &tcp_packet(
                src,
                dst,
                1000,
                0,
                SYN,
                0xffff,
                &[2, 4, 0, 100, 4, 2, 0, 0],
                &[],
            ),
            Duration::ZERO,
        )
        .unwrap();
    let synack = parse_tcp_out(&drain(&mut engine)[0]);
    let base = synack.seq.wrapping_add(1);
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base, ACK, 0xffff, &[], &[]),
            Duration::from_millis(1),
        )
        .unwrap();
    let accepted = engine.accept_tcp().expect("accepted");
    let mut now = Duration::from_millis(2);
    let sent: Vec<u8> = (0..450).map(|i| (i * 7 + 3) as u8).collect();
    assert_eq!(accepted.stream.try_write(&sent).unwrap(), 450);
    engine.poll(now);
    now += Duration::from_millis(1);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 5);
    for (i, packet) in out.iter().enumerate() {
        let seg = parse_tcp_out(packet);
        assert_eq!(seg.seq, base + 100 * i as u32);
        let expected_len = if i == 4 { 50 } else { 100 };
        assert_eq!(seg.payload.len(), expected_len);
        assert_eq!(seg.payload, sent[100 * i..100 * i + expected_len]);
        let expected_flags = if i == 4 { ACK | PSH } else { ACK };
        assert_eq!(seg.flags, expected_flags);
    }
    // Peer ACKs the first segment and SACKs bytes relative 200..350 (last 150 bytes).
    let mut sack = vec![1u8, 1, 5, 10];
    sack.extend_from_slice(&(base + 300).to_be_bytes());
    sack.extend_from_slice(&(base + 450).to_be_bytes());
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base + 100, ACK, 0xffff, &sack, &[]),
            now,
        )
        .unwrap();
    now += Duration::from_millis(1);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 2, "fast retransmit of the two lost segments");
    let first = parse_tcp_out(&out[0]);
    let second = parse_tcp_out(&out[1]);
    assert_eq!(first.seq, base + 100);
    assert_eq!(first.payload, sent[100..200]);
    assert_eq!(second.seq, base + 200);
    assert_eq!(second.payload, sent[200..300]);
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());

    // Repeating the same SACK does not retransmit again.
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base + 100, ACK, 0xffff, &sack, &[]),
            now,
        )
        .unwrap();
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());

    // ACK advances over the first retransmitted segment, SACK still covers 300..450.
    let mut sack2 = vec![1u8, 1, 5, 10];
    sack2.extend_from_slice(&(base + 300).to_be_bytes());
    sack2.extend_from_slice(&(base + 450).to_be_bytes());
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base + 200, ACK, 0xffff, &sack2, &[]),
            now,
        )
        .unwrap();
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    // The estimated RTO is two 100 ms ticks for this test's small minimum.
    now = engine.next_deadline().expect("first RTO tick armed");
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    now = engine.next_deadline().expect("second RTO tick armed");
    engine.poll(now);
    let out = drain(&mut engine);
    assert_eq!(out.len(), 1);
    let retransmitted = parse_tcp_out(&out[0]);
    assert_eq!(retransmitted.seq, base + 200);
    assert_eq!(retransmitted.payload, sent[200..300]);
    assert_eq!(retransmitted.flags, ACK);

    // Final ACK catches up with everything; no more output even after a long wait.
    engine
        .input_packet(
            &tcp_packet(src, dst, 1001, base + 450, ACK, 0xffff, &[], &[]),
            now,
        )
        .unwrap();
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    now += Duration::from_millis(600);
    engine.poll(now);
    assert!(drain(&mut engine).is_empty());
    assert_eq!(engine.tcp_connection_count(), 1);
}
