//! Drive quinn-proto directly so packet boundaries, loss and monotonic time
//! are deterministic. These tests exercise the production controller factory.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes, BytesMut};
use quinn_proto::{
    Connection, ConnectionHandle, ConnectionId, DatagramEvent, Dir, Endpoint, ServerConfig, Side,
    TransportConfig, VarInt, coding::Codec,
};

use super::{Profile, QuicParams, Rate, Settings};

const HALF_RTT: Duration = Duration::from_millis(50);

struct Peer {
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
}

fn client(
    settings: &Settings,
    roots: rustls::RootCertStore,
    rate: &Arc<Rate>,
    now: Instant,
) -> Peer {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if settings.chrome(false) {
        tls.alpn_protocols = vec![b"h3".to_vec()];
    }
    let config = settings.client_config(Arc::new(tls), rate).unwrap();
    let mut endpoint = Endpoint::new(
        Arc::new(settings.endpoint(false).unwrap()),
        None,
        false,
        Some([1; 32]),
    );
    let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let (handle, conn) = endpoint.connect(now, config, addr, "loop.test").unwrap();
    Peer {
        endpoint,
        handle,
        conn,
    }
}

impl Peer {
    fn transmit(&mut self, now: Instant, batch: usize) -> Option<Vec<u8>> {
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        while let Some(event) = self.conn.poll_endpoint_events() {
            if let Some(reply) = self.endpoint.handle_event(self.handle, event) {
                self.conn.handle_event(reply);
            }
        }
        let mut buf = Vec::new();
        let tx = self.conn.poll_transmit(now, batch, &mut buf)?;
        assert_eq!(tx.size, buf.len());
        Some(buf)
    }

    fn receive(&mut self, now: Instant, packet: &[u8]) {
        self.receive_from(now, self.conn.remote_address(), packet);
    }

    fn receive_from(&mut self, now: Instant, from: SocketAddr, packet: &[u8]) {
        self.receive_at(now, from, None, packet);
    }

    fn receive_at(
        &mut self,
        now: Instant,
        from: SocketAddr,
        local: Option<std::net::IpAddr>,
        packet: &[u8],
    ) {
        let event = self
            .endpoint
            .handle(now, from, local, None, packet.into(), &mut Vec::new());
        let Some(DatagramEvent::ConnectionEvent(handle, event)) = event else {
            panic!("expected QUIC packet on existing connection");
        };
        assert_eq!(handle, self.handle);
        self.conn.handle_event(event);
        assert!(!self.conn.is_closed());
    }

    fn deliver(&mut self, now: Instant, other: &mut Self) {
        for _ in 0..100 {
            let Some(packet) = self.transmit(now, 1) else {
                return;
            };
            other.receive(now + HALF_RTT, &packet);
        }
        panic!("unbounded QUIC burst");
    }
}

fn pair(server_transport: TransportConfig) -> (Peer, Peer, Instant, Arc<Rate>) {
    handshake(server_transport, false)
}

fn handshake(
    server_transport: TransportConfig,
    chrome_retry: bool,
) -> (Peer, Peer, Instant, Arc<Rate>) {
    let cert = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    if chrome_retry {
        // Isolate QUIC Retry from the P-384 TLS HelloRetryRequest path.
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    if chrome_retry {
        tls.alpn_protocols = vec![b"h3".to_vec()];
    }
    let crypto = Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap());
    // A stock Quinn server would advertise grease_quic_bit. Use the
    // Hysteria parameters when checking the Chrome flight on the wire.
    let mut config = ServerConfig::with_crypto(if chrome_retry {
        Arc::new(super::parameters::Server::new(crypto))
    } else {
        crypto
    });
    config.direct_rebinding(chrome_retry);
    config.transport_config(Arc::new(server_transport));
    let mut endpoint = Endpoint::new(
        Default::default(),
        Some(Arc::new(config)),
        false,
        Some([2; 32]),
    );
    let rate = Arc::new(Rate::default());
    let settings = Settings::new(
        QuicParams {
            disable_chrome_parrot: !chrome_retry,
            disable_path_mtu_discovery: true,
            ..Default::default()
        },
        Profile::Hysteria,
    )
    .unwrap();
    let mut now = Instant::now();
    let mut client = client(&settings, roots, &rate, now);
    let initial = client.transmit(now, 1).unwrap();
    now += HALF_RTT;
    let addr = "127.0.0.1:1234".parse().unwrap();
    let Some(DatagramEvent::NewConnection(incoming)) =
        endpoint.handle(now, addr, None, None, initial[..].into(), &mut Vec::new())
    else {
        panic!("missing Initial")
    };
    let incoming = if chrome_retry {
        let mut retry = Vec::new();
        let tx = endpoint.retry(incoming, &mut retry).unwrap();
        assert_eq!(tx.destination, addr);
        assert_eq!(tx.size, retry.len());
        // The second packet of the original flight was already in transit.
        client.transmit(now - HALF_RTT, 1).unwrap();
        now += HALF_RTT;
        client.receive(now, &retry);
        assert_eq!(client.conn.min_rtt(), HALF_RTT * 2);
        let retried = client.transmit(now, 1).unwrap();
        now += HALF_RTT;
        let Some(DatagramEvent::NewConnection(incoming)) =
            endpoint.handle(now, addr, None, None, retried[..].into(), &mut Vec::new())
        else {
            panic!("missing retried Initial")
        };
        assert!(incoming.remote_address_validated());
        incoming
    } else {
        incoming
    };
    let (handle, conn) = endpoint
        .accept(incoming, now, &mut Vec::new(), None)
        .unwrap();
    let mut server = Peer {
        endpoint,
        handle,
        conn,
    };
    if chrome_retry {
        client.deliver(now - HALF_RTT, &mut server);
    }
    for round in 0..6 {
        server.deliver(now, &mut client);
        now += HALF_RTT;
        if chrome_retry && round == 0 {
            // Go's Chrome client sends Initial ACK, Handshake ACK and
            // Finished as three separate datagrams, even with GSO.
            let before = client.conn.stats().frame_tx;
            for (index, ty) in [0xc0, 0xe0, 0xe0].into_iter().enumerate() {
                let packet = client.transmit(now, 8).unwrap();
                assert_eq!(packet[0] & 0xf0, ty);
                if index == 0 {
                    assert_eq!(packet.len(), 1250);
                }
                let after = client.conn.stats().frame_tx;
                assert_eq!(after.acks - before.acks, (index + 1).min(2) as u64);
                assert_eq!(after.crypto - before.crypto, u64::from(index == 2));
                server.receive(now + HALF_RTT, &packet);
            }
        }
        client.deliver(now, &mut server);
        now += HALF_RTT;
    }
    assert!(!client.conn.is_handshaking() && !server.conn.is_handshaking());
    assert_eq!(client.conn.min_rtt(), 2 * HALF_RTT);
    (client, server, now + HALF_RTT, rate)
}

#[test]
fn chrome_retry_and_direct_rebinding_only_after_authentication() {
    let (mut client, mut server, now, _) = handshake(TransportConfig::default(), true);
    let original = server.conn.remote_address();
    let changed = "127.0.0.2:6789".parse().unwrap();
    assert!(!client.conn.has_0rtt());
    client.conn.force_key_update();
    let id = client.conn.streams().open(Dir::Bi).unwrap();
    client.conn.send_stream(id).write(b"data").unwrap();
    let packet = client.transmit(now, 1).unwrap();
    let mut invalid = packet.clone();
    *invalid.last_mut().unwrap() ^= 1;
    let local = Some("127.0.0.3".parse().unwrap());
    server.receive_at(now + HALF_RTT, changed, local, &invalid);
    assert_eq!(server.conn.remote_address(), original);
    assert_eq!(server.conn.local_ip(), None);
    server.receive_at(now + HALF_RTT, changed, local, &packet);
    assert_eq!(server.conn.remote_address(), changed);
    assert_eq!(server.conn.local_ip(), local);
    // Neither a replay from the old address nor forged ciphertext can move it back.
    server.receive_from(now + HALF_RTT, original, &packet);
    assert_eq!(server.conn.remote_address(), changed);
    assert_eq!(server.conn.local_ip(), local);
    server.deliver(now + HALF_RTT * 2, &mut client);
    assert_eq!(server.conn.stats().frame_tx.path_challenge, 0);
}

#[test]
fn initial_pto_starts_at_two_initial_rtts_and_backs_off() {
    for chrome in [true, false] {
        let settings = Settings::new(
            QuicParams {
                disable_chrome_parrot: !chrome,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        let now = Instant::now();
        let mut client = client(
            &settings,
            rustls::RootCertStore::empty(),
            &Default::default(),
            now,
        );
        let mtu = if chrome { 1250 } else { 1280 };
        for _ in 0..if chrome { 2 } else { 1 } {
            assert_eq!(client.transmit(now, 1).unwrap().len(), mtu);
        }
        assert!(client.transmit(now, 1).is_none());
        let first = now + Duration::from_millis(200);
        assert_eq!(client.conn.poll_timeout(), Some(first));
        assert!(
            client
                .transmit(first - Duration::from_nanos(1), 1)
                .is_none()
        );
        for _ in 0..2 {
            let before = client.conn.stats().frame_tx;
            assert_eq!(client.transmit(first, 1).unwrap().len(), mtu);
            if chrome {
                let after = client.conn.stats().frame_tx;
                assert!(after.crypto - before.crypto >= 2);
                assert!((2..=10).contains(&(after.ping - before.ping)));
            }
        }
        assert!(client.transmit(first, 1).is_none());
        assert_eq!(
            client.conn.poll_timeout(),
            Some(first + Duration::from_millis(400))
        );
        client.conn.handle_timeout(now + Duration::from_secs(5));
        assert!(client.conn.is_closed());
    }
}

#[test]
fn first_application_probe_repairs_a_lost_stream_tail() {
    let (mut client, mut server, now, _) = pair(TransportConfig::default());
    let id = client.conn.streams().open(Dir::Bi).unwrap();
    client.conn.send_stream(id).write(b"tail").unwrap();
    client.conn.send_stream(id).finish().unwrap();
    let _lost = client.transmit(now, 1).unwrap();
    let before = client.conn.stats();
    let deadline = client.conn.poll_timeout().unwrap();
    let probe = client.transmit(deadline, 1).unwrap();
    assert_eq!(probe[0] & 0x20, 0); // no spin bit
    let after = client.conn.stats();
    assert_eq!(after.frame_tx.stream, before.frame_tx.stream + 1);
    assert_eq!(after.path.congestion_events, before.path.congestion_events);
    server.receive(deadline + HALF_RTT, &probe);
    assert_eq!(server.conn.streams().accept(Dir::Bi), Some(id));
    let mut rx = server.conn.recv_stream(id);
    let mut chunks = rx.read(true).unwrap();
    assert_eq!(chunks.next(32).unwrap().unwrap().bytes, &b"tail"[..]);
    assert!(chunks.next(32).unwrap().is_none());
    let _ = chunks.finalize();
}

#[test]
fn spurious_ack_restores_reno_and_disables_packet_threshold() {
    let (mut client, mut server, now, _) = pair(TransportConfig::default());
    let window = client.conn.congestion_state().window();
    for round in 0..2 {
        let time = now + Duration::from_secs(round);
        let mut held = Vec::new();
        for i in 0..5 {
            client
                .conn
                .datagrams()
                .send(Bytes::from_static(b"short"), false)
                .unwrap();
            let packet = client.transmit(time, 1).unwrap();
            if i == 0 {
                held = packet;
            } else {
                server.receive(time + HALF_RTT, &packet);
            }
        }
        server.deliver(time + HALF_RTT, &mut client);
        assert_eq!(client.conn.stats().path.lost_packets, 1);
        if round == 0 {
            assert!(client.conn.congestion_state().window() < window);
            server.receive(time + HALF_RTT * 3, &held);
            server.deliver(time + HALF_RTT * 3, &mut client);
            assert_eq!(client.conn.congestion_state().window(), window);
        } else {
            // Delayed by two RTTs in round one: time threshold doubles
            // from 1/8 extra to 2/8, even with no new outstanding ACKs.
            let rtt = client.conn.rtt().max(2 * HALF_RTT);
            client.conn.handle_timeout(time + rtt * 9 / 8);
            assert_eq!(client.conn.stats().path.lost_packets, 1);
            client.conn.handle_timeout(time + rtt * 10 / 8);
            assert_eq!(client.conn.stats().path.lost_packets, 2);
        }
    }
}

#[test]
fn negotiated_pacer_limits_gso_and_schedules_the_next_full_packet() {
    for mode in ["brutal", "bbr"] {
        let (mut client, _, now, rate) = pair(TransportConfig::default());
        let params = QuicParams {
            congestion: mode.into(),
            brutal_up: 256_000,
            ..Default::default()
        };
        rate.negotiate(&params, false, 128_000);
        let id = client.conn.streams().open(Dir::Bi).unwrap();
        client.conn.send_stream(id).write(&[0x5a; 40_000]).unwrap();
        let mtu = 1280;
        // The Go bucket starts with ten packets at these rates. Even a
        // 32-segment transmit must stop at the exact end of that budget.
        assert_eq!(client.transmit(now, 32).unwrap().len(), 10 * mtu);
        let bps = client
            .conn
            .congestion_state()
            .metrics()
            .pacing_rate
            .unwrap()
            / 8;
        if mode == "brutal" {
            assert_eq!(bps, 128_000);
        } else {
            assert_eq!(bps, (2.885 * (32 * mtu * 10) as f64) as u64);
        }
        let interval = Duration::from_nanos(1_280_000_000_000u64.div_ceil(bps));
        let mut time = now;
        for _ in 0..3 {
            assert!(client.transmit(time, 32).is_none());
            time += interval;
            assert_eq!(client.conn.poll_timeout(), Some(time));
            assert!(
                client
                    .transmit(time - Duration::from_nanos(1), 32)
                    .is_none()
            );
            assert_eq!(client.transmit(time, 32).unwrap().len(), mtu);
        }
    }
}

#[test]
fn full_brutal_window_allows_due_acks_but_no_more_stream_data() {
    let (mut client, mut server, now, rate) = pair(TransportConfig::default());
    rate.negotiate(
        &QuicParams {
            brutal_up: 128_000,
            ..Default::default()
        },
        false,
        6400, // peer caps the window at 2 * 100 ms * 6400 B/s = one MTU
    );
    for peer in [&mut client, &mut server] {
        let id = peer.conn.streams().open(Dir::Uni).unwrap();
        peer.conn.send_stream(id).write(&[1; 8000]).unwrap();
    }
    // At exactly cwnd Go permits one more packet. Hold back both
    // packets so the server's own data cannot carry a reciprocal ACK.
    assert_eq!(client.transmit(now, 32).unwrap().len(), 2 * 1280);
    assert!(client.transmit(now, 1).is_none());
    server.deliver(now, &mut client);
    let before = client.conn.stats().frame_tx;
    let ack = client.transmit(now + HALF_RTT, 1).unwrap();
    let after = client.conn.stats().frame_tx;
    assert_eq!(after.acks, before.acks + 1);
    assert_eq!(after.stream, before.stream);
    server.receive(now + 2 * HALF_RTT, &ack);
    assert!(client.transmit(now + HALF_RTT, 1).is_none());
}

#[test]
fn datagram_queue_applies_backpressure_at_32_frames() {
    let (mut client, _, now, _) = pair(TransportConfig::default());
    let data = Bytes::from_static(b"small");
    let mut queue = client.conn.datagrams();
    for _ in 0..32 {
        queue.send(data.clone(), false).unwrap();
    }
    assert_eq!(queue.send_buffer_space(), 0);
    assert!(matches!(
        queue.send(data.clone(), false),
        Err(quinn_proto::SendDatagramError::Blocked(_))
    ));
    client.transmit(now, 1).unwrap();
    assert!(
        std::iter::from_fn(|| client.conn.poll())
            .any(|event| matches!(event, quinn_proto::Event::DatagramsUnblocked))
    );
    client.conn.datagrams().send(data, false).unwrap();
}

#[test]
fn one_ack_reports_exact_small_packet_losses_and_cuts_reno_before_growth() {
    for mode in ["brutal", "reno"] {
        let (mut client, mut server, now, rate) = pair(TransportConfig::default());
        rate.negotiate(
            &QuicParams {
                congestion: mode.into(),
                brutal_up: 2_000_000,
                ..Default::default()
            },
            false,
            0,
        );
        let before = client.conn.congestion_state().window();
        let (count, size, spacing) = if mode == "brutal" {
            (50, 50, Duration::ZERO)
        } else {
            (25, 1100, Duration::from_millis(3))
        };
        for i in 0..count {
            client
                .conn
                .datagrams()
                .send(Bytes::from(vec![1; size]), false)
                .unwrap();
            let packet = client.transmit(now + spacing * i, 1).unwrap();
            if i >= count / 5 {
                server.receive(now + 2 * HALF_RTT, &packet);
            }
        }
        // No server writes before all deliveries: these losses and ACKs
        // belong to one feedback event.
        server.deliver(now + 2 * HALF_RTT, &mut client);
        assert_eq!(client.conn.stats().path.lost_packets, u64::from(count / 5));
        let cc = client.conn.congestion_state();
        if mode == "brutal" {
            // Ten small losses occupy less than an MTU. Byte rounding would
            // miss the 50-sample threshold and leave the rate unchanged.
            assert_eq!(cc.metrics().pacing_rate, Some(2_500_000 * 8));
        } else {
            assert_eq!(cc.window(), (before as f64 * 0.7) as u64);
        }
    }
}

#[test]
fn loss_timer_contributes_one_sample_without_another_ack() {
    let (mut client, mut server, now, rate) = pair(TransportConfig::default());
    rate.negotiate(
        &QuicParams {
            brutal_up: 2_000_000,
            ..Default::default()
        },
        false,
        0,
    );
    for i in 0..50 {
        client
            .conn
            .datagrams()
            .send(Bytes::from_static(b"short"), false)
            .unwrap();
        let packet = client.transmit(now, 1).unwrap();
        // Just one newer packet: below the packet reordering threshold.
        if i != 48 {
            server.receive(now + HALF_RTT, &packet);
        }
    }
    server.deliver(now + HALF_RTT, &mut client);
    assert_eq!(client.conn.stats().path.lost_packets, 0);
    assert_eq!(rate.ack_rate(), 1.0); // 49 samples
    let timeout = client.conn.poll_timeout().unwrap();
    assert!(timeout > now + 2 * HALF_RTT);
    client.conn.handle_timeout(timeout);
    assert_eq!(client.conn.stats().path.lost_packets, 1);
    assert_eq!(rate.ack_rate(), 49.0 / 50.0);
}

#[test]
fn hysteria_clamps_go_tuning_limits_without_truncating_initial_credit() {
    let settings = Settings::new(
        QuicParams {
            max_incoming_streams: i64::MAX,
            max_stream_receive_window: u64::MAX,
            max_conn_receive_window: u64::MAX,
            init_stream_receive_window: 1 << 33,
            ..Default::default()
        },
        Profile::Hysteria,
    )
    .unwrap();
    assert_eq!(settings.incoming.unwrap().into_inner(), 1 << 60);
    assert_eq!(settings.max_stream_window, VarInt::MAX);
    assert_eq!(settings.window, VarInt::MAX);
    assert_eq!(
        settings.stream_receive_window_for(true).into_inner(),
        1 << 33
    );
    assert_eq!(
        settings.stream_receive_window_for(false).into_inner(),
        6 << 20
    );
}

#[test]
fn http3_go_receive_credit_and_large_stream_limits_on_wire() {
    let profiles = [
        Profile::Hysteria,
        Profile::Masque {
            keep_alive: None,
            connection_id_len: None,
        },
        Profile::Xhttp { keep_alive: None },
    ];
    for profile in profiles {
        let hysteria = matches!(profile, Profile::Hysteria);
        for (initial, maximum, limit, credit) in [
            (16_384, 24_576, 65_537, 16_384),
            (0, 16_384, 1 << 60, if hysteria { 8 << 20 } else { 2 << 20 }),
            (32_768, 16_384, 1 << 33, 32_768),
            (1 << 33, 1 << 34, 1 << 32, 1 << 33),
        ] {
            let connection = if initial > 1 << 30 { 1 << 35 } else { 0 };
            let settings = Settings::new(
                QuicParams {
                    init_stream_receive_window: initial,
                    max_stream_receive_window: maximum,
                    init_conn_receive_window: connection,
                    max_incoming_streams: limit,
                    ..Default::default()
                },
                profile,
            )
            .unwrap();
            let transport = settings.transport(true, &Arc::new(Rate::default()));
            let (mut client, mut server, now, _) =
                handshake(Arc::try_unwrap(transport).unwrap(), hysteria);
            let mut params = Vec::new();
            client
                .conn
                .crypto_session()
                .transport_parameters()
                .unwrap()
                .unwrap()
                .write(&mut params);
            let tlvs = super::parameters::decode_tlvs(&params).unwrap();
            for (id, expected) in [
                (4, connection.max(if hysteria { 20 << 20 } else { 3 << 20 })),
                (5, credit),
                (6, credit),
                (7, credit),
                (8, limit as u64),
                (9, 100),
            ] {
                let (_, value) = tlvs.iter().find(|(ty, _)| *ty == id).unwrap();
                assert_eq!(
                    VarInt::decode(&mut &value[..]).unwrap().into_inner(),
                    expected
                );
            }

            // Opening the second stream implicitly opens the first. Its
            // unallocated halves must still work when accepted out of order.
            let first = client.conn.streams().open(Dir::Bi).unwrap();
            let second = client.conn.streams().open(Dir::Bi).unwrap();
            client.conn.send_stream(second).write(b"x").unwrap();
            client.deliver(now, &mut server);
            assert_eq!(server.conn.streams().accept(Dir::Bi), Some(first));
            server.conn.send_stream(first).write(b"y").unwrap();
            assert_eq!(server.conn.streams().accept(Dir::Bi), Some(second));
        }
    }
}

#[test]
fn advertised_credit_tracks_consumption_rtt_and_both_limits() {
    for fast in [false, true] {
        let settings = Settings::new(
            QuicParams {
                init_stream_receive_window: 16_384,
                max_stream_receive_window: 24_576,
                init_conn_receive_window: 16_384,
                max_conn_receive_window: 35_000,
                ..Default::default()
            },
            Profile::Masque {
                keep_alive: None,
                connection_id_len: None,
            },
        )
        .unwrap();
        let transport = settings.transport(true, &Arc::new(Rate::default()));
        let (mut client, mut server, now, _) = pair(Arc::try_unwrap(transport).unwrap());
        let id = client.conn.streams().open(Dir::Bi).unwrap();
        let data = [1; 40_000];
        assert_eq!(client.conn.send_stream(id).write(&data).unwrap(), 16_384);
        client.deliver(now, &mut server);
        // More than Reno's initial ten-packet burst.
        client.deliver(now + Duration::from_millis(10), &mut server);
        let mut stream = server.conn.recv_stream(id);
        let mut chunks = stream.read(true).unwrap();
        let mut read = 0;
        while let Ok(Some(chunk)) = chunks.next(16_384) {
            read += chunk.bytes.len();
        }
        assert_eq!(read, 16_384);
        assert!(chunks.finalize().should_transmit());
        server.deliver(
            now + if fast {
                HALF_RTT + Duration::from_millis(10)
            } else {
                Duration::from_secs(1)
            },
            &mut client,
        );
        let stream_credit = client.conn.send_stream(id).write(&data).unwrap();
        assert_eq!(stream_credit, if fast { 24_576 } else { 16_384 });
        if fast {
            let other = client.conn.streams().open(Dir::Bi).unwrap();
            assert_eq!(
                client.conn.send_stream(other).write(&data).unwrap(),
                35_000 - 24_576
            );
        }
    }
}

#[test]
fn only_enabled_hysteria_servers_send_stateless_resets() {
    for (server, disabled) in [(true, false), (true, true), (false, false)] {
        let settings = Settings::new(
            QuicParams {
                disable_chrome_parrot: true,
                disable_stateless_reset: disabled,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        let mut endpoint = Endpoint::new(
            Arc::new(settings.endpoint(server).unwrap()),
            None,
            false,
            None,
        );
        let remote = "127.0.0.1:1234".parse().unwrap();
        let packet = BytesMut::from(&[0x40; 128][..]);
        let event = endpoint.handle(Instant::now(), remote, None, None, packet, &mut Vec::new());
        assert_eq!(
            matches!(event, Some(DatagramEvent::Response(_))),
            server && !disabled
        );
    }
}

fn check_chrome(hello: &xrustcore_utls::ClientHello<'_>) {
    // apernet/quic-go internal/handshake/chrome_client_hello.go, not
    // uTLS's TCP Chrome presets: no GREASE suite, curve or TLS version.
    assert!(hello.session_id.is_empty());
    assert_eq!(hello.server_name, Some("loop.test"));
    assert_eq!(hello.cipher_suites, [19, 1, 19, 2, 19, 3]);
    assert_eq!(hello.supported_versions, [0x0304]);
    let mut ids = hello.extensions.iter().map(|e| e.0).collect::<Vec<_>>();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [0, 10, 13, 16, 27, 43, 45, 51, 57, 17613, 0xca34, 0xfe0d]
    );
    let ext = |id| hello.extension(id).unwrap();
    assert_eq!(ext(10), [0, 8, 0x11, 0xec, 0, 29, 0, 23, 0, 24]);
    assert_eq!(
        ext(13),
        [0, 18, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1]
    );
    assert_eq!(ext(16), b"\0\x03\x02h3");
    assert_eq!(ext(17613), ext(16));
    assert_eq!(ext(27), [2, 0, 2]);
    assert_eq!(ext(45), [1, 1]);
    assert_eq!(
        hello
            .key_shares
            .iter()
            .map(|k| (k.group, k.data.len()))
            .collect::<Vec<_>>(),
        [(0x11ec, 1216), (29, 32)]
    );
    assert_eq!(ext(0xca34).len(), 186);
    let ech = ext(0xfe0d);
    assert_eq!(&ech[..5], [0, 0, 1, 0, 1]);
    assert_eq!(&ech[6..8], [0, 32]);
    assert!(matches!(ech[41], 144 | 176 | 208 | 240));
    assert_eq!(ech.len(), 42 + usize::from(ech[41]));
}

#[test]
fn initial_wire_headers_and_chrome_crypto_frames() {
    for chrome in [false, true] {
        let settings = Settings::new(
            QuicParams {
                disable_chrome_parrot: !chrome,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        let now = Instant::now();
        let cert = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut client = client(&settings, roots, &Default::default(), now);
        let mut hello = Vec::new();
        let mut covered = Vec::new();
        for index in 0..if chrome { 2 } else { 1 } {
            let mut packet = client.transmit(now, 1).unwrap();
            assert_eq!(packet.len(), if chrome { 1250 } else { 1280 });
            let len = packet[5] as usize;
            if chrome {
                assert_eq!(len, 8);
            } else {
                assert!((8..=20).contains(&len));
            }
            let dcid = ConnectionId::new(&packet[6..6 + len]);
            let scid_len = packet[6 + len] as usize;
            assert_eq!(scid_len, if chrome { 0 } else { 4 });
            let mut rest = &packet[7 + len + scid_len..];
            assert_eq!(VarInt::decode(&mut rest).unwrap().into_inner(), 0);
            assert_eq!(
                VarInt::decode(&mut rest).unwrap().into_inner(),
                rest.len() as u64
            );
            let pn_offset = packet.len() - rest.len();
            let keys = client
                .conn
                .crypto_session()
                .initial_keys(&dcid, Side::Client);
            keys.header.local.decrypt(pn_offset, &mut packet);
            let pn_len = (packet[0] & 3) as usize + 1;
            // The first half of the oversized hello leaves 40..625 bytes
            // of padding. Chrome sizes PN 2 against that smaller unit.
            assert_eq!(pn_len, if chrome && index == 0 { 1 } else { 2 });
            let pn = (&packet[pn_offset..]).get_uint(pn_len);
            assert_eq!(pn, u64::from(chrome) + index);
            let (header, payload) = packet.split_at(pn_offset + pn_len);
            let mut body = BytesMut::from(payload);
            keys.packet.local.decrypt(pn, header, &mut body).unwrap();
            let (mut crypto, mut pings, mut padding) = (0, 0, 0);
            while body.has_remaining() {
                match body.get_u8() {
                    0 => padding += 1,
                    1 => pings += 1,
                    6 => {
                        crypto += 1;
                        let start = VarInt::decode(&mut body).unwrap().into_inner() as usize;
                        let len = VarInt::decode(&mut body).unwrap().into_inner() as usize;
                        hello.resize(hello.len().max(start + len), 0);
                        covered.resize(hello.len(), false);
                        assert!(!covered[start..start + len].contains(&true));
                        covered[start..start + len].fill(true);
                        body.copy_to_slice(&mut hello[start..start + len]);
                    }
                    ty => panic!("unexpected Initial frame {ty}"),
                }
            }
            if chrome {
                assert!(crypto >= 2 && (2..=10).contains(&pings) && padding > 0);
                if index == 0 {
                    let head = covered.iter().position(|&b| !b).unwrap();
                    assert!((55..87).contains(&head));
                    assert!(covered[0] && covered[covered.len() - 1]);
                }
            }
        }
        assert!(covered.iter().all(|&b| b));
        let hello = xrustcore_utls::parse_client_hello(&hello).unwrap();
        let mut params = super::parameters::decode_tlvs(hello.extension(57).unwrap()).unwrap();
        if chrome {
            check_chrome(&hello);
            params.sort_unstable_by_key(|p| p.0);
            let (id, value) = params.pop().unwrap();
            assert!(id >= 1 << 30 && id % 31 == 27 && value.len() < 16);
            assert_eq!(
                params.iter().map(|p| p.0).collect::<Vec<_>>(),
                [1, 3, 4, 5, 6, 7, 8, 9, 15, 17, 32, 0x3128]
            );
            assert!(params[8].1.is_empty());
            assert_eq!(params[9].1.len(), 12);
            assert_eq!(&params[9].1[..4], &1u32.to_be_bytes());
            assert_eq!(params[11].1, b"ORIG");
        } else {
            assert!(params.iter().any(|(id, value)| *id == 8 && value == &[0]));
            assert!(hello.extension(0xca34).is_none());
            assert!(hello.extension(0xfe0d).is_none());
            assert!(!params.iter().any(|(id, _)| matches!(id, 17 | 32 | 0x3128)));
        }
    }
}
