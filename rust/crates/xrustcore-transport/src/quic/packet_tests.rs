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
    TransportConfig, VarInt, coding::Codec, crypto::rustls::QuicClientConfig,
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
    large: bool,
) -> Peer {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if large {
        // Force a multi-Initial ClientHello without depending on a PQ provider.
        tls.alpn_protocols = vec![vec![b'x'; 200]; 8];
    }
    let crypto = QuicClientConfig::try_from(tls).unwrap();
    let config = settings.client_config(Arc::new(crypto), rate);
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
        let event = self.endpoint.handle(
            now,
            self.conn.remote_address(),
            None,
            None,
            packet.into(),
            &mut Vec::new(),
        );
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
    let cert = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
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
            disable_chrome_parrot: true,
            disable_path_mtu_discovery: true,
            ..Default::default()
        },
        Profile::Hysteria,
    )
    .unwrap();
    let mut now = Instant::now();
    let mut client = client(&settings, roots, &rate, now, false);
    let initial = client.transmit(now, 1).unwrap();
    now += HALF_RTT;
    let addr = "127.0.0.1:1234".parse().unwrap();
    let Some(DatagramEvent::NewConnection(incoming)) =
        endpoint.handle(now, addr, None, None, initial[..].into(), &mut Vec::new())
    else {
        panic!("missing Initial")
    };
    let (handle, conn) = endpoint
        .accept(incoming, now, &mut Vec::new(), None)
        .unwrap();
    let mut server = Peer {
        endpoint,
        handle,
        conn,
    };
    for _ in 0..6 {
        server.deliver(now, &mut client);
        now += HALF_RTT;
        client.deliver(now, &mut server);
        now += HALF_RTT;
    }
    assert!(!client.conn.is_handshaking() && !server.conn.is_handshaking());
    assert_eq!(client.conn.min_rtt(), 2 * HALF_RTT);
    (client, server, now + HALF_RTT, rate)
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
        let id = peer.conn.streams().open(Dir::Bi).unwrap();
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
fn advertised_credit_tracks_consumption_rtt_and_both_limits() {
    for fast in [false, true] {
        let mut transport = TransportConfig::default();
        transport
            .stream_receive_window(16_384u32.into())
            .receive_window(16_384u32.into())
            .receive_window_limits(24_576u32.into(), 35_000u32.into());
        let (mut client, mut server, now, _) = pair(transport);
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

fn client_hello_params(mut hello: &[u8]) -> Vec<(u64, Vec<u8>)> {
    assert_eq!(hello.get_u8(), 1);
    assert_eq!(hello.get_uint(3) as usize, hello.len());
    hello.advance(2 + 32); // legacy_version, random
    for width in [1, 2, 1] {
        let len = hello.get_uint(width) as usize; // session ID, ciphers, compression
        hello.advance(len);
    }
    assert_eq!(hello.get_u16() as usize, hello.len());
    while hello.has_remaining() {
        let ty = hello.get_u16();
        let len = hello.get_u16() as usize;
        if ty == 0x39 {
            return super::parameters::decode_tlvs(&hello[..len]).unwrap();
        }
        hello.advance(len);
    }
    panic!("missing QUIC transport parameters")
}

#[test]
fn initial_wire_headers_and_chrome_crypto_frames() {
    for (chrome, large) in [(false, false), (true, false), (true, true)] {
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
        let mut client = client(&settings, roots, &Default::default(), now, large);
        let mut hello = Vec::new();
        let mut covered = Vec::new();
        for index in 0..if large { 2 } else { 1 } {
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
                if large && index == 0 {
                    let head = covered.iter().position(|&b| !b).unwrap();
                    assert!((55..87).contains(&head));
                    assert!(covered[0] && covered[covered.len() - 1]);
                }
            }
        }
        assert!(covered.iter().all(|&b| b));
        let mut params = client_hello_params(&hello);
        if chrome {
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
            assert!(!params.iter().any(|(id, _)| matches!(id, 17 | 32 | 0x3128)));
        }
    }
}
