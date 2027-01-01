use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::{TypedMessage, xray::proxy::tun as tun_proto};
use xrustcore_runtime::{Runtime, TunFlowAdmission};
use xrustcore_tun::{
    Config as StackConfig, MemoryTun, MultiQueueDevice, Stack,
    checksum::{internet_checksum, transport_checksum_v6, verify_checksum, verify_transport_v6},
    icmp::{
        ICMP_CODE_PORT_UNREACHABLE, ICMP_DESTINATION_UNREACHABLE, parse_icmp_echo, parse_icmp_error,
    },
    ip::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, build_ip_packet, parse_ip_packet},
    tcp::{TCP_ACK, TCP_SYN, TcpFlags, build_tcp_segment, parse_tcp_segment},
    udp::{build_udp_datagram, parse_udp_datagram},
};

const LIMIT: Duration = Duration::from_secs(20);

fn settings() -> Value {
    json!({
        "name": "xrtun",
        "mtu": 1400,
        "gateway": ["10.0.0.1/24", "fd00::1/64"],
        "dns": ["192.0.2.53"]
    })
}

fn freedom(port: u16) -> Value {
    json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": {
            "redirect": format!("127.0.0.1:{port}"),
            "firewall": [{"action": "allow"}]
        }
    })
}

fn base_config(settings: Value, outbounds: Value) -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "tun", "protocol": "tun", "settings": settings}],
        "outbounds": outbounds
    })
}

async fn pump(from: MemoryTun, to: MemoryTun) {
    while let Ok(packet) = from.recv_outbound().await {
        if to.inject(packet).await.is_err() {
            break;
        }
    }
}

struct Harness {
    runtime: Runtime,
    client: Option<Stack>,
    client_tun: Option<MemoryTun>,
    runtime_tun: MemoryTun,
    pumps: Vec<JoinHandle<()>>,
}

impl Harness {
    async fn start(config: Value, client_addrs: Vec<IpAddr>) -> Self {
        Self::start_with(config, client_addrs, 1400, |_| {}).await
    }

    async fn start_with<F: FnOnce(&Runtime)>(
        config: Value,
        client_addrs: Vec<IpAddr>,
        mtu: usize,
        configure: F,
    ) -> Self {
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let runtime_tun = MemoryTun::new(4096);
        runtime
            .attach_tun_device("tun", runtime_tun.clone())
            .unwrap();
        configure(&runtime);
        let (client, client_tun, pumps) = if client_addrs.is_empty() {
            (None, None, Vec::new())
        } else {
            let client_tun = MemoryTun::new(4096);
            let mut stack = StackConfig::local()
                .mtu(mtu)
                .seed(0x2222_3333)
                .idle_timeout(None);
            for address in client_addrs {
                stack = stack.address(address);
            }
            let client = Stack::start(stack, client_tun.clone()).unwrap();
            let pumps = vec![
                tokio::spawn(pump(client_tun.clone(), runtime_tun.clone())),
                tokio::spawn(pump(runtime_tun.clone(), client_tun.clone())),
            ];
            (Some(client), Some(client_tun), pumps)
        };
        runtime.start().await.unwrap();
        assert!(runtime.local_addrs().is_empty());
        Self {
            runtime,
            client,
            client_tun,
            runtime_tun,
            pumps,
        }
    }

    fn client(&self) -> &Stack {
        self.client.as_ref().unwrap()
    }

    async fn stop(self) {
        timeout(LIMIT, self.runtime.shutdown())
            .await
            .unwrap()
            .unwrap();
        for pump in &self.pumps {
            pump.abort();
        }
        if let Some(client) = &self.client {
            timeout(LIMIT, client.close()).await.unwrap();
        }
        for pump in self.pumps {
            let _ = pump.await;
        }
        if let Some(tun) = &self.client_tun {
            tun.close();
        }
        self.runtime_tun.close();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_tun_vnet_gro_and_multiqueue_roundtrip() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = spawn_echo(echo);
        let runtime = Runtime::from_config_value(&ConfigValue::Json(base_config(
            settings(),
            json!([freedom(echo_addr.port())]),
        )))
        .unwrap();
        let q1 = MemoryTun::with_vnet_hdr(4096);
        let q2 = MemoryTun::with_vnet_hdr(4096);
        runtime
            .attach_tun_device("tun", MultiQueueDevice::new(vec![q1.clone(), q2.clone()]))
            .unwrap();
        runtime.start().await.unwrap();

        let client_tun = MemoryTun::with_vnet_hdr(4096);
        let client = Stack::start(
            StackConfig::local()
                .mtu(1400)
                .seed(0x5151)
                .address("10.0.0.2".parse().unwrap())
                .idle_timeout(None)
                .egress_gro(true),
            client_tun.clone(),
        )
        .unwrap();
        let gso_seen = Arc::new(AtomicUsize::new(0));
        let q1_packets = Arc::new(AtomicUsize::new(0));
        let q2_packets = Arc::new(AtomicUsize::new(0));
        let to_runtime = {
            let q1 = q1.clone();
            let q2 = q2.clone();
            let from = client_tun.clone();
            let gso_seen = gso_seen.clone();
            tokio::spawn(async move {
                let mut toggle = false;
                while let Ok(packet) = from.recv_outbound_tun_packet().await {
                    if packet.header.is_some() {
                        gso_seen.fetch_add(1, Ordering::Relaxed);
                    }
                    let target = if toggle { &q1 } else { &q2 };
                    toggle = !toggle;
                    if target.inject_tun_packet(packet).await.is_err() {
                        break;
                    }
                }
            })
        };
        let pump_queue = |queue: MemoryTun, to: MemoryTun, count: Arc<AtomicUsize>| {
            tokio::spawn(async move {
                while let Ok(packet) = queue.recv_outbound_tun_packet().await {
                    count.fetch_add(1, Ordering::Relaxed);
                    if to.inject_tun_packet(packet).await.is_err() {
                        break;
                    }
                }
            })
        };
        let from_q1 = pump_queue(q1.clone(), client_tun.clone(), q1_packets.clone());
        let from_q2 = pump_queue(q2.clone(), client_tun.clone(), q2_packets.clone());

        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        let echoed = tcp_echo_roundtrip(&client, target, &payload).await;
        assert!(echoed == payload, "echo mismatch over vnet multi-queue TUN");
        assert!(
            gso_seen.load(Ordering::Relaxed) > 0,
            "client egress GRO should produce GSO superpackets for the runtime TUN"
        );
        assert!(
            q1_packets.load(Ordering::Relaxed) > 0 && q2_packets.load(Ordering::Relaxed) > 0,
            "runtime egress should use both queues"
        );
        timeout(LIMIT, client.close()).await.unwrap();
        runtime.shutdown().await.unwrap();
        for pump in [to_runtime, from_q1, from_q2] {
            pump.abort();
        }
        q1.close();
        q2.close();
        client_tun.close();
        echo_task.abort();
    })
    .await
    .unwrap();
}

fn spawn_echo(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    tasks.spawn(async move {
                        let (mut reader, mut writer) = stream.split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        let _ = writer.shutdown().await;
                    });
                }
            }
        }
    })
}

fn spawn_immediate_echo(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(size) => {
                            if stream.write_all(&buffer[..size]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    })
}

fn spawn_udp_echo(socket: UdpSocket) -> JoinHandle<()> {
    let counter = Arc::new(Mutex::new(0usize));
    spawn_udp_echo_counted(socket, counter)
}

fn spawn_udp_echo_counted(socket: UdpSocket, counter: Arc<Mutex<usize>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            *counter.lock().unwrap() += 1;
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    })
}

async fn tcp_echo_roundtrip(client: &Stack, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = timeout(LIMIT, client.dial_tcp(target))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(LIMIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn raw_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let datagram = build_udp_datagram(src.ip(), dst.ip(), src.port(), dst.port(), payload).unwrap();
    build_ip_packet(src.ip(), dst.ip(), PROTO_UDP, &datagram).unwrap()
}

fn raw_tcp(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let segment = build_tcp_segment(
        src.ip(),
        dst.ip(),
        src.port(),
        dst.port(),
        seq,
        ack,
        TcpFlags(flags),
        65_535,
        &[],
        payload,
    )
    .unwrap();
    build_ip_packet(src.ip(), dst.ip(), PROTO_TCP, &segment).unwrap()
}

fn raw_icmp_echo(src: IpAddr, dst: IpAddr, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let (protocol, request) = if src.is_ipv6() {
        (PROTO_ICMPV6, 128u8)
    } else {
        (PROTO_ICMP, 8u8)
    };
    let mut message = vec![request, 0, 0, 0];
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    let checksum = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) if protocol == PROTO_ICMP => internet_checksum(&message),
        (IpAddr::V6(src), IpAddr::V6(dst)) => transport_checksum_v6(src, dst, protocol, &message),
        _ => unreachable!(),
    };
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    build_ip_packet(src, dst, protocol, &message).unwrap()
}

#[test]
fn config_validation_and_protocol_tun_accepted_before_start() {
    let valid = base_config(settings(), json!([freedom(9)]));
    Runtime::from_config_value(&ConfigValue::Json(valid.clone())).unwrap();

    // Minimal/empty settings are accepted by Go's Build defaults.
    Runtime::from_config_value(&ConfigValue::Json(base_config(
        json!({}),
        json!([{"protocol": "blackhole"}]),
    )))
    .unwrap();

    for bad in [
        base_config(json!({"mtu": 67}), json!([{"protocol": "blackhole"}])),
        base_config(
            json!({"gateway": ["10.0.0.1"]}),
            json!([{"protocol": "blackhole"}]),
        ),
        base_config(
            json!({"dns": ["not-an-ip"]}),
            json!([{"protocol": "blackhole"}]),
        ),
        base_config(
            json!({"autoSystemRoutingTable": ["0.0.0.0/33"]}),
            json!([{"protocol": "blackhole"}]),
        ),
        base_config(
            json!({"name": "this-name-is-too-long"}),
            json!([{"protocol": "blackhole"}]),
        ),
        base_config(
            json!({"guid": "bad-guid"}),
            json!([{"protocol": "blackhole"}]),
        ),
        base_config(json!("not-an-object"), json!([{"protocol": "blackhole"}])),
    ] {
        assert!(Runtime::from_config_value(&ConfigValue::Json(bad)).is_err());
    }

    // Raw protobuf configs bypass the JSON schema and are validated by runtime.
    let built = build_config(&ConfigValue::Json(valid)).unwrap();
    Runtime::from_proto(&built).unwrap();
    let mut invalid = built.clone();
    let mut raw = invalid.inbound[0]
        .proxy_settings
        .clone()
        .unwrap()
        .unpack::<tun_proto::Config>()
        .unwrap();
    raw.mtu = 10;
    invalid.inbound[0].proxy_settings = Some(TypedMessage::pack(&raw));
    assert!(Runtime::from_proto(&invalid).is_err());

    let mut invalid = built.clone();
    let mut raw = invalid.inbound[0]
        .proxy_settings
        .clone()
        .unwrap()
        .unpack::<tun_proto::Config>()
        .unwrap();
    raw.gateway = vec!["10.0.0.1".into()];
    invalid.inbound[0].proxy_settings = Some(TypedMessage::pack(&raw));
    assert!(Runtime::from_proto(&invalid).is_err());

    let mut invalid = built;
    let mut raw = invalid.inbound[0]
        .proxy_settings
        .clone()
        .unwrap()
        .unpack::<tun_proto::Config>()
        .unwrap();
    raw.dns = vec!["dns.example".into()];
    invalid.inbound[0].proxy_settings = Some(TypedMessage::pack(&raw));
    assert!(Runtime::from_proto(&invalid).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_e2e_large_parallel_half_close_rst_ipv6() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = spawn_echo(echo);

        let rst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rst_addr = rst_listener.local_addr().unwrap();
        let (rst_accepted_tx, rst_accepted_rx) = oneshot::channel();
        let rst_task = tokio::spawn(async move {
            let (mut stream, _) = rst_listener.accept().await.unwrap();
            let _ = rst_accepted_tx.send(());
            let mut byte = [0u8; 1];
            let _ = timeout(Duration::from_secs(5), stream.read(&mut byte)).await;
        });

        let half_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let half_addr = half_listener.local_addr().unwrap();
        let half_task = tokio::spawn(async move {
            let (mut stream, _) = half_listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request".as_slice());
            stream.write_all(b"response").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut config = base_config(
            json!({
                "name": "xrtun",
                "mtu": 1200,
                "gateway": ["10.0.0.1/24", "fd00::1/64"]
            }),
            json!([
                freedom(echo_addr.port()),
                {
                    "tag": "rst",
                    "protocol": "freedom",
                    "settings": {
                        "redirect": rst_addr.to_string(),
                        "firewall": [{"action": "allow"}]
                    }
                },
                {
                    "tag": "half",
                    "protocol": "freedom",
                    "settings": {
                        "redirect": half_addr.to_string(),
                        "firewall": [{"action": "allow"}]
                    }
                }
            ]),
        );
        config["routing"] = json!({"rules": [
            {"port": "82", "outboundTag": "rst"},
            {"port": "83", "outboundTag": "half"}
        ]});
        let harness = Harness::start(
            config,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                "fd00::2".parse().unwrap(),
            ],
        )
        .await;
        let client = harness.client();
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();

        assert_eq!(
            tcp_echo_roundtrip(client, target, b"hello tun").await,
            b"hello tun".as_slice()
        );

        // Large transfer with MTU 1200 on both sides and an echo server that
        // reads to EOF before replying (half-close in both directions).
        let large: Vec<u8> = (0..384 * 1024).map(|i| (i % 251) as u8).collect();
        let response = tcp_echo_roundtrip(client, target, &large).await;
        assert_eq!(response.len(), large.len());
        assert!(response == large, "large echo mismatch");

        // Several parallel TCP connections through one TUN handler.
        let mut tasks = JoinSet::new();
        for id in 0..4usize {
            let client = client.clone();
            tasks.spawn(async move {
                let payload: Vec<u8> = (0..64 * 1024)
                    .map(|i| ((i + id * 17) % 251) as u8)
                    .collect();
                let response = tcp_echo_roundtrip(&client, target, &payload).await;
                assert!(response == payload, "parallel echo {id} mismatch");
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }

        // Server waits for client FIN, then sends its response and closes.
        let half_target: SocketAddr = "203.0.113.10:83".parse().unwrap();
        let mut stream = timeout(LIMIT, client.dial_tcp(half_target))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        timeout(LIMIT, stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"response".as_slice());
        timeout(LIMIT, half_task).await.unwrap().unwrap();

        // IPv6 target through the same TUN inbound.
        let v6_target: SocketAddr = "[2001:db8::9]:80".parse().unwrap();
        assert_eq!(
            tcp_echo_roundtrip(client, v6_target, b"hello ipv6").await,
            b"hello ipv6".as_slice()
        );

        // Aborting a TUN TCP stream sends RST and closes the outbound relay.
        let rst_target: SocketAddr = "203.0.113.10:82".parse().unwrap();
        let rst_stream = timeout(LIMIT, client.dial_tcp(rst_target))
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), rst_accepted_rx)
            .await
            .unwrap()
            .unwrap();
        rst_stream.abort();
        drop(rst_stream);
        timeout(Duration::from_secs(5), rst_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tcp_echo_roundtrip(client, target, b"still alive").await,
            b"still alive".as_slice()
        );

        harness.stop().await;
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_full_cone_multiple_destinations_and_stats() {
    timeout(LIMIT, async {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_task = spawn_udp_echo(udp);
        let mut config = base_config(settings(), json!([freedom(udp_addr.port())]));
        config["stats"] = json!({});
        config["policy"] = json!({
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        });
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let client = harness.client();
        let socket = client.dial_udp().await.unwrap();
        let targets = [
            "203.0.113.10:53".parse::<SocketAddr>().unwrap(),
            "203.0.113.20:54".parse::<SocketAddr>().unwrap(),
            "203.0.113.21:55".parse::<SocketAddr>().unwrap(),
        ];
        let payloads: [Vec<u8>; 3] = [vec![1u8; 64], vec![2u8; 32], vec![3u8; 48]];
        let mut total = 0usize;
        for (target, payload) in targets.iter().zip(&payloads) {
            assert_eq!(
                socket.send_to(payload, *target).await.unwrap(),
                payload.len()
            );
            let (reply, from) = timeout(Duration::from_secs(5), socket.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, *target);
            assert_eq!(&reply, payload);
            total += payload.len();
        }
        let stats = harness.runtime.stats().unwrap().snapshot();
        assert_eq!(stats["inbound>>>tun>>>traffic>>>uplink"], total as i64);
        assert_eq!(stats["inbound>>>tun>>>traffic>>>downlink"], total as i64);
        assert_eq!(stats["outbound>>>direct>>>traffic>>>uplink"], total as i64);
        assert_eq!(
            stats["outbound>>>direct>>>traffic>>>downlink"],
            total as i64
        );
        drop(socket);
        harness.stop().await;
        udp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_full_cone_routes_socks_once_and_preserves_reply_sources() {
    use xrustcore_net::{Destination, Network, Port};
    use xrustcore_proxy::socks::{decode_udp_packet, encode_udp_packet};

    timeout(LIMIT, async {
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let control_port = control.local_addr().unwrap().port();
        let relay_port = relay.local_addr().unwrap().port().to_be_bytes();
        let target: SocketAddr = "203.0.113.10:53".parse().unwrap();
        let next: SocketAddr = "203.0.113.11:5353".parse().unwrap();
        let responder: SocketAddr = "198.51.100.20:5353".parse().unwrap();
        let mut utp_syn = [0; 20];
        utp_syn[0] = 0x41;
        let proxy = tokio::spawn(async move {
            let (mut stream, _) = control.accept().await.unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut associate = [0; 10];
            stream.read_exact(&mut associate).await.unwrap();
            assert_eq!(&associate[..4], &[5, 3, 0, 1]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]])
                .await
                .unwrap();
            let mut buf = [0; 256];
            let ip_source = Destination::new(
                Network::Udp,
                responder.ip().into(),
                Port::new(responder.port()),
            )
            .unwrap();
            let domain_source = Destination::new(
                Network::Udp,
                xrustcore_net::Address::Domain("reply.example".into()),
                Port::new(5353),
            )
            .unwrap();
            let mut association = None;
            for (expected, data, from) in [
                (target, utp_syn.as_slice(), ip_source),
                (next, b"request", domain_source),
            ] {
                let (len, peer) = relay.recv_from(&mut buf).await.unwrap();
                assert_eq!(*association.get_or_insert(peer), peer);
                let (destination, payload) = decode_udp_packet(&buf[..len]).unwrap();
                assert_eq!(destination.socket_addr(), Some(expected));
                assert_eq!(payload, data);
                let mut reply = Vec::new();
                encode_udp_packet(&from, b"reply", &mut reply).unwrap();
                relay.send_to(&reply, peer).await.unwrap();
            }
            // Keep the UDP association alive until runtime shutdown.
            let _ = stream.read(&mut buf).await;
        });
        let mut config = base_config(
            settings(),
            json!([
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "relay", "protocol": "socks",
                    "settings": {"address": "127.0.0.1", "port": control_port}}
            ]),
        );
        config["inbounds"][0]["settings"]["userLevel"] = json!(7);
        config["inbounds"][0]["sniffing"] = json!({"enabled": true});
        config["routing"] = json!({"rules": [
            {"type": "field", "network": "udp", "port": 53, "userLevel": 7,
                "protocol": ["bittorrent"], "inboundTag": ["tun"], "outboundTag": "relay"},
            {"type": "field", "network": "udp", "port": 5353, "outboundTag": "block"},
        ]});
        config["stats"] = json!({});
        config["policy"] = json!({"system": {
            "statsInboundUplink": true, "statsInboundDownlink": true,
            "statsOutboundUplink": true, "statsOutboundDownlink": true
        }});
        let harness = Harness::start(config, vec!["10.0.0.2".parse().unwrap()]).await;
        let socket = harness.client().dial_udp().await.unwrap();
        for (destination, data, reply_source) in [
            (target, utp_syn.as_slice(), responder),
            (next, b"request", target),
        ] {
            socket.send_to(data, destination).await.unwrap();
            let (reply, from) = socket.recv_from().await.unwrap();
            assert_eq!(reply, b"reply");
            assert_eq!(from, reply_source);
        }
        let other_flow = harness.client().dial_udp().await.unwrap();
        other_flow.send_to(b"request", next).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), other_flow.recv_from())
                .await
                .is_err()
        );
        let stats = harness.runtime.stats().unwrap().snapshot();
        assert_eq!(stats["inbound>>>tun>>>traffic>>>uplink"], 34);
        assert_eq!(stats["inbound>>>tun>>>traffic>>>downlink"], 10);
        assert_eq!(stats["outbound>>>relay>>>traffic>>>uplink"], 27);
        assert_eq!(stats["outbound>>>relay>>>traffic>>>downlink"], 10);
        assert_eq!(stats["outbound>>>block>>>traffic>>>uplink"], 0);
        harness.stop().await;
        proxy.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sniffing_routing_user_level_and_flow_admission() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = spawn_immediate_echo(echo);
        let mut config = base_config(
            settings(),
            json!([freedom(echo_addr.port()), {"tag": "blocked", "protocol": "blackhole"}]),
        );
        config["inbounds"][0]["settings"]["userLevel"] = json!(7);
        config["inbounds"][0]["sniffing"] = json!({
            "enabled": true,
            "destOverride": ["http"]
        });
        config["routing"] = json!({"rules": [
            {"domain": ["full:blocked.test"], "outboundTag": "blocked"},
            {"port": "81", "outboundTag": "blocked"}
        ]});
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let client = harness.client();
        let target: SocketAddr = "203.0.113.20:80".parse().unwrap();

        let blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
        let mut stream = timeout(LIMIT, client.dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(blocked).await.unwrap();
        let _ = stream.shutdown().await;
        let mut response = Vec::new();
        let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut response)).await;
        assert_ne!(response, blocked.as_slice());

        let allowed = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
        assert_eq!(
            tcp_echo_roundtrip(client, target, allowed).await,
            allowed.as_slice()
        );

        // The port rule matches before/independent of HTTP sniffing.
        let port81: SocketAddr = "203.0.113.20:81".parse().unwrap();
        let mut stream = timeout(LIMIT, client.dial_tcp(port81))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(allowed).await.unwrap();
        let _ = stream.shutdown().await;
        let mut response = Vec::new();
        let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut response)).await;
        assert_ne!(response, allowed.as_slice());

        harness.stop().await;
        echo_task.abort();

        // Flow admission is checked before dispatch, can change at runtime,
        // and only applies to its own handler.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(SocketAddr, SocketAddr)>::new()));
        let allow = Arc::new(AtomicBool::new(false));
        let seen_cb = seen.clone();
        let allow_cb = allow.clone();
        let admission: TunFlowAdmission = Arc::new(move |source, destination| {
            seen_cb.lock().unwrap().push((source, destination));
            allow_cb.load(Ordering::SeqCst)
        });
        let config = base_config(settings(), json!([freedom(listener_addr.port())]));
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        runtime
            .set_tun_flow_admission("tun", Some(admission))
            .unwrap();
        let runtime_tun = MemoryTun::new(1024);
        runtime
            .attach_tun_device("tun", runtime_tun.clone())
            .unwrap();
        runtime.start().await.unwrap();
        let client_tun = MemoryTun::new(4096);
        let client = Stack::start(
            StackConfig::local()
                .address(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                .seed(7)
                .idle_timeout(None),
            client_tun.clone(),
        )
        .unwrap();
        let p1 = tokio::spawn(pump(client_tun.clone(), runtime_tun.clone()));
        let p2 = tokio::spawn(pump(runtime_tun.clone(), client_tun.clone()));
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        let _ = timeout(Duration::from_secs(2), client.dial_tcp(target)).await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while seen.lock().unwrap().is_empty() && Instant::now() < deadline {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(
            timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "denied flow reached outbound"
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].1, target);
            assert_eq!(seen[0].0.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
            assert!(seen[0].0.port() >= 1024);
        }
        allow.store(true, Ordering::SeqCst);
        let echo_task = spawn_immediate_echo(listener);
        assert_eq!(
            tcp_echo_roundtrip(&client, target, b"admitted").await,
            b"admitted".as_slice()
        );
        runtime.set_tun_flow_admission("tun", None).unwrap();
        runtime.shutdown().await.unwrap();
        p1.abort();
        p2.abort();
        client.close().await;
        client_tun.close();
        runtime_tun.close();
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn icmp_echo_and_hray_reject_udp443() {
    timeout(LIMIT, async {
        // Enabled through the Go flag name.
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_count = Arc::new(Mutex::new(0usize));
        let udp_task = spawn_udp_echo_counted(udp, udp_count.clone());
        let config = {
            let mut config = base_config(settings(), json!([freedom(udp_addr.port())]));
            config["env"] = json!({"hray.icmp.reject443": "true"});
            config
        };
        let harness = Harness::start(config, vec![]).await;
        let src: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
        harness
            .runtime_tun
            .inject(raw_udp(src, dst, b"quic-ish"))
            .await
            .unwrap();
        let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip_packet(&out).unwrap();
        assert_eq!(ip.version, 4);
        assert_eq!(ip.protocol, PROTO_ICMP);
        assert_eq!(ip.source, dst.ip());
        assert_eq!(ip.destination, src.ip());
        assert!(verify_checksum(ip.payload));
        let error = parse_icmp_error(ip.payload, false).unwrap();
        assert_eq!(
            (error.icmp_type, error.code),
            (ICMP_DESTINATION_UNREACHABLE, ICMP_CODE_PORT_UNREACHABLE)
        );
        assert_eq!(&error.quoted[12..16], &[10, 0, 0, 2]);
        assert_eq!(&error.quoted[16..20], &[203, 0, 113, 10]);
        assert_eq!(
            u16::from_be_bytes([error.quoted[20], error.quoted[21]]),
            12345
        );
        assert_eq!(
            u16::from_be_bytes([error.quoted[22], error.quoted[23]]),
            443
        );
        sleep(Duration::from_millis(80)).await;
        assert_eq!(*udp_count.lock().unwrap(), 0);

        // ICMPv4 echo reply.
        let echo_src: IpAddr = "10.0.0.2".parse().unwrap();
        let echo_dst: IpAddr = "203.0.113.5".parse().unwrap();
        harness
            .runtime_tun
            .inject(raw_icmp_echo(echo_src, echo_dst, 0x1234, 7, b"ping-v4"))
            .await
            .unwrap();
        let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip_packet(&out).unwrap();
        assert_eq!(ip.protocol, PROTO_ICMP);
        assert_eq!(ip.source, echo_dst);
        assert_eq!(ip.destination, echo_src);
        assert!(verify_checksum(ip.payload));
        let echo = parse_icmp_echo(ip.payload, false).unwrap().unwrap();
        assert!(echo.reply);
        assert_eq!(echo.identifier, 0x1234);
        assert_eq!(echo.sequence, 7);
        assert_eq!(echo.payload, b"ping-v4".as_slice());

        // Hray rejects UDP/443 only: TCP SYN to port 443 is accepted and
        // answered by the stack.
        let tcp_src: SocketAddr = "10.0.0.2:23456".parse().unwrap();
        let tcp_dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
        harness
            .runtime_tun
            .inject(raw_tcp(tcp_src, tcp_dst, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip_packet(&out).unwrap();
        assert_eq!(ip.protocol, PROTO_TCP);
        assert_eq!(ip.source, tcp_dst.ip());
        assert_eq!(ip.destination, tcp_src.ip());
        let segment = parse_tcp_segment(ip.payload).unwrap();
        assert_eq!(segment.source_port, 443);
        assert_eq!(segment.destination_port, 23456);
        assert_eq!(
            segment.flags.bits() & (TCP_SYN | TCP_ACK),
            TCP_SYN | TCP_ACK
        );
        harness.stop().await;
        udp_task.abort();

        // ICMPv6 echo reply.
        let harness = Harness::start(
            base_config(settings(), json!([{"protocol": "blackhole"}])),
            vec![],
        )
        .await;
        let echo_src: IpAddr = "fd00::2".parse().unwrap();
        let echo_dst: IpAddr = "2001:db8::5".parse().unwrap();
        harness
            .runtime_tun
            .inject(raw_icmp_echo(echo_src, echo_dst, 0xabcd, 9, b"ping-v6"))
            .await
            .unwrap();
        let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip_packet(&out).unwrap();
        assert_eq!(ip.protocol, PROTO_ICMPV6);
        assert_eq!(ip.source, echo_dst);
        assert_eq!(ip.destination, echo_src);
        assert!(verify_transport_v6(
            "2001:db8::5".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            PROTO_ICMPV6,
            ip.payload
        ));
        let echo = parse_icmp_echo(ip.payload, true).unwrap().unwrap();
        assert!(echo.reply);
        assert_eq!(echo.payload, b"ping-v6".as_slice());
        harness.stop().await;

        // The xray.hray alias and exact "true" check; a false value lets UDP/443
        // reach the outbound normally.
        for (key, value, reject) in [
            ("xray.hray.icmp.reject443", "true", true),
            ("hray.icmp.reject443", "false", false),
        ] {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_addr = udp.local_addr().unwrap();
            let udp_count = Arc::new(Mutex::new(0usize));
            let udp_task = spawn_udp_echo_counted(udp, udp_count.clone());
            let mut config = base_config(settings(), json!([freedom(udp_addr.port())]));
            config["env"] = json!({key: value});
            let harness = Harness::start(config, vec![]).await;
            harness
                .runtime_tun
                .inject(raw_udp(src, dst, b"quic-ish"))
                .await
                .unwrap();
            let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip_packet(&out).unwrap();
            if reject {
                assert_eq!(ip.protocol, PROTO_ICMP);
                let error = parse_icmp_error(ip.payload, false).unwrap();
                assert_eq!((error.icmp_type, error.code), (3, 3));
                sleep(Duration::from_millis(80)).await;
                assert_eq!(*udp_count.lock().unwrap(), 0);
            } else {
                assert_eq!(ip.protocol, PROTO_UDP);
                let datagram = parse_udp_datagram(ip.payload).unwrap();
                assert_eq!(datagram.source_port, 443);
                assert_eq!(datagram.destination_port, 12345);
                assert_eq!(datagram.payload, b"quic-ish".as_slice());
                assert_eq!(*udp_count.lock().unwrap(), 1);
            }
            harness.stop().await;
            udp_task.abort();
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hray_uplink_pacing_is_wired_through_tun_env() {
    timeout(LIMIT, async {
        for key in ["hray.uplink.kibps", "xray.hray.uplink.kibps"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let (ready_tx, ready_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = ready_tx.send(());
                let started = Instant::now();
                let mut received = vec![0u8; expected.len()];
                stream.read_exact(&mut received).await.unwrap();
                let elapsed = started.elapsed();
                assert!(received == expected);
                stream.write_all(&received).await.unwrap();
                stream.shutdown().await.unwrap();
                elapsed
            });
            let mut config = base_config(settings(), json!([freedom(addr.port())]));
            config["env"] = json!({key: "64"});
            let harness = Harness::start_with(
                config,
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                1400,
                |_| {},
            )
            .await;
            let client = harness.client();
            let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
            let mut stream = timeout(LIMIT, client.dial_tcp(target))
                .await
                .unwrap()
                .unwrap();
            timeout(Duration::from_secs(5), ready_rx)
                .await
                .unwrap()
                .unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let elapsed = timeout(LIMIT, server).await.unwrap().unwrap();
            let mut reply = Vec::new();
            timeout(LIMIT, stream.read_to_end(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, payload);
            // 16 KiB at 64 KiB/s with an 8 KiB burst needs ~125 ms.
            assert!(
                elapsed >= Duration::from_millis(100),
                "{key}: 16 KiB passed pacing in {elapsed:?}"
            );
            harness.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_idle_shutdown_rollback_and_tun_fd_error() {
    timeout(LIMIT, async {
        // Policy connectionIdle for the TUN user level closes an idle flow.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let mut buffer = [0u8; 16];
            let _ = timeout(Duration::from_secs(5), stream.read(&mut buffer)).await;
        });
        let mut config = base_config(
            json!({
                "name": "xrtun",
                "mtu": 1400,
                "gateway": ["10.0.0.1/24"],
                "userLevel": 5
            }),
            json!([freedom(addr.port())]),
        );
        config["policy"] = json!({"levels": {"5": {"connIdle": 1}}});
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let client = harness.client();
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        let mut stream = timeout(LIMIT, client.dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), accepted_rx)
            .await
            .unwrap()
            .unwrap();
        let started = Instant::now();
        let mut byte = [0u8; 1];
        let result = timeout(Duration::from_secs(4), stream.read(&mut byte))
            .await
            .expect("idle TUN connection was not closed");
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "unexpected idle read result: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "idle timeout took too long"
        );
        harness.stop().await;
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();

        // Rollback after a later inbound fails to bind closes the TUN stack
        // and device, and leaves no local addresses.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let mut config = base_config(settings(), json!([{"protocol": "blackhole"}]));
        config["inbounds"].as_array_mut().unwrap().push(json!({
            "tag": "socks",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": occupied_port,
            "settings": {}
        }));
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let tun = MemoryTun::new(64);
        runtime.attach_tun_device("tun", tun.clone()).unwrap();
        assert!(runtime.start().await.is_err());
        assert!(tun.is_closed());
        assert!(runtime.local_addrs().is_empty());
        drop(occupied);

        // xray.tun.fd is detected and requires the safe descriptor API.
        let mut config = base_config(settings(), json!([{"protocol": "blackhole"}]));
        config["env"] = json!({"xray.tun.fd": "99"});
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let error = runtime.start().await.unwrap_err().to_string();
        assert!(error.contains("xray.tun.fd"), "{error}");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_packets_are_ignored_without_breaking_runtime() {
    timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = spawn_echo(echo);
        let config = base_config(settings(), json!([freedom(echo_addr.port())]));
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        assert_eq!(
            tcp_echo_roundtrip(harness.client(), target, b"before").await,
            b"before".as_slice()
        );
        for packet in [
            Vec::new(),
            vec![0u8],
            vec![0x45],
            vec![0x75; 64],
            vec![
                0x45, 0, 0, 100, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 203, 0, 113, 10,
            ],
            {
                let mut packet = raw_tcp(
                    "10.0.0.2:1".parse().unwrap(),
                    "203.0.113.10:80".parse().unwrap(),
                    1,
                    0,
                    TCP_SYN | TCP_ACK,
                    b"",
                );
                packet.truncate(30);
                packet
            },
            {
                let mut packet = raw_udp(
                    "10.0.0.2:1".parse().unwrap(),
                    "203.0.113.10:53".parse().unwrap(),
                    b"bad",
                );
                packet[24..26].copy_from_slice(&0xffffu16.to_be_bytes());
                packet
            },
            vec![0xff; 1500],
        ] {
            harness.runtime_tun.inject(packet).await.unwrap();
        }
        sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tcp_echo_roundtrip(harness.client(), target, b"still works").await,
            b"still works".as_slice()
        );
        harness.stop().await;
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_tun_fd_handles_packet_queue_descriptor() {
    timeout(LIMIT, async {
        let (peer, sock) = tokio::net::UnixDatagram::pair().unwrap();
        let sock = sock.into_std().unwrap();
        let fd: std::os::fd::OwnedFd = sock.into();
        let config = base_config(settings(), json!([{"protocol": "blackhole"}]));
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        runtime.attach_tun_fd("tun", fd).unwrap();
        runtime.start().await.unwrap();
        let src: IpAddr = "10.0.0.2".parse().unwrap();
        let dst: IpAddr = "203.0.113.5".parse().unwrap();
        peer.send(&raw_icmp_echo(src, dst, 1, 2, b"fd"))
            .await
            .unwrap();
        let mut buffer = vec![0u8; 65_536];
        let size = timeout(Duration::from_secs(2), peer.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip_packet(&buffer[..size]).unwrap();
        assert_eq!(ip.protocol, PROTO_ICMP);
        let echo = parse_icmp_echo(ip.payload, false).unwrap().unwrap();
        assert!(echo.reply);
        assert_eq!(echo.payload, b"fd".as_slice());
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hray_udp443_icmp_debug_log_is_one_line_per_rejected_packet() {
    timeout(LIMIT, async {
        let directory = tempfile::tempdir().unwrap();
        let log_path = directory.path().join("tun.log");
        let mut config = base_config(settings(), json!([freedom(9)]));
        config["env"] = json!({
            "hray.icmp.reject443": "true",
            "hray.uplink.kibps": "64",
        });
        config["log"] = json!({
            "loglevel": "debug",
            "access": "none",
            "error": log_path.to_str().unwrap(),
        });
        let harness = Harness::start(config, vec![]).await;
        let src: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
        for _ in 0..2 {
            harness
                .runtime_tun
                .inject(raw_udp(src, dst, b"quic"))
                .await
                .unwrap();
            let out = timeout(Duration::from_secs(2), harness.runtime_tun.recv_outbound())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parse_ip_packet(&out).unwrap().protocol, PROTO_ICMP);
        }
        harness.stop().await;
        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            contents
                .lines()
                .filter(|line| line.contains("hray.udp443.icmp"))
                .count(),
            2,
            "{contents}"
        );
        assert!(
            contents.contains("[Debug] proxy/tun: hray.udp443.icmp"),
            "{contents}"
        );
        assert!(
            contents.contains("[Debug] proxy/tun: hray.icmp.reject443"),
            "{contents}"
        );
        assert!(
            contents.contains("[Debug] proxy/tun: hray.uplink.pacing kib_per_sec=64"),
            "{contents}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_tcp_dial_timeout_logs_last_stage_and_keeps_error() {
    timeout(LIMIT, async {
        let directory = tempfile::tempdir().unwrap();
        let log_path = directory.path().join("tun-dial.log");
        let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            let (_socket, _) = stall.accept().await.unwrap();
            // Keep the socket open without a TLS ServerHello until the test stops.
            sleep(Duration::from_secs(10)).await;
        });
        let mut config = base_config(
            settings(),
            json!([{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "address": stall_addr.ip().to_string(),
                    "port": stall_addr.port(),
                    "id": "11111111-1111-1111-1111-111111111111",
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost"}
                }
            }]),
        );
        config["policy"] = json!({"levels": {"0": {"handshake": 1}}});
        config["log"] = json!({
            "loglevel": "debug",
            "access": "none",
            "error": log_path.to_str().unwrap(),
        });
        let harness = Harness::start(config, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]).await;
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        let mut stream = timeout(LIMIT, harness.client().dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        let _ = stream.write_all(b"hello").await;
        let mut byte = [0u8; 1];
        let _ = timeout(Duration::from_secs(3), stream.read(&mut byte)).await;
        harness.stop().await;
        stall_task.abort();
        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(
            contents.contains("dial stage=tun.tcp status=timeout timeout_ms=1000"),
            "{contents}"
        );
        assert!(
            contents.contains("last=stage=tls status=start phase=handshake"),
            "{contents}"
        );
        assert!(
            contents.contains("dial stage=tcp status=ok transport=tcp"),
            "{contents}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_directional_timeouts_close_half_closed_tun_tcp() {
    timeout(LIMIT, async {
        // DownlinkOnly: TUN half-closes, server keeps the reply side open and
        // sends nothing; the flow must close after ~1s, not connIdle=10s.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (eof_tx, eof_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            let _ = eof_tx.send(received);
            // Keep the write side open without issuing another read: after
            // the peer FIN, read() would return 0 immediately and drop the
            // connection, masking the DownlinkOnly timer.
            sleep(Duration::from_secs(5)).await;
            drop(stream);
        });
        let mut config = base_config(settings(), json!([freedom(addr.port())]));
        config["policy"] =
            json!({"levels": {"0": {"connIdle": 30, "uplinkOnly": 30, "downlinkOnly": 1}}});
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let target: SocketAddr = "203.0.113.10:80".parse().unwrap();
        let mut stream = timeout(LIMIT, harness.client().dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"bye").await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), eof_rx)
                .await
                .unwrap()
                .unwrap(),
            b"bye"
        );
        let started = Instant::now();
        let mut response = Vec::new();
        let _ = timeout(Duration::from_secs(8), stream.read_to_end(&mut response))
            .await
            .expect("downlinkOnly did not close the flow");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400),
            "downlinkOnly closed immediately after {elapsed:?}"
        );
        assert!(response.is_empty());
        harness.stop().await;
        server.abort();

        // UplinkOnly: server closes the reply side first, client keeps its
        // write side open; the outbound must close after ~1s of idle uplink.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (elapsed_tx, elapsed_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
            let started = Instant::now();
            let mut buffer = Vec::new();
            let _ = stream.read_to_end(&mut buffer).await;
            let _ = elapsed_tx.send(started.elapsed());
        });
        let mut config = base_config(settings(), json!([freedom(addr.port())]));
        config["policy"] =
            json!({"levels": {"0": {"connIdle": 30, "uplinkOnly": 1, "downlinkOnly": 30}}});
        let harness = Harness::start_with(
            config,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            1400,
            |_| {},
        )
        .await;
        let mut stream = timeout(LIMIT, harness.client().dial_tcp(target))
            .await
            .unwrap()
            .unwrap();
        let mut responses = Vec::new();
        timeout(Duration::from_secs(3), stream.read_to_end(&mut responses))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(responses, b"ok");
        let elapsed = timeout(Duration::from_secs(8), elapsed_rx)
            .await
            .expect("uplinkOnly did not close the flow")
            .unwrap();
        assert!(
            elapsed >= Duration::from_millis(400),
            "uplinkOnly closed immediately after {elapsed:?}"
        );
        harness.stop().await;
        server.abort();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_outbounds_interface_is_installed_and_cleared() {
    timeout(LIMIT, async {
        let mut config = base_config(settings(), json!([{"protocol": "blackhole"}]));
        config["inbounds"][0]["settings"]["autoOutboundsInterface"] = json!("lo");
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let tun = MemoryTun::new(64);
        runtime.attach_tun_device("tun", tun.clone()).unwrap();
        runtime.start().await.unwrap();
        assert_eq!(
            xrustcore_net::outbound_interface(),
            Some(Some("lo".to_owned()))
        );
        runtime.shutdown().await.unwrap();
        assert_eq!(xrustcore_net::outbound_interface(), None);
        assert!(tun.is_closed());
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_options_fail_explicitly_without_native_interface_and_bad_fd_env() {
    timeout(LIMIT, async {
        let mut config = base_config(
            json!({
                "name": "xrtun",
                "mtu": 1400,
                "gateway": ["10.0.0.1/24"],
                "autoSystemRoutingTable": ["198.51.100.0/24"],
                "autoOutboundsInterface": "",
            }),
            json!([{"protocol": "blackhole"}]),
        );
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let tun = MemoryTun::new(64);
        runtime.attach_tun_device("tun", tun.clone()).unwrap();
        let error = runtime.start().await.unwrap_err().to_string();
        assert!(error.contains("requires a native TUN interface"), "{error}");
        assert!(tun.is_closed());

        config = base_config(
            json!({
                "name": "xrtun",
                "mtu": 1400,
                "gateway": ["10.0.0.1/24"],
                "autoSystemDnsToGateway": true,
            }),
            json!([{"protocol": "blackhole"}]),
        );
        let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
        let tun = MemoryTun::new(64);
        runtime.attach_tun_device("tun", tun.clone()).unwrap();
        let error = runtime.start().await.unwrap_err().to_string();
        assert!(
            error.contains("unable to set the system DNS")
                && error.contains("interface not available"),
            "{error}"
        );
        assert!(tun.is_closed());

        use std::os::fd::AsRawFd;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket_fd = socket.as_raw_fd().to_string();
        for (key, value, expected) in [
            ("xray.tun.fd", "not-a-number", "invalid xray.tun.fd"),
            ("XRAY_TUN_FD", "2", ">= 3"),
            ("XRAY_TUN_FD", socket_fd.as_str(), "invalid xray.tun.fd"),
        ] {
            let mut config = base_config(settings(), json!([{"protocol": "blackhole"}]));
            config["env"] = json!({key: value});
            let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
            let error = runtime.start().await.unwrap_err().to_string();
            assert!(error.contains(expected), "{key}={value}: {error}");
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux /dev/net/tun and CAP_NET_ADMIN"]
async fn linux_native_tun_opens_and_closes() {
    let config = base_config(settings(), json!([{"protocol": "blackhole"}]));
    let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
    runtime.start().await.unwrap();
    assert!(runtime.local_addrs().is_empty());
    runtime.shutdown().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated network namespace with /dev/net/tun and a private systemd-resolved"]
async fn linux_systemd_resolved_queries_through_tun_and_reverts_on_shutdown() {
    use std::process::Command;
    use xrustcore_tun::{IpPrefix, NativeTun};

    fn resolvectl(args: &[&str]) -> String {
        let output = Command::new("resolvectl").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    const INTERFACE: &str = "xrtun_dns_test";
    let gateway = "192.0.2.1/30";
    let owner = NativeTun::create(
        INTERFACE,
        1500,
        &[gateway.parse::<IpPrefix>().unwrap()],
        true,
    )
    .unwrap();
    let mut config = base_config(
        json!({
            "name": INTERFACE,
            "gateway": [gateway],
            "autoSystemDnsToGateway": true
        }),
        json!([{"tag": "dns", "protocol": "dns"}]),
    );
    config["dns"] = json!({
        "servers": ["192.0.2.53"],
        "hosts": {"xrust-takeover.test": "198.51.100.7"}
    });
    config["routing"] = json!({"rules": [
        {"inboundTag": ["tun"], "port": "53", "outboundTag": "dns"}
    ]});
    let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
    // Keep the link alive after shutdown so the revert remains observable.
    let owner = Arc::new(owner);
    runtime.attach_tun_device("tun", owner.clone()).unwrap();
    runtime.start().await.unwrap();
    let dns = resolvectl(&["dns", INTERFACE]);
    let answer = resolvectl(&["--protocol=dns", "--type=A", "query", "xrust-takeover.test"]);
    runtime.shutdown().await.unwrap();
    assert!(dns.contains("192.0.2.2"), "{dns}");
    assert!(answer.contains("198.51.100.7"), "{answer}");
    assert!(!resolvectl(&["dns", INTERFACE]).contains("192.0.2.2"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Linux /dev/net/tun, root/CAP_NET_ADMIN and modifies a /32 route"]
async fn linux_native_tun_applies_and_reverts_system_route() {
    use xrustcore_tun::platform::{AddressFamily, system_network_control};

    let control = system_network_control().unwrap();
    let config = base_config(
        json!({
            "name": "xrtun9",
            "mtu": 1400,
            "gateway": ["192.168.253.1/30"],
            "autoSystemRoutingTable": ["198.18.253.0/32"],
        }),
        json!([{"protocol": "blackhole"}]),
    );
    let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
    runtime.start().await.unwrap();
    let interface = control.interface_by_name("xrtun9").unwrap();
    assert!(
        control
            .routes(AddressFamily::Ipv4)
            .unwrap()
            .iter()
            .any(|route| route.prefix_len == 32 && route.ifindex == interface.index),
        "expected the TUN /32 route to be installed"
    );
    let expected_interface = xrustcore_tun::platform::select_outbound_interface(
        control.as_ref(),
        Some(interface.index),
        "",
    )
    .unwrap()
    .name;
    assert_eq!(
        xrustcore_net::outbound_interface(),
        Some(Some(expected_interface))
    );
    runtime.shutdown().await.unwrap();
    assert!(control.interface_by_name("xrtun9").is_err());
    assert!(
        !control
            .routes(AddressFamily::Ipv4)
            .unwrap()
            .iter()
            .any(|route| route.prefix_len == 32 && route.ifindex == interface.index),
        "expected the TUN /32 route to be removed"
    );
    assert_eq!(xrustcore_net::outbound_interface(), None);
}
