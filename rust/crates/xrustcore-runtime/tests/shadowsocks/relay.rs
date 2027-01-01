use super::{udp::*, *};
use xrustcore_proto::xray::{
    common::net::Network as ProtoNetwork, proxy::shadowsocks_2022 as proto,
};
use xrustcore_proxy::{
    shadowsocks_2022::{Shadowsocks2022UdpClient, encode_client_udp_packet, parse_psk_list},
    socks as socks_wire,
};

const AES256: &str = "2022-blake3-aes-256-gcm";

fn next_hop(key: &str, address: SocketAddr) -> Value {
    json!({"password":key,"address":address.ip(),"port":address.port(),"email":"next","level":1})
}

fn relay_settings(method: &str, key: &str, users: &[Value]) -> Value {
    json!({"method":method,"password":key,"users":users,"network":"tcp,udp"})
}

fn tcp_udp_addr(runtime: &Runtime) -> SocketAddr {
    let addrs = runtime.local_addrs();
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].network, Network::Tcp);
    assert_eq!(addrs[1].network, Network::Udp);
    assert_eq!(addrs[0].addr, addrs[1].addr);
    addrs[0].addr
}

async fn tcp_client(
    relay: SocketAddr,
    method: &str,
    keys: &str,
    target: Destination,
    early: &[u8],
) -> impl AsyncRead + AsyncWrite + Unpin {
    connect_shadowsocks_2022_with_early_data(
        TcpStream::connect(relay).await.unwrap(),
        CipherMethod::parse(method).unwrap(),
        keys,
        target,
        early,
    )
    .await
    .unwrap()
}

async fn udp_client(relay: SocketAddr, method: &str, keys: &str) -> Shadowsocks2022UdpClient {
    Shadowsocks2022UdpClient::from_key(
        connected(relay).await,
        CipherMethod::parse(method).unwrap(),
        keys,
    )
    .unwrap()
}

#[tokio::test]
async fn tcp_and_udp_multihop_multiple_destinations_and_identities() {
    timeout(WAIT, async {
        for (method, len) in [(AES128, 16), (AES256, 32)] {
            // Deliberately non-base64 test PSKs of exactly the method's key size.
            let key = |n: char| format!("!{}", n.to_string().repeat(len - 1));
            let (entry, hop, master, user1, user2, single) =
                (key('1'), key('2'), key('3'), key('4'), key('5'), key('6'));

            let multi = runtime(server(json!({"method":method,"password":master,
                "users":[{"password":user1},{"password":user2}],"network":"tcp,udp"}), json!({})));
            let direct = runtime(server(
                json!({"method":method,"password":single,"network":["tcp","udp"]}),
                json!({}),
            ));
            multi.start().await.unwrap();
            direct.start().await.unwrap();

            let middle = runtime(server(
                relay_settings(method, &hop, &[next_hop(&master, tcp_udp_addr(&multi))]),
                json!({}),
            ));
            middle.start().await.unwrap();
            let entry_inbound = incoming("shadowsocks-2022", "entry", relay_settings(method, &entry, &[
                // Go overwrites duplicate identity hashes with the last destination.
                next_hop(&single, tcp_udp_addr(&multi)),
                next_hop(&hop, tcp_udp_addr(&middle)),
                next_hop(&single, tcp_udp_addr(&direct)),
            ]), json!({}));
            let entrypoint = runtime(json!({
                "inbounds":[entry_inbound],
                "outbounds":[{"protocol":"blackhole"},{"protocol":"freedom","tag":"direct",
                    "settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}],
                "routing":{"rules":[{"inboundTag":["entry"],"network":"tcp,udp","outboundTag":"direct"}]}
            }));
            entrypoint.start().await.unwrap();
            let relay = tcp_udp_addr(&entrypoint);
            let origin_tcp = listener().await;
            let origin_udp = socket().await;
            let tcp_target = origin_tcp.local_addr().unwrap().to_string().parse::<Destination>().unwrap();
            let udp_target = destination(&origin_udp);

            let tcp = async |keys: String| {
                let mut stream = tcp_client(relay, method, &keys, tcp_target.clone(), b"early").await;
                let payload = [b"early".as_slice(), &vec![0x6a; 100_000]].concat();
                stream.write_all(&payload[5..]).await.unwrap();
                exchanges(stream, &payload, true).await;
            };
            let keys1 = format!("{entry}:{hop}:{master}:{user1}");
            let keys2 = format!("{entry}:{hop}:{master}:{user2}");
            let keys3 = format!("{entry}:{single}");
            tokio::join!(
                echo(&origin_tcp, true), echo(&origin_tcp, true), echo(&origin_tcp, true),
                tcp(keys1.clone()), tcp(keys2.clone()), tcp(keys3.clone()),
            );
            for keys in [keys1, keys2, keys3] {
                let client = udp_client(relay, method, &keys).await;
                client.send_to(&udp_target, b"udp identity").await.unwrap();
                serve_echo(&origin_udp, b"udp identity").await;
                assert_eq!(
                    client.recv_packet_vec().await.unwrap(),
                    (b"udp identity".to_vec(), udp_target.clone())
                );
            }
            entrypoint.shutdown().await.unwrap();
            assert!(entrypoint.local_addrs().is_empty());
            TcpListener::bind(relay).await.unwrap();
            UdpSocket::bind(relay).await.unwrap();
            middle.shutdown().await.unwrap();
            multi.shutdown().await.unwrap();
            direct.shutdown().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn runtime_outbound_psk_list_socks_http_and_masked_udp() {
    timeout(WAIT, async {
        let final_hop = runtime(server(
            json!({"method":AES128,"password":OTHER16,
            "users":[{"password":THIRD16}],"network":"tcp,udp"}),
            json!({}),
        ));
        final_hop.start().await.unwrap();
        let masks = json!({"udp":[{"type":"header-custom","settings":{
            "client":[{"type":"str","packet":"query"}],
            "server":[{"type":"str","packet":"reply"}]}}]});
        let relay = runtime(server(
            relay_settings(
                AES128,
                KEY16,
                &[next_hop(OTHER16, tcp_udp_addr(&final_hop))],
            ),
            json!({"finalmask":masks}),
        ));
        relay.start().await.unwrap();
        let keys = format!("{KEY16}:{OTHER16}:{THIRD16}");
        let client = runtime(json!({
            "inbounds":[incoming("socks","pass",json!({"udp":true}),json!({})),
                incoming("http","http",json!({}),json!({})),
                incoming("socks","blocked",json!({"udp":true}),json!({}))],
            "outbounds":[{"protocol":"blackhole"},
                outgoing(tcp_udp_addr(&relay),(AES128,&keys),json!({"finalmask":masks}))],
            "routing":{"rules":[{"inboundTag":["pass","http"],"outboundTag":"tunnel"}]}
        }));
        client.start().await.unwrap();
        let addrs = client.local_addrs();
        let origin = listener().await;
        let target = origin.local_addr().unwrap();
        assert_ne!(socks(addrs[2].addr, 1, target).await.1, 0);

        let tcp = async {
            let (mut stream, reply) = socks(addrs[0].addr, 1, target).await;
            assert_eq!(reply, 0);
            stream.write_all(b"SOCKS").await.unwrap();
            exchanges(stream, b"SOCKS", true).await;
        };
        let http = async {
            let mut stream = TcpStream::connect(addrs[1].addr).await.unwrap();
            stream
                .write_all(
                    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut reply = Vec::new();
            while !reply.ends_with(b"\r\n\r\n") && reply.len() < 1024 {
                reply.push(stream.read_u8().await.unwrap());
            }
            assert!(reply.starts_with(b"HTTP/1.1 200 "));
            stream.write_all(b"CONNECT").await.unwrap();
            exchanges(stream, b"CONNECT", true).await;
        };
        tokio::join!(echo(&origin, true), echo(&origin, true), tcp, http);

        let origin = socket().await;
        let target = destination(&origin);
        let udp = socket().await;
        let mut wire = Vec::new();
        socks_wire::encode_udp_packet(&target, b"masked", &mut wire).unwrap();
        let (_blocked, blocked) = associate(addrs[2].addr, &udp).await;
        udp.send_to(&wire, blocked).await.unwrap();
        no_packet(&origin).await;
        no_packet(&udp).await;
        let (_control, allowed) = associate(addrs[0].addr, &udp).await;
        udp.send_to(&wire, allowed).await.unwrap();
        serve_echo(&origin, b"masked").await;
        let mut reply = [0; 128];
        let (size, from) = udp.recv_from(&mut reply).await.unwrap();
        assert_eq!(from, allowed);
        assert_eq!(
            socks_wire::decode_udp_packet(&reply[..size]).unwrap(),
            (target, b"masked".as_slice())
        );
        client.shutdown().await.unwrap();
        relay.shutdown().await.unwrap();
        final_hop.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn timestamp_replay_and_unknown_keys_through_relay() {
    timeout(WAIT, async {
        let final_hop = runtime(server(
            json!({"method":AES128,"password":OTHER16,"network":"tcp,udp"}),
            json!({}),
        ));
        final_hop.start().await.unwrap();
        let relay = runtime(server(
            relay_settings(
                AES128,
                KEY16,
                &[next_hop(OTHER16, tcp_udp_addr(&final_hop))],
            ),
            json!({}),
        ));
        relay.start().await.unwrap();
        let address = tcp_udp_addr(&relay);
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let keys = format!("{KEY16}:{OTHER16}");
        let method = CipherMethod::parse(AES128).unwrap();
        let psks = parse_psk_list(&keys, 16).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let write = async |wire: &[u8]| {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(wire).await.unwrap();
            stream.shutdown().await.unwrap();
            stream
        };
        for wrong in [format!("{THIRD16}:{OTHER16}"), format!("{KEY16}:{THIRD16}")] {
            let mut stream = tcp_client(address, AES128, &wrong, target.clone(), b"bad").await;
            stream.shutdown().await.unwrap();
            closed(stream).await;
        }
        let request = |timestamp| {
            let mut wire = Vec::new();
            encode_client_request(
                method,
                &psks,
                &target,
                &[0x21; 16],
                timestamp,
                &[],
                b"tcp",
                &mut wire,
            )
            .unwrap();
            wire
        };
        closed(write(&request(now - 60)).await).await;
        let wire = request(now);
        let mut stream = write(&wire).await;
        let mut reply = Vec::new();
        tokio::join!(echo(&origin, false), stream.read_to_end(&mut reply))
            .1
            .unwrap();
        assert!(!reply.is_empty());
        closed(write(&wire).await).await;
        assert!(
            timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );

        let origin = socket().await;
        let target = destination(&origin);
        let raw = connected(address).await;
        let client = udp_client(address, AES128, &keys).await;
        let mut stale = Vec::new();
        encode_client_udp_packet(
            method,
            &psks,
            client.client_session_id(),
            100,
            now + 60,
            &[],
            &target,
            b"stale",
            None,
            &mut stale,
        )
        .unwrap();
        let wrong = udp_client(address, AES128, &format!("{KEY16}:{THIRD16}")).await;
        wrong.send_to(&target, b"wrong").await.unwrap();
        raw.send(&stale).await.unwrap();
        no_packet(&origin).await;
        let wire = client.encode_packet(&target, b"once").unwrap();
        raw.send(&wire).await.unwrap();
        serve_echo(&origin, b"once").await;
        let mut response = [0; 512];
        assert!(raw.recv(&mut response).await.unwrap() > 0);
        raw.send(&wire).await.unwrap();
        no_packet(&origin).await;
        relay.shutdown().await.unwrap();
        final_hop.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_next_hop_error_handshake_timeout_and_shutdown() {
    timeout(WAIT, async {
        let upstream = listener().await;
        let addr = upstream.local_addr().unwrap();
        let mut options = server(
            relay_settings(AES128, KEY16, &[next_hop(OTHER16, addr)]),
            json!({}),
        );
        options["policy"] = json!({"levels":{"0":{"handshake":1}}});
        let relay = runtime(options);
        relay.start().await.unwrap();
        let local = tcp_udp_addr(&relay);
        let idle = TcpStream::connect(local).await.unwrap();
        timeout(Duration::from_secs(3), closed(idle)).await.unwrap();

        let keys = format!("{KEY16}:{OTHER16}");
        let target = addr.to_string().parse::<Destination>().unwrap();
        let client = tcp_client(local, AES128, &keys, target.clone(), b"early").await;
        let (mut next, _) = upstream.accept().await.unwrap();
        next.read_u8().await.unwrap();
        drop(upstream);
        closed(tcp_client(local, AES128, &keys, target, b"down").await).await;
        relay.shutdown().await.unwrap();
        closed(client).await;
        let mut bytes = Vec::new();
        next.read_to_end(&mut bytes).await.unwrap();
        TcpListener::bind(local).await.unwrap();
        UdpSocket::bind(local).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_only_idle_expiry_and_shutdown() {
    timeout(WAIT, async {
        let upstream = socket().await;
        let address = upstream.local_addr().unwrap();
        let mut options = server(
            json!({"method":AES128,"password":KEY16,"network":"udp",
                "users":[next_hop(OTHER16, address)]}),
            json!({}),
        );
        options["policy"] = json!({"levels":{"0":{"connIdle":10},"1":{"connIdle":1}}});
        let relay = runtime(options);
        relay.start().await.unwrap();
        let addresses = relay.local_addrs();
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].network, Network::Udp);
        let local = addresses[0].addr;
        TcpListener::bind(local).await.unwrap();
        let raw = connected(local).await;
        let client = udp_client(local, AES128, &format!("{KEY16}:{OTHER16}")).await;
        let target = destination(&upstream);
        let mut buffer = [0; 512];
        raw.send(&client.encode_packet(&target, b"open").unwrap())
            .await
            .unwrap();
        let (_, first_peer) = upstream.recv_from(&mut buffer).await.unwrap();
        upstream.send_to(b"reply", first_peer).await.unwrap();
        let count = raw.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"reply");

        tokio::time::sleep(Duration::from_millis(1500)).await;
        upstream.send_to(b"late", first_peer).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), raw.recv(&mut buffer))
                .await
                .is_err()
        );
        raw.send(&client.encode_packet(&target, b"open again").unwrap())
            .await
            .unwrap();
        let (_, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        upstream.send_to(b"new reply", peer).await.unwrap();
        let count = raw.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"new reply");
        relay.shutdown().await.unwrap();
        UdpSocket::bind(local).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_relay_uses_destination_level_policy() {
    timeout(WAIT, async {
        let final_hop = runtime(server(
            json!({"method":AES128,"password":OTHER16,"network":"tcp"}),
            json!({}),
        ));
        final_hop.start().await.unwrap();
        let final_addr = final_hop.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut buffer = [0u8; 4];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
        });
        let mut options = server(
            relay_settings(AES128, KEY16, &[next_hop(OTHER16, final_addr)]),
            json!({}),
        );
        // Level 0 (the relay's Freedom outbound) stays idle longer than the
        // destination's level 1 timeout used by Go RelayInbound.
        options["policy"] = json!({"levels":{"0":{"connIdle":10},"1":{"connIdle":1}}});
        let relay = runtime(options);
        relay.start().await.unwrap();
        let local = tcp_udp_addr(&relay);
        let keys = format!("{KEY16}:{OTHER16}");
        let mut stream = tcp_client(local, AES128, &keys, target, b"ping").await;
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");

        tokio::time::sleep(Duration::from_millis(1500)).await;
        let mut byte = [0u8; 1];
        let result = timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0) | Err(_)), "{result:?}");
        relay.shutdown().await.unwrap();
        final_hop.shutdown().await.unwrap();
        echo_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_configuration_validates_before_bind_and_defaults_networks() {
    let mut settings = relay_settings(
        AES128,
        KEY16,
        &[next_hop(OTHER16, "127.0.0.1:1".parse().unwrap())],
    );
    settings.as_object_mut().unwrap().remove("network");
    let json = server(settings, json!({}));
    let relay = runtime(json.clone());
    relay.start().await.unwrap();
    assert_eq!(relay.local_addrs().len(), 1);
    assert_eq!(relay.local_addrs()[0].network, Network::Tcp);
    relay.shutdown().await.unwrap();

    let mut built = build_config_with_env(&ConfigValue::Json(json))
        .unwrap()
        .config;
    let mut relay: proto::RelayServerConfig = built.inbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    assert_eq!(relay.destinations[0].email, "next");
    assert_eq!(relay.destinations[0].level, 1);
    relay.network.clear();
    built.inbound[0].proxy_settings = Some(TypedMessage::pack(&relay));
    let runtime = Runtime::from_proto(&built).unwrap();
    runtime.start().await.unwrap();
    tcp_udp_addr(&runtime);
    runtime.shutdown().await.unwrap();

    let mut invalid = relay.clone();
    invalid.method = "2022-blake3-chacha20-poly1305".into();
    let mut empty = relay.clone();
    empty.destinations.clear();
    let mut bad_key = relay.clone();
    bad_key.destinations[0].key = "bad".into();
    let mut bad_network = relay.clone();
    bad_network.network = vec![ProtoNetwork::Unknown.into()];
    let mut bad_method = relay;
    bad_method.method = "invalid".into();
    for (config, expected) in [
        (invalid, "AES"),
        (empty, "at least one destination"),
        (bad_key, "bad Shadowsocks 2022 key"),
        (bad_network, "network"),
        (bad_method, "method"),
    ] {
        built.inbound[0].proxy_settings = Some(TypedMessage::pack(&config));
        let error = Runtime::from_proto(&built).err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
    }
}
