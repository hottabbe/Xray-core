use super::*;
use xrustcore_api::{
    ApiClient,
    handler::{AddUserOperation, AlterInboundRequest, RemoveUserOperation},
    stats::GetStatsRequest,
};
use xrustcore_net::Port;
use xrustcore_proto::xray::{
    common::protocol::User,
    proxy::{shadowsocks, shadowsocks_2022},
};
use xrustcore_proxy::{
    shadowsocks::{ShadowsocksUdpClient, ShadowsocksUser, encode_shadowsocks_udp_response},
    shadowsocks_2022::{
        Shadowsocks2022UdpClient, decode_client_udp_packet, encode_client_udp_packet,
        encode_server_udp_packet,
    },
    socks,
};

const NO_PACKET: Duration = Duration::from_millis(100);

pub(super) fn destination(socket: &UdpSocket) -> Destination {
    let addr = socket.local_addr().unwrap();
    Destination::new(Network::Udp, addr.ip().into(), Port::new(addr.port())).unwrap()
}

pub(super) async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

pub(super) async fn connected(peer: SocketAddr) -> UdpSocket {
    let socket = socket().await;
    socket.connect(peer).await.unwrap();
    socket
}

pub(super) async fn serve_echo(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buffer = [0; 8192];
    let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], expected);
    socket.send_to(&buffer[..size], peer).await.unwrap();
    peer
}

pub(super) async fn no_packet(socket: &UdpSocket) {
    assert!(
        timeout(NO_PACKET, socket.recv_from(&mut [0; 8192]))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn legacy_mixed_users_reuse_flows_and_drop_bad_password_and_tag() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        let users = [
            LEGACY,
            ("aes-256-gcm", "legacy-aes256"),
            ("chacha20-poly1305", "legacy-chacha"),
            ("xchacha20-poly1305", "legacy-xchacha"),
        ];
        let accounts: Vec<_> = users
            .iter()
            .map(|(method, password)| json!({"method":method,"password":password}))
            .collect();
        let proxy = runtime(server(
            json!({"clients":accounts,"network":"tcp,udp"}),
            json!({}),
        ));
        proxy.start().await.unwrap();
        let addrs = proxy.local_addrs();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].network, Network::Tcp);
        assert_eq!(addrs[1].network, Network::Udp);
        let peer = addrs[1].addr;
        assert_eq!(addrs[0].addr, peer);

        let raw = connected(peer).await;
        let bad = ShadowsocksUdpClient::from_password(
            connected(peer).await,
            LegacyMethod::parse(LEGACY.0).unwrap(),
            "wrong",
        );
        bad.send_to(&target, b"wrong key").await.unwrap();
        let good = ShadowsocksUdpClient::from_password(
            connected(peer).await,
            LegacyMethod::parse(LEGACY.0).unwrap(),
            LEGACY.1,
        );
        let mut wire = good.encode_packet(&target, b"bad tag").unwrap();
        *wire.last_mut().unwrap() ^= 1;
        raw.send(&wire).await.unwrap();
        no_packet(&echo).await;

        let mut peers = std::collections::HashSet::new();
        for (method, password) in users {
            let client = ShadowsocksUdpClient::from_password(
                connected(peer).await,
                LegacyMethod::parse(method).unwrap(),
                password,
            );
            client.send_to(&target, method.as_bytes()).await.unwrap();
            let upstream = serve_echo(&echo, method.as_bytes()).await;
            assert!(peers.insert(upstream));
            assert_eq!(
                client.recv_packet_vec().await.unwrap(),
                (method.as_bytes().to_vec(), target.clone())
            );
            client.send_to(&target, b"again").await.unwrap();
            assert_eq!(serve_echo(&echo, b"again").await, upstream);
            assert_eq!(
                client.recv_packet_vec().await.unwrap(),
                (b"again".to_vec(), target.clone())
            );
        }
        proxy.shutdown().await.unwrap();
        assert!(proxy.local_addrs().is_empty());
        UdpSocket::bind(peer).await.unwrap();
        TcpListener::bind(peer).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn modern_single_user_all_methods_and_multi_user_eih() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        for (method, password, users) in [
            (AES128, KEY16, vec![]),
            ("2022-blake3-aes-256-gcm", KEY32, vec![]),
            ("2022-blake3-chacha20-poly1305", KEY32, vec![]),
            (
                AES128,
                KEY16,
                vec![json!({"password":OTHER16}), json!({"password":THIRD16})],
            ),
        ] {
            // Hold a TCP port while the UDP-only inbound binds the same numeric
            // port. This avoids binding TCP on an arbitrary kernel-chosen UDP
            // port afterwards (which could already be in use) and also proves
            // the runtime itself does not bind TCP for this inbound.
            let (proxy, tcp) = {
                let mut started = None;
                for _ in 0..8 {
                    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = tcp.local_addr().unwrap().port();
                    let mut cfg = server(
                        json!({"method":method,"password":password,
                        "users":users.clone(),"network":["udp"]}),
                        json!({}),
                    );
                    cfg["inbounds"][0]["protocol"] = json!("shadowsocks-2022");
                    cfg["inbounds"][0]["port"] = json!(port);
                    let proxy = runtime(cfg);
                    if proxy.start().await.is_ok() {
                        started = Some((proxy, tcp));
                        break;
                    }
                }
                started.expect("could not bind a free TCP/UDP port pair")
            };
            let addrs = proxy.local_addrs();
            assert_eq!(addrs.len(), 1);
            assert_eq!(addrs[0].network, Network::Udp);
            let peer = addrs[0].addr;
            assert_eq!(peer.port(), tcp.local_addr().unwrap().port());
            let keys = if users.is_empty() {
                vec![password.to_string()]
            } else {
                let denied = Shadowsocks2022UdpClient::from_key(
                    connected(peer).await,
                    CipherMethod::parse(method).unwrap(),
                    &format!("{KEY16}:{KEY16}"),
                )
                .unwrap();
                denied.send_to(&target, b"unknown identity").await.unwrap();
                no_packet(&echo).await;
                vec![format!("{KEY16}:{OTHER16}"), format!("{KEY16}:{THIRD16}")]
            };
            for key in keys {
                let client = Shadowsocks2022UdpClient::from_key(
                    connected(peer).await,
                    CipherMethod::parse(method).unwrap(),
                    &key,
                )
                .unwrap();
                client.send_to(&target, b"identity").await.unwrap();
                serve_echo(&echo, b"identity").await;
                assert_eq!(
                    client.recv_packet_vec().await.unwrap(),
                    (b"identity".to_vec(), target.clone())
                );
            }
            assert!(timeout(NO_PACKET, tcp.accept()).await.is_err());
            proxy.shutdown().await.unwrap();
            UdpSocket::bind(peer).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn modern_udp_link_idle_timeout_uses_the_authenticated_user_level() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        let dir = tempfile::tempdir().unwrap();
        let access = dir.path().join("access.log");
        let mut cfg = server(
            json!({"method":AES128,"password":KEY16,"network":"udp","users":[
                {"password":OTHER16,"email":"short","level":4},
                {"password":THIRD16,"email":"long","level":5}
            ]}),
            json!({}),
        );
        cfg["log"] = json!({"access":access});
        cfg["inbounds"][0]["protocol"] = json!("shadowsocks-2022");
        cfg["policy"] = json!({"levels":{"4":{"connIdle":1},"5":{"connIdle":10}}});
        let proxy = runtime(cfg);
        proxy.start().await.unwrap();
        let peer = proxy.local_addrs()[0].addr;
        let make_client = async |key| {
            Shadowsocks2022UdpClient::from_key(
                connected(peer).await,
                CipherMethod::parse(AES128).unwrap(),
                &format!("{KEY16}:{key}"),
            )
            .unwrap()
        };
        let short = make_client(OTHER16).await;
        let long = make_client(THIRD16).await;
        let exchange = async |client: &Shadowsocks2022UdpClient| {
            client.send_to(&target, b"echo").await.unwrap();
            serve_echo(&echo, b"echo").await;
            assert_eq!(
                client.recv_packet_vec().await.unwrap(),
                (b"echo".to_vec(), target.clone())
            );
        };
        exchange(&short).await;
        exchange(&long).await;

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        exchange(&short).await;
        exchange(&long).await;
        proxy.shutdown().await.unwrap();

        let text = std::fs::read_to_string(access).unwrap();
        assert_eq!(text.matches("email: short").count(), 2, "{text}");
        assert_eq!(text.matches("email: long").count(), 1, "{text}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn modern_udp_revokes_active_sessions_and_reauthenticates_after_add() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        let mut cfg = server(json!({"method":AES128,"password":KEY16,
            "users":[{"password":OTHER16,"email":"base"}],"network":"udp"}), json!({}));
        cfg["inbounds"][0]["protocol"] = json!("shadowsocks-2022");
        cfg["api"] = json!({"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","StatsService"]});
        cfg["stats"] = json!({});
        cfg["policy"] = json!({"levels":{"4":{"statsUserOnline":true,"statsUserUplink":true}}});
        let proxy = runtime(cfg);
        proxy.start().await.unwrap();
        let peer = proxy.local_addrs()[0].addr;
        let mut api = ApiClient::connect(&proxy.api_addrs()[0].to_string(), WAIT).await.unwrap();
        let new_client = async |key| {
            let socket = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            socket.connect(peer).await.unwrap();
            Shadowsocks2022UdpClient::from_key(socket, CipherMethod::parse(AES128).unwrap(), &format!("{KEY16}:{key}")).unwrap()
        };
        let live = new_client(THIRD16).await;
        let base = new_client(OTHER16).await;
        base.send_to(&target, b"base").await.unwrap();
        let base_peer = serve_echo(&echo, b"base").await;
        assert_eq!(base.recv_packet_vec().await.unwrap().0, b"base");
        live.send_to(&target, b"before").await.unwrap();
        no_packet(&echo).await;
        let add = AlterInboundRequest {
            tag:"ss".into(),
            operation:Some(TypedMessage::pack(&AddUserOperation { user:Some(User {
                email:"added".into(), level:4,
                account:Some(TypedMessage::pack(&shadowsocks_2022::Account { key:THIRD16.into() })),
            }) })),
        };
        api.handler.alter_inbound(add.clone()).await.unwrap();
        live.send_to(&target, b"first").await.unwrap();
        let upstream = serve_echo(&echo, b"first").await;
        assert_eq!(live.recv_packet_vec().await.unwrap().0, b"first");
        let request = GetStatsRequest { name:"user>>>added>>>online".into(), reset:false };
        let stats = api.stats.get_stats_online_ip_list(request).await.unwrap().into_inner();
        assert!(stats.ips["127.0.0.2"] > 0);
        api.handler.alter_inbound(AlterInboundRequest {
            tag:"ss".into(),
            operation:Some(TypedMessage::pack(&RemoveUserOperation { email:"added".into() })),
        }).await.unwrap();
        new_client(THIRD16).await.send_to(&target,b"rejected").await.unwrap();
        live.send_to(&target,b"old session").await.unwrap();
        echo.send_to(b"late downlink", upstream).await.unwrap();
        no_packet(&echo).await;
        assert!(timeout(NO_PACKET, live.recv_packet_vec()).await.is_err());
        assert!(proxy.stats().unwrap().online_snapshot(None).is_empty());
        assert_eq!(proxy.stats().unwrap().get("user>>>added>>>traffic>>>uplink").unwrap().value(), 5);
        base.send_to(&target,b"base still open").await.unwrap();
        assert_eq!(serve_echo(&echo,b"base still open").await, base_peer);
        assert_eq!(base.recv_packet_vec().await.unwrap().0, b"base still open");
        api.handler.alter_inbound(add).await.unwrap();
        live.send_to(&target,b"fresh generation").await.unwrap();
        serve_echo(&echo,b"fresh generation").await;
        assert_eq!(live.recv_packet_vec().await.unwrap().0, b"fresh generation");
        proxy.shutdown().await.unwrap();
        assert!(proxy.stats().unwrap().online_snapshot(Some("added")).is_empty());
    }).await.unwrap();
}

#[tokio::test]
async fn legacy_udp_removes_only_the_first_matching_email() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        let mut cfg = server(
            json!({"network":"udp","clients":[
                {"method":LEGACY.0,"password":LEGACY.1,"email":"added"}
            ]}),
            json!({}),
        );
        cfg["api"] = json!({"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]});
        let proxy = runtime(cfg);
        proxy.start().await.unwrap();
        let peer = proxy.local_addrs()[0].addr;
        let mut api = ApiClient::connect(&proxy.api_addrs()[0].to_string(), WAIT)
            .await
            .unwrap();
        let add = |password: &str| AlterInboundRequest {
            tag: "ss".into(),
            operation: Some(TypedMessage::pack(&AddUserOperation {
                user: Some(User {
                    email: "added".into(),
                    level: 0,
                    account: Some(TypedMessage::pack(&shadowsocks::Account {
                        password: password.into(),
                        cipher_type: shadowsocks::CipherType::Aes128Gcm as i32,
                        ..Default::default()
                    })),
                }),
            })),
        };
        api.handler.alter_inbound(add("other")).await.unwrap();
        let method = LegacyMethod::parse(LEGACY.0).unwrap();
        let first = ShadowsocksUdpClient::from_password(connected(peer).await, method, LEGACY.1);
        let second = ShadowsocksUdpClient::from_password(connected(peer).await, method, "other");
        first.send_to(&target, b"first").await.unwrap();
        let first_peer = serve_echo(&echo, b"first").await;
        assert_eq!(first.recv_packet_vec().await.unwrap().0, b"first");
        second.send_to(&target, b"second").await.unwrap();
        let second_peer = serve_echo(&echo, b"second").await;
        assert_eq!(second.recv_packet_vec().await.unwrap().0, b"second");
        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "ss".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: "ADDED".into(),
                })),
            })
            .await
            .unwrap();
        first.send_to(&target, b"revoked").await.unwrap();
        echo.send_to(b"late downlink", first_peer).await.unwrap();
        no_packet(&echo).await;
        assert!(timeout(NO_PACKET, first.recv_packet_vec()).await.is_err());
        second.send_to(&target, b"still open").await.unwrap();
        assert_eq!(serve_echo(&echo, b"still open").await, second_peer);
        assert_eq!(second.recv_packet_vec().await.unwrap().0, b"still open");
        api.handler.alter_inbound(add(LEGACY.1)).await.unwrap();
        first.send_to(&target, b"readded").await.unwrap();
        serve_echo(&echo, b"readded").await;
        assert_eq!(first.recv_packet_vec().await.unwrap().0, b"readded");
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn modern_rejects_bad_timestamp_auth_tag_and_replay() {
    timeout(WAIT, async {
        let proxy = runtime(server(
            json!({"method":AES128,"password":KEY16,"network":"udp"}),
            json!({}),
        ));
        proxy.start().await.unwrap();
        let peer = proxy.local_addrs()[0].addr;
        let echo = socket().await;
        let target = destination(&echo);
        let raw = connected(peer).await;
        let method = CipherMethod::parse(AES128).unwrap();
        let client =
            Shadowsocks2022UdpClient::from_key(connected(peer).await, method, KEY16).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for timestamp in [now - 60, now + 60] {
            let mut wire = Vec::new();
            encode_client_udp_packet(
                method,
                &[b"0123456789abcdef".to_vec()],
                client.client_session_id(),
                100,
                timestamp,
                &[],
                &target,
                b"bad timestamp",
                None,
                &mut wire,
            )
            .unwrap();
            raw.send(&wire).await.unwrap();
        }
        let wire = client.encode_packet(&target, b"accepted once").unwrap();
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        raw.send(&tampered).await.unwrap();
        no_packet(&echo).await;
        raw.send(&wire).await.unwrap();
        let upstream = serve_echo(&echo, b"accepted once").await;
        raw.send(&wire).await.unwrap();
        no_packet(&echo).await;
        client
            .send_to(&target, b"next ID from new source")
            .await
            .unwrap();
        assert_eq!(
            serve_echo(&echo, b"next ID from new source").await,
            upstream
        );
        assert_eq!(
            client.recv_packet_vec().await.unwrap(),
            (b"next ID from new source".to_vec(), target)
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

pub(super) async fn associate(proxy: SocketAddr, client: &UdpSocket) -> (TcpStream, SocketAddr) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(tcp.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    socks::encode_request(
        &socks::SocksRequest {
            command: socks::SocksCommand::UdpAssociate,
            destination: destination(client),
        },
        &mut request,
    )
    .unwrap();
    tcp.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    let (reply, _) = socks::decode_reply(&reply).unwrap();
    assert_eq!(reply.code, socks::Socks5ReplyCode::Success);
    (
        tcp,
        format!("{}:{}", reply.address, reply.port).parse().unwrap(),
    )
}

#[tokio::test]
async fn socks_and_dokodemo_route_through_both_udp_outbounds() {
    timeout(WAIT, async {
        for (method, password) in [LEGACY, (AES128, KEY16)] {
            let echo = socket().await;
            let second_echo = socket().await;
            let masks = json!({"udp":[{"type":"header-custom","settings":{
                "client":[{"type":"str","packet":"query"}],
                "server":[{"type":"str","packet":"reply"}]}}]});
            let mut remote = server(
                json!({"method":method,"password":password,"network":"udp"}),
                json!({"finalmask":masks}),
            );
            remote["outbounds"] = json!([{"protocol":"blackhole"},{"protocol":"freedom","tag":"direct",
                "settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}]);
            remote["dns"] = json!({"hosts":{"echo.test":"127.0.0.1"}});
            remote["routing"] = json!({"rules":[{"inboundTag":["ss"],"network":"udp",
                "domain":["full:echo.test"],"outboundTag":"direct"}]});
            let remote = runtime(remote);
            remote.start().await.unwrap();
            let peer = remote.local_addrs()[0].addr;
            let mut tunnel = outgoing(peer, (method, password), json!({
                "network":"ws","security":"tls","tlsSettings":{"serverName":"server.test"},
                "sockopt":{"domainStrategy":"ForceIPv4"},"finalmask":masks,
            }));
            tunnel["settings"]["address"] = json!("server.test");
            let local = runtime(json!({
                "dns":{"hosts":{"server.test":"127.0.0.1"}},
                "inbounds":[incoming("socks","socks",json!({"udp":true}),json!({})),
                    incoming("dokodemo-door","door",json!({"network":"udp",
                        "address":"echo.test","port":destination(&echo).port.get()}),json!({}))],
                "outbounds":[{"protocol":"blackhole"},tunnel],
                "routing":{"rules":[{"inboundTag":["socks","door"],"network":"udp","outboundTag":"tunnel"}]}
            }));
            local.start().await.unwrap();
            let addrs = local.local_addrs();
            let first = socket().await;
            let second = socket().await;
            let (_first_control, first_relay) = associate(addrs[0].addr, &first).await;
            let (_second_control, second_relay) = associate(addrs[0].addr, &second).await;
            let request = async |client: &UdpSocket, relay, origin: &UdpSocket, host: &str, payload: &[u8]| {
                let mut target = destination(origin);
                target.address = xrustcore_net::Address::Domain(host.to_owned());
                let mut packet = vec![];
                socks::encode_udp_packet(&target, payload, &mut packet).unwrap();
                client.send_to(&packet, relay).await.unwrap();
                if host == "blocked.test" {
                    no_packet(origin).await;
                    no_packet(client).await;
                    return None;
                }
                let upstream = serve_echo(origin, payload).await;
                let mut buffer = [0; 8192];
                let (size, sender) = client.recv_from(&mut buffer).await.unwrap();
                assert_eq!(sender, relay);
                let (reply_source, reply) = socks::decode_udp_packet(&buffer[..size]).unwrap();
                assert_eq!(reply_source, target);
                assert_eq!(reply, payload);
                Some(upstream)
            };
            request(&first, first_relay, &echo, "blocked.test", b"blocked").await;
            let a = request(&first, first_relay, &echo, "echo.test", b"first").await;
            let b = request(&second, second_relay, &echo, "echo.test", b"second").await;
            assert_ne!(a, b);
            assert_eq!(a, request(&first, first_relay, &echo, "echo.test", b"again").await);
            request(&first, first_relay, &second_echo, "echo.test", b"other target").await;
            let door_client = connected(addrs[1].addr).await;
            door_client.send(b"dokodemo").await.unwrap();
            serve_echo(&echo, b"dokodemo").await;
            let mut buffer = [0; 64];
            let n = door_client.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"dokodemo");
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
            UdpSocket::bind(addrs[1].addr).await.unwrap();
            UdpSocket::bind(peer).await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn bad_outbound_replies_do_not_close_flow_and_domain_source_survives() {
    timeout(WAIT, async {
        for (method, password) in [LEGACY, (AES128, KEY16)] {
            let remote = socket().await;
            let proxy = runtime(json!({
                "inbounds":[incoming("socks","socks",json!({"udp":true}),json!({}))],
                "outbounds":[outgoing(remote.local_addr().unwrap(), (method,password), json!({}))]
            }));
            proxy.start().await.unwrap();
            let client = socket().await;
            let (_control, relay) = associate(proxy.local_addrs()[0].addr, &client).await;
            let target = destination(&remote);
            let mut source = target.clone();
            source.address = xrustcore_net::Address::Domain("reply.test".to_owned());
            let mut request = vec![];
            socks::encode_udp_packet(&target, b"request", &mut request).unwrap();
            client.send_to(&request, relay).await.unwrap();

            let mut buffer = [0; 8192];
            let (n, upstream) = remote.recv_from(&mut buffer).await.unwrap();
            let reply = if method == AES128 {
                let psk = b"0123456789abcdef";
                let method = CipherMethod::parse(method).unwrap();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let packet =
                    decode_client_udp_packet(method, psk, &buffer[..n], now as i64).unwrap();
                let mut wire = vec![];
                encode_server_udp_packet(
                    method,
                    psk,
                    7,
                    0,
                    packet.session_id,
                    now,
                    &[],
                    &source,
                    b"reply",
                    None,
                    &mut wire,
                )
                .unwrap();
                wire
            } else {
                let user = ShadowsocksUser::new(LegacyMethod::parse(method).unwrap(), password);
                encode_shadowsocks_udp_response(&user, &source, b"reply").unwrap()
            };
            let mut bad = reply.clone();
            *bad.last_mut().unwrap() ^= 1;
            remote.send_to(&bad, upstream).await.unwrap();
            remote.send_to(&reply, upstream).await.unwrap();
            let n = client.recv(&mut buffer).await.unwrap();
            let (from, payload) = socks::decode_udp_packet(&buffer[..n]).unwrap();
            assert_eq!(from, source);
            assert_eq!(payload, b"reply");
            if method == AES128 {
                remote.send_to(&reply, upstream).await.unwrap();
                no_packet(&client).await;
            }
            proxy.shutdown().await.unwrap();
            UdpSocket::bind(upstream).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_sniffs_decrypted_utp_for_routing() {
    timeout(WAIT, async {
        let echo = socket().await;
        let target = destination(&echo);
        let mut config = server(
            json!({"method":LEGACY.0,"password":LEGACY.1,"network":"udp"}),
            json!({}),
        );
        config["inbounds"][0]["sniffing"] = json!({"enabled":true});
        config["outbounds"] = json!([{"protocol":"blackhole"},
            {"protocol":"freedom","tag":"direct","settings":{"firewall":[{"action":"allow"}]}}]);
        config["routing"] = json!({"rules":[{"protocol":["bittorrent"],"outboundTag":"direct"}]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let peer = proxy.local_addrs()[0].addr;
        let client = ShadowsocksUdpClient::from_password(
            connected(peer).await,
            LegacyMethod::parse(LEGACY.0).unwrap(),
            LEGACY.1,
        );
        client.send_to(&target, b"unknown protocol").await.unwrap();
        no_packet(&echo).await;
        let mut utp = [0; 20];
        utp[0] = 0x41;
        client.send_to(&target, &utp).await.unwrap();
        serve_echo(&echo, &utp).await;
        assert_eq!(
            client.recv_packet_vec().await.unwrap(),
            (utp.to_vec(), target)
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn network_defaults_and_udp_bind_failure_roll_back() {
    for (method, password) in [LEGACY, (AES128, KEY16)] {
        for (settings, count) in [
            (json!({"method":method,"password":password,"udp":true}), 1),
            (
                json!({"method":method,"password":password,"network":[]}),
                if method == AES128 { 2 } else { 1 },
            ),
        ] {
            let proxy = runtime(server(settings, json!({})));
            proxy.start().await.unwrap();
            let addrs = proxy.local_addrs();
            assert_eq!(addrs.len(), count);
            assert_eq!(addrs[0].network, Network::Tcp);
            if count == 2 {
                assert_eq!(addrs[1].network, Network::Udp);
                assert_eq!(addrs[1].addr, addrs[0].addr);
            }
            proxy.shutdown().await.unwrap();
        }
        // A UDP ephemeral port need not be free for TCP. Reserve both before
        // construction so this exercises rollback after a UDP bind failure.
        let (reserved_tcp, occupied) = loop {
            let tcp = listener().await;
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => break (tcp, udp),
                Err(error) if error.kind() == ErrorKind::AddrInUse => continue,
                Err(error) => panic!("test UDP bind failed: {error}"),
            }
        };
        let addr = occupied.local_addr().unwrap();
        let mut config = server(
            json!({"method":method,"password":password,"network":"tcp,udp"}),
            json!({}),
        );
        config["inbounds"][0]["port"] = json!(addr.port());
        let proxy = runtime(config);
        drop(reserved_tcp);
        let error = proxy.start().await.unwrap_err().to_string();
        assert!(error.contains("could not bind udp:"), "{error}");
        assert!(proxy.local_addrs().is_empty());
        TcpListener::bind(addr).await.unwrap();
    }
}
