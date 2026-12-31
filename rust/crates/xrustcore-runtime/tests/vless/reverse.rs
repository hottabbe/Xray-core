use super::*;
use xrustcore_api::{
    ApiClient,
    handler::{
        AddInboundRequest, AddOutboundRequest, AddUserOperation, AlterInboundRequest,
        ListOutboundsRequest, RemoveInboundRequest, RemoveOutboundRequest, RemoveUserOperation,
    },
    tonic::Code,
};
use xrustcore_config::build_config_with_env;
use xrustcore_proto::TypedMessage;
use xrustcore_proto::xray::proxy::vless;

const RECONNECT_LIMIT: Duration = Duration::from_secs(12);

fn portal(tag: &str, id: &str, port: u16) -> Value {
    let mut handler = inbound(tag, "vless");
    handler["port"] = json!(port);
    handler["settings"]["clients"] = json!([{"id": id, "reverse": {"tag": tag}}]);
    handler
}

fn external(tag: &str, target: SocketAddr) -> Value {
    let mut handler = inbound(tag, "dokodemo-door");
    handler["settings"] = json!({
        "address": target.ip().to_string(), "port": target.port(), "network": "tcp"
    });
    handler
}

fn public_config(target: SocketAddr, portal_port: u16) -> Value {
    json!({
        "inbounds": [external("external", target), portal("portal", ID, portal_port)],
        "outbounds": [{"protocol": "blackhole"}],
        "routing": {"rules": [{"inboundTag": ["external"], "outboundTag": "portal"}]}
    })
}

fn worker(server: SocketAddr, id: &str, bridge: &str) -> Value {
    json!({
        "tag": bridge, "protocol": "vless",
        "settings": {
            "address": server.ip().to_string(), "port": server.port(),
            "id": id, "encryption": "none", "reverse": {"tag": bridge}
        }
    })
}

fn direct() -> Value {
    json!({"tag": "local", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}})
}

fn worker_config(server: SocketAddr) -> Value {
    json!({
        "outbounds": [{"protocol": "blackhole"}, direct(), worker(server, ID, "bridge")],
        "routing": {"rules": [{"inboundTag": ["bridge"], "outboundTag": "local"}]}
    })
}

fn bound(runtime: &Runtime, tag: &str) -> SocketAddr {
    runtime
        .local_addrs()
        .into_iter()
        .find(|entry| entry.tag == tag)
        .unwrap()
        .addr
}

async fn start(config: Value) -> Runtime {
    let runtime = runtime(config);
    timeout(LIMIT, runtime.start()).await.unwrap().unwrap();
    runtime
}

async fn stop(runtime: &Runtime) {
    timeout(LIMIT, runtime.shutdown()).await.unwrap().unwrap();
}

async fn spawn_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = listener().await;
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (socket, _) = connection.unwrap();
                    connections.spawn(async move {
                        let (mut reader, mut writer) = socket.into_split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
                Some(_) = connections.join_next() => {}
            }
        }
    });
    (addr, task)
}

async fn exchange(addr: SocketAddr, payload: &[u8]) -> std::io::Result<TcpStream> {
    let mut socket = TcpStream::connect(addr).await?;
    let (mut reader, mut writer) = socket.split();
    let mut received = vec![0; payload.len()];
    tokio::try_join!(writer.write_all(payload), reader.read_exact(&mut received))?;
    assert_eq!(received, payload);
    Ok(socket)
}

async fn wait_for_worker(addr: SocketAddr, payload: &[u8]) {
    timeout(RECONNECT_LIMIT, async {
        loop {
            if matches!(
                timeout(Duration::from_millis(700), exchange(addr, payload)).await,
                Ok(Ok(_))
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reverse worker did not become ready");
}

async fn rejected(addr: SocketAddr) {
    timeout(LIMIT, async {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let _ = socket.write_all(b"request").await;
        match socket.read_u8().await {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) => {}
            result => panic!("reverse request should have been rejected: {result:?}"),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn live_reverse_handlers_follow_account_and_worker_lifetimes() {
    timeout(Duration::from_secs(30), async {
        let (target, echo) = spawn_echo().await;
        let api = json!({"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]});
        let public = start(json!({
            "api": api,
            "inbounds": [external("external", target)],
            "outbounds": [{"tag":"default","protocol":"blackhole"}],
            "routing": {
                "rules":[{"inboundTag":["external"],"balancerTag":"reverse"}],
                "balancers":[{"tag":"reverse","selector":["portal"],"fallbackTag":"default"}]
            }
        }))
        .await;
        let mut public_api = ApiClient::connect(&public.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap()
            .handler;
        let external = bound(&public, "external");
        let config = |value| {
            build_config_with_env(&ConfigValue::Json(value))
                .unwrap()
                .config
        };
        let mut inbound = portal("public", ID, 0);
        inbound["settings"]["clients"][0]["email"] = json!("reverse@example.invalid");
        inbound["settings"]["clients"][0]["reverse"]["tag"] = json!("portal");
        let configured = config(json!({"inbounds":[inbound.clone()]}))
            .inbound
            .pop()
            .unwrap();
        let user = configured
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack::<vless::inbound::Config>()
            .unwrap()
            .users
            .pop()
            .unwrap();
        inbound["settings"]["clients"] = json!([]);
        public_api
            .add_inbound(AddInboundRequest {
                inbound: config(json!({"inbounds":[inbound]})).inbound.pop(),
            })
            .await
            .unwrap();
        let mut conflicting = user.clone();
        let mut account = conflicting
            .account
            .as_ref()
            .unwrap()
            .unpack::<vless::Account>()
            .unwrap();
        account.reverse.as_mut().unwrap().tag = "default".into();
        conflicting.account = Some(TypedMessage::pack(&account));
        let error = public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation {
                    user: Some(conflicting),
                })),
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::AlreadyExists);
        public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation {
                    user: Some(user.clone()),
                })),
            })
            .await
            .unwrap();

        let server = bound(&public, "public");
        let intranet = start(json!({"api":api,"outbounds":[direct()]})).await;
        let mut intranet_api = ApiClient::connect(&intranet.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap()
            .handler;
        let add_worker = AddOutboundRequest {
            outbound: config(json!({"outbounds":[worker(server, ID, "bridge")]}))
                .outbound
                .pop(),
        };
        intranet_api.add_outbound(add_worker.clone()).await.unwrap();
        wait_for_worker(external, b"dynamic reverse").await;
        let mut session = timeout(LIMIT, exchange(external, b"before revoke"))
            .await
            .expect("open session before account revocation")
            .unwrap();
        let mut second_user = user.clone();
        second_user.email = "second@example.invalid".into();
        let mut second_account = user
            .account
            .as_ref()
            .unwrap()
            .unpack::<vless::Account>()
            .unwrap();
        second_account.id = OTHER_ID.into();
        second_user.account = Some(TypedMessage::pack(&second_account));
        public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation {
                    user: Some(second_user.clone()),
                })),
            })
            .await
            .unwrap();
        intranet_api
            .add_outbound(AddOutboundRequest {
                outbound: config(json!({"outbounds":[worker(server, OTHER_ID, "second")]}))
                    .outbound
                    .pop(),
            })
            .await
            .unwrap();
        public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: user.email.clone(),
                })),
            })
            .await
            .unwrap();
        assert_eq!(
            timeout(LIMIT, session.read(&mut [0]))
                .await
                .expect("reverse session still open after account revocation")
                .unwrap(),
            0
        );
        wait_for_worker(external, b"second account still works").await;
        public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: second_user.email,
                })),
            })
            .await
            .unwrap();
        intranet_api
            .remove_outbound(RemoveOutboundRequest {
                tag: "second".into(),
            })
            .await
            .unwrap();
        rejected(external).await;
        let outbounds = public_api
            .list_outbounds(ListOutboundsRequest {})
            .await
            .unwrap()
            .into_inner()
            .outbounds;
        assert!(!outbounds.iter().any(|outbound| outbound.tag == "portal"));

        public_api
            .alter_inbound(AlterInboundRequest {
                tag: "public".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation { user: Some(user) })),
            })
            .await
            .unwrap();
        wait_for_worker(external, b"restored account").await;
        let mut session = timeout(LIMIT, exchange(external, b"before stop"))
            .await
            .expect("open session before worker removal")
            .unwrap();
        intranet_api
            .remove_outbound(RemoveOutboundRequest {
                tag: "bridge".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            timeout(LIMIT, session.read(&mut [0]))
                .await
                .expect("reverse session still open after worker removal")
                .unwrap(),
            0
        );
        rejected(external).await;

        let remove = RemoveInboundRequest {
            tag: "public".into(),
        };
        public_api.remove_inbound(remove.clone()).await.unwrap();
        assert!(TcpStream::connect(server).await.is_err());
        let mut configured = configured;
        let mut receiver = configured
            .receiver_settings
            .take()
            .unwrap()
            .unpack::<xrustcore_proto::xray::app::proxyman::ReceiverConfig>()
            .unwrap();
        receiver.port_list = Some(xrustcore_proto::xray::common::net::PortList {
            range: vec![xrustcore_proto::xray::common::net::PortRange {
                from: server.port().into(),
                to: server.port().into(),
            }],
        });
        configured.receiver_settings = Some(TypedMessage::pack(&receiver));
        public_api
            .add_inbound(AddInboundRequest {
                inbound: Some(configured),
            })
            .await
            .unwrap();
        intranet_api.add_outbound(add_worker).await.unwrap();
        wait_for_worker(external, b"restored listener").await;
        public_api.remove_inbound(remove).await.unwrap();
        rejected(external).await;
        stop(&intranet).await;
        stop(&public).await;
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn go_scenario_concurrent_large_streams_and_end() {
    let (target, echo) = spawn_echo().await;
    let public = start(public_config(target, 0)).await;
    let external = bound(&public, "external");
    rejected(external).await;
    let intranet = start(worker_config(bound(&public, "portal"))).await;
    wait_for_worker(external, b"ready").await;
    timeout(LIMIT, async {
        let mut sessions = JoinSet::new();
        for value in 0..4 {
            sessions.spawn(async move {
                let mut socket = exchange(external, &vec![value; 512 * 1024]).await.unwrap();
                socket.shutdown().await.unwrap();
                // Reverse mux End terminates the logical session, including downlink.
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            });
        }
        while let Some(result) = sessions.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    let mut active = exchange(external, b"still open").await.unwrap();
    stop(&intranet).await;
    assert_eq!(
        timeout(LIMIT, active.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    rejected(external).await;
    stop(&public).await;
    TcpListener::bind(external).await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn reverse_udp_shares_xudp_manager_and_switches_targets() {
    use tokio::net::UdpSocket;
    use xrustcore_proxy::socks::{
        Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, decode_udp_packet,
        encode_request, encode_udp_packet,
    };

    timeout(RECONNECT_LIMIT, async {
        let echo1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target1: Destination = format!("udp:{}", echo1.local_addr().unwrap())
            .parse()
            .unwrap();
        let target2: Destination = format!("udp:{}", echo2.local_addr().unwrap())
            .parse()
            .unwrap();
        let echoes = tokio::spawn(async move {
            let mut buffer1 = [0u8; 2048];
            let mut buffer2 = [0u8; 2048];
            loop {
                tokio::select! {
                    result = echo1.recv_from(&mut buffer1) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo1.send_to(&buffer1[..size], peer).await;
                    }
                    result = echo2.recv_from(&mut buffer2) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo2.send_to(&buffer2[..size], peer).await;
                    }
                }
            }
        });

        let mut socks = inbound("external", "socks");
        socks["settings"] = json!({"udp": true});
        let public = start(json!({
            "inbounds": [socks, portal("portal", ID, 0)],
            "outbounds": [{"protocol": "blackhole"}],
            "routing": {"rules": [{
                "inboundTag": ["external"], "network": "udp", "outboundTag": "portal"
            }]}
        }))
        .await;
        let external = bound(&public, "external");
        let intranet = start(worker_config(bound(&public, "portal"))).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let mut control = TcpStream::connect(external).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0u8; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = Vec::new();
        encode_request(
            &SocksRequest {
                command: SocksCommand::UdpAssociate,
                destination: format!("udp:{client_addr}").parse().unwrap(),
            },
            &mut request,
        )
        .unwrap();
        control.write_all(&request).await.unwrap();
        let mut raw_reply = [0u8; 10];
        control.read_exact(&mut raw_reply).await.unwrap();
        let reply = decode_reply(&raw_reply).unwrap().0;
        assert_eq!(reply.code, Socks5ReplyCode::Success);
        let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();

        let exchange = async |target: &Destination, payload: &[u8]| {
            let mut wire = Vec::new();
            encode_udp_packet(target, payload, &mut wire).unwrap();
            let mut buffer = [0u8; 2048];
            timeout(RECONNECT_LIMIT, async {
                loop {
                    client.send_to(&wire, relay).await.unwrap();
                    if let Ok(Ok((size, from))) =
                        timeout(Duration::from_millis(100), client.recv_from(&mut buffer)).await
                        && from == relay
                    {
                        let (source, body) = decode_udp_packet(&buffer[..size]).unwrap();
                        assert_eq!(source, *target);
                        assert_eq!(body, payload);
                        break;
                    }
                }
            })
            .await
            .unwrap();
        };
        // Retry until the intranet worker registers (Go worker_interval is 2 s).
        timeout(RECONNECT_LIMIT, async {
            loop {
                let mut wire = Vec::new();
                encode_udp_packet(&target1, b"ready", &mut wire).unwrap();
                client.send_to(&wire, relay).await.unwrap();
                let mut buffer = [0u8; 2048];
                if let Ok(Ok((size, from))) =
                    timeout(Duration::from_millis(200), client.recv_from(&mut buffer)).await
                    && from == relay
                {
                    assert_eq!(decode_udp_packet(&buffer[..size]).unwrap().1, b"ready");
                    break;
                }
            }
        })
        .await
        .unwrap();
        exchange(&target1, b"reverse-udp-1").await;
        exchange(&target2, b"reverse-udp-2").await;
        exchange(&target1, b"reverse-udp-3").await;

        stop(&intranet).await;
        stop(&public).await;
        echoes.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_reverse_carrier_over_tls_and_encryption() {
    let (target, echo) = spawn_echo().await;
    let key = identity();
    for encrypted in [false, true] {
        let mut public = public_config(target, 0);
        public["inbounds"][1]["settings"]["clients"][0]["flow"] = json!("xtls-rprx-vision");
        if encrypted {
            public["inbounds"][1]["settings"]["decryption"] =
                json!("mlkem768x25519plus.native.0s.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
        } else {
            public["inbounds"][1]["streamSettings"] = super::vision::server_tls(&key, "1.3");
        }
        let public = start(public).await;
        let external = bound(&public, "external");
        let mut intranet = worker_config(bound(&public, "portal"));
        let worker = &mut intranet["outbounds"][2];
        worker["settings"]["flow"] = json!("xtls-rprx-vision");
        if encrypted {
            worker["settings"]["encryption"] =
                json!("mlkem768x25519plus.native.1rtt.E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20");
        } else {
            worker["streamSettings"] = super::vision::client_tls(&key, "1.3", "http/1.1");
        }
        let intranet = start(intranet).await;
        wait_for_worker(external, b"vision reverse").await;
        timeout(LIMIT, async {
            let first = vec![0x31; 256 * 1024];
            let second = vec![0x32; 384 * 1024];
            let (a, b) =
                tokio::try_join!(exchange(external, &first), exchange(external, &second)).unwrap();
            let mut active = a;
            drop(b);
            stop(&intranet).await;
            assert!(active.read_u8().await.is_err());
        })
        .await
        .unwrap();
        stop(&public).await;
    }
    echo.abort();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_reverse_go_in_both_roles() {
    let (target, echo) = spawn_echo().await;
    let key = identity();
    for go_public in [true, false] {
        let carrier = listener().await;
        let entrance = listener().await;
        let peer = carrier.local_addr().unwrap();
        let external = entrance.local_addr().unwrap();
        let mut public = public_config(target, peer.port());
        public["inbounds"][0]["port"] = json!(external.port());
        public["inbounds"][1]["settings"]["clients"][0]["flow"] = json!("xtls-rprx-vision");
        public["inbounds"][1]["streamSettings"] = super::vision::server_tls(&key, "1.3");
        for inbound in public["inbounds"].as_array_mut().unwrap() {
            inbound["listen"] = json!("127.0.0.1");
        }
        let mut worker = worker_config(peer);
        worker["outbounds"][2]["settings"]["flow"] = json!("xtls-rprx-vision");
        let mut tls = super::vision::client_tls(&key, "1.3", "http/1.1");
        if !go_public {
            let hash = ring::digest::digest(&ring::digest::SHA256, key.cert.der());
            tls["tlsSettings"]["pinnedPeerCertSha256"] =
                json!(data_encoding::HEXLOWER.encode(hash.as_ref()));
            let mut probe = inbound("probe", "socks");
            let probe_addr = listener().await.local_addr().unwrap();
            probe["listen"] = json!("127.0.0.1");
            probe["port"] = json!(probe_addr.port());
            worker["inbounds"] = json!([probe]);
            worker["outbounds"][2]["streamSettings"] = tls;
            drop((carrier, entrance));
            let public = start(public).await;
            let mut go = timeout(LIMIT, super::vision::go_xray(worker, probe_addr))
                .await
                .unwrap();
            wait_for_worker(external, b"go intranet").await;
            go.kill().await.unwrap();
            stop(&public).await;
        } else {
            worker["outbounds"][2]["streamSettings"] = tls;
            drop((carrier, entrance));
            let mut go = timeout(LIMIT, super::vision::go_xray(public, external))
                .await
                .unwrap();
            let intranet = start(worker).await;
            wait_for_worker(external, b"go public").await;
            stop(&intranet).await;
            go.kill().await.unwrap();
        }
    }
    echo.abort();
}

#[tokio::test]
async fn reconnects_after_public_and_worker_restart() {
    let (target, echo) = spawn_echo().await;
    let public = start(public_config(target, 0)).await;
    let carrier = bound(&public, "portal");
    let config = worker_config(carrier);
    let intranet = start(config.clone()).await;
    wait_for_worker(bound(&public, "external"), b"first").await;
    stop(&public).await;
    let public = start(public_config(target, carrier.port())).await;
    let external = bound(&public, "external");
    wait_for_worker(external, b"new portal").await;
    stop(&intranet).await;
    rejected(external).await;
    let intranet = start(config).await;
    wait_for_worker(external, b"new worker").await;
    stop(&public).await;
    stop(&intranet).await;
    TcpListener::bind(carrier).await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn routes_distinct_portals_and_inspects_logical_uplink() {
    let (target, echo) = spawn_echo().await;
    let dead = listener().await;
    let unreachable = dead.local_addr().unwrap();
    drop(dead);
    let mut shared_listener = portal("second-web-carrier", ID, 0);
    shared_listener["settings"]["clients"][0]["reverse"]["tag"] = json!("web-portal");
    let public = start(json!({
        "inbounds": [
            external("web", target), external("bad", unreachable), external("other", target),
            portal("web-portal", ID, 0), shared_listener, portal("other-portal", OTHER_ID, 0)
        ],
        "outbounds": [{"protocol": "blackhole"}],
        "routing": {"rules": [
            {"inboundTag": ["web", "bad"], "outboundTag": "web-portal"},
            {"inboundTag": ["other"], "outboundTag": "other-portal"}
        ]}
    }))
    .await;
    let web = bound(&public, "web");
    let mut web_worker = worker(bound(&public, "second-web-carrier"), ID, "web-bridge");
    web_worker["settings"]["reverse"]["sniffing"] = json!({
        "enabled": true, "destOverride": ["http"], "routeOnly": true
    });
    let intranet = start(json!({
        "outbounds": [
            {"protocol": "blackhole"}, direct(), web_worker,
            worker(bound(&public, "other-portal"), OTHER_ID, "other-bridge")
        ],
        "routing": {"rules": [{
            "inboundTag": ["web-bridge"], "domain": ["full:private.test"],
            "sourceIP": ["127.0.0.1"], "localPort": web.port().to_string(), "outboundTag": "local"
        }, {
            "inboundTag": ["web-bridge"], "localPort": bound(&public, "bad").port().to_string(),
            "outboundTag": "local"
        }, {
            "inboundTag": ["other-bridge"], "outboundTag": "local"
        }]}
    }))
    .await;
    let http = b"GET / HTTP/1.1\r\nHost: private.test\r\n\r\n";
    wait_for_worker(web, http).await;
    wait_for_worker(bound(&public, "other"), b"other bridge").await;
    rejected(web).await;
    rejected(bound(&public, "bad")).await;
    timeout(LIMIT, exchange(web, http)).await.unwrap().unwrap();
    stop(&intranet).await;
    stop(&public).await;
    echo.abort();
}

#[tokio::test]
async fn carriers_use_tls_and_websocket_transport() {
    let (target, echo) = spawn_echo().await;
    let key = identity();
    for (server_stream, client_stream) in [
        (
            tls_server(&key),
            json!({
                "security": "tls",
                "tlsSettings": {
                    "serverName": NAME, "minVersion": "1.2", "maxVersion": "1.2",
                    "disableSystemRoot": true,
                    "certificates": [{"usage": "verify", "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
                }
            }),
        ),
        (
            json!({"network": "ws", "wsSettings": {"path": "/reverse"}}),
            json!({"network": "ws", "wsSettings": {"path": "/reverse"}}),
        ),
    ] {
        let mut config = public_config(target, 0);
        config["inbounds"][1]["streamSettings"] = server_stream;
        let public = start(config).await;
        let mut config = worker_config(bound(&public, "portal"));
        config["outbounds"][2]["streamSettings"] = client_stream;
        let intranet = start(config).await;
        wait_for_worker(bound(&public, "external"), b"over transport").await;
        stop(&intranet).await;
        stop(&public).await;
    }
    echo.abort();
}

#[tokio::test]
async fn reverse_freedom_requires_explicit_allow() {
    let listener = listener().await;
    let (target, echo) = spawn_echo().await;
    let mut config = public_config(target, 0);
    config["inbounds"]
        .as_array_mut()
        .unwrap()
        .push(external("blocked", listener.local_addr().unwrap()));
    config["routing"]["rules"][0]["inboundTag"] = json!(["external", "blocked"]);
    let public = start(config).await;
    let mut config = worker_config(bound(&public, "portal"));
    config["outbounds"][0] = json!({"tag": "implicit", "protocol": "freedom"});
    config["routing"]["rules"][0]["port"] = json!(target.port().to_string());
    let intranet = start(config).await;
    wait_for_worker(bound(&public, "external"), b"allowed").await;
    rejected(bound(&public, "blocked")).await;
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    stop(&intranet).await;
    stop(&public).await;
    echo.abort();
}

fn config_error(config: Value, expected: &str) {
    let Err(error) = Runtime::from_config_value(&ConfigValue::Json(config)) else {
        panic!("accepted invalid reverse configuration ({expected})");
    };
    assert!(error.to_string().contains(expected), "{error}");
}

#[test]
fn rejects_invalid_reverse_config_before_bind() {
    let target: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let public = public_config(target, 0);
    let intranet = worker_config(target);
    for (key, value, expected) in [
        (
            "flow",
            json!("xtls-rprx-vision"),
            "VLESS Vision requires outer TLS 1.3 or VLESS Encryption",
        ),
        (
            "reverse",
            json!({"tag": "bridge", "interval": 1}),
            "unsupported VLESS reverse field",
        ),
        (
            "reverse",
            json!({"tag": "bridge", "sniffing": {"enabled": true, "typo": true}}),
            "unsupported VLESS reverse sniffing field",
        ),
        (
            "fallbacks",
            json!([{"dest": 8080}]),
            "reverse outbound does not support fallbacks",
        ),
        ("reverse", json!({"tag": ""}), "can't be empty"),
    ] {
        let mut config = intranet.clone();
        config["outbounds"][2]["settings"][key] = value;
        config_error(config, expected);
    }
    let mut config = intranet.clone();
    config["outbounds"][1]["settings"]["reverse"] = json!({"tag": "misplaced"});
    config_error(config, "reverse requires VLESS");
    let mut config = public.clone();
    config["inbounds"][1]["settings"]["clients"][0]["reverse"]["sniffing"] = json!({});
    config_error(config, "can't have \"sniffing\"");
    let mut config = public.clone();
    config["inbounds"][1]["settings"]["fallbacks"] = json!([{"dest": 8080}]);
    runtime(config);
    let mut config = public.clone();
    config["outbounds"][0]["tag"] = json!("portal");
    config_error(config, "reverse portal conflicts with outbound");

    let mut config = build_config_with_env(&ConfigValue::Json(intranet))
        .unwrap()
        .config;
    let settings = &mut config.outbound[2].proxy_settings;
    let mut outbound = settings
        .as_ref()
        .unwrap()
        .unpack::<vless::outbound::Config>()
        .unwrap();
    let user = outbound.vnext.as_mut().unwrap().user.as_mut().unwrap();
    let mut account = user
        .account
        .as_ref()
        .unwrap()
        .unpack::<vless::Account>()
        .unwrap();
    account.encryption = "configured-key".into();
    user.account = Some(TypedMessage::pack(&account));
    *settings = Some(TypedMessage::pack(&outbound));
    let Err(error) = Runtime::from_proto(&config) else {
        panic!("accepted a malformed encryption key on a reverse worker");
    };
    assert!(error.to_string().contains("key"), "{error}");
}
