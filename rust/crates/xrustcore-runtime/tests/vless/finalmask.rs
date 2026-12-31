use tokio::net::TcpSocket;

use super::*;

async fn socks_from(
    proxy: SocketAddr,
    ip: &str,
    target: Destination,
) -> (TcpStream, Socks5ReplyCode) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
    let mut socket = socket.connect(proxy).await.unwrap();
    let reply = socks_handshake(&mut socket, target).await;
    (socket, reply)
}

#[tokio::test]
async fn finalmask_raw_tls_chains_filter_the_forwarded_source() {
    timeout(LIMIT, async {
        let key = identity();
        let mut server_stream = tls_server(&key);
        server_stream["finalmask"] = json!({"tcp": [
            {"type": "filter", "settings": {
                "allowedSourceIPs": ["127.0.0.0/8"], "blockedSourceIPs": ["127.0.0.1/32"]}},
            {"type": "fragment", "settings": {"packets": "tlshello", "length": 48, "delay": 1}}
        ]});
        let custom = json!({"type": "header-custom", "settings": {
            "clients": [[{"type":"str", "packet":"client-mask", "capture":"hello"}]],
            "servers": [[{"transform":{"op":"concat","args":[{"reuse":"hello"},{"type":"hex","bytes":"21"}]}}]]
        }});
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(echo(origin, 4));
        for protocol in ["vless", "trojan", "vmess", "shadowsocks"] {
            let version = if protocol == "vless" { 1 } else { 2 };
            server_stream["tcpMasks"] = json!([custom, {"type":"proxy-protocol","settings":{"version":version}}]);
            let mut incoming = inbound("remote", protocol);
            match protocol {
                "trojan" => incoming["settings"] = json!({"users":[{"password":"loopback"}]}),
                "vmess" => incoming["settings"] = json!({"clients":[{"id":ID}]}),
                "shadowsocks" => incoming["settings"] = json!({"method":"aes-128-gcm","password":"loopback"}),
                _ => {}
            }
            incoming["streamSettings"] = server_stream.clone();
            let remote = runtime(json!({
                "inbounds":[incoming], "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
            }));
            remote.start().await.unwrap();
            let addr = remote.local_addrs()[0].addr;
            let mut tunnel = outbound(addr);
            tunnel["protocol"] = json!(protocol);
            if protocol != "vless" {
                tunnel["settings"] = json!({"address":"127.0.0.1","port":addr.port(),"id":ID,
                    "password":"loopback","method":"aes-128-gcm"});
            }
            tunnel["streamSettings"] = json!({
                "network":"raw", "security":"tls", "tcpMasks":server_stream["tcpMasks"],
                "finalmask":{"tcp":[server_stream["finalmask"]["tcp"][1]]},
                "tlsSettings":{"serverName":NAME, "disableSystemRoot":true,
                    "certificates":[{"usage":"verify","certificate":key.cert.pem().lines().collect::<Vec<_>>()}]}
            });
            let mut config = json!({"inbounds":[inbound("local","socks")], "outbounds":[tunnel]});
            let local = runtime(config.clone());
            local.start().await.unwrap();
            let local_addr = local.local_addrs()[0].addr;
            let (blocked, reply) = socks_from(local_addr, "127.0.0.1", target.clone()).await;
            if protocol == "vless" {
                assert_eq!(reply, Socks5ReplyCode::Success);
                expect_tunnel_closed(blocked).await;
            } else {
                assert_ne!(reply, Socks5ReplyCode::Success, "{protocol}: blocked source");
            }
            let (stream, reply) = socks_from(local_addr, "127.0.0.2", target.clone()).await;
            assert_eq!(reply, Socks5ReplyCode::Success, "{protocol}: allowed source");
            round_trip(stream, protocol.as_bytes()).await;
            local.shutdown().await.unwrap();
            if protocol == "vless" {
                config["outbounds"][0]["streamSettings"]["tcpMasks"][0]["settings"]["clients"][0][0]["packet"] =
                    json!("wrong-mask!");
                let wrong = runtime(config);
                wrong.start().await.unwrap();
                let (blocked, reply) = socks_from(wrong.local_addrs()[0].addr, "127.0.0.2", target.clone()).await;
                assert_eq!(reply, Socks5ReplyCode::Success);
                expect_tunnel_closed(blocked).await;
                wrong.shutdown().await.unwrap();
            }
            remote.shutdown().await.unwrap();
            TcpListener::bind(addr).await.unwrap();
        }
        echo.await.unwrap();
    }).await.unwrap();
}

#[test]
fn finalmask_is_validated_when_building_runtime() {
    let cases = [
        (json!({"tcpMasks":[{"type":"xmc"}]}), "xmc"),
        (
            json!({"tcpMasks":[{"type":"header-custom","settings":{"clients":[[{"rand":-1}]]}}]}),
            "invalid FinalMask",
        ),
        (
            json!({"udpMasks":[{"type":"noise","settings":{"script":"return {}"}}]}),
            "noise script",
        ),
        (
            json!({"udpMasks":[{"type":"salamander","settings":{"password":"x"}}]}),
            "Salamander PSK",
        ),
    ];
    for (stream, expected) in cases {
        let config = ConfigValue::Json(json!({
            "inbounds":[inbound("first","socks")],
            "outbounds":[{"tag":"invalid","protocol":"freedom","streamSettings":stream,"settings":{"firewall":[{"action":"allow"}]}}]
        }));
        let error = Runtime::from_config_value(&config)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{stream}: {error}");
    }

    let mut incoming = inbound("invalid", "vless");
    incoming["streamSettings"] = json!({"network":"mkcp",
        "udpMasks":[{"type":"udphop","settings":{"mode":"intervalLocal"}}]});
    let config = ConfigValue::Json(json!({"inbounds":[incoming]}));
    let error = Runtime::from_config_value(&config)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("udphop is client only"), "{error}");

    let mut proto = build_config_with_env(&ConfigValue::Json(json!({
        "inbounds":[inbound("invalid","vless")]
    })))
    .unwrap()
    .config;
    let mut receiver = proto.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap();
    let mut mask = TypedMessage::pack(
        &xrustcore_proto::xray::transport::internet::finalmask::proxyprotocol::Config {
            version: 1,
        },
    );
    mask.value = vec![0x08, 0x80];
    receiver.stream_settings = Some(StreamConfig {
        tcpmasks: vec![mask],
        ..Default::default()
    });
    proto.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
    let error = Runtime::from_proto(&proto).err().unwrap().to_string();
    assert!(error.contains("bad protobuf payload"), "{error}");
}
