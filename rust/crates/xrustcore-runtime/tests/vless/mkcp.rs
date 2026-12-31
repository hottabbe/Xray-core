use std::{sync::Arc, time::Duration};

use rcgen::{CertifiedKey, KeyPair};
use tokio::net::UdpSocket;
use xrustcore_net::Network;
use xrustcore_proto::xray::transport::internet::{kcp, websocket};

use super::{
    AsyncReadExt, AsyncWriteExt, BoxStream, CancellationToken, ConfigValue, Destination,
    DialContext, ID, JoinSet, LIMIT, NAME, ReceiverConfig, Runtime, SocketAddr, Socks5ReplyCode,
    StreamConfig, TcpStream, TransportError, TransportRegistry, TypedMessage, Value,
    build_config_with_env, client_stream, echo, http_connect_stream, identity, inbound, json,
    listener, outbound, round_trip, runtime, socks_dial, socks_handshake, timeout, tls_server,
    transport_dial, vless_dial,
};

pub(super) fn stream_json(network: &str, header: &str, password: &str) -> Value {
    let mut stream = json!({
        "network": network,
        "kcpSettings": {
            "mtu": 1200, "tti": 20, "uplinkCapacity": 8, "downlinkCapacity": 16,
            "cwndMultiplier": 2, "maxSendingWindow": 262144
        }
    });
    let mut masks = Vec::new();
    if !password.is_empty() {
        masks.push(json!({"type": "mkcp-legacy", "settings": {"value": password}}));
    }
    if !header.is_empty() {
        masks.push(json!({"type": "mkcp-legacy", "settings": {"header": header}}));
    }
    if !masks.is_empty() {
        stream["finalmask"] = json!({"udp": masks});
    }
    stream
}

fn tls_client_json(stream: &mut Value, identity: &CertifiedKey<KeyPair>) {
    stream["security"] = json!("tls");
    stream["tlsSettings"] = json!({
        "serverName": NAME, "disableSystemRoot": true, "minVersion": "1.2", "maxVersion": "1.2",
        "certificates": [{"usage": "verify",
            "certificate": identity.cert.pem().lines().collect::<Vec<_>>()}]
    });
}

fn vless_server(stream: Value) -> Value {
    let mut incoming = inbound("mkcp", "vless");
    incoming["streamSettings"] = stream;
    json!({
        "inbounds": [incoming],
        "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
        "policy": {"levels": {"0": {"handshake": 2}}}
    })
}

async fn routed_round_trip(secure: bool, header: &str, password: &str) {
    let mut server_stream = stream_json("kcp", header, password);
    // Go's current Build ignores legacy kcpSettings header/seed. The client
    // omits both; only the FinalMask chain should be active on the wire.
    server_stream["kcpSettings"]["header"] = json!({"type": "wireguard"});
    server_stream["kcpSettings"]["seed"] = json!("ignored legacy seed");
    let mut client_stream_json = stream_json("mkcp", header, password);
    if secure {
        let key = identity();
        server_stream
            .as_object_mut()
            .unwrap()
            .extend(tls_server(&key).as_object().unwrap().clone());
        tls_client_json(&mut client_stream_json, &key);
    } else if header.is_empty() {
        // Default settings when there is no selected TransportConfig.
        server_stream = json!({"network": "kcp"});
        client_stream_json = json!({"network": "mkcp"});
    }

    let remote = runtime(vless_server(server_stream));
    remote.start().await.unwrap();
    let bind = remote.local_addrs().remove(0);
    assert_eq!(bind.tag, "mkcp");
    assert_eq!(bind.network, Network::Udp);
    let proxy = bind.addr;
    assert!(proxy.ip().is_loopback());
    assert_ne!(proxy.port(), 0);

    let mut tunnel = outbound(proxy);
    tunnel["streamSettings"] = client_stream_json;
    let direct = client_stream(&tunnel);
    if secure {
        tunnel["settings"]["address"] = json!("endpoint.test");
        tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy": "ForceIP"});
    }
    let local = runtime(json!({
        "inbounds": [inbound("socks", "socks"), inbound("http", "http"),
                     inbound("blocked", "socks")],
        "outbounds": [{"protocol": "blackhole"}, tunnel],
        "routing": {"rules": [{"inboundTag": ["socks", "http"], "outboundTag": "tunnel"}]},
        "dns": {"hosts": {"endpoint.test": "127.0.0.1"}},
        "policy": {"levels": {"1": {"handshake": 2}}}
    }));
    local.start().await.unwrap();
    let addrs = local.local_addrs();
    let origin = listener().await;
    let origin_addr = origin.local_addr().unwrap();
    let target: Destination = origin_addr.to_string().parse().unwrap();
    let (_, reply) = socks_dial(addrs[2].addr, target.clone()).await;
    assert_ne!(reply, Socks5ReplyCode::Success);

    let mut clients = JoinSet::new();
    let origin = tokio::spawn(echo(origin, 3));
    let direct_target = target.clone();
    clients.spawn(async move {
        let stream = transport_dial(proxy, direct).await.unwrap();
        assert_eq!(stream.tls_info().is_some(), secure);
        let stream = vless_dial(stream, ID, direct_target).await;
        let payload = (0..=255).cycle().take(524_305).collect::<Vec<_>>();
        round_trip(stream, &payload).await;
    });
    let socks = addrs[0].addr;
    let socks_target = target.clone();
    clients.spawn(async move {
        let (stream, reply) = socks_dial(socks, socks_target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        round_trip(stream, &vec![0x5a; 262_161]).await;
    });
    let http = addrs[1].addr;
    clients.spawn(async move {
        let stream =
            http_connect_stream(TcpStream::connect(http).await.unwrap(), origin_addr).await;
        round_trip(stream, &vec![0xa5; 262_161]).await;
    });
    while let Some(task) = clients.join_next().await {
        task.unwrap();
    }
    remote.shutdown().await.unwrap();
    assert!(remote.local_addrs().is_empty());
    UdpSocket::bind(proxy).await.unwrap();
    if !secure {
        // Plain KCP can dial without a peer; the VLESS response then times out.
        let (stream, reply) = socks_dial(socks, target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        super::expect_tunnel_closed(stream).await;
    }
    local.shutdown().await.unwrap();
    origin.await.unwrap();
}

#[tokio::test]
async fn routed_mkcp_plain_tls_and_masks() {
    for (secure, header, password) in [
        (false, "", ""),
        (false, "srtp", "loopback password"),
        (true, "wechat", "loopback password"),
        (true, "dns", ""),
    ] {
        timeout(LIMIT, routed_round_trip(secure, header, password))
            .await
            .unwrap_or_else(|_| panic!("mKCP TLS={secure}, header={header:?} timed out"));
    }
}

#[tokio::test]
async fn freedom_dials_socks_and_http_inbounds_over_mkcp() {
    timeout(LIMIT, async {
        let transport = stream_json("mkcp", "dtls", "");
        let mut socks = inbound("mkcp-socks", "socks");
        socks["streamSettings"] = transport.clone();
        let mut http = inbound("mkcp-http", "http");
        http["streamSettings"] = transport.clone();
        let remote = runtime(json!({
            "inbounds": [socks, http], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        remote.start().await.unwrap();
        let proxies = remote.local_addrs();
        let forwards: Vec<_> = proxies.iter().map(|proxy| json!({
            "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
            "settings": {"network": "tcp", "address": "127.0.0.1", "port": proxy.addr.port()}
        })).collect();
        let local = runtime(json!({
            "inbounds": forwards,
            "outbounds": [{"protocol": "freedom", "streamSettings": transport,"settings":{"firewall":[{"action":"allow"}]}}]
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let socks = async {
            let mut stream = TcpStream::connect(addrs[0].addr).await.unwrap();
            let target = origin_addr.to_string().parse().unwrap();
            assert_eq!(
                socks_handshake(&mut stream, target).await,
                Socks5ReplyCode::Success
            );
            round_trip(stream, b"Freedom -> mKCP -> SOCKS").await;
        };
        let http = async {
            let stream = TcpStream::connect(addrs[1].addr).await.unwrap();
            round_trip(
                http_connect_stream(stream, origin_addr).await,
                b"Freedom -> mKCP -> HTTP",
            )
            .await;
        };
        tokio::join!(echo(origin, 2), socks, http);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        for proxy in proxies {
            assert_eq!(proxy.network, Network::Udp);
            UdpSocket::bind(proxy.addr).await.unwrap();
        }
    })
    .await
    .unwrap();
}

async fn short_dial(proxy: SocketAddr, stream: StreamConfig) -> Result<BoxStream, TransportError> {
    let mut ctx = DialContext::new(
        proxy.to_string().parse().unwrap(),
        Arc::new(stream.try_into().unwrap()),
        CancellationToken::new(),
    );
    ctx.timeout = Duration::from_millis(600);
    TransportRegistry::new().dial(ctx).await
}

#[tokio::test]
async fn mkcp_survives_bad_sessions_and_releases_port_on_shutdown() {
    timeout(LIMIT, async {
        let key = identity();
        let mut stream = stream_json("kcp", "srtp", "correct password");
        stream
            .as_object_mut()
            .unwrap()
            .extend(tls_server(&key).as_object().unwrap().clone());
        let remote = runtime(vless_server(stream));
        remote.start().await.unwrap();
        let proxy = remote.local_addrs()[0].addr;
        let mut tunnel = outbound(proxy);
        let plain = stream_json("mkcp", "srtp", "correct password");
        tunnel["streamSettings"] = plain.clone();
        let mut pending = transport_dial(proxy, client_stream(&tunnel)).await.unwrap();

        for (header, password) in [("srtp", "wrong password"), ("wechat", "correct password")] {
            tunnel["streamSettings"] = stream_json("kcp", header, password);
            tls_client_json(&mut tunnel["streamSettings"], &key);
            assert!(matches!(
                short_dial(proxy, client_stream(&tunnel)).await,
                Err(TransportError::TimedOut(_))
            ));
        }
        tunnel["streamSettings"] = plain.clone();
        tls_client_json(&mut tunnel["streamSettings"], &identity());
        assert!(matches!(
            short_dial(proxy, client_stream(&tunnel)).await,
            Err(TransportError::TlsHandshake(_))
        ));
        assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
        tls_client_json(&mut tunnel["streamSettings"], &key);
        let good = client_stream(&tunnel);

        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut active = vless_dial(
            transport_dial(proxy, good.clone()).await.unwrap(),
            ID,
            target,
        )
        .await;
        let (mut peer, _) = origin.accept().await.unwrap();
        active.write_u8(42).await.unwrap();
        active.flush().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 42);
        // Start another TLS negotiation without sending a ClientHello.
        tunnel["streamSettings"] = plain;
        let _pending_at_shutdown = transport_dial(proxy, client_stream(&tunnel)).await.unwrap();
        remote.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(remote.local_addrs().is_empty());
        assert!(short_dial(proxy, good).await.is_err());
        UdpSocket::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mkcp_start_failure_rolls_back_udp_bind() {
    let port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = port.local_addr().unwrap();
    drop(port);
    let mut config = vless_server(stream_json("kcp", "utp", ""));
    config["inbounds"][0]["port"] = json!(addr.port());
    let mut conflict = config["inbounds"][0].clone();
    conflict["tag"] = json!("conflict");
    config["inbounds"].as_array_mut().unwrap().push(conflict);
    let remote = runtime(config);
    let error = remote.start().await.unwrap_err().to_string();
    assert!(error.contains("conflict"), "{error}");
    assert!(remote.local_addrs().is_empty());
    UdpSocket::bind(addr).await.unwrap();
}

#[test]
fn mkcp_validates_json_and_protobuf_before_start() {
    let config = vless_server(stream_json("kcp", "srtp", ""));
    for (pointer, value, expected) in [
        ("/kcpSettings/mtu", json!(20), "MTU"),
        ("/kcpSettings/tti", json!(1001), "TTI"),
        ("/kcpSettings/cwndMultiplier", json!(0), "CwndMultiplier"),
        (
            "/kcpSettings/maxSendingWindow",
            json!(100),
            "MaxSendingWindow",
        ),
        ("/kcpSettings/mtu", json!(8193), "mKCP MTU"),
        (
            "/finalmask/udp/0/settings/header",
            json!("unknown"),
            "invalid header",
        ),
    ] {
        let mut candidate = config.clone();
        *candidate["inbounds"][0]["streamSettings"]
            .pointer_mut(pointer)
            .unwrap() = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(candidate))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{pointer}: {error}");
    }
    let mut proto = build_config_with_env(&ConfigValue::Json(config))
        .unwrap()
        .config;
    let mut receiver = proto.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap();
    let stream = receiver.stream_settings.as_mut().unwrap();
    stream.protocol_name = "kcp".into();
    let settings = stream.transport_settings[0]
        .settings
        .as_ref()
        .unwrap()
        .unpack::<kcp::Config>()
        .unwrap();
    assert_eq!(settings.uplink_capacity, 8);
    assert_eq!(settings.downlink_capacity, 16);
    proto.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
    Runtime::from_proto(&proto).unwrap();

    for (payload, expected) in [
        (
            TypedMessage::pack(&websocket::Config::default()),
            "xray.transport.internet.kcp.Config",
        ),
        (
            TypedMessage::pack(&kcp::Config { tti: 0, ..settings }),
            "mKCP TTI",
        ),
    ] {
        receiver
            .stream_settings
            .as_mut()
            .unwrap()
            .transport_settings[0]
            .settings = Some(payload);
        proto.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let error = Runtime::from_proto(&proto).err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
    }

    let mut tunnel = outbound("127.0.0.1:12345".parse().unwrap());
    tunnel["streamSettings"] = stream_json("mkcp", "", "");
    tunnel["streamSettings"]["kcpSettings"]["mtu"] = json!(8193);
    let error = Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds": [tunnel]})))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("outbound \"tunnel\"") && error.contains("mKCP MTU"),
        "{error}"
    );
}
