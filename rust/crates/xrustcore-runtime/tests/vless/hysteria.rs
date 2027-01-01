use tokio::net::UdpSocket;
use xrustcore_net::Network;
use xrustcore_transport::tls::PeerVerification;

use super::*;

const AUTH: &str = "test Hysteria token";

pub(super) fn stream_json() -> Value {
    json!({
        "network": "hysteria", "security": "tls",
        "hysteriaSettings": {"version": 2, "auth": AUTH, "udpIdleTimeout": 10},
        "finalmask": {"quicParams": {
            "congestion": "reno", "maxIdleTimeout": 8, "keepAlivePeriod": 2,
            "disableGSO": true, "maxIncomingStreams": 16
        }}
    })
}

fn server_stream(key: &CertifiedKey<KeyPair>) -> Value {
    let mut stream = stream_json();
    stream["tlsSettings"] = tls_server(key)["tlsSettings"].clone();
    stream["tlsSettings"]["minVersion"] = json!("1.3");
    stream["tlsSettings"]["maxVersion"] = json!("1.3");
    stream["hysteriaSettings"]["masquerade"] = json!({
        "type": "string", "statusCode": 418, "content": "loopback cover",
        "headers": {"X-Cover": "runtime"}
    });
    stream
}

fn client_stream_json(key: &CertifiedKey<KeyPair>) -> Value {
    let mut stream = stream_json();
    stream["tlsSettings"] = json!({
        "serverName": NAME, "disableSystemRoot": true, "alpn": ["h3"],
        "certificates": [{"usage": "verify", "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
    });
    stream
}

fn server_config(stream: Value) -> Value {
    let mut incoming = inbound("hysteria-vless", "vless");
    incoming["streamSettings"] = stream;
    json!({"inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

#[tokio::test]
async fn vless_hysteria_streams_and_routed_outbound() {
    timeout(LIMIT, async {
        let key = identity();
        let mut server = server_stream(&key);
        server["finalmask"]["quicParams"]["maxIncomingStreams"] = json!(65_537);
        server["finalmask"]["quicParams"]["initStreamReceiveWindow"] = json!(1u64 << 32);
        server["finalmask"]["quicParams"]["initConnectionReceiveWindow"] = json!(1u64 << 33);
        let remote = runtime(server_config(server));
        remote.start().await.unwrap();
        let bound = remote.local_addrs().remove(0);
        assert_eq!(bound.network, Network::Udp);
        assert_eq!(bound.tag, "hysteria-vless");

        let mut tunnel = outbound(bound.addr);
        tunnel["streamSettings"] = client_stream_json(&key);
        // http3.Transport replaces even a configured non-h3 client ALPN.
        tunnel["streamSettings"]["tlsSettings"]["alpn"] = json!(["h2"]);
        let stream = Arc::new(MemoryStreamConfig::try_from(client_stream(&tunnel)).unwrap());
        assert_eq!(
            stream.quic_params.as_ref().unwrap().max_incoming_streams,
            16
        );
        let local = runtime(json!({
            "inbounds": [inbound("socks", "socks"), inbound("http", "http"),
                         inbound("blocked", "socks")],
            "outbounds": [{"protocol": "blackhole"}, tunnel],
            "routing": {"rules": [{"inboundTag": ["socks", "http"], "outboundTag": "tunnel"}]}
        }));
        local.start().await.unwrap();
        let addresses = local.local_addrs();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let target: Destination = origin_addr.to_string().parse().unwrap();
        assert_ne!(
            socks_dial(addresses[2].addr, target.clone()).await.1,
            Socks5ReplyCode::Success
        );

        let registry = TransportRegistry::new();
        let direct = |id, byte| {
            let registry = &registry;
            let stream = stream.clone();
            let target = target.clone();
            let bound = bound.addr;
            async move {
                let stream = registry
                    .dial(DialContext::new(
                        bound.to_string().parse().unwrap(),
                        stream,
                        CancellationToken::new(),
                    ))
                    .await
                    .unwrap();
                let Some(StreamAddr::Ip(local)) = stream.local_addr().unwrap() else {
                    panic!("expected QUIC socket address");
                };
                round_trip(vless_dial(stream, id, target).await, &vec![byte; 350_017]).await;
                local
            }
        };
        let via_socks = async {
            let (stream, reply) = socks_dial(addresses[0].addr, target.clone()).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            round_trip(stream, b"SOCKS over Hysteria").await;
        };
        let via_http = async {
            let stream = TcpStream::connect(addresses[1].addr).await.unwrap();
            round_trip(
                http_connect_stream(stream, origin_addr).await,
                b"HTTP over Hysteria",
            )
            .await;
        };
        let (_, one, two, _, _) = tokio::join!(
            echo(origin, 4),
            direct(ID, 0x11),
            direct(OTHER_ID, 0x22),
            via_socks,
            via_http
        );
        assert_eq!(one, two, "both VLESS streams share one QUIC connection");
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        UdpSocket::bind(bound.addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hysteria_masquerades_failed_auth_and_survives_failed_handshakes() {
    timeout(LIMIT, async {
        let key = identity();
        let remote = runtime(server_config(server_stream(&key)));
        remote.start().await.unwrap();
        let proxy = remote.local_addrs()[0].addr;
        let mut tunnel = outbound(proxy);
        let good = client_stream_json(&key);
        tunnel["streamSettings"] = good.clone();
        tunnel["streamSettings"]["hysteriaSettings"]["auth"] = json!("wrong");
        assert!(matches!(
            transport_dial(proxy, client_stream(&tunnel)).await,
            Err(TransportError::HttpStatus(418))
        ));
        tunnel["streamSettings"] = client_stream_json(&identity());
        assert!(matches!(
            transport_dial(proxy, client_stream(&tunnel)).await,
            Err(TransportError::Quic(_))
        ));
        tunnel["streamSettings"] = good;
        tunnel["streamSettings"]["tlsSettings"]["serverName"] = json!("wrong.runtime.test");
        assert!(matches!(
            transport_dial(proxy, client_stream(&tunnel)).await,
            Err(TransportError::Quic(_))
        ));

        // The transport supports explicit in-memory TLS policy for Rust
        // callers. Xray JSON has no allowInsecure field in the current schema.
        tunnel["streamSettings"]["tlsSettings"] = json!({"serverName": NAME});
        let mut memory = MemoryStreamConfig::try_from(client_stream(&tunnel)).unwrap();
        memory.tls.verification = PeerVerification::AllowInsecure;
        let mut ctx = DialContext::new(
            proxy.to_string().parse().unwrap(),
            Arc::new(memory),
            CancellationToken::new(),
        );
        ctx.timeout = Duration::from_secs(1);
        let registry = TransportRegistry::new();
        let mut pending = registry.dial(ctx.clone()).await.unwrap();
        let mut datagram = ctx.clone();
        datagram.hysteria_datagram = true;
        assert!(matches!(
            registry.dial(datagram).await,
            Err(TransportError::UnsupportedSetting(
                "Hysteria peer did not enable UDP"
            ))
        ));
        pending.write_u8(0).await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(matches!(pending.read(&mut [0]).await, Ok(0) | Err(_)));
        assert!(remote.local_addrs().is_empty());
        assert!(registry.dial(ctx).await.is_err());
        UdpSocket::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn hysteria_validates_json_and_typed_settings_before_start() {
    let stream = server_stream(&identity());
    for (pointer, value, expected) in [
        ("/security", json!("none"), "requires security: tls"),
        (
            "/tlsSettings/certificates",
            json!([]),
            "certificate and private key",
        ),
        ("/tlsSettings/maxVersion", json!("1.2"), "TLS"),
        ("/tlsSettings", json!({"alpn":["h2"]}), "ALPN h3"),
        ("/hysteriaSettings/version", json!(1), "version != 2"),
        (
            "/hysteriaSettings/auth",
            json!(""),
            "nonempty hysteriaSettings.auth",
        ),
        (
            "/hysteriaSettings/auth",
            json!("token\n"),
            "invalid Hysteria auth",
        ),
        (
            "/hysteriaSettings/udpIdleTimeout",
            json!(601),
            "UdpIdleTimeout",
        ),
        (
            "/hysteriaSettings/masquerade/type",
            json!("unknown"),
            "masquerade",
        ),
        (
            "/finalmask/quicParams",
            json!({"maxIncomingStreams":7}),
            "QUIC",
        ),
    ] {
        let mut invalid = stream.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(server_config(invalid)))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{pointer}: {error}");
    }

    let mut tunnel = outbound("127.0.0.1:12345".parse().unwrap());
    tunnel["streamSettings"] = stream_json();
    tunnel["streamSettings"]["tlsSettings"] = json!({
        "serverName": NAME, "echConfigList": "lookup.test+udp://127.0.0.1:1",
        "echSockopt": {}
    });
    // Outbound validation must not contact the DNS server.
    Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds": [tunnel]}))).unwrap();
    tunnel["streamSettings"]["tlsSettings"]["echConfigList"] = json!("invalid");
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds": [tunnel]}))).is_err()
    );
    tunnel["streamSettings"] = stream_json();
    tunnel["streamSettings"]["hysteriaSettings"]["auth"] = json!("");
    let error = Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds": [tunnel]})))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("outbound \"tunnel\"") && error.contains("nonempty hysteriaSettings.auth")
    );

    let mut proto = build_config_with_env(&ConfigValue::Json(server_config(stream)))
        .unwrap()
        .config;
    let mut receiver: ReceiverConfig = proto.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    let entry = &mut receiver
        .stream_settings
        .as_mut()
        .unwrap()
        .transport_settings[0];
    entry.settings.as_mut().unwrap().value = vec![0xff];
    proto.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
    let error = Runtime::from_proto(&proto).err().unwrap().to_string();
    assert!(error.contains("inbound \"hysteria-vless\""), "{error}");
    assert!(error.contains("decode"), "{error}");
}
