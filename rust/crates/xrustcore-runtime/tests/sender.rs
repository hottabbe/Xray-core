use std::{collections::HashSet, net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_net::{Address, Destination};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::proxyman::SenderConfig, common::net::ip_or_domain, transport::internet::DomainStrategy,
    },
};
use xrustcore_proxy::socks::{
    Socks5ClientConfig, connect_socks5, connect_socks5_udp, decode_request,
};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(8);

fn config(outbounds: Value) -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":true}}],
        "outbounds":outbounds
    })
}

async fn start(value: Value) -> Runtime {
    let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
    runtime.start().await.unwrap();
    runtime
}

async fn socks_request(proxy: &TcpListener) -> (SocketAddr, Destination) {
    let (mut stream, source) = proxy.accept().await.unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut request = vec![0; 4];
    stream.read_exact(&mut request).await.unwrap();
    let remaining = match request[3] {
        1 => 4,
        4 => 16,
        3 => {
            let size = stream.read_u8().await.unwrap();
            request.push(size);
            usize::from(size)
        }
        kind => panic!("unexpected SOCKS address family {kind}"),
    };
    let start = request.len();
    request.resize(start + remaining + 2, 0);
    stream.read_exact(&mut request[start..]).await.unwrap();
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    (source, decode_request(&request).unwrap().0.destination)
}

#[tokio::test]
async fn target_strategy_selects_the_logical_address_on_the_socks_wire() {
    timeout(LIMIT, async {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbounds: Vec<_> = [
            "AsIs",
            "UseIP",
            "ForceIP",
            "UseIPv4",
            "ForceIPv6",
            "UseIPv4v6",
            "ForceIPv4v6",
            "UseIPv6v4",
            "ForceIPv6v4",
            "UseIPv6",
        ]
        .into_iter()
        .map(|strategy| {
            json!({
                "protocol":"socks","tag":strategy,"targetStrategy":strategy,
                "settings":{"address":"127.0.0.1","port":proxy.local_addr().unwrap().port()}
            })
        })
        .collect();
        let mut value = config(json!(outbounds));
        value["dns"] = json!({
            "useSystemHosts":false,
            "hosts":{
                "multi.test":["192.0.2.1","192.0.2.2","2001:db8::1"],
                "v4.test":"192.0.2.3",
                "v6.test":"2001:db8::2",
                "missing.test":"#3"
            }
        });
        let runtime = start(value).await;
        let mut observed = HashSet::new();
        for (strategy, domain, expected) in [
            ("AsIs", "multi.test", &["multi.test"][..]),
            (
                "UseIP",
                "multi.test",
                &["192.0.2.1", "192.0.2.2", "2001:db8::1"],
            ),
            (
                "ForceIP",
                "multi.test",
                &["192.0.2.1", "192.0.2.2", "2001:db8::1"],
            ),
            ("UseIPv4", "multi.test", &["192.0.2.1", "192.0.2.2"]),
            ("ForceIPv6", "multi.test", &["2001:db8::1"]),
            ("UseIPv4v6", "multi.test", &["192.0.2.1", "192.0.2.2"]),
            ("ForceIPv6v4", "multi.test", &["2001:db8::1"]),
            ("ForceIPv4v6", "v6.test", &["2001:db8::2"]),
            ("UseIPv6v4", "v4.test", &["192.0.2.3"]),
            ("UseIPv6", "missing.test", &["missing.test"]),
        ] {
            let original: Destination = format!("{domain}:443").parse().unwrap();
            for _ in 0..if strategy == "UseIPv4" { 48 } else { 1 } {
                let (dial, (_, on_wire)) = tokio::join!(
                    runtime.dial_tcp_outbound(strategy, original.clone()),
                    socks_request(&proxy),
                );
                dial.unwrap();
                assert_eq!(on_wire.port, original.port);
                assert!(
                    expected
                        .iter()
                        .any(|ip| Address::parse_host(ip).unwrap() == on_wire.address),
                    "{strategy} {on_wire}"
                );
                if strategy == "UseIPv4" {
                    observed.insert(on_wire.address);
                }
            }
        }
        assert_eq!(observed.len(), 2, "each eligible address should be picked");

        let result = runtime
            .dial_tcp_outbound("ForceIPv6", "missing.test:443".parse().unwrap())
            .await;
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("failed to resolve ip for target missing.test")
        );
        assert!(
            timeout(Duration::from_millis(50), proxy.accept())
                .await
                .is_err()
        );
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sendthrough_binds_tcp_udp_and_uses_inbound_endpoints() {
    timeout(LIMIT, async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alternate = "127.0.0.2:0".parse().unwrap();
        if TcpListener::bind(alternate).await.is_err() || UdpSocket::bind(alternate).await.is_err()
        {
            return; // Some OSes do not configure the entire loopback subnet.
        }
        for (via, source) in [
            ("127.0.0.2", "127.0.0.2"),
            ("127.0.0.2/32", "127.0.0.2"),
            ("origin", "127.0.0.1"),
            ("srcip", "127.0.0.2"),
        ] {
            let mut value = config(json!([{"protocol":"freedom","sendThrough":via}]));
            value["inbounds"][0]["settings"]["ip"] = json!("127.0.0.1");
            let runtime = start(value).await;
            let inbound = runtime.local_addrs()[0].addr;
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind(alternate).unwrap();
            let stream = socket.connect(inbound).await.unwrap();
            let ipv4 = tcp.local_addr().unwrap();
            let socks_config = Socks5ClientConfig::default();
            let (dial, peer) = tokio::join!(
                connect_socks5(stream, &socks_config, ipv4.to_string().parse().unwrap()),
                tcp.accept(),
            );
            dial.unwrap();
            assert_eq!(peer.unwrap().1.ip().to_string(), source, "{via}");
            let control = TcpSocket::new_v4().unwrap();
            control.bind(alternate).unwrap();
            let socks = connect_socks5_udp(
                control.connect(inbound).await.unwrap(),
                &Socks5ClientConfig::default(),
                inbound,
            )
            .await
            .unwrap();
            // Use an explicit inbound sender, rather than the independent test
            // client's wildcard UDP socket, to verify srcip for datagrams.
            let client = UdpSocket::bind(alternate).await.unwrap();
            let target: Destination = format!("udp:{}", udp.local_addr().unwrap())
                .parse()
                .unwrap();
            let mut packet = Vec::new();
            xrustcore_proxy::socks::encode_udp_packet(&target, b"sent", &mut packet).unwrap();
            client.send_to(&packet, socks.relay_addr()).await.unwrap();
            let mut received = [0; 16];
            let (size, peer) = udp.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..size], b"sent");
            assert_eq!(peer.ip().to_string(), source, "{via}");
            runtime.close().await.unwrap();
        }
        let runtime = start(config(json!([
            {"tag":"direct","protocol":"freedom","sendThrough":"::1"},
            {"tag":"loop","protocol":"loopback","sendThrough":"127.0.0.2",
             "settings":{"inboundTag":"redispatched"}}
        ])))
        .await;
        let target: Destination = tcp.local_addr().unwrap().to_string().parse().unwrap();
        let error = runtime
            .dial_tcp_outbound("direct", target.clone())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("no suitable address family"));
        let (dial, peer) = tokio::join!(runtime.dial_tcp_outbound("loop", target), tcp.accept());
        dial.unwrap();
        assert_eq!(peer.unwrap().1.ip(), alternate.ip());
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_migration_and_udp_loopback_preserve_families_and_destinations() {
    timeout(LIMIT, async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let mut value = config(json!([
            {"tag":"direct","protocol":"freedom","targetStrategy":"ForceIPv6v4","sendThrough":"127.0.0.1"},
            {"tag":"loop","protocol":"loopback","targetStrategy":"ForceIPv4",
             "settings":{"inboundTag":"redispatched"}}
        ]));
        value["dns"] = json!({"hosts":{"dual.test":["::1","127.0.0.1"]}});
        value["inbounds"][0]["tag"] = json!("socks");
        value["routing"] = json!({"rules":[{"inboundTag":["socks"],"outboundTag":"loop"}]});
        let runtime = start(value).await;
        // The socket strategy (migrated from text) uses the source family,
        // even though IPv6 is first in its preference order and DNS response.
        let (dial, peer) = tokio::join!(
            runtime.dial_tcp_outbound("direct", format!("dual.test:{}",tcp.local_addr().unwrap().port()).parse().unwrap()),
            tcp.accept()
        );
        dial.unwrap();
        assert!(peer.unwrap().1.is_ipv4());
        let inbound = runtime.local_addrs()[0].addr;
        let client = connect_socks5_udp(TcpStream::connect(inbound).await.unwrap(), &Socks5ClientConfig::default(), inbound).await.unwrap();
        let original: Destination = format!("udp:dual.test:{udp_port}").parse().unwrap();
        client.send_to(&original, b"udp").await.unwrap();
        let mut buffer = [0;16];
        let (size, peer) = udp.recv_from(&mut buffer).await.unwrap();
        udp.send_to(&buffer[..size], peer).await.unwrap();
        let (reply_source, reply) = client.recv_from().await.unwrap();
        assert_eq!(reply_source, original);
        assert_eq!(reply, b"udp");
        runtime.close().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn proto_freedom_target_strategy_precedes_redirect_and_domain_gateway_fails_on_dial() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let value = config(json!([
            {"tag":"direct","protocol":"freedom","sendThrough":"127.0.0.1","settings":{"redirect":addr.to_string()}}
        ]));
        let mut proto = build_config(&ConfigValue::Json(value)).unwrap();
        let mut sender: SenderConfig = proto.outbound[0].sender_settings.as_ref().unwrap().unpack().unwrap();
        sender.target_strategy = DomainStrategy::ForceIp as i32;
        // A DNS host returning NXDOMAIN deterministically, without an external query.
        let dns = build_config(&ConfigValue::Json(json!({"dns":{"hosts":{"missing.test":"#3"}}}))).unwrap();
        proto.app.retain(|app| app.r#type != "xray.app.dns.Config");
        proto.app.extend(dns.app.into_iter().filter(|app| app.r#type == "xray.app.dns.Config"));
        proto.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
        let runtime = Runtime::from_proto(&proto).unwrap();
        runtime.start().await.unwrap();
        let error = runtime.dial_tcp_outbound("direct", "missing.test:80".parse().unwrap()).await.err().unwrap();
        assert!(error.to_string().contains("failed to resolve ip for target missing.test"));
        runtime.close().await.unwrap();

        sender.via.as_mut().unwrap().address = Some(ip_or_domain::Address::Domain("localhost".to_owned()));
        proto.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
        let runtime = Runtime::from_proto(&proto).unwrap();
        runtime.start().await.unwrap();
        let error = runtime.dial_tcp_outbound("direct", addr.to_string().parse().unwrap()).await.err().unwrap();
        assert!(error.to_string().contains("invalid sendThrough source address: localhost"));
        runtime.close().await.unwrap();

        sender.via_cidr = "24".to_owned();
        proto.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
        let error = Runtime::from_proto(&proto).err().unwrap();
        assert!(error.to_string().contains("invalid sendThrough CIDR: localhost/24"));

        sender.via = None;
        proto.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
        let error = Runtime::from_proto(&proto).err().unwrap();
        assert!(error.to_string().contains("invalid sendThrough CIDR: missing sendThrough address"));
    }).await.unwrap();
}
