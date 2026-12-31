use std::io::ErrorKind;

use prost::Message as _;
use xrustcore_geodata::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain};
use xrustcore_proxy::trojan::{TrojanClientConfig, connect_trojan};
use xrustcore_transport::tls::{SecurityLayer, TlsSecurity};

use super::*;

const HTTP: &[u8] = b"POST / HTTP/1.1\r\nhOsT: Echo.Test:777\r\nContent-Length: 4\r\n\r\nbody";

fn sniffing(tag: &str, protocol: &str, config: Value) -> Value {
    let mut inbound = inbound(tag, protocol);
    inbound["sniffing"] = config;
    inbound
}

async fn expect_closed(mut stream: impl AsyncRead + Unpin) {
    match stream.read_u8().await {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) => {}
        result => panic!("expected closed proxy tunnel, got {result:?}"),
    }
}

#[tokio::test]
async fn vless_sniffing_override_route_only_and_exclusions() {
    timeout(LIMIT, async {
        let cfg = json!({"enabled":true, "destOverride":["http"], "routeOnly":true});
        let mut domain_excluded = cfg.clone();
        domain_excluded["domainsExcluded"] = json!(["ECHO"]);
        let mut ip_excluded = cfg.clone();
        ip_excluded["ipsExcluded"] = json!(["127.0.0.0/8"]);
        let proxy = runtime(json!({
            "inbounds": [
                sniffing("override", "vless", json!({"enabled":true, "destOverride":["HTTP"]})),
                sniffing("route", "vless", cfg.clone()),
                sniffing("domain-excluded", "vless", domain_excluded),
                sniffing("ip-excluded", "vless", ip_excluded),
                sniffing("disabled", "vless", json!({"enabled":false, "destOverride":["http"]})),
                sniffing("metadata", "vless", json!({"enabled":true, "metadataOnly":true,"destOverride":["http"]})),
                sniffing("protocol-only", "vless", json!({"enabled":true})),
            ],
            "dns":{"hosts":{"echo.test":"127.0.0.1","route.test":"127.0.0.2"}},
            "outbounds":[
                {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}},
                {"tag":"deny","protocol":"blackhole"}
            ],
            "routing":{"rules":[
                {"inboundTag":["route"],"domain":["full:route.test"],"protocol":["http"], "outboundTag":"direct"},
                {"inboundTag":["route"],"outboundTag":"deny"},
                {"domain":["full:echo.test"],"inboundTag":["domain-excluded","ip-excluded","disabled","metadata"],"outboundTag":"deny"},
                {"protocol":["http1"],"inboundTag":["protocol-only"],"outboundTag":"deny"}
            ]}
        }));
        proxy.start().await.unwrap();
        let addresses = proxy.local_addrs();
        let origin = listener().await;
        let port = origin.local_addr().unwrap().port();
        let server = tokio::spawn(echo(origin, 6));
        // Only a dial destination override can reach the actual origin here.
        let original: Destination = format!("127.0.0.2:{port}").parse().unwrap();
        let mut via_override = vless_dial(TcpStream::connect(addresses[0].addr).await.unwrap(), ID, original).await;
        via_override.write_all(&HTTP[..22]).await.unwrap();
        // The sniff is still waiting for the complete Host line.
        assert!(timeout(Duration::from_millis(25), via_override.read_u8()).await.is_err());
        via_override.write_all(&HTTP[22..]).await.unwrap();
        via_override.shutdown().await.unwrap();
        let mut received = Vec::new();
        via_override.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, [HTTP, b"!"].concat());
        let local: Destination = format!("127.0.0.1:{port}").parse().unwrap();
        let stream = vless_dial(TcpStream::connect(addresses[1].addr).await.unwrap(), ID, local.clone()).await;
        // The sniffed route name resolves to a different address; original IP must be dialed.
        round_trip(stream, b"GET / HTTP/1.1\r\nHost: route.test\r\n\r\n").await;
        for address in &addresses[2..4] {
            let stream = vless_dial(TcpStream::connect(address.addr).await.unwrap(), ID, local.clone()).await;
            round_trip(stream, HTTP).await;
        }
        for address in &addresses[4..6] {
            let stream = TcpStream::connect(address.addr).await.unwrap();
            let client = timeout(Duration::from_millis(150), vless_dial(stream, ID, local.clone())).await.unwrap();
            round_trip(client, HTTP).await;
        }
        let mut denied = vless_dial(TcpStream::connect(addresses[6].addr).await.unwrap(), ID, local).await;
        denied.write_all(HTTP).await.unwrap();
        expect_closed(denied).await;
        server.await.unwrap();
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn vless_sniffed_tls_sni_routes_and_preserves_a_real_tls_handshake() {
    timeout(LIMIT, async {
        let identity = identity();
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let proto = build_config_with_env(&ConfigValue::Json(json!({
            "inbounds":[{"protocol":"vless", "listen":"127.0.0.1", "port":0,
                "settings":{"clients":[{"id":ID}], "decryption":"none"}, "streamSettings":tls_server(&identity)}],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))).unwrap().config.inbound[0].receiver_settings.as_ref().unwrap()
            .unpack::<ReceiverConfig>().unwrap().stream_settings.unwrap();
        let origin_context = ListenContext::new(target.clone(), Arc::new(proto.try_into().unwrap()), CancellationToken::new());
        let server = tokio::spawn(async move {
            let (socket, _) = origin.accept().await.unwrap();
            let mut socket = TlsSecurity.accept(Box::new(socket), &origin_context).await.unwrap();
            assert_eq!(socket.tls_info().unwrap().server_name, Some(NAME));
            let mut bytes = [0; 9];
            socket.read_exact(&mut bytes).await.unwrap();
            socket.write_all(&bytes).await.unwrap();
            socket.flush().await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let proxy = runtime(json!({
            "inbounds":[sniffing("incoming","vless",json!({"enabled":true,"destOverride":["https"],"routeOnly":true}))],
            "outbounds":[{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"protocol":["tls"],"domain":[format!("full:{NAME}")],"outboundTag":"direct"}]}
        }));
        proxy.start().await.unwrap();
        let socket = vless_dial(TcpStream::connect(proxy.local_addrs()[0].addr).await.unwrap(), ID, target.clone()).await;
        let config = tls_client(&identity);
        let context = DialContext::new(target, Arc::new(StreamConfig {
            security_type:config.r#type.clone(), security_settings:vec![config], ..Default::default()
        }.try_into().unwrap()), CancellationToken::new());
        let mut client = TlsSecurity.connect(Box::new(socket), &context).await.unwrap();
        client.write_all(b"inner TLS").await.unwrap();
        client.flush().await.unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"inner TLS");
        server.await.unwrap();
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn vless_sniffed_domain_matches_geosite_and_geoip_after_resolution() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let site = GeoSiteList {
            entry: vec![GeoSite {
                code: "SNIFFED".into(),
                domain: vec![Domain { r#type: domain::Type::Full.into(), value:"echo.test".into(), ..Default::default() }],
            }],
        };
        let ip = GeoIpList { entry: vec![GeoIp { code:"SNIFFED".into(), cidr:vec![Cidr {
            ip:vec![127,0,0,2], prefix:32,
        }], ..Default::default() }] };
        std::fs::write(dir.path().join("geosite.dat"), site.encode_to_vec()).unwrap();
        std::fs::write(dir.path().join("geoip.dat"), ip.encode_to_vec()).unwrap();
        let origin = listener().await;
        let config = json!({
            "env":{"XRAY_LOCATION_ASSET":dir.path()},
            "inbounds":[sniffing("incoming","vless",json!({"enabled":true,"destOverride":["http"],"routeOnly":true}))],
            "dns":{"hosts":{"echo.test":"127.0.0.2"}},
            "outbounds":[{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"domainStrategy":"IPIfNonMatch","rules":[
                {"domain":["geosite:sniffed"],"ip":["geoip:sniffed"],"protocol":["http"],"outboundTag":"direct"}
            ]}
        });
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = vless_dial(TcpStream::connect(proxy.local_addrs()[0].addr).await.unwrap(), ID, target).await;
        tokio::join!(echo(origin, 1), round_trip(client, HTTP));
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn socks_http_and_trojan_sniff_decoded_tcp_payload() {
    timeout(LIMIT, async {
        let cfg = json!({"enabled":true,"destOverride":["http"],"routeOnly":true});
        let mut trojan = sniffing("trojan", "trojan", cfg.clone());
        trojan["settings"] = json!({"users":[{"password":"loopback-test"}]});
        let proxy = runtime(json!({
            "inbounds":[sniffing("socks","socks",cfg.clone()),sniffing("http","http",cfg),trojan],
            "outbounds":[{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"domain":["full:echo.test"],"protocol":["http1"],"outboundTag":"direct"}]}
        }));
        proxy.start().await.unwrap();
        let addresses = proxy.local_addrs();
        let origin = listener().await;
        let target = origin.local_addr().unwrap();
        let dest: Destination = target.to_string().parse().unwrap();
        let (socks, reply) = socks_dial(addresses[0].addr, dest.clone()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let http = http_connect_stream(TcpStream::connect(addresses[1].addr).await.unwrap(), target).await;
        let trojan = connect_trojan(TcpStream::connect(addresses[2].addr).await.unwrap(),
            &TrojanClientConfig::from_password("loopback-test"), dest).await.unwrap();
        tokio::join!(echo(origin, 3), round_trip(socks, HTTP), round_trip(http, HTTP), round_trip(trojan, HTTP));
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn http_plain_forward_routes_on_handler_protocol_without_sniffing_body() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let address = origin.local_addr().unwrap();
        let proxy = runtime(json!({
            "inbounds":[sniffing("http","http",json!({"enabled":true,"destOverride":["http"]}))],
            "outbounds":[{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"protocol":["http/1.1"],"outboundTag":"direct"}]}
        }));
        proxy.start().await.unwrap();
        let server = async {
            let (socket, _) = origin.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, "POST /path HTTP/1.1\r\n");
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = [0; 4];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"body");
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        };
        let client = async {
            let mut socket = TcpStream::connect(proxy.local_addrs()[0].addr).await.unwrap();
            socket.write_all(
                format!("POST http://{address}/path HTTP/1.1\r\nHost: invalid.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody").as_bytes(),
            ).await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 "));
            assert!(response.ends_with(b"\r\n\r\nok"));
        };
        tokio::join!(server, client);
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn vless_sniffing_timeout_delivers_partial_bytes_and_shutdown_cancels_wait() {
    timeout(LIMIT, async {
        let proxy = runtime(json!({
            "inbounds":[sniffing("incoming","vless",json!({"enabled":true,"destOverride":["http","tls"]}))],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let server = tokio::spawn(echo(origin, 2));
        let client = vless_dial(TcpStream::connect(addr).await.unwrap(), ID, target.clone()).await;
        let started = tokio::time::Instant::now();
        round_trip(client, b"GET / HT").await;
        assert!(started.elapsed() >= Duration::from_millis(180));
        let client = vless_dial(TcpStream::connect(addr).await.unwrap(), ID, target.clone()).await;
        round_trip(client, b"\x16\x03\x03\xff\xffmalformed").await;
        server.await.unwrap();

        let mut pending = vless_dial(TcpStream::connect(addr).await.unwrap(), ID, target).await;
        pending.write_all(b"GET ").await.unwrap();
        proxy.shutdown().await.unwrap();
        expect_closed(pending).await;
        TcpListener::bind(addr).await.unwrap();
    }).await.unwrap();
}
