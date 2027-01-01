use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Message, RecordData, RecordType};
use xrustcore_net::Destination;
use xrustcore_proto::{
    TypedMessage,
    xray::{app::proxyman::SenderConfig, transport::internet::DomainStrategy},
};
use xrustcore_proxy::socks::{
    Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, encode_request,
};
use xrustcore_proxy::vless::{VlessClientConfig, connect_vless_udp};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(5);
const VLESS_ID: &str = "a0950c6e-08d8-450b-87ab-9c44d89851de";

fn build_runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn socks(proxy: SocketAddr, target: &str) -> (TcpStream, Socks5ReplyCode) {
    timeout(LIMIT, async {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = Vec::new();
        encode_request(
            &SocksRequest {
                command: SocksCommand::Connect,
                destination: target.parse().unwrap(),
            },
            &mut request,
        )
        .unwrap();
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        let (reply, _) = decode_reply(&reply).unwrap();
        (client, reply.code)
    })
    .await
    .unwrap()
}

async fn tcp_echo(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buffer = [0; 4096];
    loop {
        let size = stream.read(&mut buffer).await.unwrap();
        if size == 0 {
            return;
        }
        stream.write_all(&buffer[..size]).await.unwrap();
    }
}

fn quic_vector(name: &str) -> Vec<u8> {
    let go = include_str!("../../../../common/protocol/quic/sniff_test.go");
    let (_, test) = go.split_once(&format!("func {name}(")).unwrap();
    let (_, wire) = test.split_once("hex.DecodeString(\"").unwrap();
    let wire = wire.split('"').next().unwrap();
    (0..wire.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn tcp_loopback_chain_routes_and_preserves_payload_and_stats() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let echo = tokio::spawn(tcp_echo(origin));
        let runtime = build_runtime(json!({
            "inbounds":[{"tag":"entry","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","settings":{"inboundTag":"redispatched"}}
            ],
            "routing":{"rules":[
                {"inboundTag":["entry"],"outboundTag":"loop"},
                {"inboundTag":["redispatched"],"outboundTag":"direct"}
            ]},
            "stats":{},
            "policy":{"system":{
                "statsOutboundUplink":true,"statsOutboundDownlink":true
            }}
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client.write_all(b"echo").await.unwrap();
        let mut reply = [0; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"echo");
        let stats = runtime.stats().unwrap().snapshot();
        assert_eq!(stats["outbound>>>direct>>>traffic>>>uplink"], 4);
        assert_eq!(stats["outbound>>>direct>>>traffic>>>downlink"], 4);
        runtime.close().await.unwrap();
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_loopback_sniffing_without_client_payload_logs_both_hops() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let access = dir.path().join("access.log");
        let runtime = build_runtime(json!({
            "log":{"access":access},
            "inbounds":[{"tag":"entry","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","settings":{
                    "inboundTag":"hop","sniffing":{"enabled":true,"destOverride":["http"]}
                }}
            ],
            "routing":{"rules":[
                {"inboundTag":["entry"],"outboundTag":"loop"},
                {"inboundTag":["hop"],"outboundTag":"direct"}
            ]}
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let (mut upstream, _) = origin.accept().await.unwrap();
        upstream.write_all(b"greeting").await.unwrap();
        let mut greeting = [0; 8];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"greeting");
        runtime.close().await.unwrap();

        let text = std::fs::read_to_string(access).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].contains(&format!("accepted tcp:{target} [entry -> loop]")),
            "{text}"
        );
        assert!(
            lines[1].contains(&format!("accepted tcp:{target} [hop -> direct]")),
            "{text}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_loopback_multiple_hops_and_cycle_guard() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let echo = tokio::spawn(tcp_echo(origin));
        let runtime = build_runtime(json!({
            "inbounds":[{"tag":"entry","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop1","protocol":"loopback","settings":{"inboundTag":"hop1"}},
                {"tag":"loop2","protocol":"loopback","settings":{"inboundTag":"hop2"}}
            ],
            "routing":{"rules":[
                {"inboundTag":["entry"],"outboundTag":"loop1"},
                {"inboundTag":["hop1"],"outboundTag":"loop2"},
                {"inboundTag":["hop2"],"outboundTag":"direct"}
            ]}
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client.write_all(b"hops").await.unwrap();
        let mut reply = [0; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hops");
        runtime.close().await.unwrap();
        echo.abort();

        let cyclic = build_runtime(json!({
            "inbounds":[{"tag":"entry","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"tag":"loop","protocol":"loopback","settings":{"inboundTag":"loop"}}],
            "routing":{"rules":[
                {"inboundTag":["entry"],"outboundTag":"loop"},
                {"inboundTag":["loop"],"outboundTag":"loop"}
            ]}
        }));
        cyclic.start().await.unwrap();
        let (mut client, status) = socks(cyclic.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::GeneralFailure);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        cyclic.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tagged_loopback_counts_the_forced_outbound_toward_the_hop_limit() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(tcp_echo(origin));
        let mut outbounds = vec![
            json!({"tag":"drop","protocol":"blackhole"}),
            json!({"tag":"direct","protocol":"freedom"}),
        ];
        let mut rules = Vec::new();
        for hop in 0..=64 {
            let tag = format!("hop-{hop}");
            outbounds.push(json!({"tag":tag,"protocol":"loopback","settings":{"inboundTag":tag}}));
            let next = if hop == 64 {
                "direct".to_owned()
            } else {
                format!("hop-{}", hop + 1)
            };
            rules.push(json!({"inboundTag":[tag],"outboundTag":next}));
        }
        let runtime = build_runtime(json!({
            "outbounds":outbounds,
            "routing":{"rules":rules}
        }));
        runtime.start().await.unwrap();

        let error = runtime
            .dial_tcp_outbound("hop-0", target.clone())
            .await
            .err()
            .expect("65 loopback hops must fail");
        assert!(error.to_string().contains("loopback routing loop detected"));

        let mut stream = runtime.dial_tcp_outbound("hop-1", target).await.unwrap();
        stream.write_all(b"echo").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"echo");
        drop(stream);

        runtime.close().await.unwrap();
        echo.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_loopback_chain_uses_dns_outbound_static_host() {
    timeout(LIMIT, async {
        let runtime = build_runtime(json!({
            "dns":{
                "tag":"internal-dns",
                "servers":["127.0.0.1"],
                "queryStrategy":"UseIPv4",
                "useSystemHosts":false,
                "hosts":{"full:example.test":"192.0.2.1"}
            },
            "inbounds":[{
                "tag":"intercept","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                "settings":{"rewriteAddress":"127.0.0.1","rewritePort":53,"allowedNetwork":"udp"}
            }],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"redispatch","protocol":"loopback","settings":{"inboundTag":"redispatched"}},
                {"tag":"resolve","protocol":"dns","settings":{"rewriteNetwork":"udp"}}
            ],
            "routing":{"rules":[
                {"inboundTag":["intercept"],"outboundTag":"redispatch"},
                {"inboundTag":["redispatched"],"port":"53","outboundTag":"resolve"}
            ]}
        }));
        runtime.start().await.unwrap();
        let door = runtime.local_addrs()[0].addr;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Message::query("example.test", RecordType::A).unwrap();
        query.header.id = 0x1234;
        client
            .send_to(&query.to_bytes().unwrap(), door)
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let (size, _) = timeout(LIMIT, client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let response = Message::parse(&buffer[..size]).unwrap();
        assert_eq!(response.header.id, query.header.id);
        assert_eq!(response.questions, query.questions);
        assert!(response.header.is_response());
        assert_eq!(response.rcode().0, 0);
        let answer = response.answers.first().expect("static host answer");
        assert_eq!(answer.data, RecordData::A(Ipv4Addr::new(192, 0, 2, 1)));
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_loopback_chain_freedom_echo() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            for _ in 0..2 {
                let (size, peer) = echo.recv_from(&mut buffer).await.unwrap();
                echo.send_to(&buffer[..size], peer).await.unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let access = dir.path().join("access.log");
        let runtime = build_runtime(json!({
            "log":{"access":access},
            "inbounds":[{
                "tag":"door","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                "settings":{"network":"udp","address":"127.0.0.1","port":echo_addr.port()}
            }],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop1","protocol":"loopback","settings":{"inboundTag":"hop1"}},
                {"tag":"loop2","protocol":"loopback","settings":{"inboundTag":"hop2"}}
            ],
            "routing":{"rules":[
                {"inboundTag":["door"],"outboundTag":"loop1"},
                {"inboundTag":["hop1"],"outboundTag":"loop2"},
                {"inboundTag":["hop2"],"outboundTag":"direct"}
            ]}
        }));
        runtime.start().await.unwrap();
        let door = runtime.local_addrs()[0].addr;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for payload in [b"ping".as_slice(), b"pong".as_slice()] {
            client.send_to(payload, door).await.unwrap();
            let mut buffer = [0; 64];
            let (size, peer) = timeout(LIMIT, client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(peer, door);
            assert_eq!(&buffer[..size], payload);
        }
        runtime.close().await.unwrap();
        echo_task.await.unwrap();
        let text = std::fs::read_to_string(access).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        for (line, hop) in
            lines
                .into_iter()
                .zip(["door -> loop1", "hop1 -> loop2", "hop2 -> direct"])
        {
            assert!(
                line.contains(&format!("accepted udp:{echo_addr} [{hop}]")),
                "{text}"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_sniffing_routes_http_and_resets_content_protocol() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]).into_owned();
            assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request:?}");
            assert!(request.contains("Host: sniffed.test"), "{request:?}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let runtime = build_runtime(json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"redirect":target.to_string()}},
                {"tag":"loop","protocol":"loopback","settings":{
                    "inboundTag":"sniffed",
                    "sniffing":{"enabled":true,"destOverride":["http","tls"]}
                }}
            ],
            "routing":{"rules":[
                {"inboundTag":["socks"],"outboundTag":"loop"},
                {"inboundTag":["sniffed"],"protocol":["http"],"domain":["full:sniffed.test"],"outboundTag":"direct"}
            ]}
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        server.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();

    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]).into_owned();
            assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request:?}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let runtime = build_runtime(json!({
            "inbounds":[{
                "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                "sniffing":{"enabled":true}
            }],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","settings":{"inboundTag":"after"}}
            ],
            "routing":{"rules":[
                {"inboundTag":["socks"],"protocol":["http"],"outboundTag":"loop"},
                {"inboundTag":["after"],"protocol":["http"],"outboundTag":"drop"},
                {"inboundTag":["after"],"outboundTag":"direct"}
            ]}
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: reset.test\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        server.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_config_defaults_balancer_and_sniffing_exclusions() {
    // Empty loopback settings use zero values like Go.
    Runtime::from_config_value(&ConfigValue::Json(json!({
        "outbounds":[
            {"protocol":"freedom"},
            {"protocol":"loopback"}
        ]
    })))
    .unwrap();
    Runtime::from_config_value(&ConfigValue::Json(json!({
        "outbounds":[
            {"protocol":"freedom"},
            {"protocol":"loopback","settings":{
                "inboundTag":"disabled",
                "sniffing":{"enabled":false,"destOverride":["http"]}
            }}
        ]
    })))
    .unwrap();

    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let size = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..size]).into_owned();
            assert!(request.contains("Host: excluded.test"), "{request:?}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let runtime = build_runtime(json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"redirect":target.to_string()}},
                {"tag":"loop","protocol":"loopback","settings":{
                    "inboundTag":"redispatched",
                    "sniffing":{
                        "enabled":true,
                        "destOverride":["http","tls"],
                        "domainsExcluded":["full:excluded.test"],
                        "ipsExcluded":["192.0.2.0/24"]
                    }
                }}
            ],
            "routing":{
                "rules":[
                    {"inboundTag":["socks"],"balancerTag":"relay"},
                    {"inboundTag":["redispatched"],"domain":["full:excluded.test"],"outboundTag":"drop"},
                    {"inboundTag":["redispatched"],"outboundTag":"direct"}
                ],
                "balancers":[{
                    "tag":"relay",
                    "selector":["lo"],
                    "strategy":{"type":"roundRobin"}
                }]
            }
        }));
        runtime.start().await.unwrap();
        let (mut client, status) = socks(runtime.local_addrs()[0].addr, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: excluded.test\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        server.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_dialer_proxy_loopback_routes_the_first_packet_through_lua() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("route.lua");
        std::fs::write(
            &script,
            r#"
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort, domain, network, protocol)
    if inboundTag == "door" then return "outer" end
    if inboundTag == "sniffed" and domain == "www.google.com" and protocol == "quic" then
        return "wire"
    end
    return "drop"
end
"#,
        )
        .unwrap();
        let runtime = build_runtime(json!({
            "inbounds":[{"tag":"door","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                "settings":{"network":"udp","address":"127.0.0.1","port":443}}],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"outer","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"loop"}}},
                {"tag":"loop","protocol":"loopback","settings":{"inboundTag":"sniffed",
                    "sniffing":{"enabled":true,"destOverride":["quic"]}}},
                {"tag":"wire","protocol":"freedom","settings":{"redirect":echo.local_addr().unwrap().to_string()}}
            ],
            "routing":{"script":script.to_string_lossy()},
            "stats":{}, "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}}
        }));
        runtime.start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(runtime.local_addrs()[0].addr).await.unwrap();
        let wire = quic_vector("TestSniffQUIC");
        let mut buffer = vec![0; 8192];
        for packet in [wire.as_slice(), b"second"] {
            client.send(packet).await.unwrap();
            let (n, peer) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], packet);
            echo.send_to(packet, peer).await.unwrap();
            let n = client.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], packet);
        }
        let stats = runtime.stats().unwrap().snapshot();
        for tag in ["outer", "wire"] {
            for direction in ["uplink", "downlink"] {
                assert_eq!(
                    stats[&format!("outbound>>>{tag}>>>traffic>>>{direction}")],
                    (wire.len() + b"second".len()) as i64
                );
            }
        }
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_loopback_sniffing_routes_quic_and_supports_pending_first_datagram() {
    let wire = quic_vector("TestSniffQUIC");
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let expected = wire.clone();
        let echo_task = tokio::spawn(async move {
            let mut buffer = vec![0; 8192];
            let (size, peer) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], expected);
            echo.send_to(&buffer[..size], peer).await.unwrap();
        });
        let script = tempfile::Builder::new().suffix(".lua").tempfile().unwrap();
        std::fs::write(
            script.path(),
            r#"
local server = require("xray.dns").Servers[1]
function HandleDNSQuery(name, ipv4, ipv6, fake)
    if name ~= "www.google.com" or not ipv4 or ipv6 or fake then
        return nil, 0, "expected the UDP original target's IPv4 family"
    end
    return server:Query("localhost", ipv4, ipv6, fake)
end
"#,
        )
        .unwrap();
        let mut config = build_config(&ConfigValue::Json(json!({
            "dns":{"script":script.path().to_str().unwrap()},
            "inbounds":[{
                "tag":"door","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                "settings":{"network":"udp","address":"127.0.0.1","port":echo_addr.port()}
            }],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","settings":{
                    "inboundTag":"sniffed",
                    "sniffing":{"enabled":true,"destOverride":["quic"]}
                }}
            ],
            "routing":{"rules":[
                {"inboundTag":["door"],"outboundTag":"loop"},
                {
                    "inboundTag":["sniffed"],
                    "protocol":["quic"],
                    "domain":["full:www.google.com"],
                    "outboundTag":"direct"
                }
            ]}
        })))
        .unwrap();
        // JSON moves Freedom targetStrategy to sockopt; keep the sender
        // strategy in the protobuf to exercise the outbound dispatch stage.
        config.outbound[1].sender_settings = Some(TypedMessage::pack(&SenderConfig {
            target_strategy: DomainStrategy::ForceIp.into(),
            ..Default::default()
        }));
        let runtime = Runtime::from_proto(&config).unwrap();
        runtime.start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&wire, runtime.local_addrs()[0].addr)
            .await
            .unwrap();
        let mut buffer = vec![0; 8192];
        let (size, _) = timeout(LIMIT, client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], wire);
        runtime.close().await.unwrap();
        echo_task.await.unwrap();
    })
    .await
    .unwrap();

    // VLESS UDP opens the session before the first datagram, exercising the
    // deferred loopback sniff path.
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let wire = wire.clone();
        let expected = wire.clone();
        let echo_task = tokio::spawn(async move {
            let mut buffer = vec![0; 8192];
            let (size, peer) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], expected);
            echo.send_to(&buffer[..size], peer).await.unwrap();
        });
        let runtime = build_runtime(json!({
            "log":{"loglevel":"none"},
            "inbounds":[{
                "tag":"vless","listen":"127.0.0.1","port":0,"protocol":"vless",
                "settings":{"clients":[{"id":VLESS_ID}],"decryption":"none"}
            }],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{
                    "redirect":echo_addr.to_string(),
                    "firewall":[{"action":"allow","ip":["127.0.0.1/32"]}]
                }},
                {"tag":"loop","protocol":"loopback","settings":{
                    "inboundTag":"sniffed",
                    "sniffing":{"enabled":true,"destOverride":["quic"]}
                }}
            ],
            "routing":{"rules":[
                {"inboundTag":["vless"],"outboundTag":"loop"},
                {
                    "inboundTag":["sniffed"],
                    "protocol":["quic"],
                    "domain":["full:www.google.com"],
                    "outboundTag":"direct"
                }
            ]}
        }));
        runtime.start().await.unwrap();
        let target: Destination = format!("udp:127.0.0.1:{}", echo_addr.port())
            .parse()
            .unwrap();
        let client = VlessClientConfig::new(VLESS_ID.parse().unwrap());
        let mut udp = timeout(
            LIMIT,
            connect_vless_udp(
                TcpStream::connect(runtime.local_addrs()[0].addr)
                    .await
                    .unwrap(),
                &client,
                target,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        udp.send_packet(&wire).await.unwrap();
        let received = timeout(LIMIT, udp.recv_packet()).await.unwrap().unwrap();
        assert_eq!(received, wire);
        runtime.close().await.unwrap();
        echo_task.await.unwrap();
    })
    .await
    .unwrap();
}
