use std::{future::Future, net::SocketAddr, time::Duration};

use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use xrustcore_config::ConfigValue;
use xrustcore_net::Destination;
use xrustcore_proxy::socks::{decode_udp_packet, encode_udp_packet};
use xrustcore_proxy::{ProxyError, Socks5ClientConfig, connect_socks5};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(10);
const TLS_NAME: &str = "dialer-proxy.runtime.test";

async fn bounded(test: impl Future<Output = ()>) {
    timeout(LIMIT, test).await.unwrap();
}

fn inbound(tag: &str, protocol: &str) -> Value {
    json!({"tag": tag, "protocol": protocol, "listen": "127.0.0.1", "port": 0})
}

async fn start_config(config: Value) -> Runtime {
    let runtime = Runtime::from_config_value(&ConfigValue::Json(config)).unwrap();
    runtime.start().await.unwrap();
    runtime
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn echo(listener: TcpListener, connections: usize) {
    let mut tasks = JoinSet::new();
    for _ in 0..connections {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
            write.shutdown().await.unwrap();
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn expect_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    for payload in [b"first exchange".as_slice(), b"second exchange"] {
        stream.write_all(payload).await.unwrap();
        let mut reply = vec![0; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
    stream.shutdown().await.unwrap();
}

async fn via_socks(addr: SocketAddr, target: Destination) -> Result<TcpStream, ProxyError> {
    connect_socks5(
        TcpStream::connect(addr).await.unwrap(),
        &Socks5ClientConfig::default(),
        target,
    )
    .await
}

#[tokio::test]
async fn udp_redirect_preserves_domains_boundaries_masks_and_counters() {
    bounded(async {
        let control = listener().await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = start_config(json!({
            "inbounds":[{"protocol":"dokodemo-door","listen":"127.0.0.1","port":0,
                "settings":{"network":"udp","address":"only-at-proxy.invalid","port":1234}}],
            "stats":{}, "policy":{"system":{"statsOutboundUplink":true}},
            "outbounds":[
                {"tag":"outer","protocol":"freedom","sendThrough":"192.0.2.1",
                 "settings":{"firewall":[{"action":"block"}]},
                 "streamSettings":{"sockopt":{"dialerProxy":"relay"},
                    "udpMasks":[{"type":"header-custom","settings":{
                        "client":[{"type":"str","packet":"query"}],
                        "server":[{"type":"str","packet":"reply"}]}}]}},
                {"tag":"relay","protocol":"socks","streamSettings":{"sockopt":{"dialerProxy":"wire"}},
                 "settings":{"address":"127.0.0.1","port":control.local_addr().unwrap().port()}},
                {"tag":"wire","protocol":"freedom","sendThrough":"srcip",
                 "settings":{"firewall":[{"action":"allow"}]}}
            ],
            "routing":{"rules":[{"network":"udp","outboundTag":"outer"}]}
        }))
        .await;
        let client = match UdpSocket::bind("127.0.0.2:0").await {
            Ok(client) => client,
            Err(_) => UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        };
        client.connect(runtime.local_addrs()[0].addr).await.unwrap();
        let source = client.local_addr().unwrap().ip();
        let exchange = async {
            for packet in [b"one".as_slice(), b"second"] {
                client.send(packet).await.unwrap();
                let mut buf = [0; 64];
                let n = client.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], packet);
            }
        };
        let proxy = async {
            let (mut stream, peer) = control.accept().await.unwrap();
            assert_eq!(peer.ip(), source);
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1]).await.unwrap();
            stream
                .write_u16(relay.local_addr().unwrap().port())
                .await
                .unwrap();
            for expected in [b"queryone".as_slice(), b"querysecond"] {
                let mut buf = [0; 128];
                let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
                assert_eq!(peer.ip(), source);
                let (dest, data) = decode_udp_packet(&buf[..n]).unwrap();
                assert_eq!(dest.to_string(), "udp:only-at-proxy.invalid:1234");
                assert_eq!(data, expected);
                let mut wire = Vec::new();
                encode_udp_packet(
                    &dest,
                    &[b"reply".as_slice(), &data[5..]].concat(),
                    &mut wire,
                )
                .unwrap();
                relay.send_to(&wire, peer).await.unwrap();
            }
        };
        tokio::join!(exchange, proxy);
        let stats = runtime.stats().unwrap();
        assert_eq!(
            stats
                .get("outbound>>>outer>>>traffic>>>uplink")
                .unwrap()
                .value(),
            9
        );
        assert_eq!(
            stats
                .get("outbound>>>relay>>>traffic>>>uplink")
                .unwrap()
                .value(),
            19
        );
        // The second redirect carries both the 13-byte TCP handshake
        // and the SOCKS-encapsulated UDP packets.
        let header = 3 + 2 + "only-at-proxy.invalid".len() + 2;
        assert_eq!(
            stats.get("outbound>>>wire>>>traffic>>>uplink").unwrap().value(),
            (13 + 19 + 2 * header) as i64
        );
        runtime.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn scripted_noise_write_failure_preserves_tagged_udp_session_and_delay() {
    bounded(async {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("burst.lua");
        // Fits the Lua plan but exceeds the IPv4 UDP payload limit. Only the
        // innermost tagged handler sees the error from the physical socket.
        std::fs::write(
            &script,
            r#"function HandleNoise(plan)
                plan:Add("start")
                plan:Add(string.rep("x", 65524), 25)
                plan:Add("end")
            end"#,
        )
        .unwrap();
        let wire = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = start_config(json!({
            "inbounds":[{"protocol":"dokodemo-door","listen":"127.0.0.1","port":0,
                "settings":{"network":"udp","address":"127.0.0.1","port":wire.local_addr().unwrap().port()}}],
            "outbounds":[
                {"tag":"outer","protocol":"freedom","streamSettings":{
                    "sockopt":{"dialerProxy":"relay"},
                    "udpMasks":[{"type":"noise","settings":{"script":script}}]}},
                {"tag":"relay","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"wire"}}},
                {"tag":"wire","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}
            ]
        })).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(runtime.local_addrs()[0].addr).await.unwrap();
        let started = tokio::time::Instant::now();
        client.send(b"one").await.unwrap();
        let mut buf = [0; 32];
        for expected in [b"start".as_slice(), b"end", b"one"] {
            let (n, _) = wire.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], expected);
            if expected == b"end" {
                assert!(started.elapsed() >= Duration::from_millis(25));
            }
        }
        client.send(b"two").await.unwrap();
        let (n, _) = wire.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"two");
        runtime.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn mkcp_udp_redirect_reports_missing_handler_and_cross_transport_cycle() {
    bounded(async {
        for (tag, reason) in [("missing", "no outbound handler"), ("socks", "cycle")] {
            let runtime = start_config(json!({"outbounds":[
                {"tag":"outer","protocol":"freedom",
                 "streamSettings":{"network":"mkcp","sockopt":{"dialerProxy":tag}}},
                {"tag":"socks","protocol":"socks","settings":{"address":"127.0.0.1","port":9},
                 "streamSettings":{"sockopt":{"dialerProxy":"outer"}}}
            ]}))
            .await;
            let error = runtime
                .dial_tcp_outbound("outer", "127.0.0.1:9".parse().unwrap())
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.contains("dialerProxy") && error.contains(reason),
                "{error}"
            );
            runtime.shutdown().await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn tagged_loopback_cannot_reenter_the_dialing_transport_pool() {
    bounded(async {
        let runtime = start_config(json!({
            "outbounds":[
                {"tag":"outer","protocol":"freedom","streamSettings":{
                    "network":"xhttp","sockopt":{"dialerProxy":"loop"}
                }},
                {"tag":"loop","protocol":"loopback","settings":{"inboundTag":"again"}}
            ],
            "routing":{"rules":[{"inboundTag":["again"],"outboundTag":"outer"}]}
        }))
        .await;
        let error = runtime
            .dial_tcp_outbound("outer", "127.0.0.1:9".parse().unwrap())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("dialerProxy cycle") && error.contains("outer"),
            "{error}"
        );
        runtime.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn mkcp_udp_redirect_bounds_nested_tagged_sessions() {
    bounded(async {
        let mut outbounds = (0..18)
            .map(|i| {
                json!({"tag":format!("hop{i}"),"protocol":"freedom",
                "streamSettings":{"sockopt":{"dialerProxy":format!("hop{}", i + 1)}}})
            })
            .collect::<Vec<_>>();
        outbounds[0]["streamSettings"]["network"] = json!("mkcp");
        let runtime = start_config(json!({"outbounds":outbounds})).await;
        let error = runtime
            .dial_tcp_outbound("hop0", "127.0.0.1:9".parse().unwrap())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("dialerProxy chain too deep"), "{error}");
        runtime.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn freedom_dialer_proxy_uses_named_outbound() {
    bounded(async {
        let gateway = start_config(json!({
            "inbounds":[inbound("gateway-socks", "socks")],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let gateway_addr = gateway.local_addrs()[0].addr;
        let local = start_config(json!({
            "inbounds":[inbound("entry", "socks")],
            "outbounds":[
                {
                    "tag":"outer",
                    "protocol":"freedom",
                    "sendThrough":"192.0.2.1",
                    "streamSettings":{"sockopt":{"dialerProxy":"chain"}}
                ,"settings":{"firewall":[{"action":"allow"}]}},
                {
                    "tag":"chain",
                    "protocol":"socks",
                    "settings":{
                        "address":gateway_addr.ip().to_string(),
                        "port":gateway_addr.port()
                    }
                }
            ],
            "routing":{"rules":[{"inboundTag":["entry"],"outboundTag":"outer"}]}
        }))
        .await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = via_socks(local.local_addrs()[0].addr, target.clone())
            .await
            .unwrap();
        tokio::join!(echo(origin, 1), expect_echo(client));

        // Once the chain outbound is gone the physical connection must fail:
        // proving it was redirected through the named outbound, not dialed
        // directly.
        gateway.shutdown().await.unwrap();
        assert!(
            via_socks(local.local_addrs()[0].addr, target)
                .await
                .is_err()
        );
        local.shutdown().await.unwrap();
        TcpListener::bind(gateway_addr).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dialer_proxy_runs_below_websocket_tls_transport() {
    bounded(async {
        let gateway = start_config(json!({
            "inbounds":[inbound("gateway-socks", "socks")],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let gateway_addr = gateway.local_addrs()[0].addr;
        let cert = generate_simple_self_signed(vec![TLS_NAME.into()]).unwrap();
        let pem = cert
            .cert
            .pem()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let key = cert
            .signing_key
            .serialize_pem()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut upstream_inbound = inbound("upstream", "socks");
        upstream_inbound["streamSettings"] = json!({
            "network":"ws",
            "wsSettings":{"path":"/dialer"},
            "security":"tls",
            "tlsSettings":{"certificates":[{"certificate":pem,"key":key}]}
        });
        let upstream = start_config(json!({
            "inbounds":[upstream_inbound],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let remote = upstream.local_addrs().remove(0).addr;
        let local = start_config(json!({
            "dns":{"hosts":{TLS_NAME:"127.0.0.1"}},
            "inbounds":[inbound("entry", "socks")],
            "outbounds":[
                {
                    "tag":"via",
                    "protocol":"socks",
                    "settings":{"address":TLS_NAME,"port":remote.port()},
                    "streamSettings":{
                        "network":"ws",
                        "wsSettings":{"path":"/dialer"},
                        "security":"tls",
                        "tlsSettings":{
                            "disableSystemRoot":true,
                            "certificates":[{"usage":"verify","certificate":pem}]
                        },
                        "sockopt":{
                            "domainStrategy":"ForceIP",
                            "dialerProxy":"chain"
                        }
                    }
                },
                {
                    "tag":"chain",
                    "protocol":"socks",
                    "settings":{
                        "address":gateway_addr.ip().to_string(),
                        "port":gateway_addr.port()
                    }
                }
            ],
            "routing":{"rules":[{"inboundTag":["entry"],"outboundTag":"via"}]}
        }))
        .await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = via_socks(local.local_addrs()[0].addr, target)
            .await
            .unwrap();
        tokio::join!(echo(origin, 1), expect_echo(client));
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        gateway.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dialer_proxy_missing_tag_and_cycle_are_reported() {
    bounded(async {
        let target: Destination = "127.0.0.1:9".parse().unwrap();
        let missing = start_config(json!({
            "outbounds":[{
                "tag":"direct",
                "protocol":"freedom",
                "streamSettings":{"sockopt":{"dialerProxy":"missing"}}
            ,"settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .await;
        let error = missing
            .dial_tcp_outbound("direct", target.clone())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("dialerProxy") && error.contains("missing"),
            "{error}"
        );
        missing.shutdown().await.unwrap();

        let cycle = start_config(json!({
            "outbounds":[
                {
                    "tag":"a",
                    "protocol":"freedom",
                    "streamSettings":{"sockopt":{"dialerProxy":"b"}}
                ,"settings":{"firewall":[{"action":"allow"}]}},
                {
                    "tag":"b",
                    "protocol":"freedom",
                    "streamSettings":{"sockopt":{"dialerProxy":"a"}}
                ,"settings":{"firewall":[{"action":"allow"}]}}
            ]
        }))
        .await;
        let error = cycle
            .dial_tcp_outbound("a", target)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("cycle"), "{error}");
        cycle.shutdown().await.unwrap();
    })
    .await;
}
