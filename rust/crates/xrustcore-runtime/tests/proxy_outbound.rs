use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_net::{Destination, Port};
use xrustcore_proto::{TypedMessage, xray::proxy::socks};
use xrustcore_proxy::{
    ProxyError, Socks5ClientConfig, SocksError, connect_http_proxy, connect_socks5,
    http::{HttpProxyClientConfig, decode_request},
    socks::{connect_socks4, connect_socks4a},
};
use xrustcore_runtime::Runtime;
use xrustcore_transport::StreamAddr;

const LIMIT: Duration = Duration::from_secs(10);
const ID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
const NAME: &str = "upstream.runtime.test";

async fn bounded(test: impl Future<Output = ()>) {
    timeout(LIMIT, test).await.unwrap();
}

fn inbound(tag: &str, protocol: &str) -> Value {
    json!({"tag":tag, "protocol":protocol, "listen":"127.0.0.1", "port":0})
}

fn outbound(tag: &str, protocol: &str, addr: SocketAddr) -> Value {
    json!({"tag":tag, "protocol":protocol, "settings":{
        "address":addr.ip().to_string(), "port":addr.port()
    }})
}

async fn start(inbounds: Value, outbounds: Value) -> Runtime {
    start_config(json!({"inbounds":inbounds, "outbounds":outbounds})).await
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
async fn routes_authenticated_socks_and_http_outbounds_and_blocks_unmatched_inbounds() {
    bounded(async {
        let mut socks = inbound("socks-proxy", "socks");
        socks["settings"] = json!({"auth":"password","accounts":[{"user":"proxy","pass":"secret"}]});
        let mut http = inbound("http-proxy", "http");
        http["settings"] = json!({"accounts":[{"user":"proxy","pass":"secret"}]});
        let upstream = start(json!([socks, http]), json!([{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}])).await;
        let addrs = upstream.local_addrs();
        let mut socks = outbound("via-socks", "socks", addrs[0].addr);
        let mut http = outbound("via-http", "http", addrs[1].addr);
        for proxy in [&mut socks, &mut http] {
            proxy["settings"]["user"] = json!("proxy");
            proxy["settings"]["pass"] = json!("secret");
        }
        let mut bad_socks = socks.clone();
        bad_socks["tag"] = json!("bad-socks");
        bad_socks["settings"]["pass"] = json!("wrong");
        let mut bad_http = http.clone();
        bad_http["tag"] = json!("bad-http");
        bad_http["settings"]["pass"] = json!("wrong");
        let local = start_config(json!({
            "inbounds":[inbound("socks","socks"), inbound("http","socks"),
                inbound("bad-socks","socks"), inbound("bad-http","socks"), inbound("blocked","socks")],
            "outbounds":[{"protocol":"blackhole"}, socks, http, bad_socks, bad_http],
            "routing":{"rules":[
                {"inboundTag":["socks"],"outboundTag":"via-socks"},
                {"inboundTag":["http"],"outboundTag":"via-http"},
                {"inboundTag":["bad-socks"],"outboundTag":"bad-socks"},
                {"inboundTag":["bad-http"],"outboundTag":"bad-http"}
            ]}
        })).await;
        let addrs = local.local_addrs();
        let origin = listener().await;
        let target: Destination = format!("localhost:{}", origin.local_addr().unwrap().port())
            .parse().unwrap();
        for inbound in &addrs[2..] {
            assert!(via_socks(inbound.addr, target.clone()).await.is_err(), "{}", inbound.tag);
        }
        let clients = async {
            for inbound in &addrs[..2] {
                for _ in 0..2 {
                    expect_echo(via_socks(inbound.addr, target.clone()).await.unwrap()).await;
                }
            }
        };
        tokio::join!(echo(origin, 4), clients);
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
    }).await;
}

#[tokio::test]
async fn http_vless_trojan_vmess_and_shadowsocks_inbounds_share_proxy_dispatch() {
    bounded(async {
        let upstream = start(
            json!([inbound("socks", "socks"), inbound("http", "http")]),
            json!([{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]),
        )
        .await;
        let remote = upstream.local_addrs();
        let mut vless = inbound("vless", "vless");
        vless["settings"] = json!({"decryption":"none", "clients":[{"id":ID}]});
        let mut trojan = inbound("trojan", "trojan");
        trojan["settings"] = json!({"users":[{"password":"trojan-secret"}]});
        let mut vmess = inbound("vmess", "vmess");
        vmess["settings"] = json!({"clients":[{"id":ID}]});
        let mut shadowsocks = inbound("ss", "shadowsocks");
        shadowsocks["settings"] = json!({"method":"aes-128-gcm","password":"ss-secret"});
        let relay = start_config(json!({
            "inbounds":[inbound("http","http"), vless, trojan, vmess, shadowsocks],
            "outbounds":[outbound("socks","socks",remote[0].addr),
                         outbound("http","http",remote[1].addr)],
            "routing":{"rules":[{"inboundTag":["vless","vmess"],"outboundTag":"http"}]}
        }))
        .await;
        let relay_addrs = relay.local_addrs();
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let clients = async {
            let http = connect_http_proxy(
                TcpStream::connect(relay_addrs[0].addr).await.unwrap(),
                &HttpProxyClientConfig::default(),
                target.clone(),
            )
            .await
            .unwrap();
            expect_echo(http).await;

            for (bound, settings) in relay_addrs[1..].iter().zip([
                json!({"id":ID,"encryption":"none"}),
                json!({"password":"trojan-secret"}),
                json!({"id":ID,"security":"aes-128-gcm"}),
                json!({"method":"aes-128-gcm","password":"ss-secret"}),
            ]) {
                let protocol = if bound.tag == "ss" {
                    "shadowsocks"
                } else {
                    &bound.tag
                };
                let mut proxy = outbound("hop", protocol, bound.addr);
                proxy["settings"]
                    .as_object_mut()
                    .unwrap()
                    .extend(settings.as_object().unwrap().clone());
                let entry = start(json!([inbound("entry", "socks")]), json!([proxy])).await;
                expect_echo(
                    via_socks(entry.local_addrs()[0].addr, target.clone())
                        .await
                        .unwrap(),
                )
                .await;
                entry.shutdown().await.unwrap();
            }
        };
        tokio::join!(echo(origin, 5), clients);
        relay.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
    })
    .await;
}

async fn carrier_round_trip(protocol: &str, mut stream: Value, tls: bool) {
    bounded(async {
        let mut upstream = inbound("upstream", protocol);
        upstream["streamSettings"] = stream.clone();
        if tls {
            let key = generate_simple_self_signed(vec![NAME.into()]).unwrap();
            let pem = key.cert.pem();
            upstream["streamSettings"]["security"] = json!("tls");
            upstream["streamSettings"]["tlsSettings"] = json!({
                "certificates":[{"certificate":pem.lines().collect::<Vec<_>>(),
                    "key":key.signing_key.serialize_pem().lines().collect::<Vec<_>>()}]
            });
            if protocol == "http" && stream["network"] == "raw" {
                upstream["streamSettings"]["tlsSettings"]["alpn"] = json!(["http/1.1"]);
            }
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"disableSystemRoot":true,
                "certificates":[{"usage":"verify","certificate":pem.lines().collect::<Vec<_>>()}]
            });
        }
        let upstream = start(
            json!([upstream]),
            json!([{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]),
        )
        .await;
        let remote = upstream.local_addrs().remove(0);
        let mut proxy = outbound("hop", protocol, remote.addr);
        if tls {
            proxy["settings"]["address"] = json!(NAME);
            stream["sockopt"] = json!({"domainStrategy":"ForceIP"});
        }
        proxy["streamSettings"] = stream;
        let local = start_config(json!({
            "inbounds":[inbound("socks","socks")], "outbounds":[proxy],
            "dns":{"hosts":{(NAME):"127.0.0.1"}}
        }))
        .await;
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        tokio::join!(echo(origin, 1), async {
            expect_echo(
                via_socks(local.local_addrs()[0].addr, target)
                    .await
                    .unwrap(),
            )
            .await;
        });
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        if remote.network == xrustcore_net::Network::Udp {
            UdpSocket::bind(remote.addr).await.unwrap();
        } else {
            TcpListener::bind(remote.addr).await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn http_connect_over_raw_tls() {
    carrier_round_trip("http", json!({"network":"raw"}), true).await;
}

async fn h2_connect_peer(socket: tokio_rustls::server::TlsStream<TcpStream>, origin: SocketAddr) {
    assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            done = streams.join_next(), if !streams.is_empty() => done.unwrap().unwrap(),
            incoming = connection.accept() => match incoming {
                Some(Ok((request, mut respond))) => {
                    assert_eq!(request.method(), http::Method::CONNECT);
                    assert_eq!(request.uri().authority().unwrap().as_str(), origin.to_string());
                    let headers = request.headers();
                    assert_eq!(headers["x-target"], format!("tcp:{origin}"));
                    assert!(headers["x-source"].to_str().unwrap().starts_with("tcp:"));
                    assert_eq!(headers["proxy-authorization"], "Basic cHJveHk6c2VjcmV0");
                    assert_eq!(headers["user-agent"], xrustcore_util::browser::firefox_user_agent());
                    assert_eq!(headers["sec-fetch-mode"], "navigate");
                    streams.spawn(async move {
                        let mut target = TcpStream::connect(origin).await.unwrap();
                        let (mut read, mut write) = target.split();
                        let mut recv = request.into_body();
                        let mut send = respond.send_response(http::Response::new(()), false).unwrap();
                        let upload = async {
                            while let Some(data) = recv.data().await {
                                let Ok(data) = data else { break };
                                write.write_all(&data).await.unwrap();
                                recv.flow_control().release_capacity(data.len()).unwrap();
                            }
                            write.shutdown().await.unwrap();
                        };
                        let download = async {
                            let mut buffer = [0; 4096];
                            loop {
                                let n = read.read(&mut buffer).await.unwrap();
                                if send.send_data(buffer[..n].to_vec().into(), n == 0).is_err() || n == 0 {
                                    break;
                                }
                            }
                        };
                        tokio::join!(upload, download);
                    });
                }
                // Closing the runtime may drop the TLS socket without close_notify.
                Some(Err(_)) | None => break,
            },
        }
    }
}

#[tokio::test]
async fn http2_connect_over_tls_reuses_and_replaces_the_proxy_connection() {
    bounded(async {
        let proxy = listener().await;
        let addr = proxy.local_addr().unwrap();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let target: Destination = origin_addr.to_string().parse().unwrap();
        let identity = generate_simple_self_signed(vec![NAME.into()]).unwrap();
        #[allow(deprecated, reason = "Use the same ring provider as the runtime TLS client")]
        let provider = rustls::crypto::ring::default_provider();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let (retire, retired) = oneshot::channel();
        let (reconnect, reconnecting) = oneshot::channel();
        let proxy_task = tokio::spawn(async move {
            let (socket, _) = proxy.accept().await.unwrap();
            let socket = tls.accept(socket).await.unwrap();
            tokio::select! {
                _ = h2_connect_peer(socket, origin_addr) => panic!("first h2 carrier closed early"),
                _ = retired => {}
            }
            reconnect.send(()).unwrap();
            let (socket, _) = proxy.accept().await.unwrap();
            h2_connect_peer(tls.accept(socket).await.unwrap(), origin_addr).await;
        });
        let origin_task = tokio::spawn(echo(origin, 3));

        let mut http = outbound("proxy", "http", addr);
        http["settings"]["user"] = json!("proxy");
        http["settings"]["pass"] = json!("secret");
        http["settings"]["headers"] = json!({"X-Target":"{{ .Target }}", "X-Source":"{{.Source}}"});
        http["streamSettings"] = json!({
            "network":"raw", "security":"tls", "tlsSettings":{
                "serverName":NAME, "fingerprint":"firefox", "disableSystemRoot":true,
                "certificates":[{"usage":"verify", "certificate":identity.cert.pem().lines().collect::<Vec<_>>()}]
            }
        });
        let local = start(json!([inbound("entry", "socks")]), json!([http])).await;
        let inbound = local.local_addrs()[0].addr;
        let (first, second) = tokio::try_join!(
            via_socks(inbound, target.clone()),
            via_socks(inbound, target.clone()),
        )
        .unwrap();
        tokio::join!(expect_echo(first), expect_echo(second));

        retire.send(()).unwrap();
        reconnecting.await.unwrap();
        let mut third = local.dial_tcp_outbound("proxy", target).await.unwrap();
        assert!(matches!(third.peer_addr().unwrap(), Some(StreamAddr::Ip(peer)) if peer == addr));
        assert!(matches!(third.local_addr().unwrap(), Some(StreamAddr::Ip(_))));
        third.write_all(b"new carrier").await.unwrap();
        let mut reply = [0; 11];
        third.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"new carrier");
        local.shutdown().await.unwrap();
        assert!(third.read_u8().await.is_err());
        proxy_task.await.unwrap();
        origin_task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn socks_over_websocket() {
    carrier_round_trip(
        "socks",
        json!({"network":"ws","wsSettings":{"path":"/socks"}}),
        false,
    )
    .await;
}

#[tokio::test]
async fn http_connect_over_hysteria_transport() {
    carrier_round_trip(
        "http",
        json!({
            "network":"hysteria","hysteriaSettings":{"version":2,"auth":"carrier"}
        }),
        true,
    )
    .await;
}

#[tokio::test]
async fn socks4_ipv4_and_socks4a_domain_with_and_without_udp_enabled() {
    bounded(async {
        let ipv4 = inbound("ipv4", "socks");
        let mut domain = inbound("domain", "socks");
        domain["settings"] = json!({
            "udp":true, "accounts":[{"user":"unused","pass":"unused"}]
        });
        let mut password = inbound("password", "socks");
        password["settings"] = json!({
            "auth":"password","accounts":[{"user":"proxy","pass":"secret"}]
        });
        let upstream = start(
            json!([inbound("socks", "socks")]),
            json!([{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]),
        )
        .await;
        let proxy = outbound("proxy", "socks", upstream.local_addrs()[0].addr);
        let local = start_config(json!({
            "inbounds":[ipv4, domain, password],
            "outbounds":[{"protocol":"blackhole"}, {"protocol":"freedom","tag":"direct","settings":{"firewall":[{"action":"allow"}]}}, proxy],
            "routing":{"rules":[
                {"inboundTag":["ipv4"],"outboundTag":"direct"},
                {"inboundTag":["domain"],"domain":["full:localhost"],"outboundTag":"proxy"}
            ]}
        }))
        .await;
        let addrs = local.local_addrs();
        let origin = listener().await;
        let port = origin.local_addr().unwrap().port();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let rejected = connect_socks4(
            TcpStream::connect(addrs[2].addr).await.unwrap(),
            &target,
            "proxy",
        )
        .await;
        assert!(matches!(
            rejected,
            Err(ProxyError::Socks(SocksError::Socks4Rejected(_)))
        ));
        let flows = async {
            let ipv4 = connect_socks4(
                TcpStream::connect(addrs[0].addr).await.unwrap(),
                &target,
                "any-userid",
            )
            .await
            .unwrap();
            expect_echo(ipv4).await;
            let domain = connect_socks4a(
                TcpStream::connect(addrs[1].addr).await.unwrap(),
                "localhost",
                Port::new(port),
                "not-an-account",
            )
            .await
            .unwrap();
            expect_echo(domain).await;
        };
        tokio::join!(echo(origin, 2), flows);
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn udp_route_to_http_outbound_does_not_open_proxy_connection() {
    bounded(async {
        let mock = listener().await;
        let mut http = inbound("http-udp", "dokodemo-door");
        http["settings"] = json!({"network":"udp","address":"127.0.0.1","port":8080});
        let addr = mock.local_addr().unwrap();
        let local = start_config(json!({
            "inbounds":[http],
            "outbounds":[outbound("http","http",addr)]
        }))
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"datagram", local.local_addrs()[0].addr)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(200), mock.accept())
                .await
                .is_err()
        );
        local.shutdown().await.unwrap();
    })
    .await;
}

async fn http_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    head
}

#[tokio::test]
async fn http_custom_headers_and_early_tunnel_data() {
    bounded(async {
        let mock = listener().await;
        let mut http = outbound("proxy", "http", mock.local_addr().unwrap());
        http["settings"]["headers"] = json!({
            "X-Route":"{{ if eq .Target.Port 8080 }}{{ println \"custom\" }}{{ else }}unexpected{{ end }}",
            "Host":"ignored",
            "X-Target":"{{- with .Target -}}\n {{ printf \"%s:%d\" .Address.Domain .Port.Value }} {{- end -}}"
        });
        let local = start(json!([inbound("entry", "socks")]), json!([http])).await;
        let target: Destination = "target.test:8080".parse().unwrap();
        let upstream = async {
            let (mut stream, _) = mock.accept().await.unwrap();
            let head = http_request(&mut stream).await;
            let (request, _) = decode_request(&head).unwrap();
            assert!(request.is_connect());
            assert_eq!(request.destination(Port::new(80)).unwrap(), target);
            assert_eq!(request.headers.get("X-Route"), Some("custom"));
            assert_eq!(request.headers.get("X-Target"), Some("target.test:8080"));
            assert_eq!(request.headers.get("Host"), Some("target.test:8080"));
            assert_eq!(request.headers.get("Proxy-Connection"), Some("Keep-Alive"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nserver greeting")
                .await
                .unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        };
        let client = async {
            let mut socket = via_socks(local.local_addrs()[0].addr, target.clone())
                .await
                .unwrap();
            let mut greeting = [0; 15];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"server greeting");
            expect_echo(socket).await;
        };
        tokio::join!(upstream, client);
        local.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn upstream_rejection_malformed_replies_and_eof_close_tunnels() {
    bounded(async {
        let mock = listener().await;
        let addr = mock.local_addr().unwrap();
        let local = start_config(json!({
            "inbounds":[inbound("http","socks"), inbound("socks","socks")],
            "outbounds":[outbound("http","http",addr), outbound("socks","socks",addr)],
            "routing":{"rules":[{"inboundTag":["socks"],"outboundTag":"socks"}]}
        }))
        .await;
        let addrs = local.local_addrs();
        let target: Destination = "127.0.0.1:8080".parse().unwrap();
        for response in [
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".as_slice(),
            b"HTTP/1.1 403 Forbidden\r\n\r\n",
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            b"HTTP/1.1 bad\r\n\r\n",
            b"",
        ] {
            let upstream = async {
                let (mut stream, _) = mock.accept().await.unwrap();
                http_request(&mut stream).await;
                stream.write_all(response).await.unwrap();
            };
            let client = via_socks(addrs[0].addr, target.clone());
            assert!(tokio::join!(upstream, client).1.is_err());
        }
        for response in [[5, 5, 0], [5, 4, 0], [4, 0, 0]] {
            let upstream = async {
                let (mut stream, _) = mock.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                stream.read_exact(&mut request).await.unwrap();
                stream.write_all(&response).await.unwrap();
            };
            let client = via_socks(addrs[1].addr, target.clone());
            assert!(tokio::join!(upstream, client).1.is_err());
        }
        local.shutdown().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn outbound_level_deadline_and_shutdown_cancel_handshakes() {
    bounded(async {
        let mock = listener().await;
        let mut proxy = outbound("proxy", "http", mock.local_addr().unwrap());
        proxy["settings"]["user"] = json!("proxy");
        proxy["settings"]["pass"] = json!("secret");
        proxy["settings"]["level"] = json!(7);
        let front = start_config(json!({
            "policy":{"levels":{"7":{"handshake":1}}},
            "inbounds":[inbound("entry","socks")], "outbounds":[proxy]
        }))
        .await;
        let addr = front.local_addrs()[0].addr;
        let target: Destination = "127.0.0.1:8080".parse().unwrap();
        let upstream = async {
            let (mut stream, _) = mock.accept().await.unwrap();
            http_request(&mut stream).await;
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        timeout(Duration::from_secs(4), async {
            assert!(
                tokio::join!(upstream, via_socks(addr, target.clone()))
                    .1
                    .is_err()
            );
        })
        .await
        .unwrap();

        let pending = tokio::spawn(via_socks(addr, target));
        let (mut upstream, _) = mock.accept().await.unwrap();
        http_request(&mut upstream).await;
        assert!(!pending.is_finished());
        front.shutdown().await.unwrap();
        assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        assert!(pending.await.unwrap().is_err());
        TcpListener::bind(addr).await.unwrap();
    })
    .await;
}

#[test]
fn rejects_invalid_settings_and_proto_before_bind() {
    for (protocol, settings, message) in [
        ("socks", json!({"port":1080}), "proxy server address"),
        (
            "http",
            json!({"address":"localhost"}),
            "server endpoint port",
        ),
        (
            "socks",
            json!({"address":"localhost","port":1080,"server":{}}),
            "unknown proxy outbound setting",
        ),
        ("http", json!({"servers":null}), "settings.servers"),
        (
            "socks",
            json!({"address":"localhost","port":1080,"pass":"secret"}),
            "pass requires a user",
        ),
        (
            "socks",
            json!({"address":"localhost","port":1080,"user":"u","pass":"a".repeat(256)}),
            "invalid SOCKS5 credentials",
        ),
        (
            "http",
            json!({"address":"localhost","port":1080,"user":"u:v"}),
            "HTTP proxy account username",
        ),
        (
            "http",
            json!({"address":"localhost","port":1080,"headers":{"X-Route":"a\r\nb"}}),
            "invalid HTTP proxy header",
        ),
    ] {
        let error = Runtime::from_config_value(&ConfigValue::Json(json!({
            "inbounds":[inbound("entry","socks")], "outbounds":[{"protocol":protocol,"settings":settings}]
        }))).err().expect("expected invalid runtime config").to_string();
        assert!(error.contains(message), "{error}");
    }

    let mut config = build_config(&ConfigValue::Json(json!({
        "inbounds":[inbound("entry","socks")], "outbounds":[{"protocol":"socks",
            "settings":{"address":"127.0.0.1","port":1080,"user":"proxy","pass":"secret"}}]
    })))
    .unwrap();
    let handler = &mut config.outbound[0];
    let mut proxy = handler
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack::<socks::ClientConfig>()
        .unwrap();
    proxy
        .server
        .as_mut()
        .unwrap()
        .user
        .as_mut()
        .unwrap()
        .account = None;
    handler.proxy_settings = Some(TypedMessage::pack(&proxy));
    let error = Runtime::from_proto(&config)
        .err()
        .expect("expected invalid proto config");
    assert!(error.to_string().contains("missing an account"));
}
