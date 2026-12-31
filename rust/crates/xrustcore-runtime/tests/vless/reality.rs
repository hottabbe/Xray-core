use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{net::UdpSocket, task::JoinHandle};
use xrustcore_tls::{
    ClientHelloParams, RealityClientConfig, RealityServer, RealityServerConfig, ServerOptions,
};
use xrustcore_transport::tls::{SecurityLayer, TlsSecurity, TlsVersion};

use super::*;

#[path = "reality/go.rs"]
pub(super) mod go;

const ENTRY: &str = "entry.test";
const SIZE: usize = 131_079;

fn random_key() -> [u8; 32] {
    let mut key = [0; 32];
    SystemRandom::new().fill(&mut key).unwrap();
    key
}

pub(super) fn pair(network: &str, dest: SocketAddr, pq: bool) -> (Value, Value) {
    let key = random_key();
    let mut config = RealityServerConfig::new(
        dest.to_string(),
        vec![ENTRY.into()],
        key,
        vec![[0xab, 0x12, 0, 0, 0, 0, 0, 0]],
    );
    let mut server = json!({
        "target": dest.to_string(), "serverNames": [ENTRY], "privateKey": BASE64URL_NOPAD.encode(&key),
        "shortIds": ["ab12"], "maxTimeDiff": 60000, "minClientVer": "26", "maxClientVer": "26.255.255"
    });
    let mut client = json!({
        "serverName": ENTRY, "publicKey": BASE64URL_NOPAD.encode(&config.public_key()),
        "shortId": "ab12", "fingerprint": "yandex"
    });
    if pq {
        let seed = random_key();
        server["mldsa65Seed"] = json!(BASE64URL_NOPAD.encode(&seed));
        config.mldsa65_seed = Some(seed.into());
        let verify = RealityServer::new(config)
            .unwrap()
            .mldsa65_public_key()
            .unwrap();
        client["mldsa65Verify"] = json!(BASE64URL_NOPAD.encode(&verify));
    }
    let mut stream = json!({"network": network, "security": "reality"});
    match network {
        "ws" => stream["wsSettings"] = json!({"path":"/ws?ed=128","host":ENTRY}),
        "httpupgrade" => stream["httpupgradeSettings"] = json!({"path":"/upgrade"}),
        "grpc" => stream["grpcSettings"] = json!({"serviceName":"reality"}),
        "xhttp" => stream["xhttpSettings"] = json!({"mode":"auto","path":"/edge"}),
        _ => {}
    }
    let mut remote = stream.clone();
    remote["realitySettings"] = server;
    stream["realitySettings"] = client;
    (remote, stream)
}

fn incoming(stream: Value) -> Value {
    let mut entry = inbound("secure", "vless");
    entry["listen"] = json!("127.0.0.1");
    entry["streamSettings"] = stream;
    json!({"inbounds":[entry], "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

fn tunnel(server: SocketAddr, stream: Value) -> Value {
    let mut tunnel = outbound(server);
    tunnel["streamSettings"] = stream;
    tunnel
}

async fn start(config: Value) -> (Runtime, SocketAddr) {
    let instance = runtime(config);
    instance.start().await.unwrap();
    let addr = instance.local_addrs()[0].addr;
    (instance, addr)
}

async fn local(tunnel: Value) -> (Runtime, SocketAddr) {
    start(json!({"inbounds":[inbound("local","socks")], "outbounds":[tunnel]})).await
}

#[tokio::test]
async fn vision_xudp_over_reality() {
    timeout(LIMIT, async {
        let target = Target::start().await;
        let (server, client) = pair("raw", target.addr, false);
        let mut server = incoming(server);
        server["inbounds"][0]["settings"]["clients"][0]["flow"] = json!("xtls-rprx-vision");
        let (remote, proxy) = start(server).await;
        let mut tunnel = tunnel(proxy, client);
        tunnel["settings"]["flow"] = json!("xtls-rprx-vision");
        tunnel["settings"]["multiplex"] = Value::Null;
        let (local, socks) = start(json!({
            "inbounds":[super::vision::socks_udp_inbound()], "outbounds":[tunnel]
        }))
        .await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        super::vision::socks_udp_exchange(socks, &echo, &[echo.local_addr().unwrap().port()]).await;
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    let data: Vec<_> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    stream.write_all(&data).await.unwrap();
    stream.flush().await.unwrap();
    let mut bytes = vec![0; SIZE];
    stream.read_exact(&mut bytes).await.unwrap();
    assert!(data == bytes);
}

async fn through_socks(proxy: SocketAddr) {
    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
    let client = async {
        let (stream, reply) = socks_dial(proxy, target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        exchange(stream).await;
    };
    let echo = async {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut bytes = vec![0; SIZE];
        socket.read_exact(&mut bytes).await.unwrap();
        socket.write_all(&bytes).await.unwrap();
    };
    tokio::join!(client, echo);
}

/// A separate TLS 1.3 echo endpoint. Normal REALITY sessions must never
/// expose a proxy request to it; ordinary TLS clients verify its own leaf.
pub(super) struct Target {
    pub(super) addr: SocketAddr,
    key: CertifiedKey<KeyPair>,
    task: JoinHandle<()>,
}

impl Drop for Target {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Target {
    pub(super) async fn start() -> Self {
        // Leave room for the REALITY ML-DSA-65 proof even when the Target
        // negotiates Brotli certificate compression with a browser client.
        let mut extension = vec![0; 5000];
        SystemRandom::new().fill(&mut extension).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 2, 3, 4],
                extension,
            ));
        let signing_key = KeyPair::generate().unwrap();
        let key = CertifiedKey {
            cert: params.self_signed(&signing_key).unwrap(),
            signing_key,
        };
        let mut settings = tls_server(&key);
        settings["tlsSettings"]["minVersion"] = json!("1.3");
        settings["tlsSettings"]["maxVersion"] = json!("1.3");
        settings["tlsSettings"]["curvePreferences"] = json!(["X25519MLKEM768", "X25519"]);
        settings["tlsSettings"]["rejectUnknownSni"] = json!(false);
        let config = client_stream(
            &json!({"protocol":"freedom","streamSettings":settings,"settings":{"firewall":[{"action":"allow"}]}}),
        );
        let mut target = TransportRegistry::new()
            .listen(ListenContext::new(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(config.try_into().unwrap()),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let addr = match target.local_addr() {
            StreamAddr::Ip(addr) => *addr,
            #[cfg(unix)]
            StreamAddr::Unix(_) => unreachable!(),
        };
        let task = tokio::spawn(async move {
            let mut active = JoinSet::new();
            loop {
                tokio::select! {
                    Some(done) = active.join_next() => { done.unwrap(); }
                    result = target.accept() => match result {
                        Ok(mut socket) => {
                            active.spawn(async move {
                                let (mut r, mut w) = tokio::io::split(&mut socket);
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                                let _ = w.shutdown().await;
                            });
                        }
                        Err(TransportError::TlsHandshake(_)) => {}
                        Err(err) => panic!("TLS target: {err}"),
                    }
                }
            }
        });
        Self { addr, key, task }
    }
}

#[tokio::test]
async fn runtime_vless_and_trojan_over_reality_carriers() {
    let dest = Target::start().await;
    for (protocol, network) in [
        ("vless", "tcp"),
        ("vless", "ws"),
        ("vless", "httpupgrade"),
        ("vless", "grpc"),
        ("vless", "xhttp"),
        ("trojan", "raw"),
    ] {
        timeout(LIMIT, async {
            let (mut server, mut client) = pair(network, dest.addr, network == "tcp");
            if network == "xhttp" {
                // Go clients choose stream-one in auto mode, with SNI as Host.
                server["xhttpSettings"]["mode"] = json!("stream-one");
                server["xhttpSettings"]["host"] = json!(ENTRY);
                server["network"] = json!("splithttp");
            }
            let mut cfg = incoming(server);
            if protocol == "trojan" {
                cfg["inbounds"][0]["protocol"] = json!("trojan");
                cfg["inbounds"][0]["settings"] = json!({"users":[{"password":"test"}]});
                client["realitySettings"]["fingerprint"] = json!("chrome");
            }
            let (remote, addr) = start(cfg).await;
            let mut outbound = tunnel(addr, client);
            if protocol == "trojan" {
                outbound["protocol"] = json!("trojan");
                outbound["settings"] =
                    json!({"address":"127.0.0.1","port":addr.port(),"password":"test"});
            }
            let (local, socks) = local(outbound).await;
            through_socks(socks).await;
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
            TcpListener::bind(addr).await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("timeout: {protocol} over {network}"));
    }
}

#[tokio::test]
async fn corpus_vision_and_fallback_rate_policy() {
    timeout(LIMIT, async {
        let mut config: Value = serde_json::from_str(include_str!(
            "../../../../../testdata/configs/vless-reality.json"
        ))
        .unwrap();
        // Check the original two roles, then move them to separate runtimes
        // with ephemeral loopback endpoints and the same keys and policies.
        runtime(config.clone());
        let dest = Target::start().await;
        let mut out = config["outbounds"][0].take();
        config["outbounds"] =
            json!([{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        config["inbounds"][0]["port"] = json!(0);
        config["inbounds"][0]["streamSettings"]["realitySettings"]["target"] =
            json!(dest.addr.to_string());
        let (remote, addr) = start(config).await;
        out["settings"]["address"] = json!("127.0.0.1");
        out["settings"]["port"] = json!(addr.port());
        let (local, socks) = local(out).await;
        through_socks(socks).await;
        exchange(tls_dial(addr, &dest.key).await.unwrap()).await;
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_http11_and_h2_without_alpn_in_both_runtimes() {
    for alpn in [&["http/1.1"][..], &[]] {
        xhttp_with_alpn(alpn).await;
    }
}

async fn xhttp_with_alpn(alpn: &'static [&'static str]) {
    timeout(LIMIT, async {
        let dest = Target::start().await;
        let (server, mut client) = pair("xhttp", dest.addr, false);
        let (remote, addr) = start(incoming(server)).await;
        // Go's JSON has no REALITY ALPN override. Constrain each peer here
        // and check the request line or h2 preface on the bridge.
        let bridge = listener().await;
        let endpoint = bridge.local_addr().unwrap();
        let server_config = RealityServerConfig::new(
            dest.addr.to_string(),
            vec![ENTRY.into()],
            random_key(),
            vec![[0xab, 0x12, 0, 0, 0, 0, 0, 0]],
        );
        let key = BASE64URL_NOPAD
            .decode(
                client["realitySettings"]["publicKey"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        let client_config = RealityClientConfig::new(
            ENTRY.into(),
            key.try_into().unwrap(),
            server_config.short_ids[0],
        );
        client["realitySettings"]["publicKey"] =
            json!(BASE64URL_NOPAD.encode(&server_config.public_key()));
        let options = ServerOptions {
            alpn: alpn.iter().map(|name| name.as_bytes().to_vec()).collect(),
            ..Default::default()
        };
        let acceptor = RealityServer::with_options(server_config, options).unwrap();
        let relay = tokio::spawn(async move {
            let mut first = acceptor
                .accept_tcp(bridge.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut params = ClientHelloParams::new(client_config.spec().unwrap(), ENTRY).unwrap();
            params.alpn = Some(alpn);
            let mut second = xrustcore_tls::client_with_params(
                TcpStream::connect(addr).await.unwrap(),
                &client_config,
                params,
            )
            .await
            .unwrap();
            for socket in [&first, &second] {
                assert_eq!(
                    socket.alpn_protocol(),
                    alpn.first().map(|name| name.as_bytes())
                );
            }
            let mut start = [0; 4];
            first.read_exact(&mut start).await.unwrap();
            assert_eq!(&start, if alpn.is_empty() { b"PRI " } else { b"POST" });
            second.write_all(&start).await.unwrap();
            second.flush().await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut first, &mut second).await;
        });
        let (local, socks) = local(tunnel(endpoint, client)).await;
        through_socks(socks).await;
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        relay.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inner_tls_sniffing_routes_by_inner_sni_and_preserves_payload() {
    timeout(LIMIT, async {
        let dest = Target::start().await;
        let (server, mut client) = pair("raw", dest.addr, false);
        let mut cfg = incoming(server);
        cfg["inbounds"][0]["sniffing"] = json!({"enabled":true,"destOverride":["tls"],"routeOnly":true});
        cfg["outbounds"] = json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        cfg["routing"] = json!({"rules":[{"protocol":["tls"],"domain":[format!("full:{NAME}")],"outboundTag":"direct"}]});
        let (remote, addr) = start(cfg).await;
        client["realitySettings"]["serverName"] = json!("");
        client["realitySettings"]["fingerprint"] = json!("");
        client["sockopt"] = json!({"domainStrategy":"ForceIP"});
        let mut out = tunnel(addr, client);
        out["settings"]["address"] = json!(ENTRY);
        let (local, socks) = start(json!({
            "inbounds":[inbound("local","socks")], "outbounds":[out],
            "dns":{"hosts":{ENTRY:"127.0.0.1"}}
        })).await;
        let target: Destination = dest.addr.to_string().parse().unwrap();
        let (plain, reply) = socks_dial(socks, target.clone()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let tls = tls_client(&dest.key);
        let config = StreamConfig {
            security_type: tls.r#type.clone(), security_settings: vec![tls], ..Default::default()
        };
        let ctx = DialContext::new(target, Arc::new(config.try_into().unwrap()), CancellationToken::new());
        let stream = TlsSecurity.connect(Box::new(plain), &ctx).await.unwrap();
        assert_eq!(stream.tls_info().unwrap().version, TlsVersion::Tls13);
        exchange(stream).await;
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn dedicated_vless_udp_and_xudp_over_reality() {
    timeout(LIMIT, async {
        let dest = Target::start().await;
        let (server, client) = pair("raw", dest.addr, false);
        let (remote, addr) = start(incoming(server)).await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        for mux in [json!({"hrayNoUdpMux":true}), json!({"xudpMaxInnerConns":4})] {
            let mut out = tunnel(addr, client.clone());
            out["settings"]["multiplex"] = mux;
            let (proxy, door) = start(json!({
                "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                    "settings":{"network":"udp","address":"127.0.0.1","port":port}}],
                "outbounds":[out]
            }))
            .await;
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for payload in [b"request".as_slice(), &[0xfd; 1453]] {
                socket.send_to(payload, door).await.unwrap();
                let mut buf = [0; 2048];
                let (n, src) = echo.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], payload);
                echo.send_to(&buf[..n], src).await.unwrap();
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(src, door);
                assert_eq!(&buf[..n], payload);
            }
            proxy.shutdown().await.unwrap();
        }
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fallback_auth_failures_and_shutdown_do_not_deliver_proxy_streams() {
    timeout(LIMIT, async {
        let dest = Target::start().await;
        let (server, client) = pair("raw", dest.addr, false);
        let mut cfg = incoming(server);
        cfg["policy"] = json!({"levels":{"0":{"handshake":1}}});
        let (remote, addr) = start(cfg).await;
        let mut ordinary = tls_dial(addr, &dest.key).await.unwrap();
        for (field, value) in [
            ("shortId", json!("ff")),
            ("serverName", json!("other.test")),
            ("publicKey", json!(BASE64URL_NOPAD.encode(&random_key()))),
        ] {
            let mut bad = client.clone();
            bad["realitySettings"][field] = value;
            let err = transport_dial(addr, client_stream(&tunnel(addr, bad)))
                .await
                .err()
                .unwrap();
            assert!(
                matches!(err, TransportError::TlsHandshake(_)),
                "{field}: {err}"
            );
        }
        // The relay must outlive the 1 s handshake budget. Keep it open
        // while a legitimate VLESS client arrives on the same listener.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        ordinary.write_all(b"echo").await.unwrap();
        ordinary.flush().await.unwrap();
        let mut reply = [0; 4];
        ordinary.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"echo");
        let (local, proxy) = local(tunnel(addr, client)).await;
        through_socks(proxy).await;
        let mut pending = TcpStream::connect(addr).await.unwrap();
        pending.write_all(&[22, 3]).await.unwrap();
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(remote.local_addrs().is_empty());
        TcpListener::bind(addr).await.unwrap();
        expect_tunnel_closed(pending).await;
        assert!(!matches!(ordinary.read(&mut reply).await, Ok(1..)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reality_classical_x25519_outbounds_start() {
    let dest = listener().await.local_addr().unwrap();
    let (_, mut client) = pair("raw", dest, false);
    for fp in [
        "ios",
        "helloios_auto",
        "helloios_14",
        "edge",
        "helloedge_auto",
        "helloedge_85",
        "qq",
        "helloqq_auto",
        "helloqq_11_1",
    ] {
        client["realitySettings"]["fingerprint"] = json!(fp);
        let (instance, _) = local(tunnel(dest, client.clone())).await;
        instance.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn reality_policy_and_listener_rollback() {
    let dest = Target::start().await;
    let (server, client) = pair("raw", dest.addr, false);
    assert!(Runtime::from_config_value(&ConfigValue::Json(incoming(client.clone()))).is_err());
    for (field, value) in [
        ("target", json!("localhost:0")),
        ("target", json!("/var/run/unsupported.sock")),
        ("maxClientVer", json!("25")),
    ] {
        let mut bad = server.clone();
        bad["realitySettings"][field] = value;
        assert!(
            Runtime::from_config_value(&ConfigValue::Json(incoming(bad))).is_err(),
            "{field}"
        );
    }
    for (field, value) in [
        ("fingerprint", json!("android")),
        ("fingerprint", json!("360")),
        ("publicKey", json!(BASE64URL_NOPAD.encode(&[0; 32]))),
    ] {
        let mut bad = client.clone();
        bad["realitySettings"][field] = value;
        let cfg = json!({"outbounds":[tunnel(dest.addr, bad)]});
        assert!(
            Runtime::from_config_value(&ConfigValue::Json(cfg)).is_err(),
            "{field}"
        );
    }
    let addr = listener().await.local_addr().unwrap();
    let mut cfg = incoming(server);
    cfg["inbounds"][0]["port"] = json!(addr.port());
    cfg["inbounds"].as_array_mut().unwrap().push(json!({
        "tag":"busy","protocol":"socks","listen":"127.0.0.1","port":dest.addr.port()
    }));
    let pending = runtime(cfg);
    assert!(pending.start().await.is_err());
    assert!(pending.local_addrs().is_empty());
    TcpListener::bind(addr).await.unwrap();
}
