//! Loopback SOCKS -> VLESS/Chimera -> freedom. The optional binaries are
//! the Hray-patched Xray and Hray/tools/route12d, not stock Xray.
use super::*;
use data_encoding::HEXLOWER;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::{
    process::{Child, Command},
    sync::mpsc,
};

const WAIT: Duration = Duration::from_secs(30);
const SIZE: usize = 131_079;

fn pair(mode: &str, breaker: bool) -> (Value, Value) {
    // rcgen's default is P-384, not offered by Go's no-1.3-offer.
    let signing_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![NAME.into()])
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    let cert = CertifiedKey { cert, signing_key };
    let tunnel = mode == "tls13-full";
    let version = if tunnel || mode == "https13" {
        "1.3"
    } else {
        "1.2"
    };
    let mut server = tls_server(&cert);
    server["network"] = json!("chimera");
    server["chimeraSettings"] = json!({
        "host":NAME,"path":"/stream/","token":"test","tls13Tunnel":tunnel
    });
    server["tlsSettings"]["minVersion"] = json!(version);
    server["tlsSettings"]["maxVersion"] = json!(version);
    server["tlsSettings"]["enableSessionResumption"] = json!(version == "1.2");
    let mut client = json!({
        "network":"chimera","security":"tls",
        "tlsSettings":{
            "minVersion":version,"maxVersion":version,"serverName":NAME,
            "enableSessionResumption":version == "1.2",
            "disableSystemRoot":true,
            "certificates":[{"usage":"verify","certificate":cert.cert.pem().lines().collect::<Vec<_>>()}]
        },
        "chimeraSettings":{
            "host":NAME, "path":"/stream/", "token":"test",
            "trafficProfile":if breaker { "standard" } else { "max-chat" },
            "mode":if breaker { "chimera-16kb" } else { "stream-one" },
            "breakerPipeline":breaker
        }
    });
    if !tunnel {
        server["tlsSettings"]["alpn"] = json!(["h2"]);
        client["tlsSettings"]["alpn"] = json!(["h2"]);
        client["tlsSettings"]["fingerprint"] = json!("yandex");
    }
    if !mode.starts_with("https") {
        let mut key = [0; 32];
        SystemRandom::new().fill(&mut key).unwrap();
        let direct = if mode == "no-1.3-offer" {
            "full-or-resume"
        } else {
            mode
        };
        client["chimeraSettings"]["route12"] = json!({
            "version":1,"sni":NAME,"key":HEXLOWER.encode(&key),"direct":direct,"requireSameName":true
        });
        if mode == "no-1.3-offer" {
            client["chimeraSettings"]["route12"]["offer"] = json!(mode);
        }
    }
    (server, client)
}

fn incoming(stream: Value, port: u16) -> Value {
    let mut handler = inbound("remote", "vless");
    handler["listen"] = json!("127.0.0.1");
    handler["port"] = json!(port);
    handler["streamSettings"] = stream;
    json!({"inbounds":[handler],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

fn outgoing(stream: Value, port: u16, server: SocketAddr) -> Value {
    let mut handler = outbound(server);
    handler["streamSettings"] = stream;
    json!({"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":port}],"outbounds":[handler]})
}

async fn start(cfg: Value) -> (Runtime, SocketAddr) {
    let rt = runtime(cfg);
    rt.start().await.unwrap();
    let addr = rt.local_addrs()[0].addr;
    (rt, addr)
}

async fn relay(proxy: SocketAddr) {
    let echo = listener().await;
    let target = echo.local_addr().unwrap().to_string().parse().unwrap();
    let data: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    tokio::join!(
        async {
            let (mut client, reply) = socks_dial(proxy, target).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            client.write_all(&data).await.unwrap();
            let mut bytes = vec![0; SIZE];
            client.read_exact(&mut bytes).await.unwrap();
            assert!(bytes == data);
        },
        async {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut bytes = vec![0; SIZE];
            socket.read_exact(&mut bytes).await.unwrap();
            assert!(bytes == data);
            socket.write_all(&bytes).await.unwrap();
        }
    );
}

#[test]
fn rejects_role_and_identity_errors_before_start() {
    let addr = "127.0.0.1:12345".parse().unwrap();
    let (server, mut client) = pair("full-or-resume", false);
    assert!(Runtime::from_config_value(&ConfigValue::Json(incoming(client.clone(), 0))).is_err());
    assert!(Runtime::from_config_value(&ConfigValue::Json(outgoing(server, 0, addr))).is_err());
    client["chimeraSettings"]["route12"]["direct"] = json!("resume-only");
    client["chimeraSettings"]["route12"]["bootstrapPort"] = json!(addr.port());
    assert!(Runtime::from_config_value(&ConfigValue::Json(outgoing(client, 0, addr))).is_err());
}

#[tokio::test]
async fn rust_runtime_tls_pool_breaker_and_tunnel() {
    for (mode, breaker) in [
        ("https12", false),
        ("https13", false),
        ("no-1.3-offer", true),
        ("tls13-full", false),
    ] {
        timeout(WAIT, async {
            let (s, c) = pair(mode, breaker);
            let (remote, addr) = start(incoming(s, 0)).await;
            let (local, proxy) = start(outgoing(c, 0, addr)).await;
            relay(proxy).await;
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("Rust {mode} breaker={breaker} timed out"));
    }
}

#[tokio::test]
async fn rust_runtime_trojan_and_vmess() {
    for (protocol, user) in [
        ("trojan", json!({"password":"loopback"})),
        ("vmess", json!({"id":ID})),
    ] {
        timeout(WAIT, async {
            let (s, c) = pair("full-or-resume", false);
            let mut cfg = incoming(s, 0);
            cfg["inbounds"][0]["protocol"] = json!(protocol);
            cfg["inbounds"][0]["settings"] = if protocol == "trojan" {
                json!({"users":[user]})
            } else {
                json!({"clients":[user]})
            };
            let (remote, addr) = start(cfg).await;
            let mut cfg = outgoing(c, 0, addr);
            let tunnel = &mut cfg["outbounds"][0];
            tunnel["protocol"] = json!(protocol);
            tunnel["settings"] = user;
            tunnel["settings"]["address"] = json!("127.0.0.1");
            tunnel["settings"]["port"] = json!(addr.port());
            let (local, proxy) = start(cfg).await;
            relay(proxy).await;
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("Rust {protocol} timed out"));
    }
}

async fn launch(var: &str, args: &[&str], cfg: Value, addr: SocketAddr) -> Child {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.json");
    std::fs::write(&path, cfg.to_string()).unwrap();
    let mut child = Command::new(std::env::var_os(var).unwrap_or_else(|| panic!("set {var}")))
        .args(args)
        .arg(path)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("{var}: {status}");
        }
        if TcpStream::connect(addr).await.is_ok() {
            return child;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn dispatch(client: &mut Value, addr: SocketAddr, gate: bool) -> (SocketAddr, Option<Child>) {
    if !gate {
        return (addr, None);
    }
    let target = listener().await.local_addr().unwrap();
    if client["chimeraSettings"]["mode"] == "stream-one" {
        client["chimeraSettings"]["trafficProfile"] = json!("max-feed");
    }
    let r = &mut client["chimeraSettings"]["route12"];
    if r["direct"] == "resume-only" {
        // The unsigned connection goes straight to the same TLS endpoint
        // whose keys authenticate the ticket behind the dispatcher.
        r["bootstrapPort"] = json!(addr.port());
        r["ticketMaxUses"] = json!(4);
    }
    let cfg = json!({"listen":target.to_string(),"routes":[{
        "local":addr.to_string(),"target":"127.0.0.1:1",
        "sni":NAME, "direct":r["direct"], "key":r["key"]
    }]});
    let dispatcher = launch("XRUSTCORE_GO_ROUTE12D", &["-config"], cfg, target).await;
    (target, Some(dispatcher))
}

// Observe TLS record boundaries, not TCP read sizes. A successful data
// relay alone cannot show whether either peer accepted the companion.
async fn records(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    tx: mpsc::Sender<(bool, usize)>,
    upload: bool,
) -> std::io::Result<()> {
    loop {
        let mut header = [0; 5];
        from.read_exact(&mut header).await?;
        let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut record = header.to_vec();
        record.resize(5 + n, 0);
        from.read_exact(&mut record[5..]).await?;
        if header[0] == 23 {
            let _ = tx.send((upload, record.len())).await;
        }
        to.write_all(&record).await?;
    }
}

async fn observe(target: SocketAddr, enabled: bool) -> (SocketAddr, Option<TcpListener>) {
    if enabled {
        let tap = listener().await;
        (tap.local_addr().unwrap(), Some(tap))
    } else {
        (target, None)
    }
}

async fn checked_relay(proxy: SocketAddr, target: SocketAddr, tap: Option<TcpListener>) {
    let Some(tap) = tap else {
        return relay(proxy).await;
    };
    let mut tasks = JoinSet::new();
    let inspect = async {
        let (mut data, _) = tap.accept().await.unwrap();
        let mut dst = TcpStream::connect(target).await.unwrap();
        tasks.spawn(async move {
            tokio::io::copy_bidirectional(&mut data, &mut dst)
                .await
                .map(|_| ())
        });
        let (control, _) = tap.accept().await.unwrap();
        let (read, write) = control.into_split();
        let (server_read, server_write) = TcpStream::connect(target).await.unwrap().into_split();
        let (tx, mut rx) = mpsc::channel(16);
        tasks.spawn(records(read, server_write, tx.clone(), true));
        tasks.spawn(records(server_read, write, tx, false));
        // Server greeting, client proof and server receipt.
        for expected in [(false, 32), (true, 46), (false, 32)] {
            loop {
                let record = rx.recv().await.expect("companion closed before receipt");
                if record == expected {
                    break;
                }
            }
        }
    };
    tokio::join!(relay(proxy), inspect);
}

// Exercise the real Go 204 and 64 KiB handlers through route12d. A stalled
// second socket must be distinguishable from ordinary TLS or dial failure.
async fn check_probe(c: &Value, target: SocketAddr) {
    use xrustcore_transport::chimera::HttpClient;

    let mut handler = outbound(target);
    handler["streamSettings"] = c.clone();
    let stream = MemoryStreamConfig::try_from(client_stream(&handler)).unwrap();
    let mut ctx = DialContext::new(
        target.to_string().parse().unwrap(),
        Arc::new(stream),
        CancellationToken::new(),
    );
    let healthy = HttpClient::prepare(&ctx).await.unwrap();
    assert!(!healthy.probe_route12(&ctx.cancel).await);

    let tap = listener().await;
    ctx.destination = tap.local_addr().unwrap().to_string().parse().unwrap();
    let client = HttpClient::prepare(&ctx).await.unwrap();
    let mut tasks = JoinSet::new();
    let stall = async {
        let (mut control, _) = tap.accept().await.unwrap();
        let mut peer = TcpStream::connect(target).await.unwrap();
        tasks.spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut control, &mut peer).await;
        });
        let (mut requests, mut replies) = tap.accept().await.unwrap().0.into_split();
        let (response, mut request) = TcpStream::connect(target).await.unwrap().into_split();
        tasks.spawn(async move {
            let _ = tokio::io::copy(&mut requests, &mut request).await;
        });
        let mut prefix = response.take(16384);
        assert_eq!(
            tokio::io::copy(&mut prefix, &mut replies).await.unwrap(),
            16384
        );
        // Keep both halves open until the HTTP deadline (no EOF or reset).
        (prefix, replies)
    };
    let (detected, _held) = tokio::join!(client.probe_route12(&ctx.cancel), stall);
    assert!(detected);
}

async fn go_server(mode: &str, breaker: bool, gate: bool) {
    timeout(WAIT, async {
        eprintln!("Rust -> Go {mode} breaker={breaker} gate={gate}");
        let (s, mut c) = pair(mode, breaker);
        let addr = listener().await.local_addr().unwrap();
        let mut cfg = incoming(s, addr.port());
        cfg["outbounds"][0]["settings"] =
            json!({"firewall":[{"action":"allow","ip":["127.0.0.1/32"]}]});
        let mut go = launch("XRUSTCORE_GO_XRAY", &["run", "-c"], cfg, addr).await;
        let (target, dispatcher) = dispatch(&mut c, addr, gate).await;
        if gate && !breaker && mode == "full-or-resume" {
            check_probe(&c, target).await;
        }
        let (addr, tap) = observe(target, !breaker && mode == "tls13-full").await;
        let (local, proxy) = start(outgoing(c, 0, addr)).await;
        checked_relay(proxy, target, tap).await;
        local.shutdown().await.unwrap();
        if let Some(mut gate) = dispatcher {
            gate.kill().await.unwrap();
        }
        go.kill().await.unwrap();
    })
    .await
    .unwrap_or_else(|_| panic!("Rust -> Go {mode} breaker={breaker} gate={gate} timed out"));
}

async fn go_client(mode: &str, breaker: bool, gate: bool) {
    timeout(WAIT, async {
        eprintln!("Go -> Rust {mode} breaker={breaker} gate={gate}");
        let (s, mut c) = pair(mode, breaker);
        let (remote, addr) = start(incoming(s, 0)).await;
        let (target, dispatcher) = dispatch(&mut c, addr, gate).await;
        let proxy = listener().await.local_addr().unwrap();
        let (addr, tap) = observe(target, !breaker && mode == "tls13-full").await;
        let cfg = outgoing(c, proxy.port(), addr);
        let mut go = launch("XRUSTCORE_GO_XRAY", &["run", "-c"], cfg, proxy).await;
        checked_relay(proxy, target, tap).await;
        go.kill().await.unwrap();
        if let Some(mut gate) = dispatcher {
            gate.kill().await.unwrap();
        }
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap_or_else(|_| panic!("Go -> Rust {mode} breaker={breaker} gate={gate} timed out"));
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY"]
async fn rust_to_go_vless() {
    for mode in ["https12", "https13", "tls13-full"] {
        for breaker in [false, true] {
            go_server(mode, breaker, false).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY and XRUSTCORE_GO_ROUTE12D"]
async fn both_directions_via_go_route12d_vless() {
    for mode in [
        "full-or-resume",
        "no-1.3-offer",
        "resume-only",
        "tls13-full",
    ] {
        for breaker in [false, true] {
            go_server(mode, breaker, true).await;
            go_client(mode, breaker, true).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY"]
async fn go_to_rust_vless() {
    for mode in ["https12", "https13", "tls13-full"] {
        for breaker in [false, true] {
            go_client(mode, breaker, false).await;
        }
    }
}

#[tokio::test]
async fn xrc_v1_over_chimera_tls_route12_mux_relays() {
    for (mode, breaker) in [
        ("https12", false),
        ("https13", false),
        ("full-or-resume", false),
        ("no-1.3-offer", true),
    ] {
        timeout(WAIT, async {
            let (s, c) = pair(mode, breaker);
            let (remote, addr) = start(incoming(s, 0)).await;
            let mut cfg = outgoing(c, 0, addr);
            cfg["outbounds"][0]["settings"]["multiplex"] = json!({
                "maxInnerConns": 8,
                "xudpMaxInnerConns": 8,
                "xudpProxyUDP443": "allow"
            });
            let (local, proxy) = start(cfg).await;
            tokio::join!(relay(proxy), relay(proxy));
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("XRC Chimera {mode} breaker={breaker} timed out"));
    }
}
