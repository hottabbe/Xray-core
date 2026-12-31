//! Compare the actual inner TLS ciphertext with the TCP tunnel in each
//! direction. An echo alone also passes if both peers forget to switch.

use super::*;
use crate::{encryption, reality};
use tokio::task::JoinHandle;

const LARGE: usize = (1 << 20) + 37_579;
const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Peer {
    Rust,
    GoServer,
    GoClient,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outer {
    Tls,
    Ech,
    Reality,
    Encryption(&'static str),
    Resumed,
    Nested,
}

async fn capture(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut buf = vec![0; 16384];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        assert!(wire.len() + n < 2 * LARGE);
        wire.extend_from_slice(&buf[..n]);
        writer.write_all(&buf[..n]).await.unwrap();
    }
    let _ = writer.shutdown().await;
    wire
}

type Wire = (Vec<u8>, Vec<u8>);

async fn tap(dest: SocketAddr) -> (SocketAddr, JoinHandle<Wire>) {
    let incoming = listener().await;
    let addr = incoming.local_addr().unwrap();
    let task = tokio::spawn(async move { capture_connection(&incoming, dest).await });
    (addr, task)
}

async fn capture_connection(incoming: &TcpListener, dest: SocketAddr) -> Wire {
    let (a, _) = incoming.accept().await.unwrap();
    let b = TcpStream::connect(dest).await.unwrap();
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    tokio::join!(capture(ar, bw), capture(br, aw))
}

/// Real rustls endpoints with a wire tap just before the target.
async fn inner_pair(socks: SocketAddr, version: &str) -> (BoxStream, BoxStream, JoinHandle<Wire>) {
    let key = identity();
    let origin = listener().await;
    let (observed, wire) = tap(origin.local_addr().unwrap()).await;
    let dest: Destination = observed.to_string().parse().unwrap();
    let server = client_stream(&json!({
        "protocol": "freedom", "streamSettings": server_tls(&key, version)
    ,"settings":{"firewall":[{"action":"allow"}]}}));
    let server = ListenContext::new(
        dest.clone(),
        Arc::new(server.try_into().unwrap()),
        CancellationToken::new(),
    );
    let raw = through_socks(socks, &dest).await;
    let settings = client_stream(&vision_outbound(
        socks,
        client_tls(&key, version, "http/1.1"),
        XRV_FLOW,
    ));
    let ctx = DialContext::new(
        dest,
        Arc::new(settings.try_into().unwrap()),
        CancellationToken::new(),
    );
    let (client, target) = tokio::join!(TlsSecurity.connect(Box::new(raw), &ctx), async {
        let (io, _) = origin.accept().await.unwrap();
        TlsSecurity.accept(Box::new(io), &server).await
    });
    (client.unwrap(), target.unwrap(), wire)
}

async fn https(socks: SocketAddr, version: &str, size: usize, half_close: bool) -> Wire {
    let (mut client, mut io, wire) = inner_pair(socks, version).await;
    let target = tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(&mut io);
        if half_close {
            assert_eq!(tokio::io::copy(&mut r, &mut w).await.unwrap(), size as u64);
            // Only after the client's TLS close_notify and write half-close.
            io.write_all(b"!").await.unwrap();
        } else {
            assert_eq!(
                tokio::io::copy(&mut r.take(size as u64), &mut w)
                    .await
                    .unwrap(),
                size as u64
            );
        }
        io.shutdown().await.unwrap();
    });
    let body: Vec<_> = (0..size).map(|i| (i ^ (i >> 11)) as u8).collect();
    if half_close {
        round_trip(client, &body).await;
    } else {
        client.write_all(&body).await.unwrap();
        client.flush().await.unwrap();
        let mut reply = vec![0; size];
        client.read_exact(&mut reply).await.unwrap();
        assert!(body == reply);
        drop(client);
    }
    target.await.unwrap();
    wire.await.unwrap()
}

fn check_tail(inner: &[u8], outer: &[u8], layer: Outer, version: &str) {
    let tail = &inner[inner.len() - 128 * 1024..];
    match (layer, version) {
        (_, "1.2") | (Outer::Nested, _) => {
            // End and nested TLS must keep protecting the payload, even
            // when a trailing outer alert changes the length of the suffix.
            assert!(!outer.windows(64).any(|w| w == &tail[..64]));
        }
        (Outer::Encryption("random"), _) => {
            // Go XorConn masks headers, not record bodies. The last large
            // application record must still be identical in both captures.
            let mut off = 0;
            let mut seen = false;
            while off < inner.len() {
                let len = usize::from(u16::from_be_bytes([inner[off + 3], inner[off + 4]]));
                if off > inner.len() / 2 && len > 1024 {
                    let at = outer.len() - (inner.len() - off);
                    assert_ne!(&inner[off..off + 5], &outer[at..at + 5]);
                    assert!(inner[off + 5..off + 5 + len] == outer[at + 5..at + 5 + len]);
                    seen = true;
                }
                off += 5 + len;
            }
            assert!(seen);
        }
        _ => assert!(
            outer.ends_with(tail),
            "raw suffix missing: {layer:?}, inner={} outer={}",
            inner.len(),
            outer.len()
        ),
    }
}

fn enable_ech(server: &mut Value, client: &mut Value) {
    use data_encoding::{BASE64, BASE64URL_NOPAD};

    fn vector(data: &[u8]) -> Vec<u8> {
        [&(data.len() as u16).to_be_bytes()[..], data].concat()
    }

    // Reuse the public test key pair for X25519/HKDF-SHA256/AES-128-GCM.
    let pk = BASE64URL_NOPAD
        .decode(encryption::PUBLIC_KEY.as_bytes())
        .unwrap();
    let sk = BASE64URL_NOPAD
        .decode(encryption::PRIVATE_KEY.as_bytes())
        .unwrap();
    let mut body = vec![42, 0, 32];
    body.extend(vector(&pk));
    body.extend(vector(&[0, 1, 0, 1]));
    body.extend(b"\x20\x0bpublic.test\x00\x00");
    let mut config = vec![0xfe, 0x0d];
    config.extend(vector(&body));
    let list = vector(&config);
    client["tlsSettings"]["echConfigList"] = json!(BASE64.encode(&list));
    server["tlsSettings"]["echServerKeys"] = json!(BASE64.encode(&[vector(&sk), list].concat()));
}

async fn scenario(peer: Peer, layer: Outer, version: &str) {
    let logs = tempfile::tempdir().unwrap();
    let inbound_log = logs.path().join("inbound.log");
    let outbound_log = logs.path().join("outbound.log");
    let key = identity();
    let reserved = listener().await;
    let addr = reserved.local_addr().unwrap();
    let site = if layer == Outer::Reality && peer != Peer::GoServer {
        Some(reality::Target::start().await)
    } else {
        None
    };
    let target = match &site {
        Some(site) => site.addr,
        None => listener().await.local_addr().unwrap(),
    };
    let (mut server, mut client) = match layer {
        Outer::Reality => reality::pair("raw", target, true),
        Outer::Encryption(_) | Outer::Resumed => (json!({}), json!({})),
        _ => (server_tls(&key, "1.3"), client_tls(&key, "1.3", "http/1.1")),
    };
    if layer == Outer::Ech {
        enable_ech(&mut server, &mut client);
    }
    if peer == Peer::GoClient && client["security"] == "tls" {
        let hash = ring::digest::digest(&ring::digest::SHA256, key.cert.der());
        client["tlsSettings"]["pinnedPeerCertSha256"] =
            json!(data_encoding::HEXLOWER.encode(hash.as_ref()));
    }
    let mut incoming = vision_inbound(server);
    incoming["listen"] = json!("127.0.0.1");
    let mut outgoing = vision_outbound(addr, client, UDP443_FLOW);
    let mode = match layer {
        Outer::Nested | Outer::Resumed => Some("native"),
        Outer::Encryption(mode) => Some(mode),
        _ => None,
    };
    if let Some(mode) = mode {
        incoming["settings"]["decryption"] =
            json!(encryption::settings(mode, "600s", encryption::PRIVATE_KEY));
        outgoing["settings"]["encryption"] = json!(encryption::settings(
            mode,
            if layer == Outer::Resumed {
                "0rtt"
            } else {
                "1rtt"
            },
            encryption::PUBLIC_KEY
        ));
    }
    if layer == Outer::Resumed {
        // Go permits pre-dial for Encryption: only the transport is pooled;
        // the Encryption handshake (and resume ticket) belongs to checkout.
        outgoing["settings"]["testpre"] = json!(1);
    }
    let mut cfg = server_config(incoming);
    cfg["log"] = json!({"error": inbound_log, "loglevel": "debug"});
    cfg["stats"] = json!({});
    cfg["policy"]["system"]["statsOutboundDownlink"] = json!(true);
    cfg["policy"]["system"]["statsInboundDownlink"] = json!(true);
    cfg["outbounds"][0]["tag"] = json!("direct");
    drop(reserved);
    let mut go = None;
    let mut remote = None;
    let addr = if peer == Peer::GoServer {
        cfg["inbounds"][0]["port"] = json!(addr.port());
        cfg["outbounds"][0]["settings"]["firewall"] =
            json!([{"action":"allow", "ip":["127.0.0.1/32"]}]);
        if layer == Outer::Reality {
            cfg["inbounds"]
                .as_array_mut()
                .unwrap()
                .push(reality::go::target(target));
        }
        go = Some(go_xray(cfg, addr).await);
        addr
    } else {
        let (runtime, addr) = start(cfg).await;
        remote = Some(runtime);
        addr
    };
    let tap = listener().await;
    let observed = tap.local_addr().unwrap();
    let connections = if layer == Outer::Resumed { 2 } else { 1 };
    let tunnel = tokio::spawn(async move {
        let mut wires = Vec::new();
        for _ in 0..connections {
            wires.push(capture_connection(&tap, addr).await);
        }
        // Keep the address open until shutdown: a testpre refill may dial
        // once more after the last captured connection.
        (wires, tap)
    });
    outgoing["settings"]["port"] = json!(observed.port());
    let mut local = None;
    let socks = if peer == Peer::GoClient {
        let addr = listener().await.local_addr().unwrap();
        let cfg = json!({
            "log": {"error": outbound_log, "loglevel": "debug"},
            "inbounds":[{"protocol":"socks", "listen":"127.0.0.1", "port":addr.port()}],
            "outbounds":[outgoing]
        });
        go = Some(go_xray(cfg, addr).await);
        addr
    } else {
        let (runtime, addr) = start(json!({
            "log": {"error": outbound_log, "loglevel": "debug"},
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [outgoing],
        }))
        .await;
        local = Some(runtime);
        addr
    };
    let mut inner = Vec::new();
    for _ in 0..connections {
        inner.push(https(socks, version, LARGE, true).await);
    }
    if let Some(runtime) = &remote {
        let down = inner.iter().map(|(_, down)| down.len() as i64).sum::<i64>();
        let stats = runtime.stats().unwrap().snapshot();
        assert_eq!(stats["outbound>>>direct>>>traffic>>>downlink"], down);
        assert!(stats["inbound>>>vision>>>traffic>>>downlink"] >= down);
    }
    if let Some(local) = local {
        local.shutdown().await.unwrap();
    }
    if let Some(remote) = remote {
        remote.shutdown().await.unwrap();
    }
    if let Some(mut go) = go {
        if cfg!(target_os = "linux")
            && peer == Peer::GoClient
            && matches!(layer, Outer::Tls | Outer::Reality)
        {
            // Go's file logger drains its queue asynchronously.
            timeout(Duration::from_secs(2), async {
                loop {
                    if std::fs::read_to_string(&outbound_log)
                        .is_ok_and(|log| log.contains("hray.flow"))
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }
        go.kill().await.unwrap();
    }
    let (outer, _tap) = tunnel.await.unwrap();
    for (index, ((up, down), (tx, rx))) in inner.into_iter().zip(outer).enumerate() {
        check_tail(&up, &tx, layer, version);
        check_tail(&down, &rx, layer, version);
        if layer == Outer::Resumed {
            // With a single X25519 relay, the 0-RTT flight is 16-byte IV,
            // 32-byte relay, 18-byte sealed length and 32-byte sealed ticket.
            // It is immediately followed by the native VLESS Encryption
            // record header (the full 1-RTT exchange is much longer).
            if index == 1 {
                assert_eq!(&tx[98..101], [23, 3, 3], "{peer:?}");
            }
        }
    }
    if matches!(layer, Outer::Tls | Outer::Reality) {
        let logs = std::fs::read_to_string(outbound_log).unwrap();
        let flow = logs
            .lines()
            .find(|line| line.contains("hray.flow") && line.contains("mss="));
        if cfg!(target_os = "linux") && peer == Peer::GoClient {
            super::super::hray::assert_tcp_info(flow.expect(&logs));
        } else if peer != Peer::GoClient {
            let flow = flow.or_else(|| logs.lines().find(|line| line.contains("hray.flow")));
            super::super::hray::assert_tcp_info(flow.expect(&logs));
        }
    }
    if cfg!(any(target_os = "linux", target_os = "android")) && peer != Peer::GoServer {
        let log = std::fs::read_to_string(inbound_log).unwrap();
        assert_eq!(
            log.contains("CopyRawConn splice"),
            version == "1.3" && matches!(layer, Outer::Tls | Outer::Reality | Outer::Ech),
            "{peer:?} {layer:?}: {log}",
        );
    }
}

async fn matrix(peer: Peer) {
    for (layer, version) in [
        (Outer::Tls, "1.3"),
        (Outer::Reality, "1.3"),
        (Outer::Encryption("native"), "1.3"),
        (Outer::Encryption("xorpub"), "1.3"),
        (Outer::Encryption("random"), "1.3"),
        (Outer::Nested, "1.3"),
        (Outer::Tls, "1.2"),
        (Outer::Ech, "1.3"),
    ] {
        eprintln!("{peer:?} {layer:?} inner {version}");
        timeout(WAIT, scenario(peer, layer, version)).await.unwrap();
    }
}

#[tokio::test]
async fn vision_direct_wire_and_half_close() {
    matrix(Peer::Rust).await;
}

#[tokio::test]
async fn cancelling_active_direct_closes_both_legs() {
    timeout(WAIT, async {
        let key = identity();
        let (remote, proxy) = start(server_config(vision_inbound(server_tls(&key, "1.3")))).await;
        let (local, socks) = start_socks(vision_outbound(
            proxy,
            client_tls(&key, "1.3", "http/1.1"),
            XRV_FLOW,
        ))
        .await;
        let (mut client, mut target, wire) = inner_pair(socks, "1.3").await;
        for n in 0..3 {
            client.write_u8(n).await.unwrap();
            client.flush().await.unwrap();
            assert_eq!(target.read_u8().await.unwrap(), n);
            target.write_u8(n).await.unwrap();
            target.flush().await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), n);
        }
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        for mut io in [client, target] {
            assert!(matches!(io.read(&mut [0]).await, Ok(0) | Err(_)));
        }
        wire.await.unwrap();
        TcpListener::bind(proxy).await.unwrap();
        TcpListener::bind(socks).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_direct_parallel_raw_and_buffered_carriers() {
    let key = identity();
    for (transport, alpn, half_close) in [
        (json!({"network":"raw"}), "http/1.1", true),
        (
            upgrade_json("ws", "/vision?ed=128", NAME),
            "http/1.1",
            false,
        ),
        (crate::xhttp::stream_json("stream-one"), "h2", true),
    ] {
        timeout(WAIT, async {
            let mut server = server_tls(&key, "1.3");
            server["tlsSettings"]["alpn"] = json!([alpn]);
            let incoming = vision_inbound(merge(&transport, server));
            let (remote, proxy) = start(server_config(incoming)).await;
            let outgoing = vision_outbound(
                proxy,
                merge(&transport, client_tls(&key, "1.3", alpn)),
                XRV_FLOW,
            );
            let (local, socks) = start_socks(outgoing).await;
            let mut jobs = JoinSet::new();
            for n in 0..2 {
                jobs.spawn(https(socks, "1.3", LARGE + n, half_close));
            }
            while let Some(done) = jobs.join_next().await {
                done.unwrap();
            }
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_direct_rust_client_go_server() {
    matrix(Peer::GoServer).await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_direct_go_client_rust_server() {
    matrix(Peer::GoClient).await;
}

#[tokio::test]
async fn vision_direct_resumes_vless_encryption() {
    timeout(WAIT, scenario(Peer::Rust, Outer::Resumed, "1.3"))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_direct_vless_0rtt_go_in_both_roles() {
    for peer in [Peer::GoServer, Peer::GoClient] {
        timeout(WAIT, scenario(peer, Outer::Resumed, "1.3"))
            .await
            .unwrap();
    }
}
