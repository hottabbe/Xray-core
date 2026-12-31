//! A SplitHTTP session belongs to one HTTP handler. A separate public port
//! terminates TLS and forwards h2c/h1 to the same origin as the plain leg.

use std::{process::Stdio, time::Duration};

use tokio::{net::UdpSocket, process::Command, time::sleep};
use xrustcore_proto::xray::app::proxyman::SenderConfig;

use super::*;
use crate::reality;

const WAIT: Duration = Duration::from_secs(30);

enum Peer {
    Rust(Runtime),
    Go(tokio::process::Child),
}

impl Peer {
    async fn start(mut config: Value, go: bool) -> (Self, SocketAddr) {
        if !go {
            let instance = runtime(config);
            instance.start().await.unwrap();
            let addr = instance.local_addrs()[0].addr;
            return (Self::Rust(instance), addr);
        }
        let probe = listener().await;
        let ready = probe.local_addr().unwrap();
        let stream = &config["inbounds"][0]["streamSettings"];
        let addr = if stream["security"].is_string() {
            // A bare TCP readiness probe would produce a failed TLS/REALITY
            // handshake, and cannot reach an HTTP/3 listener at all.
            let endpoint = if stream["tlsSettings"]["alpn"] == json!(["h3"]) {
                UdpSocket::bind("127.0.0.1:0")
                    .await
                    .unwrap()
                    .local_addr()
                    .unwrap()
            } else {
                listener().await.local_addr().unwrap()
            };
            config["inbounds"].as_array_mut().unwrap().push(json!({
                "listen":"127.0.0.1", "port":ready.port(), "protocol":"socks"
            }));
            endpoint
        } else {
            ready
        };
        config["inbounds"][0]["listen"] = json!("127.0.0.1");
        config["inbounds"][0]["port"] = json!(addr.port());
        config["log"] = json!({"loglevel":"error"});
        drop(probe);
        let mut child = Command::new(std::env::var_os("XRUSTCORE_GO_XRAY").unwrap())
            .args(["run", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .await
            .unwrap();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("Go Xray exited: {status}");
            }
            if TcpStream::connect(ready).await.is_ok() {
                return (Self::Go(child), addr);
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn shutdown(self) {
        match self {
            Self::Rust(instance) => instance.shutdown().await.unwrap(),
            Self::Go(mut child) => child.kill().await.unwrap(),
        }
    }
}

fn tls_pair(alpn: &str) -> (Value, Value) {
    let key = identity();
    let mut server = tls_server(&key);
    let version = if alpn == "h3" { "1.3" } else { "1.2" };
    server["tlsSettings"]["minVersion"] = json!(version);
    server["tlsSettings"]["maxVersion"] = json!(version);
    server["tlsSettings"]["alpn"] = json!([alpn]);
    let client = json!({
        "security":"tls","tlsSettings":{
            "serverName":NAME, "alpn":[alpn], "disableSystemRoot":true,
            "certificates":[{"usage":"verify", "certificate":key.cert.pem().lines().collect::<Vec<_>>()}]
        }
    });
    (server, client)
}

async fn server(stream: Value, go: bool) -> (Peer, SocketAddr) {
    let mut entry = inbound("xhttp", "vless");
    entry["listen"] = json!("127.0.0.1");
    entry["streamSettings"] = stream;
    let mut freedom = json!({"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}});
    if go {
        freedom["settings"] = json!({"firewall":[{"action":"allow", "ip":["127.0.0.1/32"]}]});
    }
    let mut entries = vec![entry];
    if go && let Some(target) = entries[0]["streamSettings"]["realitySettings"]["target"].as_str() {
        entries.push(reality::go::target(target.parse().unwrap()));
    }
    Peer::start(json!({"inbounds":entries, "outbounds":[freedom]}), go).await
}

async fn run_client(addr: SocketAddr, stream: Value, go: bool, len: usize, half_close: bool) {
    let mut tunnel = outbound(addr);
    tunnel["streamSettings"] = stream;
    let (client, socks) = Peer::start(
        json!({
            "inbounds":[inbound("local", "socks")], "outbounds":[tunnel],
            "dns":{"hosts":{"download.test":"127.0.0.1"}}
        }),
        go,
    )
    .await;
    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
    let mut tasks = JoinSet::new();
    for seed in [11_u8, 29] {
        let target = target.clone();
        tasks.spawn(async move {
            let (mut socket, reply) = socks_dial(socks, target).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            assert_eq!(socket.read_u8().await.unwrap(), 42);
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(seed)).collect();
            let (mut read, mut write) = socket.split();
            let mut answer = vec![0; len];
            let send = async {
                write.write_all(&data).await.unwrap();
                if half_close {
                    write.shutdown().await.unwrap();
                }
            };
            let (_, received) = tokio::join!(send, read.read_exact(&mut answer));
            received.unwrap();
            assert!(answer == data, "crossed XHTTP sessions or corrupted echo");
            assert_eq!(read.read_u8().await.unwrap(), 99);
        });
    }
    for _ in 0..2 {
        let (mut peer, _) = origin.accept().await.unwrap();
        tasks.spawn(async move {
            // Go can buffer the VLESS response header up to the first data.
            peer.write_u8(42).await.unwrap();
            let (read, mut write) = peer.split();
            let limit = if half_close { u64::MAX } else { len as u64 };
            assert_eq!(
                tokio::io::copy(&mut read.take(limit), &mut write)
                    .await
                    .unwrap(),
                len as u64
            );
            write.write_u8(99).await.unwrap();
            write.shutdown().await.unwrap();
        });
    }
    tasks.join_all().await;
    client.shutdown().await;
}

async fn split(mode: &str, tls_on_get: bool, go: Option<bool>) {
    let settings = json!({
        "path":"/origin", "mode":"auto", "xPaddingBytes":"5-36",
        "sessionIDPlacement":"cookie", "sessionIDKey":"sid", "seqPlacement":"query",
        "scMaxEachPostBytes":32768, "scMinPostsIntervalMs":1, "scMaxBufferedPosts":128,
        "h2Params":{"MaxReadFrameSize":32768, "MaxReceiveBufferPerStream":131072},
        "xmux":{"maxConnections":1}
    });
    let (remote, addr) = server(
        json!({"network":"xhttp","xhttpSettings":settings}),
        go == Some(false),
    )
    .await;
    let (front_tls, tls) = tls_pair("h2");
    let front = runtime(json!({
        "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
            "streamSettings":front_tls,
            "settings":{"address":"127.0.0.1","port":addr.port(),"network":"tcp"}}],
        "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    front.start().await.unwrap();
    let edge = front.local_addrs()[0].addr;
    let (up, down) = if tls_on_get {
        (addr, edge)
    } else {
        (edge, addr)
    };
    let (mut upload, mut download) = if tls_on_get {
        (json!({}), tls)
    } else {
        (tls, json!({}))
    };
    upload["network"] = json!("xhttp");
    upload["xhttpSettings"] = settings.clone();
    upload["xhttpSettings"]["path"] = json!("/origin?leg=upload");
    upload["xhttpSettings"]["host"] = json!("send.test");
    upload["xhttpSettings"]["mode"] = json!(mode);
    upload["xhttpSettings"]["sessionIDTable"] = json!("hex");
    upload["xhttpSettings"]["sessionIDLength"] = json!(16);
    download["network"] = json!("splithttp");
    download["address"] = json!("download.test");
    download["port"] = json!(down.port());
    download["splithttpSettings"] = settings;
    download["splithttpSettings"]["path"] = json!("/origin?leg=download");
    download["splithttpSettings"]["mode"] = json!("stream-one"); // ignored on GET
    download["splithttpSettings"]["headers"] = json!({"X-Edge":"download"});
    download["splithttpSettings"]["xPaddingBytes"] = json!(17);
    if tls_on_get {
        download["sockopt"] = json!({"domainStrategy":"ForceIPv4"});
    } else {
        upload["sockopt"] = json!({"domainStrategy":"ForceIPv4","penetrate":true});
    }
    upload["xhttpSettings"]["downloadSettings"] = download;
    run_client(
        up,
        upload,
        go == Some(true),
        if go.is_none() { 1_100_103 } else { 150_600 },
        go.is_none() && mode == "stream-up",
    )
    .await;
    front.shutdown().await.unwrap();
    remote.shutdown().await;
    TcpListener::bind(edge).await.unwrap();
}

#[tokio::test]
async fn separate_tls_and_plain_ports_with_dns_and_parallel_sessions() {
    for (mode, tls_on_get) in [
        ("auto", true),
        ("packet-up", false),
        ("stream-up", true),
        ("stream-up", false),
    ] {
        timeout(WAIT, split(mode, tls_on_get, None)).await.unwrap();
    }
}

async fn reality_split(go: Option<bool>) {
    let site;
    let dest = if go == Some(false) {
        listener().await.local_addr().unwrap()
    } else {
        site = reality::Target::start().await;
        site.addr
    };
    let (mut inbound, mut upload) = reality::pair("xhttp", dest, false);
    inbound["xhttpSettings"]["mode"] = json!("stream-up");
    let (remote, addr) = server(inbound, go == Some(false)).await;
    let mut down = upload.clone();
    down["address"] = json!("127.0.0.1");
    down["port"] = json!(addr.port());
    upload["xhttpSettings"]["downloadSettings"] = down;
    run_client(addr, upload, go == Some(true), 131_079, go.is_none()).await;
    remote.shutdown().await;
}

#[tokio::test]
async fn auto_reality_uses_stream_up_with_a_second_reality_profile() {
    timeout(WAIT, reality_split(None)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_interop_reality_auto() {
    for go_client in [true, false] {
        timeout(WAIT, reality_split(Some(go_client))).await.unwrap();
    }
}

#[tokio::test]
async fn missing_download_dialer_proxy_fails_when_dialed() {
    let mut stream = stream_json("auto");
    stream["xhttpSettings"]["downloadSettings"] = json!({
        "network":"xhttp","address":"localhost","port":443,
        "sockopt":{"dialerProxy":"missing"}
    });
    let local = runtime(json!({"outbounds":[{
        "tag":"outer","protocol":"freedom","streamSettings":stream
    }]}));
    local.start().await.unwrap();
    let error = local
        .dial_tcp_outbound("outer", "127.0.0.1:12345".parse().unwrap())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("dialerProxy") && error.contains("missing"),
        "{error}"
    );
    local.shutdown().await.unwrap();
}

#[tokio::test]
async fn http3_download_dialer_proxy_explicit_and_penetrating() {
    timeout(WAIT, async {
        let (mut incoming, mut up) = tls_pair("h3");
        incoming["network"] = json!("xhttp");
        incoming["xhttpSettings"] = stream_json("auto")["xhttpSettings"].clone();
        let (remote, addr) = server(incoming, false).await;
        up["network"] = json!("xhttp");
        up["xhttpSettings"] = stream_json("stream-up")["xhttpSettings"].clone();
        for penetrate in [false, true] {
            let mut download = up.clone();
            download["address"] = json!("download.invalid");
            download["port"] = json!(addr.port());
            download["sockopt"] =
                json!({"dialerProxy": if penetrate { "missing" } else { "redirect" }});
            let mut stream = up.clone();
            if penetrate {
                stream["sockopt"] = json!({"dialerProxy":"redirect", "penetrate":true});
            }
            stream["xhttpSettings"]["downloadSettings"] = download;
            let mut tunnel = outbound(addr);
            tunnel["streamSettings"] = stream;
            // Only the tagged handler knows how to reach download.invalid.
            let local = runtime(json!({
                "inbounds":[inbound("local", "socks")],
                "outbounds":[tunnel,{"tag":"redirect","protocol":"freedom",
                    "settings":{"redirect":addr.to_string(),"firewall":[{"action":"allow"}]}}]
            }));
            local.start().await.unwrap();
            let origin = listener().await;
            let target = origin.local_addr().unwrap().to_string().parse().unwrap();
            let (client, reply) = socks_dial(local.local_addrs()[0].addr, target).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            tokio::join!(
                echo(origin, 1),
                round_trip(client, b"download via tagged UDP")
            );
            local.shutdown().await.unwrap();
        }
        remote.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http3_separate_xmux_and_quic_params() {
    timeout(WAIT, async {
        let (mut incoming, mut up) = tls_pair("h3");
        incoming["network"] = json!("xhttp");
        incoming["xhttpSettings"] = stream_json("auto")["xhttpSettings"].clone();
        let (remote, addr) = server(incoming, false).await;
        up["network"] = json!("xhttp");
        up["xhttpSettings"] = stream_json("stream-up")["xhttpSettings"].clone();
        up["xhttpSettings"]["xmux"] = json!({"maxConcurrency":1});
        let mut down = up.clone();
        down["address"] = json!("download.test");
        down["sockopt"] = json!({"domainStrategy":"ForceIPv4"});
        down["port"] = json!(addr.port());
        down["finalmask"] = json!({"quicParams":{"congestion":"reno","disableChromeParrot":true}});
        down["xhttpSettings"]["xmux"] = json!({"maxConnections":1});
        up["xhttpSettings"]["downloadSettings"] = down;
        run_client(addr, up, false, 1_100_103, true).await;
        remote.shutdown().await;
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn invalid_nested_endpoint_security_and_typed_payload_fail_at_load() {
    let mut tunnel = outbound("127.0.0.1:12345".parse().unwrap());
    tunnel["streamSettings"] = stream_json("auto");
    let down = json!({"network":"xhttp","address":"localhost","port":443});
    for (key, value, reason) in [
        ("network", json!("ws"), "network xhttp"),
        ("network", json!("httpupgrade"), "network xhttp"),
        ("address", Value::Null, "address and port"),
        ("port", json!(0), "address and port"),
        (
            "xhttpSettings",
            json!({"headers":{"X-Test":"\r\nbad"}}),
            "header value",
        ),
        (
            "xhttpSettings",
            json!({"xmux":{"hKeepAlivePeriod":2147483648_i64}}),
            "hKeepAlivePeriod",
        ),
        (
            "finalmask",
            json!({"quicParams":{"congestion":"reno"}}),
            "quicParams",
        ),
    ] {
        let mut bad = down.clone();
        bad[key] = value;
        tunnel["streamSettings"]["xhttpSettings"]["downloadSettings"] = bad;
        let error = Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds":[tunnel]})))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(reason), "{key}: {error}");
    }
    tunnel["streamSettings"]["xhttpSettings"]["downloadSettings"] = down;
    let mut proto = build_config_with_env(&ConfigValue::Json(json!({"outbounds":[tunnel]})))
        .unwrap()
        .config;
    assert!(Runtime::from_proto(&proto).is_ok());
    for mutation in 0..4 {
        let mut sender = proto.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack::<SenderConfig>()
            .unwrap();
        replace_settings(sender.stream_settings.as_mut().unwrap(), |s| {
            let nested = s.download_settings.as_mut().unwrap();
            match mutation {
                0 => s.mode = "stream-one".into(),
                1 => nested.port = 65536,
                2 => nested.security_type = "xray.transport.internet.tls.Config".into(),
                _ => nested.security_type = "xray.transport.internet.reality.Config".into(),
            }
        });
        let original = proto.outbound[0]
            .sender_settings
            .replace(TypedMessage::pack(&sender));
        assert!(Runtime::from_proto(&proto).is_err());
        proto.outbound[0].sender_settings = original;
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_interop_separate_ports_and_security() {
    for go_client in [false, true] {
        for mode in ["stream-up", "packet-up", "auto"] {
            for tls_on_get in [true, false] {
                eprintln!("XHTTP split go_client={go_client} {mode} tls_on_get={tls_on_get}");
                timeout(WAIT, split(mode, tls_on_get, Some(go_client)))
                    .await
                    .unwrap();
            }
        }
    }
}

async fn same_origin(go_client: bool, mode: &str, alpn: &str, metadata: bool, separate: bool) {
    let (mut incoming, mut up) = if alpn.is_empty() {
        (json!({}), json!({}))
    } else {
        tls_pair(alpn)
    };
    let mut cfg = json!({
        "mode":mode, "host":"edge.test","path":"/echo?q=one", "xPaddingBytes":5,
        "scMaxEachPostBytes":32768, "scMinPostsIntervalMs":1, "scMaxBufferedPosts":128,
        "xmux":{"maxConnections":1}
    });
    if metadata {
        cfg["uplinkHTTPMethod"] = json!("OPTIONS");
        cfg["sessionIDPlacement"] = json!("cookie");
        cfg["seqPlacement"] = json!("query");
        cfg["xPaddingBytes"] = json!(140);
        cfg["xPaddingObfsMode"] = json!(true);
        cfg["xPaddingPlacement"] = json!("header");
        cfg["xPaddingHeader"] = json!("X-Tokens");
        cfg["xPaddingMethod"] = json!("tokenish");
        if mode == "packet-up" {
            cfg["uplinkDataPlacement"] = json!("header");
            cfg["scMaxEachPostBytes"] = json!(2048);
            // Go's HTTP/1 uploader schedules the next packet on WroteRequest,
            // before a new TLS socket is necessarily connected. Pace the
            // small header packets independently of handshake throughput.
            if alpn == "http/1.1" {
                cfg["scMinPostsIntervalMs"] = json!(10);
            }
        }
    }
    for stream in [&mut incoming, &mut up] {
        stream["network"] = json!("xhttp");
        stream["xhttpSettings"] = cfg.clone();
        if metadata && alpn == "h3" {
            stream["finalmask"] = json!({"quicParams":{"disableChromeParrot":true,
                "congestion":"reno", "maxIdleTimeout":12, "keepAlivePeriod":4}});
        }
    }
    let (remote, addr) = server(incoming, !go_client).await;
    if separate {
        let mut down = up.clone();
        down["address"] = json!("127.0.0.1");
        down["port"] = json!(addr.port());
        down["xhttpSettings"]["path"] = json!("/echo?q=two");
        down["xhttpSettings"]["xmux"] = json!({"maxConcurrency":1});
        up["xhttpSettings"]["downloadSettings"] = down;
    }
    run_client(addr, up, go_client, 150_600, false).await;
    remote.shutdown().await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_interop_same_origin_independent_profiles() {
    for go_client in [true, false] {
        for alpn in ["", "http/1.1", "h2", "h3"] {
            for mode in ["auto", "stream-up", "packet-up"] {
                eprintln!("XHTTP split go_client={go_client} {alpn:?} {mode}");
                timeout(WAIT, same_origin(go_client, mode, alpn, true, true))
                    .await
                    .unwrap();
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_interop_legacy_matrix() {
    for go_client in [true, false] {
        for alpn in ["", "http/1.1", "h2", "h3"] {
            for mode in ["stream-one", "stream-up", "packet-up", "auto"] {
                for metadata in [false, true] {
                    eprintln!("XHTTP go_client={go_client} {alpn:?} {mode} metadata={metadata}");
                    timeout(WAIT, same_origin(go_client, mode, alpn, metadata, false))
                        .await
                        .unwrap();
                }
            }
        }
    }
}
