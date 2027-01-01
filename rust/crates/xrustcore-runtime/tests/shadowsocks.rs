use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::{
    TypedMessage,
    xray::{app::proxyman::SenderConfig, proxy::shadowsocks},
};
use xrustcore_proxy::{
    shadowsocks::{LegacyMethod, connect_shadowsocks_with_early_data},
    shadowsocks_2022::{
        CipherMethod, connect_shadowsocks_2022_with_early_data, encode_client_request,
    },
    vless::{VlessClientConfig, connect_vless},
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{BoxStream, DialContext, TransportRegistry};

#[path = "shadowsocks/relay.rs"]
mod relay;
#[path = "shadowsocks/udp.rs"]
mod udp;

const WAIT: Duration = Duration::from_secs(12);
const KEY16: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const OTHER16: &str = "YWJjZGVmMDEyMzQ1Njc4OQ==";
const THIRD16: &str = "OTg3NjU0MzIxMGZlZGNiYQ==";
const KEY32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const AES128: &str = "2022-blake3-aes-128-gcm";
const NAME: &str = "shadowsocks.runtime.test";
const ID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
const LEGACY: (&str, &str) = ("aes-128-gcm", "loopback-test-password");

fn incoming(protocol: &str, tag: &str, settings: Value, stream: Value) -> Value {
    json!({"protocol":protocol,"tag":tag,"listen":"127.0.0.1","port":0,
           "settings":settings,"streamSettings":stream})
}

fn outgoing(addr: SocketAddr, credentials: (&str, &str), stream: Value) -> Value {
    json!({"protocol":"shadowsocks","tag":"tunnel","streamSettings":stream,
           "settings":{"address":addr.ip(),"port":addr.port(),
                       "method":credentials.0,"password":credentials.1}})
}

fn server(settings: Value, stream: Value) -> Value {
    json!({"inbounds":[incoming("shadowsocks", "ss", settings, stream)],
           "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

#[tokio::test]
async fn tcp_relay_uses_authenticated_user_half_close_policy() {
    timeout(WAIT, async {
        for (credentials, settings) in [
            (
                LEGACY,
                json!({"clients":[{"method":LEGACY.0,"password":LEGACY.1,"level":4}]}),
            ),
            (
                (AES128, KEY16),
                json!({"method":AES128,"password":KEY16,"level":4}),
            ),
        ] {
            let origin = listener().await;
            let mut cfg = server(settings, json!({}));
            if credentials.0 == AES128 {
                cfg["inbounds"][0]["protocol"] = json!("shadowsocks-2022");
            }
            cfg["outbounds"][0]["settings"]["userLevel"] = json!(5);
            cfg["policy"] = json!({"levels":{
                "0":{"downlinkOnly":10},
                "4":{"connIdle":10,"downlinkOnly":1},
                "5":{"connIdle":10,"downlinkOnly":10}
            }});
            let proxy = runtime(cfg);
            proxy.start().await.unwrap();
            let wire = TcpStream::connect(proxy.local_addrs()[0].addr)
                .await
                .unwrap();
            let target = origin.local_addr().unwrap().to_string().parse().unwrap();
            let mut client = connect(Box::new(wire), credentials, target, b"request").await;
            let (mut upstream, _) = origin.accept().await.unwrap();
            upstream.write_all(b"greeting").await.unwrap();
            let mut greeting = [0; 8];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"greeting");
            client.shutdown().await.unwrap();
            let mut request = Vec::new();
            upstream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");

            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
            tokio::time::resume();
            // The upstream write half is still open; only the level-4
            // timeout may close the link this early.
            assert_eq!(
                timeout(Duration::from_secs(1), client.read(&mut [0; 1]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            proxy.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn echo(listener: &TcpListener, after_fin: bool) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (mut read, mut write) = stream.split();
    tokio::io::copy(&mut read, &mut write).await.unwrap();
    if after_fin {
        write.write_all(b"!").await.unwrap();
    }
}

async fn exchanges(mut stream: impl AsyncRead + AsyncWrite + Unpin, payload: &[u8], fin: bool) {
    let mut actual = vec![0; payload.len()];
    stream.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, payload);
    if fin {
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"!");
    }
}

trait TestStream: AsyncRead + AsyncWrite + Unpin {}
impl<S: AsyncRead + AsyncWrite + Unpin> TestStream for S {}

async fn connect(
    stream: BoxStream,
    credentials: (&str, &str),
    target: Destination,
    early: &[u8],
) -> Box<dyn TestStream> {
    let (method, key) = credentials;
    if method.starts_with("2022-") {
        Box::new(
            connect_shadowsocks_2022_with_early_data(
                stream,
                CipherMethod::parse(method).unwrap(),
                key,
                target,
                early,
            )
            .await
            .unwrap(),
        )
    } else {
        Box::new(
            connect_shadowsocks_with_early_data(
                stream,
                LegacyMethod::parse(method).unwrap(),
                key,
                target,
                early,
            )
            .await
            .unwrap(),
        )
    }
}

async fn carrier(addr: SocketAddr, stream: Value) -> BoxStream {
    let built = build_config_with_env(&ConfigValue::Json(
        json!({"outbounds":[outgoing(addr, LEGACY, stream)]}),
    ))
    .unwrap();
    let sender: SenderConfig = built.config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    TransportRegistry::new()
        .dial(DialContext::new(
            addr.to_string().parse().unwrap(),
            Arc::new(sender.stream_settings.unwrap().try_into().unwrap()),
            CancellationToken::new(),
        ))
        .await
        .unwrap()
}

async fn socks(addr: SocketAddr, command: u8, target: SocketAddr) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), 0x0500);
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!("expected IPv4 loopback");
    };
    let [a, b, c, d] = ip.octets();
    let [hi, lo] = target.port().to_be_bytes();
    stream
        .write_all(&[5, command, 0, 1, a, b, c, d, hi, lo])
        .await
        .unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    (stream, reply[1])
}

async fn closed(mut stream: impl AsyncRead + Unpin) {
    match stream.read_u8().await {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) => {}
        result => panic!("expected a closed stream, got {result:?}"),
    }
}

#[tokio::test]
async fn legacy_concurrent_users_large_data_half_close_and_bad_credentials() {
    timeout(WAIT, async {
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let users = [
            LEGACY,
            ("aes-256-gcm", "second"),
            ("chacha20-poly1305", "third"),
            ("xchacha20-poly1305", "fourth"),
        ];
        let accounts: Vec<_> = users
            .iter()
            .map(|(method, password)| json!({"method":method,"password":password}))
            .collect();
        let proxy = runtime(server(json!({"clients":accounts}), json!({})));
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        for credentials in [(LEGACY.0, "wrong-password"), ("aes-256-gcm", LEGACY.1)] {
            let mut stream = connect(
                Box::new(TcpStream::connect(addr).await.unwrap()),
                credentials,
                target.clone(),
                b"wrong",
            )
            .await;
            stream.shutdown().await.unwrap();
            closed(stream).await;
        }
        let client = async |credentials| {
            let mut stream = connect(
                Box::new(TcpStream::connect(addr).await.unwrap()),
                credentials,
                target.clone(),
                b"early",
            )
            .await;
            let mut payload = b"early".to_vec();
            payload.extend((0..180_000).map(|i| (i % 251) as u8));
            stream.write_all(&payload[5..]).await.unwrap();
            exchanges(stream, &payload, true).await;
        };
        tokio::join!(
            echo(&origin, true),
            echo(&origin, true),
            echo(&origin, true),
            echo(&origin, true),
            client(users[0]),
            client(users[1]),
            client(users[2]),
            client(users[3]),
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn modern_single_user_all_methods_and_multi_user_identity() {
    timeout(WAIT, async {
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        for (method, password) in [
            (AES128, KEY16),
            ("2022-blake3-aes-256-gcm", KEY32),
            ("2022-blake3-chacha20-poly1305", KEY32),
        ] {
            let mut config = server(json!({"method":method,"password":password}), json!({}));
            config["inbounds"][0]["protocol"] = json!("shadowsocks-2022");
            let proxy = runtime(config);
            proxy.start().await.unwrap();
            let addr = proxy.local_addrs()[0].addr;
            let stream = connect(
                Box::new(TcpStream::connect(addr).await.unwrap()),
                (method, password),
                target.clone(),
                b"single",
            )
            .await;
            tokio::join!(echo(&origin, true), exchanges(stream, b"single", true));
            proxy.shutdown().await.unwrap();
        }
        let proxy = runtime(server(
            json!({"method":AES128,"password":KEY16,
                "users":[{"password":OTHER16,"email":"one"},{"password":THIRD16,"email":"two"}]
            }),
            json!({}),
        ));
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let client = |key| {
            let target = target.clone();
            async move {
                let keys = format!("{KEY16}:{key}");
                connect(
                    Box::new(TcpStream::connect(addr).await.unwrap()),
                    (AES128, &keys),
                    target,
                    b"identity",
                )
                .await
            }
        };
        let mut invalid = client(KEY16).await;
        invalid.shutdown().await.unwrap();
        closed(invalid).await;
        let (one, two) = tokio::join!(client(OTHER16), client(THIRD16));
        tokio::join!(
            echo(&origin, true),
            echo(&origin, true),
            exchanges(one, b"identity", true),
            exchanges(two, b"identity", true)
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn routed_carrier(
    stream: Value,
    inbound_settings: Value,
    credentials: (&str, &str),
    tls: bool,
    fin: bool,
) {
    timeout(WAIT, async {
        let mut server_stream = stream.clone();
        let mut client_stream = stream;
        let network = client_stream["network"].as_str().unwrap_or_default();
        let udp_carrier = matches!(network, "kcp" | "hysteria");
        let version = if network == "hysteria" { "1.3" } else { "1.2" };
        if tls {
            let key = generate_simple_self_signed(vec![NAME.into()]).unwrap();
            let cert: Vec<_> = key.cert.pem().lines().map(str::to_owned).collect();
            server_stream["security"] = json!("tls");
            server_stream["tlsSettings"] = json!({"minVersion":version,"maxVersion":version,
                "certificates":[{"certificate":cert,"key":key.signing_key.serialize_pem().lines().collect::<Vec<_>>()}]});
            client_stream["security"] = json!("tls");
            client_stream["tlsSettings"] = json!({"serverName":NAME,"disableSystemRoot":true,
                "minVersion":version,"maxVersion":version,"certificates":[{"usage":"verify","certificate":cert}]});
        }
        let remote = runtime(server(inbound_settings, server_stream));
        remote.start().await.unwrap();
        let bound = remote.local_addrs().remove(0);
        assert_eq!(bound.tag, "ss");
        assert_eq!(bound.network, if udp_carrier { Network::Udp } else { Network::Tcp });
        let mut tunnel = outgoing(bound.addr, credentials, client_stream.clone());
        if credentials.0.starts_with("2022-") {
            tunnel["protocol"] = json!("shadowsocks-2022");
        }
        if tls {
            tunnel["settings"]["address"] = json!(NAME);
            tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy":"ForceIP"});
            tunnel["streamSettings"]["tlsSettings"].as_object_mut().unwrap().remove("serverName");
        }
        let local = runtime(json!({
            "inbounds":[incoming("socks","pass",json!({}),json!({})),
                        incoming("socks","blocked",json!({}),json!({})),
                        incoming("vless","vless",json!({"clients":[{"id":ID}],"decryption":"none"}),json!({})),
                        incoming("http","http",json!({}),json!({}))],
            "outbounds":[{"protocol":"blackhole"},tunnel],
            "routing":{"rules":[{"inboundTag":["pass","vless","http"],"outboundTag":"tunnel"}]},
            "dns":{"hosts":{(NAME):"127.0.0.1"}}
        }));
        local.start().await.unwrap();
        let addresses = local.local_addrs();
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let target: Destination = addr.to_string().parse().unwrap();
        assert_ne!(socks(addresses[1].addr, 1, addr).await.1, 0);

        let direct = async {
            let stream = connect(carrier(bound.addr, client_stream).await, credentials, target.clone(), b"early").await;
            exchanges(stream, b"early", fin).await;
        };
        let via_socks = async {
            let (mut stream, reply) = socks(addresses[0].addr, 1, addr).await;
            assert_eq!(reply, 0);
            stream.write_all(b"SOCKS").await.unwrap();
            exchanges(stream, b"SOCKS", fin).await;
        };
        let via_vless = async {
            let mut stream = connect_vless(TcpStream::connect(addresses[2].addr).await.unwrap(),
                &VlessClientConfig::new(ID.parse().unwrap()), target.clone()).await.unwrap();
            stream.write_all(b"VLESS").await.unwrap();
            exchanges(stream, b"VLESS", fin).await;
        };
        let via_http = async {
            let mut stream = TcpStream::connect(addresses[3].addr).await.unwrap();
            stream.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).await.unwrap();
            let mut reply = Vec::new();
            while !reply.ends_with(b"\r\n\r\n") && reply.len() < 1024 {
                reply.push(stream.read_u8().await.unwrap());
            }
            assert!(reply.starts_with(b"HTTP/1.1 200 "));
            stream.write_all(b"HTTP").await.unwrap();
            exchanges(stream, b"HTTP", fin).await;
        };
        tokio::join!(echo(&origin, fin),echo(&origin, fin),echo(&origin, fin),echo(&origin, fin),
            direct,via_socks,via_vless,via_http);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(remote.local_addrs().is_empty());
        if bound.network == Network::Udp {
            UdpSocket::bind(bound.addr).await.unwrap();
        } else {
            TcpListener::bind(bound.addr).await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn legacy_raw_tls_websocket_and_xhttp() {
    for (stream, tls, fin) in [
        (json!({"network":"raw"}), false, true),
        (json!({"network":"raw"}), true, true),
        (
            json!({"network":"ws","wsSettings":{"path":"/ss?ed=128","host":NAME}}),
            true,
            false,
        ),
        (
            json!({"network":"xhttp","xhttpSettings":{"mode":"stream-one","path":"/ss",
            "xPaddingBytes":12,"noSSEHeader":true,"noGRPCHeader":true}}),
            false,
            true,
        ),
    ] {
        routed_carrier(
            stream,
            json!({"method":LEGACY.0,"password":LEGACY.1}),
            LEGACY,
            tls,
            fin,
        )
        .await;
    }
}

#[tokio::test]
async fn modern_raw_httpupgrade_grpc_and_mkcp() {
    let keys = format!("{KEY16}:{OTHER16}");
    for (stream, tls) in [
        (json!({"network":"raw"}), false),
        (
            json!({"network":"httpupgrade","httpupgradeSettings":{"path":"/ss"}}),
            true,
        ),
        (
            json!({"network":"grpc","grpcSettings":{"serviceName":"ss","multiMode":true}}),
            true,
        ),
        (json!({"network":"kcp"}), false),
    ] {
        routed_carrier(
            stream,
            json!({"method":AES128,"password":KEY16,"users":[{"password":OTHER16}]}),
            (AES128, &keys),
            tls,
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn shadowsocks_and_shadowsocks_2022_over_hysteria() {
    for (method, password) in [LEGACY, (AES128, KEY16)] {
        routed_carrier(
            json!({"network":"hysteria","hysteriaSettings":{"version":2,"auth":"ss test token"}}),
            json!({"method":method,"password":password}),
            (method, password),
            true,
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn sniffing_routes_decrypted_http_and_tls_and_replays_prefix() {
    timeout(WAIT, async {
        let go = include_str!("../../../../common/protocol/tls/sniff_test.go");
        let (_, wire) = go.split_once("input: []byte{").unwrap();
        let tls: Vec<u8> = wire.split('}').next().unwrap().split(',')
            .filter_map(|s| s.trim().strip_prefix("0x"))
            .map(|s| u8::from_str_radix(s, 16).unwrap()).collect();
        let http = b"GET / HTTP/1.1\r\nHost: echo.test:777\r\n\r\n";
        let origin = listener().await;
        let port = origin.local_addr().unwrap().port();
        for (credentials, payload, target, route_only) in [
            (LEGACY, http.as_slice(), format!("127.0.0.2:{port}"), false),
            ((AES128, KEY16), tls.as_slice(), format!("127.0.0.1:{port}"), true),
        ] {
            let mut config = server(json!({"method":credentials.0,"password":credentials.1}),json!({}));
            config["inbounds"][0]["sniffing"] = json!({"enabled":true,"destOverride":["http","tls"],"routeOnly":route_only});
            config["dns"] = json!({"hosts":{"echo.test":"127.0.0.1","c.s-microsoft.com":"127.0.0.2"}});
            config["outbounds"] = json!([{"protocol":"blackhole"},{"protocol":"freedom","tag":"direct",
                "settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}]);
            config["routing"] = json!({"rules":[
                {"protocol":["http"],"domain":["full:echo.test"],"outboundTag":"direct"},
                {"protocol":["tls"],"domain":["full:c.s-microsoft.com"],"outboundTag":"direct"}]});
            let proxy = runtime(config);
            proxy.start().await.unwrap();
            let mut stream = connect(Box::new(TcpStream::connect(proxy.local_addrs()[0].addr).await.unwrap()),
                credentials, target.parse().unwrap(), &payload[..2]).await;
            stream.write_all(&payload[2..]).await.unwrap();
            tokio::join!(echo(&origin, true), exchanges(stream, payload, true));
            proxy.shutdown().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn modern_rejects_bad_timestamp_and_replay_across_connections() {
    timeout(WAIT, async {
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let proxy = runtime(server(json!({"method":AES128,"password":KEY16}), json!({})));
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let request = |timestamp| {
            let mut wire = Vec::new();
            encode_client_request(
                CipherMethod::parse(AES128).unwrap(),
                &[b"0123456789abcdef".to_vec()],
                &target,
                &[0x21; 16],
                timestamp,
                &[],
                b"timestamp",
                &mut wire,
            )
            .unwrap();
            wire
        };
        let write = |wire: Vec<u8>| async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            stream.shutdown().await.unwrap();
            stream
        };
        closed(write(request(now - 60)).await).await;
        closed(write(request(now + 60)).await).await;
        let wire = request(now);
        let mut stream = write(wire.clone()).await;
        let mut bytes = Vec::new();
        tokio::join!(echo(&origin, false), async {
            stream.read_to_end(&mut bytes).await.unwrap();
        });
        assert!(!bytes.is_empty());
        closed(write(wire).await).await;
        assert!(
            timeout(Duration::from_millis(30), origin.accept())
                .await
                .is_err()
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_cancels_pending_tcp_reply() {
    timeout(WAIT, async {
        for credentials in [LEGACY, (AES128, KEY16)] {
            let stalled = listener().await;
            let addr = stalled.local_addr().unwrap();
            let proxy = runtime(
                json!({"inbounds":[incoming("socks","socks",json!({"udp":true}),json!({}))],
                "outbounds":[outgoing(addr,credentials,json!({}))]}),
            );
            proxy.start().await.unwrap();
            let proxy_addr = proxy.local_addrs()[0].addr;
            let (stream, reply) = socks(proxy_addr, 1, addr).await;
            assert_eq!(reply, 0);
            let (mut upstream, _) = stalled.accept().await.unwrap();
            assert!(upstream.read_u8().await.is_ok());
            proxy.shutdown().await.unwrap();
            closed(stream).await;
            let mut remaining = Vec::new();
            upstream.read_to_end(&mut remaining).await.unwrap();
            assert!(proxy.local_addrs().is_empty());
            TcpListener::bind(proxy_addr).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bind_error_rolls_back_earlier_ss_listener() {
    let occupied = listener().await;
    let available = listener().await;
    let candidate = available.local_addr().unwrap();
    drop(available);
    let handler = |tag, port| {
        let mut inbound = incoming(
            "shadowsocks",
            tag,
            json!({"method":LEGACY.0,"password":LEGACY.1}),
            json!({}),
        );
        inbound["port"] = json!(port);
        inbound
    };
    let proxy = runtime(json!({"inbounds":[handler("first",candidate.port()),
        handler("occupied",occupied.local_addr().unwrap().port())],
        "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}));
    let error = proxy.start().await.unwrap_err();
    assert!(error.to_string().contains("occupied"), "{error}");
    assert!(proxy.local_addrs().is_empty());
    TcpListener::bind(candidate).await.unwrap();
}

#[tokio::test]
async fn invalid_lazy_server_response_closes_the_outbound_carrier() {
    timeout(WAIT, async {
        for credentials in [LEGACY, (AES128, KEY16)] {
            let fake = listener().await;
            let addr = fake.local_addr().unwrap();
            let proxy = runtime(json!({
                "inbounds":[incoming("socks","socks",json!({}),json!({}))],
                "outbounds":[outgoing(addr,credentials,json!({}))]
            }));
            proxy.start().await.unwrap();
            let (mut client, reply) = socks(proxy.local_addrs()[0].addr, 1, addr).await;
            assert_eq!(reply, 0);
            client.write_all(b"client first").await.unwrap();
            let (mut upstream, _) = fake.accept().await.unwrap();
            upstream.read_u8().await.unwrap();
            upstream.write_all(&[0; 128]).await.unwrap();
            closed(client).await;
            let mut request = Vec::new();
            if let Err(error) = upstream.read_to_end(&mut request).await {
                assert_eq!(error.kind(), ErrorKind::ConnectionReset);
            }
            proxy.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inbound_policy_handshake_timeout_releases_idle_carriers() {
    timeout(WAIT, async {
        for credentials in [LEGACY, (AES128, KEY16)] {
            let mut config = server(
                json!({"method":credentials.0,"password":credentials.1}),
                json!({}),
            );
            config["policy"] = json!({"levels":{"0":{"handshake":1}}});
            let proxy = runtime(config);
            proxy.start().await.unwrap();
            let addr = proxy.local_addrs()[0].addr;
            let stream = TcpStream::connect(addr).await.unwrap();
            timeout(Duration::from_secs(3), closed(stream))
                .await
                .unwrap();
            let active = TcpStream::connect(addr).await.unwrap();
            proxy.shutdown().await.unwrap();
            closed(active).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn invalid_json_and_protobuf_fail_during_build() {
    for (settings, message) in [
        (json!({"method":"rc4","password":"pwd"}), "unknown cipher"),
        (json!({"method":LEGACY.0,"password":""}), "password"),
        (json!({"clients":[]}), "at least one user"),
        (
            json!({"method":AES128,"password":"bad-psk"}),
            "bad Shadowsocks 2022 key",
        ),
        (
            json!({"method":AES128,"password":KEY16,"users":[{"password":"bad-psk"}]}),
            "bad Shadowsocks 2022 key",
        ),
        (
            json!({"method":AES128,"password":KEY16,"users":[{"password":OTHER16,"address":"127.0.0.1","port":0}]}),
            "port",
        ),
    ] {
        let error = Runtime::from_config_value(&ConfigValue::Json(server(settings, json!({}))))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(message), "expected {message:?}: {error}");
    }
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut tunnel = outgoing(addr, LEGACY, json!({}));
    tunnel["protocol"] = json!("shadowsocks-2022");
    let error = Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds":[tunnel]})))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("requires a Shadowsocks 2022 method"));
    let mut built = build_config_with_env(&ConfigValue::Json(
        json!({"outbounds":[outgoing(addr,LEGACY,json!({}))]}),
    ))
    .unwrap()
    .config;
    built.outbound[0].proxy_settings =
        Some(TypedMessage::pack(&shadowsocks::ClientConfig::default()));
    let error = Runtime::from_proto(&built).err().unwrap().to_string();
    assert!(error.contains("outbound \"tunnel\"") && error.contains("missing a server endpoint"));
}
