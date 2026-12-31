use std::{net::SocketAddr, sync::Arc, time::Duration};

#[path = "tls/mitm.rs"]
mod mitm;

use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::proxyman::ReceiverConfig,
        transport::internet::{reality, tls},
    },
};
use xrustcore_proxy::socks::{
    Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, encode_request,
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, MemoryStreamConfig, StreamAddr, StreamConfig,
    TransportError, TransportRegistry, tls::TlsVersion,
};

const NAME: &str = "runtime.test";
const LIMIT: Duration = Duration::from_secs(5);

fn identity() -> CertifiedKey<rcgen::KeyPair> {
    generate_simple_self_signed(vec![NAME.into()]).unwrap()
}

fn pem_lines(pem: &str) -> Vec<&str> {
    pem.lines().collect()
}

fn inline_tls(key: &CertifiedKey<rcgen::KeyPair>) -> Value {
    json!({
        "serverName": NAME, "rejectUnknownSni": true, "alpn": ["runtime-test"],
        "certificates": [{
            "certificate": pem_lines(&key.cert.pem()),
            "key": pem_lines(&key.signing_key.serialize_pem())
        }]
    })
}

fn config(protocol: &str, tls_settings: Value) -> Value {
    json!({
        "inbounds": [{
            "tag": "secure", "listen": "127.0.0.1", "port": 0, "protocol": protocol,
            "streamSettings": {
            "network": "tcp", "tcpSettings": {"header": {"type": "none"}},
                "security": "tls", "tlsSettings": tls_settings
            }
        }],
        "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })
}

fn memory(config: &tls::Config) -> MemoryStreamConfig {
    let message = TypedMessage::pack(config);
    StreamConfig {
        security_type: message.r#type.clone(),
        security_settings: vec![message],
        ..Default::default()
    }
    .try_into()
    .unwrap()
}

fn client(key: &CertifiedKey<rcgen::KeyPair>) -> tls::Config {
    tls::Config {
        server_name: NAME.into(),
        next_protocol: vec!["runtime-test".into()],
        disable_system_root: true,
        certificate: vec![tls::Certificate {
            certificate: key.cert.der().to_vec(),
            usage: tls::certificate::Usage::AuthorityVerify.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

async fn dial(
    addr: SocketAddr,
    stream: Arc<MemoryStreamConfig>,
) -> Result<BoxStream, TransportError> {
    TransportRegistry::new()
        .dial(DialContext::new(
            addr.to_string().parse().unwrap(),
            stream,
            CancellationToken::new(),
        ))
        .await
}

async fn socks_connect(stream: &mut BoxStream, addr: SocketAddr) {
    stream.write_all(&[5, 1, 0]).await.unwrap();
    stream.flush().await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: addr.to_string().parse().unwrap(),
        },
        &mut request,
    )
    .unwrap();
    stream.write_all(&request).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        decode_reply(&reply).unwrap().0.code,
        Socks5ReplyCode::Success
    );
}

#[tokio::test]
async fn socks_tls12_to_plain_freedom_survives_failed_and_silent_peers() {
    timeout(LIMIT, async {
        let key = identity();
        let mut settings = inline_tls(&key);
        settings["minVersion"] = json!("1.2");
        settings["maxVersion"] = json!("1.2");
        let mut value = config("socks", settings);
        value["policy"] = json!({"levels": {"0": {"handshake": 1}}});
        let mut built = build_config(&ConfigValue::Json(value)).unwrap();
        let handler = &mut built.inbound[0];
        let mut receiver = handler
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack::<ReceiverConfig>()
            .unwrap();
        receiver
            .stream_settings
            .as_mut()
            .unwrap()
            .security_settings
            .insert(0, TypedMessage::pack(&reality::Config::default()));
        handler.receiver_settings = Some(TypedMessage::pack(&receiver));
        let runtime = Runtime::from_proto(&built).unwrap();
        runtime.start().await.unwrap();
        let bound = &runtime.local_addrs()[0];
        assert_eq!(bound.tag, "secure");
        let proxy = bound.addr;
        let mut stalled = TcpStream::connect(proxy).await.unwrap();
        // Partial TLS record: the handshake can only finish on timeout or close.
        stalled.write_all(&[22, 3, 1, 0, 80]).await.unwrap();
        let mut wrong_version = client(&key);
        wrong_version.min_version = "1.3".into();
        assert!(matches!(
            dial(proxy, Arc::new(memory(&wrong_version))).await,
            Err(TransportError::TlsHandshake(_))
        ));

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let memory = Arc::new(memory(&client(&key)));
        let mut tasks = JoinSet::new();
        for id in 0..4 {
            let memory = memory.clone();
            tasks.spawn(async move {
                let mut stream = dial(proxy, memory).await.unwrap();
                let info = stream.tls_info().unwrap();
                assert_eq!(info.version, TlsVersion::Tls12);
                assert_eq!(info.alpn.unwrap(), b"runtime-test");
                socks_connect(&mut stream, addr).await;
                stream.write_all(&[id]).await.unwrap();
                stream.flush().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), id);
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
        }
        for _ in 0..4 {
            let (mut socket, _) = target.accept().await.unwrap();
            tasks.spawn(async move {
                let id = socket.read_u8().await.unwrap();
                socket.write_u8(id).await.unwrap();
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                socket.shutdown().await.unwrap();
            });
        }
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        runtime.shutdown().await.unwrap();
        assert!(runtime.local_addrs().is_empty());
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirecting_dokodemo_forwards_tls_context_through_freedom_rewrite() {
    timeout(LIMIT, async {
        let key = identity();
        let mut origin = TransportRegistry::new()
            .listen(ListenContext::new(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(memory(&tls::Config {
                    certificate: vec![tls::Certificate {
                        certificate: key.cert.pem().into_bytes(),
                        key: key.signing_key.serialize_pem().into_bytes(),
                        ..Default::default()
                    }],
                    reject_unknown_sni: true,
                    ..Default::default()
                })),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let port = match origin.local_addr() {
            StreamAddr::Ip(addr) => addr.port(),
            #[cfg(unix)]
            StreamAddr::Unix(_) => panic!("expected TCP"),
        };
        let mut value = config("dokodemo-door", inline_tls(&key));
        value["inbounds"][0]["settings"] = json!({
            "network":"tcp", "followRedirect":true, "port":port
        });
        value["outbounds"][0]["settings"]["redirect"] = json!(format!("127.0.0.1:{port}"));
        value["outbounds"][0]["streamSettings"] = json!({
            "security":"tls","tlsSettings":{
                "serverName":"fromMitm","verifyPeerCertByName":"fromMitm","alpn":["fromMitm"],
                "disableSystemRoot":true,
                "certificates":[{"usage":"verify","certificate":pem_lines(&key.cert.pem())}]
            }
        });
        let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
        runtime.start().await.unwrap();
        let mut stream = dial(
            runtime.local_addrs()[0].addr,
            Arc::new(memory(&client(&key))),
        )
        .await
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut peer = origin.accept().await.unwrap();
        let info = peer.tls_info().unwrap();
        assert_eq!(info.server_name, Some(NAME));
        assert_eq!(info.alpn.unwrap(), b"http/1.1");
        let mut data = [0; 4];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ping");
        drop((stream, peer));
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_over_tls13_to_tls_freedom_preserves_destination_name() {
    timeout(LIMIT, async {
        let key = identity();
        let pem = key.cert.pem();
        let secret = key.signing_key.serialize_pem();
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        std::fs::write(&cert_path, &pem).unwrap();
        std::fs::write(&key_path, &secret).unwrap();
        let mut target = TransportRegistry::new()
            .listen(ListenContext::new(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(memory(&tls::Config {
                    certificate: vec![tls::Certificate {
                        certificate: pem.as_bytes().to_vec(),
                        key: secret.into_bytes(),
                        ..Default::default()
                    }],
                    reject_unknown_sni: true,
                    ..Default::default()
                })),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let port = match target.local_addr() {
            StreamAddr::Ip(addr) => addr.port(),
            #[cfg(unix)]
            StreamAddr::Unix(_) => panic!("expected TCP"),
        };
        let mut value = config(
            "http",
            json!({
                "minVersion": "1.3", "alpn": ["runtime-test"],
                "certificates": [{"certificateFile": cert_path, "keyFile": key_path}]
            }),
        );
        value["dns"] = json!({"hosts": {NAME: "127.0.0.1"}});
        value["outbounds"][0]["streamSettings"] = json!({
            "security": "tls", "sockopt": {"domainStrategy": "ForceIP"},
            "tlsSettings": {"disableSystemRoot": true, "certificates": [{
                "usage": "verify", "certificate": pem_lines(&pem)
            }]}
        });
        let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut stream = dial(proxy, Arc::new(memory(&client(&key)))).await.unwrap();
        assert_eq!(stream.tls_info().unwrap().version, TlsVersion::Tls13);
        let origin = async {
            let mut socket = target.accept().await.unwrap();
            assert_eq!(socket.tls_info().unwrap().server_name, Some(NAME));
            let mut data = [0; 4];
            socket.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            socket.write_all(b"pong").await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let request = async {
            stream
                .write_all(
                    format!("CONNECT {NAME}:{port} HTTP/1.1\r\nHost: {NAME}:{port}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut head = Vec::new();
            stream.read_until(b'\n', &mut head).await.unwrap();
            assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
            while head != b"\r\n" {
                head.clear();
                assert_ne!(stream.read_until(b'\n', &mut head).await.unwrap(), 0);
            }
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"pong");
            stream.shutdown().await.unwrap();
        };
        tokio::join!(origin, request);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_cancels_pending_tls_and_proxy_handshakes() {
    timeout(LIMIT, async {
        let key = identity();
        let runtime =
            Runtime::from_config_value(&ConfigValue::Json(config("socks", inline_tls(&key))))
                .unwrap();
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut stalled = TcpStream::connect(proxy).await.unwrap();
        stalled.write_all(&[22, 3, 1, 0, 80]).await.unwrap();
        let mut connected = dial(proxy, Arc::new(memory(&client(&key)))).await.unwrap();
        connected.write_all(&[5, 1, 0]).await.unwrap();
        connected.flush().await.unwrap();
        let mut method = [0; 2];
        connected.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        runtime.shutdown().await.unwrap();
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        // Shutdown drops the active TLS stream without waiting for close_notify.
        match connected.read(&mut [0]).await {
            Ok(n) => assert_eq!(n, 0),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ),
                "{error}"
            ),
        }
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_tls_identity_and_versions_fail_at_start() {
    let key = identity();
    let mut no_key = inline_tls(&key);
    no_key["certificates"][0]
        .as_object_mut()
        .unwrap()
        .remove("key");
    let mut bad_cert = inline_tls(&key);
    bad_cert["certificates"][0]["certificate"] = json!(["not PEM"]);
    let mut bad_version = inline_tls(&key);
    bad_version["minVersion"] = json!("1.1");
    for (settings, expected) in [
        (json!({}), "certificate"),
        (no_key, "certificate or key"),
        (bad_cert, "CERTIFICATE block"),
        (bad_version, "TLS version range"),
    ] {
        let runtime =
            Runtime::from_config_value(&ConfigValue::Json(config("socks", settings))).unwrap();
        let error = runtime.start().await.unwrap_err().to_string();
        assert!(
            error.contains("secure") && error.contains(expected),
            "{error}"
        );
        assert!(runtime.local_addrs().is_empty());
    }
}

#[tokio::test]
async fn tls_inbound_honors_ipv6_only() {
    let Ok(ipv6_probe) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    drop(ipv6_probe);
    timeout(LIMIT, async {
        let key = identity();
        let mut value = config("socks", inline_tls(&key));
        value["inbounds"][0]["listen"] = json!("::");
        value["inbounds"][0]["streamSettings"]["sockopt"] = json!({"v6only": true});
        let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
        runtime.start().await.unwrap();
        let port = runtime.local_addrs()[0].addr.port();
        // A separate IPv4 socket can claim the same port.
        let ipv4 = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
        dial(addr, Arc::new(memory(&client(&key)))).await.unwrap();
        drop(ipv4);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn malformed_and_unsupported_proto_security_fail_before_start() {
    let mut config = build_config(&ConfigValue::Json(config("socks", json!({})))).unwrap();
    let mut receiver = config.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap();
    for (security, settings, expected) in [
        ("tls", vec![], "missing TLS security settings"),
        (
            "tls",
            vec![TypedMessage {
                r#type: "xray.transport.internet.tls.Config".into(),
                value: vec![0xff],
            }],
            "invalid protobuf payload",
        ),
        ("reality", vec![], "unsupported stream security reality"),
        ("unrecognized", vec![], "unknown stream security"),
    ] {
        let stream = receiver.stream_settings.as_mut().unwrap();
        stream.security_type = security.into();
        stream.security_settings = settings;
        config.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let error = Runtime::from_proto(&config).err().unwrap().to_string();
        assert!(
            error.contains("secure") && error.contains(expected),
            "{error}"
        );
    }
}
