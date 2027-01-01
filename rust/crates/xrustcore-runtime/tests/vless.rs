use std::{net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::Destination;
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::proxyman::{ReceiverConfig, SenderConfig},
        transport::internet::{
            TransportConfig, grpc::encoding::Config as GrpcConfig, httpupgrade, tls, websocket,
        },
    },
};
use xrustcore_proxy::{
    socks::{Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, encode_request},
    vless::{VlessClientConfig, connect_vless, connect_vless_mux},
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, MemoryStreamConfig, StreamAddr, StreamConfig,
    TransportError, TransportRegistry,
};

#[path = "vless/chimera.rs"]
mod chimera;
#[path = "vless/chimera_bench.rs"]
mod chimera_bench;
#[path = "vless/encryption.rs"]
mod encryption;
#[path = "vless/fallback.rs"]
mod fallback;
#[path = "vless/finalmask.rs"]
mod finalmask;
#[path = "vless/hray.rs"]
mod hray;
#[path = "vless/hysteria.rs"]
mod hysteria;
#[path = "vless/mkcp.rs"]
mod mkcp;
#[path = "vless/mux.rs"]
mod mux;
#[path = "vless/reality.rs"]
mod reality;
#[path = "vless/reverse.rs"]
mod reverse;
#[path = "vless/sniffing.rs"]
mod sniffing;
#[path = "vless/vision.rs"]
mod vision;
#[path = "vless/xdrive.rs"]
mod xdrive;
#[path = "vless/xhttp.rs"]
mod xhttp;
#[path = "vless/xudp.rs"]
mod xudp;

const ID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
const OTHER_ID: &str = "892b967b-7207-453d-8a3c-efdab9f50bcf";
const NAME: &str = "vless.runtime.test";
const LIMIT: Duration = Duration::from_secs(8);

fn inbound(tag: &str, protocol: &str) -> Value {
    let mut handler = json!({"tag": tag, "listen": "localhost", "port": 0, "protocol": protocol});
    if protocol == "vless" {
        handler["settings"] = json!({
            "decryption": "none",
            "clients": [{"id": ID, "email": "primary"}, {"id": OTHER_ID, "level": 1}]
        });
    }
    handler
}

fn outbound(addr: SocketAddr) -> Value {
    json!({
        "tag": "tunnel", "protocol": "vless",
        "settings": {
            "address": addr.ip().to_string(), "port": addr.port(),
            "id": ID, "encryption": "none", "email": "remote", "level": 1,
            "multiplex": {"hrayNoUdpMux": true}
        }
    })
}

fn client_stream(tunnel: &Value) -> StreamConfig {
    build_config_with_env(&ConfigValue::Json(json!({"outbounds": [tunnel]})))
        .unwrap()
        .config
        .outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack::<SenderConfig>()
        .unwrap()
        .stream_settings
        .unwrap()
}

async fn http_connect_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    target: SocketAddr,
) -> BufReader<S> {
    let mut stream = BufReader::new(stream);
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 200 "), "{line:?}");
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    }
    stream
}

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn echo(listener: TcpListener, count: usize) {
    let mut tasks = JoinSet::new();
    for _ in 0..count {
        let (socket, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let (mut read, mut write) = socket.into_split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
            // Prove the downlink stays open after uplink EOF.
            write.write_all(b"!").await.unwrap();
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = vec![0; payload.len()];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, payload);
    stream.shutdown().await.unwrap();
    response.clear();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"!");
}

async fn vless_dial<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    id: &str,
    target: Destination,
) -> S {
    connect_vless(stream, &VlessClientConfig::new(id.parse().unwrap()), target)
        .await
        .unwrap()
}

async fn socks_dial(proxy: SocketAddr, target: Destination) -> (TcpStream, Socks5ReplyCode) {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let reply = socks_handshake(&mut client, target).await;
    (client, reply)
}

async fn expect_tunnel_closed(mut stream: impl AsyncRead + Unpin) {
    match stream.read(&mut [0]).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("expected closed tunnel, got {result:?}"),
    }
}

async fn socks_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    target: Destination,
) -> Socks5ReplyCode {
    client.write_all(&[5, 1, 0]).await.unwrap();
    client.flush().await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: target,
        },
        &mut request,
    )
    .unwrap();
    client.write_all(&request).await.unwrap();
    client.flush().await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    decode_reply(&reply).unwrap().0.code
}

#[tokio::test]
async fn freedom_default_private_rule_blocks_vless_target_unless_allowed() {
    timeout(Duration::from_secs(10), async {
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let target: Destination = addr.to_string().parse().unwrap();
        let blocked_runtime = runtime(json!({
            "log": {"loglevel": "none"},
            "inbounds": [inbound("incoming", "vless")],
            "outbounds": [{"protocol": "freedom"}]
        }));
        blocked_runtime.start().await.unwrap();
        let proxy = blocked_runtime.local_addrs()[0].addr;
        let stream = TcpStream::connect(proxy).await.unwrap();
        let mut tunnel = vless_dial(stream, ID, target).await;
        tunnel.write_all(b"denied").await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), origin.accept())
                .await
                .is_err(),
            "the VLESS default firewall dialed a private target"
        );
        let _ = tunnel.shutdown().await;
        drop(tunnel);
        blocked_runtime.shutdown().await.unwrap();
        drop(origin);

        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let target: Destination = addr.to_string().parse().unwrap();
        let allowed_runtime = runtime(json!({
            "log": {"loglevel": "none"},
            "inbounds": [inbound("incoming", "vless")],
            "outbounds": [{"protocol": "freedom", "settings": {
                "firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
            }}]
        }));
        allowed_runtime.start().await.unwrap();
        let proxy = allowed_runtime.local_addrs()[0].addr;
        let client = async {
            let stream = TcpStream::connect(proxy).await.unwrap();
            let tunnel = vless_dial(stream, ID, target).await;
            round_trip(tunnel, b"allowed").await;
        };
        tokio::join!(echo(origin, 1), client);
        allowed_runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_inbound_auth_concurrency_half_close_and_shutdown() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({
            "inbounds": [inbound("incoming", "vless")],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        runtime.start().await.unwrap();
        let bound = &runtime.local_addrs()[0];
        assert_eq!(bound.tag, "incoming");
        let proxy = bound.addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();

        let mut rejected = TcpStream::connect(proxy).await.unwrap();
        rejected.write_all(&[0; 17]).await.unwrap();
        assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);

        let mut tasks = JoinSet::new();
        tasks.spawn(echo(origin, 6));
        for id in 0..6 {
            let target = target.clone();
            tasks.spawn(async move {
                let stream = TcpStream::connect(proxy).await.unwrap();
                let user = if id % 2 == 0 { ID } else { OTHER_ID };
                round_trip(vless_dial(stream, user, target).await, &[id]).await;
            });
        }
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
        let mut pending = TcpStream::connect(proxy).await.unwrap();
        pending.write_all(&[0]).await.unwrap();
        runtime.shutdown().await.unwrap();
        match pending.read(&mut [0]).await {
            Ok(n) => assert_eq!(n, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        assert!(runtime.local_addrs().is_empty());
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

fn identity() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec![NAME.into()]).unwrap()
}

fn tls_server(identity: &CertifiedKey<KeyPair>) -> Value {
    let cert = identity.cert.pem();
    let key = identity.signing_key.serialize_pem();
    json!({
        "security": "tls",
        "tlsSettings": {
            "minVersion": "1.2", "maxVersion": "1.2", "rejectUnknownSni": true,
            "certificates": [{"certificate": cert.lines().collect::<Vec<_>>(),
                              "key": key.lines().collect::<Vec<_>>()}]
        }
    })
}

fn tls_client(identity: &CertifiedKey<KeyPair>) -> TypedMessage {
    TypedMessage::pack(&tls::Config {
        server_name: NAME.into(),
        disable_system_root: true,
        certificate: vec![tls::Certificate {
            usage: tls::certificate::Usage::AuthorityVerify.into(),
            certificate: identity.cert.der().to_vec(),
            ..Default::default()
        }],
        ..Default::default()
    })
}

async fn tls_dial(
    addr: SocketAddr,
    identity: &CertifiedKey<KeyPair>,
) -> Result<BoxStream, TransportError> {
    let config = tls_client(identity);
    transport_dial(
        addr,
        StreamConfig {
            security_type: config.r#type.clone(),
            security_settings: vec![config],
            ..Default::default()
        },
    )
    .await
}

async fn transport_dial(
    addr: SocketAddr,
    config: StreamConfig,
) -> Result<BoxStream, TransportError> {
    TransportRegistry::new()
        .dial(DialContext::new(
            addr.to_string().parse().unwrap(),
            Arc::new(config.try_into().unwrap()),
            CancellationToken::new(),
        ))
        .await
}

fn upgrade_json(network: &str, path: &str, host: &str) -> Value {
    let field = if network == "httpupgrade" {
        "httpupgradeSettings"
    } else {
        "wsSettings"
    };
    json!({
        "network": network,
        "security": "none",
        field: {"path": path, "host": host, "headers": {"X-Route": "vless"}}
    })
}

fn upgrade_proto(network: &str, path: &str, host: &str, header: &str) -> StreamConfig {
    let headers = [("X-Route".into(), header.into())].into();
    let settings = if network == "httpupgrade" {
        TypedMessage::pack(&httpupgrade::Config {
            host: host.into(),
            path: path.into(),
            header: headers,
            ..Default::default()
        })
    } else {
        TypedMessage::pack(&websocket::Config {
            host: host.into(),
            path: path.into(),
            header: headers,
            ..Default::default()
        })
    };
    StreamConfig {
        protocol_name: network.into(),
        transport_settings: vec![TransportConfig {
            protocol_name: network.into(),
            settings: Some(settings),
        }],
        ..Default::default()
    }
}

async fn upgrade_round_trip(mut stream: impl AsyncRead + AsyncWrite + Unpin, network: &str) {
    if network == "httpupgrade" {
        // The raw tunnel retains TCP half-close, including through TLS.
        round_trip(stream, b"upgrade payload").await;
    } else {
        // WebSocket shutdown sends a Close frame for the whole connection.
        stream.write_all(b"ws payload").await.unwrap();
        stream.flush().await.unwrap();
        let mut response = [0; 10];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ws payload");
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    }
}

async fn vless_upgrade_inbound(network: &str, secure: bool) {
    let key = identity();
    let mut inbound = inbound("upgrade", "vless");
    let mut stream = upgrade_json(network, "tunnel", NAME);
    if secure {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = tls_server(&key)["tlsSettings"].clone();
    }
    inbound["streamSettings"] = stream;
    let runtime = runtime(json!({
        "inbounds": [inbound], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    runtime.start().await.unwrap();
    let proxy = runtime.local_addrs()[0].addr;
    let make_config = |path, host, header, trust: &CertifiedKey<KeyPair>| {
        let mut stream = upgrade_proto(network, path, host, header);
        if secure {
            let tls = tls_client(trust);
            stream.security_type.clone_from(&tls.r#type);
            stream.security_settings.push(tls);
        }
        stream
    };
    let success = make_config("tunnel", NAME, "vless", &key);

    // Each failure must leave the listener usable. Leave another peer paused
    // before completing TLS (or before sending the HTTP request for plain TCP).
    let mut pending = TcpStream::connect(proxy).await.unwrap();
    for (path, host, header) in [
        ("wrong", NAME, "vless"),
        ("tunnel", "wrong.test", "vless"),
        ("tunnel", NAME, "wrong"),
    ] {
        assert!(matches!(
            transport_dial(proxy, make_config(path, host, header, &key)).await,
            Err(TransportError::HttpStatus(404))
        ));
    }
    if secure {
        assert!(matches!(
            transport_dial(proxy, make_config("tunnel", NAME, "vless", &identity())).await,
            Err(TransportError::TlsHandshake(_))
        ));
    }

    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
    let client = || async {
        let stream = transport_dial(proxy, success.clone()).await.unwrap();
        if secure {
            let tls = stream.tls_info().unwrap();
            assert_eq!(tls.alpn, Some(b"http/1.1".as_slice()));
        }
        upgrade_round_trip(vless_dial(stream, ID, target.clone()).await, network).await;
    };
    tokio::join!(echo(origin, 2), client(), client());

    let mut pending_vless = transport_dial(proxy, success.clone()).await.unwrap();
    let origin = listener().await;
    let mut active = vless_dial(
        transport_dial(proxy, success).await.unwrap(),
        ID,
        origin.local_addr().unwrap().to_string().parse().unwrap(),
    )
    .await;
    let (mut target, _) = origin.accept().await.unwrap();
    runtime.shutdown().await.unwrap();
    for result in [
        pending.read(&mut [0]).await,
        pending_vless.read(&mut [0]).await,
        active.read(&mut [0]).await,
    ] {
        assert!(result.is_err() || matches!(result, Ok(0)), "{result:?}");
    }
    assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
    TcpListener::bind(proxy).await.unwrap();
}

#[tokio::test]
async fn vless_websocket_inbound_plain_and_tls() {
    timeout(LIMIT, async {
        vless_upgrade_inbound("ws", false).await;
        vless_upgrade_inbound("websocket", true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_httpupgrade_inbound_plain_and_tls() {
    timeout(LIMIT, async {
        vless_upgrade_inbound("httpupgrade", false).await;
        vless_upgrade_inbound("httpupgrade", true).await;
    })
    .await
    .unwrap();
}

async fn vless_upgrade_outbound(network: &str, tls: bool) {
    let key = identity();
    let mut remote_inbound = inbound("vless", "vless");
    let mut remote_stream = upgrade_json(network, "tunnel", NAME);
    if tls {
        remote_stream["security"] = json!("tls");
        remote_stream["tlsSettings"] = tls_server(&key)["tlsSettings"].clone();
    }
    remote_inbound["streamSettings"] = remote_stream;
    let remote = runtime(json!({
        "inbounds": [remote_inbound], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    remote.start().await.unwrap();
    let mut outbound = outbound(remote.local_addrs()[0].addr);
    let mut socks = inbound("socks", "socks");
    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
    let mut outbound_stream = upgrade_json(network, "tunnel", NAME);
    if tls {
        // Exercise the configured server name after DNS resolution, and use it
        // as the default HTTP Host. The SOCKS connection independently uses TLS.
        outbound["settings"]["address"] = json!("endpoint.test");
        outbound_stream = upgrade_json(network, "tunnel?ed=128", "");
        outbound_stream["security"] = json!("tls");
        outbound_stream["sockopt"] = json!({"domainStrategy": "ForceIP"});
        outbound_stream["tlsSettings"] = json!({
            "serverName": NAME, "disableSystemRoot": true, "alpn": ["h2"],
            "certificates": [{"usage": "verify",
                "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
        });
        socks["streamSettings"] = tls_server(&key);
    }
    outbound["streamSettings"] = outbound_stream;
    let local = runtime(json!({
        "inbounds": [socks], "outbounds": [outbound],
        "dns": {"hosts": {"endpoint.test": "127.0.0.1"}}
    }));
    local.start().await.unwrap();
    let proxy = local.local_addrs()[0].addr;
    let client = async {
        let mut stream: BoxStream = if tls {
            tls_dial(proxy, &key).await.unwrap()
        } else {
            Box::new(TcpStream::connect(proxy).await.unwrap())
        };
        assert_eq!(
            socks_handshake(&mut stream, target).await,
            Socks5ReplyCode::Success
        );
        upgrade_round_trip(stream, network).await;
    };
    tokio::join!(echo(origin, 1), client);
    local.shutdown().await.unwrap();
    remote.shutdown().await.unwrap();
}

#[tokio::test]
async fn vless_websocket_outbound_from_socks_plain_and_tls() {
    timeout(LIMIT, async {
        vless_upgrade_outbound("ws", false).await;
        vless_upgrade_outbound("ws", true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_httpupgrade_outbound_from_socks_plain_and_tls() {
    timeout(LIMIT, async {
        vless_upgrade_outbound("httpupgrade", false).await;
        vless_upgrade_outbound("httpupgrade", true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_inbound_over_websocket_and_freedom_over_httpupgrade() {
    timeout(LIMIT, async {
        let mut socks = inbound("socks", "socks");
        socks["streamSettings"] = upgrade_json("ws", "socks", NAME);
        let runtime = runtime(json!({
            "inbounds": [socks],
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": upgrade_json("httpupgrade", "origin", NAME)
            ,"settings":{"firewall":[{"action":"allow"}]}}]
        }));
        let mut origin = TransportRegistry::new()
            .listen(ListenContext::new(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(
                    upgrade_proto("httpupgrade", "origin", NAME, "vless")
                        .try_into()
                        .unwrap(),
                ),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let xrustcore_transport::StreamAddr::Ip(addr) = origin.local_addr() else {
            panic!("expected TCP listener");
        };
        let target = addr.to_string().parse().unwrap();
        runtime.start().await.unwrap();
        let client = async {
            let mut stream = transport_dial(
                runtime.local_addrs()[0].addr,
                upgrade_proto("ws", "socks", NAME, "vless"),
            )
            .await
            .unwrap();
            assert_eq!(
                socks_handshake(&mut stream, target).await,
                Socks5ReplyCode::Success
            );
            upgrade_round_trip(stream, "ws").await;
        };
        let server = async {
            let stream = origin.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        };
        tokio::join!(client, server);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

fn grpc_json(service: &str, multi: bool) -> Value {
    json!({
        "network": "grpc",
        "grpcSettings": {
            "serviceName": service, "multiMode": multi, "authority": "grpc.test",
            "idle_timeout": 30, "health_check_timeout": 5, "permit_without_stream": true,
            "initial_windows_size": 131072, "user_agent": "runtime-grpc-test"
        }
    })
}

fn grpc_proto(service: &str, multi: bool, key: Option<&CertifiedKey<KeyPair>>) -> StreamConfig {
    let mut stream = StreamConfig {
        protocol_name: "grpc".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "grpc".into(),
            settings: Some(TypedMessage::pack(&GrpcConfig {
                service_name: service.into(),
                multi_mode: multi,
                ..GrpcConfig::default()
            })),
        }],
        ..StreamConfig::default()
    };
    if let Some(key) = key {
        let tls = tls_client(key);
        stream.security_type.clone_from(&tls.r#type);
        stream.security_settings.push(tls);
    }
    stream
}

async fn grpc_vless_inbound(secure: bool) {
    let key = identity();
    let service = "/runtime/grpc/Single|Multi";
    let mut config = inbound("grpc", "vless");
    config["streamSettings"] = grpc_json(service, secure);
    if secure {
        config["streamSettings"]["security"] = json!("tls");
        config["streamSettings"]["tlsSettings"] = tls_server(&key)["tlsSettings"].clone();
    }
    let runtime = runtime(json!({
        "inbounds": [config], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    runtime.start().await.unwrap();
    let bound = &runtime.local_addrs()[0];
    assert_eq!(bound.tag, "grpc");
    let proxy = bound.addr;
    let endpoint: Destination = proxy.to_string().parse().unwrap();

    let mut stalled = TcpStream::connect(proxy).await.unwrap();
    let mut malformed = TcpStream::connect(proxy).await.unwrap();
    malformed
        .write_all(b"not a TLS or HTTP/2 handshake\r\n")
        .await
        .unwrap();
    malformed.shutdown().await.unwrap();
    let _ = malformed.read_to_end(&mut Vec::new()).await;

    let mut wrong = transport_dial(proxy, grpc_proto("wrong", secure, secure.then_some(&key)))
        .await
        .unwrap();
    let error = wrong.read(&mut [0]).await.unwrap_err();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<TransportError>()),
            Some(TransportError::GrpcStatus { code: 12, .. })
        ),
        "{error}"
    );
    if secure {
        assert!(matches!(
            transport_dial(proxy, grpc_proto(service, true, Some(&identity()))).await,
            Err(TransportError::TlsHandshake(_))
        ));
    }

    let registry = TransportRegistry::new();
    let cancel = CancellationToken::new();
    let stream: Arc<MemoryStreamConfig> = Arc::new(
        grpc_proto(service, secure, secure.then_some(&key))
            .try_into()
            .unwrap(),
    );
    let dial = || {
        registry.dial(DialContext::new(
            endpoint.clone(),
            stream.clone(),
            cancel.clone(),
        ))
    };
    let (a, b) = tokio::join!(dial(), dial());
    let (a, b) = (a.unwrap(), b.unwrap());
    let (Some(StreamAddr::Ip(a_local)), Some(StreamAddr::Ip(b_local))) =
        (a.local_addr().unwrap(), b.local_addr().unwrap())
    else {
        panic!("expected TCP addresses for both RPCs");
    };
    assert_eq!(a_local, b_local);
    if secure {
        assert_eq!(a.tls_info().unwrap().alpn, Some(b"h2".as_slice()));
    }
    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
    let (a, b) = tokio::join!(
        vless_dial(a, ID, target.clone()),
        vless_dial(b, OTHER_ID, target)
    );
    tokio::join!(
        echo(origin, 2),
        round_trip(a, b"first"),
        round_trip(b, b"second")
    );

    let mut pending = dial().await.unwrap();
    let origin = listener().await;
    let mut active = vless_dial(
        dial().await.unwrap(),
        ID,
        origin.local_addr().unwrap().to_string().parse().unwrap(),
    )
    .await;
    let (mut target, _) = origin.accept().await.unwrap();
    runtime.shutdown().await.unwrap();
    assert!(runtime.local_addrs().is_empty());
    TcpListener::bind(proxy).await.unwrap();
    // A plaintext peer may already have the server's HTTP/2 SETTINGS queued.
    let _ = stalled.read_to_end(&mut Vec::new()).await;
    for result in [pending.read(&mut [0]).await, active.read(&mut [0]).await] {
        assert!(matches!(result, Ok(0) | Err(_)), "{result:?}");
    }
    assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn vless_grpc_inbound_plain_and_tls_multiplex_half_close_and_shutdown() {
    timeout(LIMIT, async {
        grpc_vless_inbound(false).await;
        grpc_vless_inbound(true).await;
    })
    .await
    .unwrap();
}

async fn grpc_vless_outbound(secure: bool) {
    let key = identity();
    let service = "runtime/tunnel";
    let mut incoming = inbound("grpc", "vless");
    incoming["streamSettings"] = grpc_json(service, false);
    if secure {
        incoming["streamSettings"]["security"] = json!("tls");
        incoming["streamSettings"]["tlsSettings"] = tls_server(&key)["tlsSettings"].clone();
        incoming["streamSettings"]["tlsSettings"]["alpn"] = json!(["h2"]);
    }
    let remote = runtime(json!({
        "inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    remote.start().await.unwrap();
    let mut tunnel = outbound(remote.local_addrs()[0].addr);
    tunnel["streamSettings"] = grpc_json(service, secure);
    if secure {
        tunnel["settings"]["address"] = json!("endpoint.test");
        tunnel["streamSettings"]["security"] = json!("tls");
        tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy": "ForceIP"});
        tunnel["streamSettings"]["tlsSettings"] = json!({
            "serverName": NAME, "disableSystemRoot": true, "alpn": ["h2"],
            "certificates": [{"usage": "verify",
                "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
        });
    }
    let mut http = inbound("http", "http");
    http["streamSettings"] = grpc_json("local-http", false);
    let local = runtime(json!({
        "inbounds": [inbound("socks", "socks"), http], "outbounds": [tunnel],
        "dns": {"hosts": {"endpoint.test": "127.0.0.1"}}
    }));
    local.start().await.unwrap();
    let addrs = local.local_addrs();
    let origin = listener().await;
    let addr = origin.local_addr().unwrap();
    let socks = async {
        let (stream, status) = socks_dial(addrs[0].addr, addr.to_string().parse().unwrap()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        round_trip(stream, b"socks -> VLESS/gRPC").await;
    };
    let http = async {
        let stream = transport_dial(addrs[1].addr, grpc_proto("local-http", false, None))
            .await
            .unwrap();
        let mut http = BufReader::new(stream);
        http.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        http.flush().await.unwrap();
        let mut line = String::new();
        http.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "), "{line:?}");
        while line != "\r\n" {
            line.clear();
            assert_ne!(http.read_line(&mut line).await.unwrap(), 0);
        }
        round_trip(http, b"HTTP CONNECT/gRPC -> VLESS/gRPC").await;
    };
    tokio::join!(echo(origin, 2), socks, http);
    local.shutdown().await.unwrap();
    remote.shutdown().await.unwrap();
}

#[tokio::test]
async fn vless_grpc_outbound_from_socks_and_http_plain_and_tls() {
    timeout(LIMIT, async {
        grpc_vless_outbound(false).await;
        grpc_vless_outbound(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn grpc_tls_listener_requires_a_certificate() {
    let mut incoming = inbound("grpc", "vless");
    incoming["streamSettings"] = grpc_json("tls", false);
    incoming["streamSettings"]["security"] = json!("tls");
    incoming["streamSettings"]["tlsSettings"] = json!({"alpn": ["h2"]});
    let runtime = runtime(json!({
        "inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    let error = runtime.start().await.unwrap_err().to_string();
    assert!(error.contains("certificate"), "{error}");
    assert!(runtime.local_addrs().is_empty());
}

#[test]
fn malformed_transport_settings_fail_before_start() {
    for network in ["ws", "httpupgrade", "grpc", "kcp"] {
        let mut inbound = inbound("bad", "vless");
        inbound["streamSettings"] = match network {
            "grpc" => grpc_json("tunnel", false),
            "kcp" => mkcp::stream_json("kcp", "", ""),
            _ => upgrade_json(network, "tunnel", NAME),
        };
        let built = build_config_with_env(&ConfigValue::Json(json!({
            "inbounds": [inbound], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        })))
        .unwrap();
        let mut config = built.config;
        let mut receiver: ReceiverConfig = config.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let stream = receiver.stream_settings.as_mut().unwrap();
        stream.protocol_name = network.into();
        let settings = stream.transport_settings[0].settings.as_mut().unwrap();
        settings.value = vec![0x80];
        config.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let error = Runtime::from_proto(&config).err().unwrap().to_string();
        assert!(
            error.contains("inbound \"bad\"") && error.contains("decode"),
            "{error}"
        );
    }

    let mut inbound = inbound("bad", "vless");
    inbound["streamSettings"] = upgrade_json("websocket", "tunnel", "invalid/host");
    let error = Runtime::from_config_value(&ConfigValue::Json(json!({
        "inbounds": [inbound], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })))
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("invalid HTTP Host"), "{error}");
}

#[test]
fn invalid_grpc_config_is_rejected_before_start() {
    for (field, value, expected) in [
        ("user_agent", "invalid\r\nheader", "invalid gRPC user-agent"),
        ("authority", "bad/authority", "invalid gRPC authority"),
    ] {
        let mut outgoing = outbound("127.0.0.1:12345".parse().unwrap());
        outgoing["streamSettings"] = grpc_json("tunnel", false);
        outgoing["streamSettings"]["grpcSettings"][field] = json!(value);
        let error = Runtime::from_config_value(&ConfigValue::Json(json!({
            "outbounds": [outgoing]
        })))
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains(expected), "{error}");
    }
    let mut incoming = inbound("grpc", "vless");
    incoming["streamSettings"] = json!({"network": "gun"});
    let error = Runtime::from_config_value(&ConfigValue::Json(json!({
        "inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })))
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("unknown transport protocol"), "{error}");
}

#[tokio::test]
async fn tls_inbound_survives_untrusted_and_stalled_handshakes() {
    timeout(LIMIT, async {
        let key = identity();
        let mut inbound = inbound("secure", "vless");
        inbound["streamSettings"] = tls_server(&key);
        let runtime = runtime(json!({
            "inbounds": [inbound],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "policy": {"levels": {"0": {"handshake": 1}}}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut stalled = TcpStream::connect(proxy).await.unwrap();
        stalled.write_all(&[22, 3, 1, 0, 80]).await.unwrap();
        assert!(matches!(
            tls_dial(proxy, &identity()).await,
            Err(TransportError::TlsHandshake(_))
        ));
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let client = async {
            let stream = tls_dial(proxy, &key).await.unwrap();
            assert!(stream.tls_info().is_some());
            round_trip(vless_dial(stream, ID, target).await, b"TLS payload").await;
        };
        tokio::join!(echo(origin, 1), client);
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_http_and_vless_chain_with_routing_and_blackhole() {
    routed_vless_chain(false).await;
}

#[tokio::test]
async fn socks_http_and_vless_chain_with_mux_routing_and_blackhole() {
    routed_vless_chain(true).await;
}

async fn routed_vless_chain(mux: bool) {
    timeout(LIMIT, async {
        let origin = listener().await;
        let port = origin.local_addr().unwrap().port();
        let remote = runtime(json!({
            "inbounds": [inbound("remote", "vless")],
            "dns": {"hosts": {NAME: "127.0.0.1"}},
            "outbounds": [{"protocol": "freedom", "settings": {"firewall":[{"action":"allow"}],"domainStrategy": "ForceIP"}}]
        }));
        remote.start().await.unwrap();
        let mut tunnel = outbound(remote.local_addrs()[0].addr);
        if mux {
            tunnel["settings"]["multiplex"]["maxInnerConns"] = json!(4);
        }
        // The domain is only known to the remote runtime's resolver. A successful
        // tunnel proves the outbound forwarded it rather than resolving it locally.
        let local = runtime(json!({
            "inbounds": [inbound("socks", "socks"), inbound("http", "http"),
                         inbound("vless", "vless"), inbound("other", "socks")],
            "outbounds": [{"protocol": "blackhole"}, tunnel,
                          {"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing": {
                "balancers": [{"tag": "pick-tunnel", "selector": ["tunnel"]}],
                "rules": [
                    {"inboundTag": ["socks", "http", "vless"], "domain": [format!("full:{NAME}")],
                     "port": port.to_string(), "network": "tcp", "balancerTag": "pick-tunnel"},
                    {"inboundTag": ["other"], "ip": ["127.0.0.0/8"], "outboundTag": "direct"}
                ]
            }
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let literal: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let domain: Destination = format!("{NAME}:{port}").parse().unwrap();
        let clients = async {
            let (_, status) = socks_dial(addrs[0].addr, literal.clone()).await;
            assert_ne!(status, Socks5ReplyCode::Success);
            let (stream, status) = socks_dial(addrs[0].addr, domain.clone()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            round_trip(stream, b"socks -> VLESS").await;

            let mut http = BufReader::new(TcpStream::connect(addrs[1].addr).await.unwrap());
            http.write_all(
                format!("CONNECT {NAME}:{port} HTTP/1.1\r\nHost: {NAME}:{port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let mut line = String::new();
            http.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("HTTP/1.1 200 "), "{line:?}");
            while line != "\r\n" {
                line.clear();
                assert_ne!(http.read_line(&mut line).await.unwrap(), 0);
            }
            round_trip(http, b"http -> VLESS").await;

            let vless = TcpStream::connect(addrs[2].addr).await.unwrap();
            if mux {
                let carrier =
                    connect_vless_mux(vless, &VlessClientConfig::new(ID.parse().unwrap()))
                        .await
                        .unwrap();
                round_trip(
                    carrier.open_stream(domain.clone()).await.unwrap(),
                    b"Mux -> Mux",
                )
                .await;
            } else {
                round_trip(
                    vless_dial(vless, ID, domain.clone()).await,
                    b"VLESS -> VLESS",
                )
                .await;
            }
            let (_, status) = socks_dial(addrs[3].addr, domain).await;
            assert_ne!(status, Socks5ReplyCode::Success);
            let (stream, status) = socks_dial(addrs[3].addr, literal).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            round_trip(stream, b"direct").await;
        };
        tokio::join!(echo(origin, 4), clients);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_outbound_verifies_the_server_and_uses_its_logical_address_for_sni() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let key = identity();
        let mut secure = inbound("secure", "vless");
        secure["streamSettings"] = tls_server(&key);
        let remote = runtime(json!({
            "inbounds": [secure],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        remote.start().await.unwrap();

        let mut outbound = outbound(remote.local_addrs()[0].addr);
        outbound["settings"]["address"] = json!(NAME);
        outbound["streamSettings"] = json!({
            "security": "tls",
            "sockopt": {"domainStrategy": "ForceIP"},
            "tlsSettings": {"disableSystemRoot": true, "certificates": [{
                "usage": "verify", "certificate": identity().cert.pem().lines().collect::<Vec<_>>()
            }]}
        });
        let mut config = json!({
            "inbounds": [inbound("socks", "socks")],
            "dns": {"hosts": {NAME: "127.0.0.1"}},
            "outbounds": [outbound],
        });
        let untrusted = runtime(config.clone());
        untrusted.start().await.unwrap();
        let (stream, status) = socks_dial(untrusted.local_addrs()[0].addr, target.clone()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        expect_tunnel_closed(stream).await;
        untrusted.shutdown().await.unwrap();

        config["outbounds"][0]["streamSettings"]["tlsSettings"]["certificates"][0]["certificate"] =
            json!(key.cert.pem().lines().collect::<Vec<_>>());
        let trusted = runtime(config);
        trusted.start().await.unwrap();
        let client = async {
            let (stream, status) = socks_dial(trusted.local_addrs()[0].addr, target).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            round_trip(stream, b"TLS outbound").await;
        };
        tokio::join!(echo(origin, 1), client);
        trusted.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_handles_bad_response_timeout_and_shutdown() {
    timeout(LIMIT, async {
        let remote = listener().await;
        let local = runtime(json!({
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [outbound(remote.local_addr().unwrap())],
            "policy": {"levels": {"1": {"handshake": 1}}}
        }));
        local.start().await.unwrap();
        let proxy = local.local_addrs()[0].addr;
        let target: Destination = "127.0.0.1:4321".parse().unwrap();
        let requests = async {
            for _ in 0..2 {
                let (stream, status) = socks_dial(proxy, target.clone()).await;
                assert_eq!(status, Socks5ReplyCode::Success);
                expect_tunnel_closed(stream).await;
            }
        };
        let responses = async {
            for response in [Some(1), None] {
                let (mut stream, _) = remote.accept().await.unwrap();
                stream.read_exact(&mut [0; 26]).await.unwrap();
                if let Some(version) = response {
                    stream.write_u8(version).await.unwrap();
                }
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        };
        tokio::join!(requests, responses);

        let (client, status) = socks_dial(proxy, target).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let (mut stream, _) = remote.accept().await.unwrap();
        stream.read_exact(&mut [0; 26]).await.unwrap();
        local.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        expect_tunnel_closed(client).await;
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn vless_config_reports_unsupported_options() {
    let mut tunnel = outbound("127.0.0.1:9000".parse().unwrap());
    tunnel["settings"]
        .as_object_mut()
        .unwrap()
        .remove("multiplex");
    let config = json!({
        "inbounds": [inbound("incoming", "vless")],
        "outbounds": [tunnel]
    });
    for (path, value, expected) in [
        (
            "/inbounds/0/settings/clients/0/flow",
            json!("xtls-rprx-vision"),
            "VLESS Vision requires outer TLS 1.3 or VLESS Encryption",
        ),
        (
            "/outbounds/0/settings/flow",
            json!("xtls-rprx-vision"),
            "VLESS Vision requires outer TLS 1.3 or VLESS Encryption",
        ),
        (
            "/outbounds/0/settings/port",
            json!(0),
            "VLESS server port must be nonzero",
        ),
        (
            "/outbounds/0/sendThrough",
            json!("127.0.0.1/33"),
            "invalid sendThrough CIDR",
        ),
        (
            "/outbounds/0/protocol",
            json!("unknown"),
            "unknown config id",
        ),
    ] {
        let mut config = config.clone();
        let (parent, key) = path.rsplit_once('/').unwrap();
        config.pointer_mut(parent).unwrap()[key] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{path}: {error}");
    }
}

#[tokio::test]
async fn vless_policy_sliding_idle_activity_and_half_close() {
    timeout(LIMIT, async {
        let config = runtime(json!({
            "inbounds": [inbound("incoming", "vless")],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "policy": {"levels": {"0": {"connIdle": 1, "uplinkOnly": 3, "downlinkOnly": 1}}}
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let client_config = VlessClientConfig::new(ID.parse().unwrap());

        // Idle connection: connectionIdle closes both sides after ~1 s.
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let accept = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buffer = [0u8; 64];
            while socket.read(&mut buffer).await.unwrap_or(0) != 0 {}
        });
        let mut idle = connect_vless(
            TcpStream::connect(proxy).await.unwrap(),
            &client_config,
            target,
        )
        .await
        .unwrap();
        let started = tokio::time::Instant::now();
        let mut byte = [0u8; 1];
        let result = timeout(Duration::from_secs(3), idle.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0) | Err(_)), "{result:?}");
        assert!(started.elapsed() < Duration::from_millis(2500));
        accept.await.unwrap();

        // Activity resets connectionIdle across both directions.
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buffer = [0u8; 64];
            loop {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(size) => {
                        if socket.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut active = connect_vless(
            TcpStream::connect(proxy).await.unwrap(),
            &client_config,
            target,
        )
        .await
        .unwrap();
        for value in *b"abc" {
            active.write_all(&[value]).await.unwrap();
            active.flush().await.unwrap();
            let mut reply = [0u8; 1];
            active.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], value);
            if value != b'c' {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let mut buffer = [0u8; 1];
        assert!(matches!(
            timeout(Duration::from_secs(2), active.read(&mut buffer))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        echo.await.unwrap();

        // Uplink EOF arms downlinkOnly: target keeps its write half open for
        // 5 s, but the tunnel closes after the 1 s downlinkOnly timeout.
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let hold = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut request = Vec::new();
            let _ = socket.read_to_end(&mut request).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let mut half = connect_vless(
            TcpStream::connect(proxy).await.unwrap(),
            &client_config,
            target,
        )
        .await
        .unwrap();
        half.write_all(b"half").await.unwrap();
        half.flush().await.unwrap();
        half.shutdown().await.unwrap();
        let started = tokio::time::Instant::now();
        let mut rest = Vec::new();
        let _ = timeout(Duration::from_millis(2500), half.read_to_end(&mut rest))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(2500));
        hold.abort();
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
