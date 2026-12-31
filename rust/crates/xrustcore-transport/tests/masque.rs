use std::{
    io::{BufRead, BufReader},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use rcgen::generate_simple_self_signed;
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{TransportConfig, masque, tls},
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    DialContext, ListenContext, MemoryStreamConfig, StreamConfig, TransportError,
    connectip::{IpPrefix, IpRoute, WriteResult},
    masque::{MasqueAccept, MasqueClient, MasqueReject, MasqueRequestFilter, MasqueServer},
};

const LIMIT: Duration = Duration::from_secs(15);

fn tls_server(alpn: &[&str]) -> (tls::Config, Vec<u8>) {
    let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let der = pair.cert.der().to_vec();
    (
        tls::Config {
            certificate: vec![tls::Certificate {
                certificate: der.clone(),
                key: pair.signing_key.serialize_der(),
                ..Default::default()
            }],
            next_protocol: alpn.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        },
        der,
    )
}

fn tls_client(der: &[u8], alpn: &[&str]) -> tls::Config {
    tls::Config {
        server_name: "loop.test".into(),
        disable_system_root: true,
        certificate: vec![tls::Certificate {
            certificate: der.to_vec(),
            usage: tls::certificate::Usage::AuthorityVerify.into(),
            ..Default::default()
        }],
        next_protocol: alpn.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    }
}

fn memory(config: masque::Config, tls: tls::Config) -> MemoryStreamConfig {
    let tls = TypedMessage::pack(&tls);
    let settings = TypedMessage::pack(&config);
    assert_eq!(settings.r#type, "xray.transport.internet.masque.Config");
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "masque".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "masque".into(),
            settings: Some(settings),
        }],
        security_type: tls.r#type.clone(),
        security_settings: vec![tls],
        ..Default::default()
    })
    .unwrap()
}

fn config(path: &str) -> masque::Config {
    masque::Config {
        path: path.into(),
        ..Default::default()
    }
}

fn listen(memory: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

fn dial(addr: std::net::SocketAddr, memory: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

fn ipv4_packet(src: IpAddr, dst: IpAddr, protocol: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    out[8] = ttl;
    out[9] = protocol;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out[12..16].copy_from_slice(&s.octets());
            out[16..20].copy_from_slice(&d.octets());
        }
        _ => panic!("expected ipv4"),
    }
    let checksum = xrustcore_transport::connectip::calculate_ipv4_checksum(&out);
    out[10..12].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn full_routes(v4: bool, v6: bool) -> Vec<IpRoute> {
    let mut routes = Vec::new();
    if v4 {
        routes.push(IpRoute::new(
            "0.0.0.0".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
            0,
        ));
    }
    if v6 {
        routes.push(IpRoute::new(
            "::".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            0,
        ));
    }
    routes
}

async fn serve_one_h2() {
    let (server_tls, cert) = tls_server(&["h2"]);
    let client_tls = tls_client(&cert, &["h2"]);
    let server_memory = memory(config("/.well-known/masque/ip/*/*/"), server_tls);
    let client_memory = memory(config("/.well-known/masque/ip/*/*/"), client_tls);
    let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
    let addr = server.local_addrs()[0];
    let client_task =
        tokio::spawn(async move { MasqueClient::connect(&dial(addr, client_memory)).await });
    let tunnel = server.accept().await.unwrap();
    let client_addr = "192.0.2.2".parse::<IpAddr>().unwrap();
    let prefix = IpPrefix::new(client_addr, 32).unwrap();
    tunnel
        .connectip()
        .advertise_route(&full_routes(true, true))
        .unwrap();
    let req = tunnel.connectip().receive_address_request().await.unwrap();
    req.respond(&[Some(prefix), None], &[]).unwrap();
    let client = client_task.await.unwrap().unwrap();
    assert_eq!(client.local_addrs(), vec![client_addr]);
    assert_eq!(client.max_packet_size(), 65535);
    let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
    let up = ipv4_packet(client_addr, remote, 17, 64, b"hello");
    assert_eq!(client.write_packet(&up).await.unwrap(), WriteResult::Sent);
    let mut buf = [0u8; 1500];
    let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[8], 63);
    assert_eq!(&buf[20..n], b"hello");
    let down = ipv4_packet(remote, client_addr, 17, 64, b"world");
    assert_eq!(tunnel.write_packet(&down).await.unwrap(), WriteResult::Sent);
    let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[20..n], b"world");
    client.close().await;
    tunnel.close().await;
    server.close().await;
}

#[tokio::test]
async fn masque_h2_connect_ip_handshake_and_packets() {
    timeout(LIMIT, serve_one_h2()).await.unwrap();
}

async fn serve_one_h3() {
    let (server_tls, cert) = tls_server(&[]);
    let client_tls = tls_client(&cert, &[]);
    let server_memory = memory(config("/connect-ip"), server_tls);
    let client_memory = memory(config("/connect-ip"), client_tls);
    let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
    let addr = server.local_addrs()[0];
    let client_task =
        tokio::spawn(async move { MasqueClient::connect(&dial(addr, client_memory)).await });
    let tunnel = server.accept().await.unwrap();
    let client_addr = "192.0.2.2".parse::<IpAddr>().unwrap();
    let prefix = IpPrefix::new(client_addr, 32).unwrap();
    tunnel
        .connectip()
        .advertise_route(&full_routes(true, true))
        .unwrap();
    let req = tunnel.connectip().receive_address_request().await.unwrap();
    req.respond(&[Some(prefix), None], &[]).unwrap();
    let client = client_task.await.unwrap().unwrap();
    assert_eq!(client.local_addrs(), vec![client_addr]);
    assert!(
        client.max_packet_size() >= 1280,
        "{}",
        client.max_packet_size()
    );
    let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
    let up = ipv4_packet(client_addr, remote, 17, 64, b"hello");
    assert_eq!(client.write_packet(&up).await.unwrap(), WriteResult::Sent);
    let mut buf = [0u8; 1500];
    let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[8], 63);
    assert_eq!(&buf[20..n], b"hello");
    let down = ipv4_packet(remote, client_addr, 17, 64, b"world");
    assert_eq!(tunnel.write_packet(&down).await.unwrap(), WriteResult::Sent);
    let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[20..n], b"world");
    client.close().await;
    tunnel.close().await;
    server.close().await;
}

#[tokio::test]
async fn masque_h3_connect_ip_handshake_and_packets() {
    timeout(LIMIT, serve_one_h3()).await.unwrap();
}

const WARP_PRIV: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze+hRANCAATYzRLqXGfy+KAMESSJPtz6Z1TE1s7ea+E73yKVyBCpf6WonS0qNgwMqaTWx8ntSyjT4ZnWYn8uaW1onDEKWw9I";
const WARP_PUB: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";

fn decode_b64(value: &str) -> Vec<u8> {
    xrustcore_util::base64::STANDARD.decode(value).unwrap()
}

fn warp_server_tls(alpn: &[&str]) -> tls::Config {
    let der = decode_b64(WARP_PRIV);
    let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(der.clone()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let params = rcgen::CertificateParams::new(vec!["loop.test".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    tls::Config {
        certificate: vec![tls::Certificate {
            certificate: cert.der().to_vec(),
            key: der,
            ..Default::default()
        }],
        next_protocol: alpn.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    }
}

fn warp_proto(host: Option<&str>, path: &str) -> masque::Config {
    masque::Config {
        host: host.unwrap_or_default().into(),
        path: path.into(),
        warp: Some(masque::Warp {
            private_key: decode_b64(WARP_PRIV),
            public_key: decode_b64(WARP_PUB),
            address: vec!["172.16.0.2/32".into(), "2606:4700:110:8a36::2/128".into()],
        }),
        ..Default::default()
    }
}

fn other_spki() -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let point = key.public_key_raw();
    assert_eq!(point.len(), 65);
    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    spki.extend_from_slice(point);
    spki
}

async fn serve_warp(use_h2: bool) {
    let alpn: &[&str] = if use_h2 { &["h2"] } else { &[] };
    let server_tls = warp_server_tls(alpn);
    let client_tls = tls::Config {
        server_name: "loop.test".into(),
        disable_system_root: true,
        next_protocol: alpn.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    };
    let server_memory = memory(
        masque::Config {
            path: "/".into(),
            ..Default::default()
        },
        server_tls,
    );
    let client_memory = memory(warp_proto(None, "/"), client_tls);
    let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
    let addr = server.local_addrs()[0];
    let client_task =
        tokio::spawn(async move { MasqueClient::connect(&dial(addr, client_memory)).await });
    let tunnel = timeout(Duration::from_secs(5), server.accept())
        .await
        .unwrap()
        .unwrap();
    let request = tunnel.request().unwrap();
    assert!(request.warp);
    assert_eq!(request.protocol, "cf-connect-ip");
    assert_eq!(request.path, "/");
    let v4 = IpPrefix::new("172.16.0.2".parse().unwrap(), 32).unwrap();
    let v6 = IpPrefix::new("2606:4700:110:8a36::2".parse().unwrap(), 128).unwrap();
    tunnel
        .connectip()
        .advertise_route(&full_routes(true, true))
        .unwrap();
    tunnel
        .connectip()
        .assign_addresses(Some(&[v4, v6]))
        .unwrap();
    let client = timeout(Duration::from_secs(5), client_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        client.local_addrs(),
        vec![
            "172.16.0.2".parse::<IpAddr>().unwrap(),
            "2606:4700:110:8a36::2".parse::<IpAddr>().unwrap()
        ]
    );
    let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
    let src = "172.16.0.2".parse::<IpAddr>().unwrap();
    let up = ipv4_packet(src, remote, 17, 64, b"warp-up");
    assert_eq!(client.write_packet(&up).await.unwrap(), WriteResult::Sent);
    let mut buf = [0u8; 1500];
    let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[20..n], b"warp-up");
    let down = ipv4_packet(remote, src, 17, 64, b"warp-down");
    assert_eq!(tunnel.write_packet(&down).await.unwrap(), WriteResult::Sent);
    let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[20..n], b"warp-down");
    client.close().await;
    tunnel.close().await;
    server.close().await;
}

#[tokio::test]
async fn masque_server_filter_rejects_requests_on_h2_and_h3() {
    timeout(LIMIT, async {
        for use_h2 in [true, false] {
            let alpn: &[&str] = if use_h2 { &["h2"] } else { &[] };
            let (server_tls, cert) = tls_server(alpn);
            let client_tls = tls_client(&cert, alpn);
            let server_memory = memory(config("/connect-ip"), server_tls);
            let client_memory = memory(config("/connect-ip"), client_tls);
            let filter: MasqueRequestFilter = std::sync::Arc::new(|request| {
                if request
                    .headers
                    .get("authorization")
                    .is_some_and(|value| value == "Basic dTpw")
                {
                    Ok(MasqueAccept::default())
                } else {
                    Err(MasqueReject::new(401).with_header("www-authenticate", "Basic realm=x"))
                }
            });
            let server = MasqueServer::listen_with_filter(&listen(server_memory), Some(filter))
                .await
                .unwrap();
            let addr = server.local_addrs()[0];
            let error = MasqueClient::connect(&dial(addr, client_memory))
                .await
                .err()
                .unwrap();
            assert!(
                matches!(error, TransportError::HttpStatus(401)),
                "{error:?}"
            );
            server.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_server_filter_reservation_follows_tunnel_on_h2_and_h3() {
    timeout(LIMIT, async {
        for alpn in [&["h2"][..], &["h3"][..]] {
            let server_memory = memory(config("/"), warp_server_tls(alpn));
            let client_memory = memory(
                warp_proto(None, "/"),
                tls::Config {
                    server_name: "loop.test".into(),
                    disable_system_root: true,
                    next_protocol: alpn.iter().map(|value| (*value).to_owned()).collect(),
                    ..Default::default()
                },
            );
            let slots = Arc::new(Semaphore::new(1));
            let filter: MasqueRequestFilter = Arc::new({
                let slots = slots.clone();
                move |_| {
                    slots
                        .clone()
                        .try_acquire_owned()
                        .map(MasqueAccept::with_data)
                        .map_err(|_| MasqueReject::new(503))
                }
            });
            let mut server = MasqueServer::listen_with_filter(&listen(server_memory), Some(filter))
                .await
                .unwrap();
            let dial = dial(server.local_addr().unwrap(), client_memory);

            // WARP skips the address capsule handshake, so the client sees
            // 200 while the tunnel is still queued in the listener.
            let client = MasqueClient::connect(&dial).await.unwrap();
            assert!(matches!(
                MasqueClient::connect(&dial).await,
                Err(TransportError::HttpStatus(503))
            ));
            let mut tunnel = server.accept().await.unwrap();
            assert!(tunnel.take_accept_data::<u8>().is_none());
            let permit = tunnel.take_accept_data::<OwnedSemaphorePermit>().unwrap();
            assert!(tunnel.take_accept_data::<OwnedSemaphorePermit>().is_none());
            drop(tunnel);
            assert_eq!(slots.available_permits(), 0);
            drop(permit);
            drop(client);

            let disconnected = MasqueClient::connect(&dial).await.unwrap();
            drop(disconnected);
            // Wait for the peer close to release the pending reservation,
            // without calling accept to discard the dead tunnel.
            drop(slots.acquire().await.unwrap());
            let client = MasqueClient::connect(&dial).await.unwrap();
            let mut tunnel = server.accept().await.unwrap();
            assert!(tunnel.take_accept_data::<OwnedSemaphorePermit>().is_some());
            drop(tunnel);
            drop(client);

            let pending = MasqueClient::connect(&dial).await.unwrap();
            assert_eq!(slots.available_permits(), 0);
            server.close().await;
            assert_eq!(slots.available_permits(), 1);
            drop(pending);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_server_filter_reservation_rolls_back_before_reply_on_shutdown() {
    timeout(LIMIT, async {
        for alpn in [&["h2"][..], &["h3"][..]] {
            let (server_tls, cert) = tls_server(alpn);
            let ctx = listen(memory(config("/connect-ip"), server_tls));
            let slots = Arc::new(Semaphore::new(1));
            let reserved = Arc::new(Notify::new());
            let filter: MasqueRequestFilter = Arc::new({
                let slots = slots.clone();
                let reserved = reserved.clone();
                let cancel = ctx.cancel.clone();
                move |_| {
                    let permit = slots.clone().try_acquire_owned().unwrap();
                    cancel.cancel();
                    reserved.notify_one();
                    Ok(MasqueAccept::with_data(permit))
                }
            });
            let mut server = MasqueServer::listen_with_filter(&ctx, Some(filter))
                .await
                .unwrap();
            let dial = dial(
                server.local_addr().unwrap(),
                memory(config("/connect-ip"), tls_client(&cert, alpn)),
            );
            let client = tokio::spawn(async move { MasqueClient::connect(&dial).await });
            reserved.notified().await;
            assert!(matches!(
                server.accept().await,
                Err(TransportError::Cancelled)
            ));
            drop(slots.acquire().await.unwrap());
            server.close().await;
            assert!(client.await.unwrap().is_err());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_warp_h2_and_h3() {
    timeout(LIMIT, serve_warp(true)).await.unwrap();
    timeout(LIMIT, serve_warp(false)).await.unwrap();
}

#[tokio::test]
async fn masque_warp_rejects_wrong_server_key() {
    timeout(LIMIT, async {
        let alpn: &[&str] = &["h2"];
        let server_memory = memory(
            masque::Config {
                path: "/".into(),
                ..Default::default()
            },
            warp_server_tls(alpn),
        );
        let client_tls = tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            next_protocol: vec!["h2".into()],
            ..Default::default()
        };
        let mut proto = warp_proto(None, "/");
        proto.warp.as_mut().unwrap().public_key = other_spki();
        let client_memory = memory(proto, client_tls);
        let server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
        let addr = server.local_addrs()[0];
        let result = MasqueClient::connect(&dial(addr, client_memory)).await;
        assert!(result.is_err());
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_path_mismatch_and_headers() {
    timeout(LIMIT, async {
        for use_h2 in [true, false] {
            let alpn: &[&str] = if use_h2 { &["h2"] } else { &[] };
            let (server_tls, cert) = tls_server(alpn);
            let client_tls = tls_client(&cert, alpn);
            let server_memory = memory(config("/expected"), server_tls);
            let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
            let addr = server.local_addrs()[0];
            for client_path in ["/wrong", "/expected/extra"] {
                let client_memory = memory(config(client_path), client_tls.clone());
                let result = MasqueClient::connect(&dial(addr, client_memory)).await;
                match result {
                    Err(xrustcore_transport::TransportError::HttpStatus(404)) => {}
                    Err(other) => panic!("unexpected error: {other:?}"),
                    Ok(_) => panic!("path mismatch accepted"),
                }
            }
            let mut headers = std::collections::HashMap::new();
            headers.insert("Authorization".into(), "Basic dTpw".into());
            headers.insert("X-Test".into(), "value".into());
            let client_memory = memory(
                masque::Config {
                    path: "/expected".into(),
                    headers,
                    ..Default::default()
                },
                client_tls,
            );
            let client_task =
                tokio::spawn(
                    async move { MasqueClient::connect(&dial(addr, client_memory)).await },
                );
            let tunnel = timeout(Duration::from_secs(5), server.accept())
                .await
                .unwrap()
                .unwrap();
            let request = tunnel.request().unwrap();
            assert_eq!(request.path, "/expected");
            assert_eq!(request.headers.get("authorization").unwrap(), "Basic dTpw");
            assert_eq!(request.headers.get("x-test").unwrap(), "value");
            let ua = request.headers.get("user-agent").unwrap().to_str().unwrap();
            assert!(ua.starts_with("Mozilla/5.0"), "{ua}");
            let req = tunnel.connectip().receive_address_request().await.unwrap();
            let v4 = IpPrefix::new("192.0.2.2".parse().unwrap(), 32).unwrap();
            req.respond(&[Some(v4), None], &[]).unwrap();
            let client = timeout(Duration::from_secs(5), client_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            client.close().await;
            tunnel.close().await;
            server.close().await;
        }
    })
    .await
    .unwrap();
}

async fn connect_pair(
    use_h2: bool,
    server_path: &str,
    client_path: &str,
) -> (
    MasqueServer,
    xrustcore_transport::masque::MasqueConn,
    xrustcore_transport::masque::MasqueConn,
    IpAddr,
) {
    let alpn: &[&str] = if use_h2 { &["h2"] } else { &[] };
    let (server_tls, cert) = tls_server(alpn);
    let client_tls = tls_client(&cert, alpn);
    let server_memory = memory(config(server_path), server_tls);
    let client_memory = memory(config(client_path), client_tls);
    let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
    let addr = server.local_addrs()[0];
    let client_task =
        tokio::spawn(async move { MasqueClient::connect(&dial(addr, client_memory)).await });
    let tunnel = timeout(Duration::from_secs(5), server.accept())
        .await
        .unwrap()
        .unwrap();
    let client_ip = "192.0.2.2".parse::<IpAddr>().unwrap();
    let prefix = IpPrefix::new(client_ip, 32).unwrap();
    tunnel
        .connectip()
        .advertise_route(&full_routes(true, true))
        .unwrap();
    let req = tunnel.connectip().receive_address_request().await.unwrap();
    req.respond(&[Some(prefix), None], &[]).unwrap();
    let client = timeout(Duration::from_secs(5), client_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    (server, tunnel, client, client_ip)
}

fn seq_packet(src: IpAddr, dst: IpAddr, seq: usize, payload: usize) -> Vec<u8> {
    let mut data = vec![0u8; payload];
    if data.len() >= 2 {
        data[0] = (seq >> 8) as u8;
        data[1] = seq as u8;
    }
    ipv4_packet(src, dst, 17, 64, &data)
}

#[tokio::test]
async fn masque_h2_burst_and_large_packets() {
    timeout(LIMIT, async {
        let (server, tunnel, client, client_ip) =
            connect_pair(true, "/connect-ip", "/connect-ip").await;
        let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
        const N: usize = 200;
        let up = async {
            for i in 0..N {
                let packet = seq_packet(client_ip, remote, i, 1000);
                assert_eq!(
                    client.write_packet(&packet).await.unwrap(),
                    WriteResult::Sent
                );
            }
        };
        let up_rx = async {
            let mut buf = [0u8; 2048];
            for i in 0..N {
                let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 1020);
                assert_eq!((usize::from(buf[20]) << 8) | usize::from(buf[21]), i);
            }
        };
        let down = async {
            for i in 0..N {
                let packet = seq_packet(remote, client_ip, i, 1000);
                assert_eq!(
                    tunnel.write_packet(&packet).await.unwrap(),
                    WriteResult::Sent
                );
            }
        };
        let down_rx = async {
            let mut buf = [0u8; 2048];
            for i in 0..N {
                let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 1020);
                assert_eq!((usize::from(buf[20]) << 8) | usize::from(buf[21]), i);
            }
        };
        tokio::join!(up, up_rx, down, down_rx);

        let mut big = vec![0u8; 65_536];
        let packet = seq_packet(client_ip, remote, 7, 59_980);
        assert_eq!(packet.len(), 60_000);
        assert_eq!(
            client.write_packet(&packet).await.unwrap(),
            WriteResult::Sent
        );
        let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut big))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 60_000);
        assert_eq!(big[8], 63);
        assert_eq!(&big[20..n], &packet[20..]);
        let reply = seq_packet(remote, client_ip, 8, 59_980);
        assert_eq!(
            tunnel.write_packet(&reply).await.unwrap(),
            WriteResult::Sent
        );
        let n = timeout(Duration::from_secs(5), client.read_packet(&mut big))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 60_000);
        client.close().await;
        tunnel.close().await;
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_h3_burst_and_packet_too_big() {
    timeout(LIMIT, async {
        let (server, tunnel, client, client_ip) =
            connect_pair(false, "/connect-ip", "/connect-ip").await;
        let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
        const N: usize = 64;
        let up = async {
            for i in 0..N {
                let packet = seq_packet(client_ip, remote, i, 1000);
                assert_eq!(
                    client.write_packet(&packet).await.unwrap(),
                    WriteResult::Sent
                );
            }
        };
        let up_rx = async {
            let mut seen = [false; N];
            let mut buf = [0u8; 2048];
            for _ in 0..N {
                let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 1020);
                let seq = (usize::from(buf[20]) << 8) | usize::from(buf[21]);
                assert!(seq < N, "seq {seq}");
                assert!(!seen[seq], "duplicate {seq}");
                seen[seq] = true;
            }
            assert!(seen.iter().all(|s| *s));
        };
        let down = async {
            for i in 0..N {
                let packet = seq_packet(remote, client_ip, i, 1000);
                assert_eq!(
                    tunnel.write_packet(&packet).await.unwrap(),
                    WriteResult::Sent
                );
            }
        };
        let down_rx = async {
            let mut seen = [false; N];
            let mut buf = [0u8; 2048];
            for _ in 0..N {
                let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 1020);
                let seq = (usize::from(buf[20]) << 8) | usize::from(buf[21]);
                assert!(seq < N, "seq {seq}");
                assert!(!seen[seq], "duplicate {seq}");
                seen[seq] = true;
            }
            assert!(seen.iter().all(|s| *s));
        };
        tokio::join!(up, up_rx, down, down_rx);

        let mtu = client.max_packet_size();
        assert!((1280..65_535).contains(&mtu), "mtu {mtu}");
        let too_big = seq_packet(client_ip, remote, 0, mtu + 1 - 20);
        assert_eq!(too_big.len(), mtu + 1);
        let icmp = match client.write_packet(&too_big).await.unwrap() {
            WriteResult::PacketTooBig(icmp) => icmp,
            other => panic!("expected PacketTooBig, got {other:?}"),
        };
        assert_eq!(icmp[0] >> 4, 4);
        assert_eq!(icmp[9], 1);
        assert_eq!(&icmp[12..16], &[198, 51, 100, 1]);
        assert_eq!(&icmp[16..20], &[192, 0, 2, 2]);
        let icmp_msg = &icmp[20..];
        assert_eq!(&icmp_msg[..2], &[3, 4]);
        assert_eq!(
            u32::from_be_bytes(icmp_msg[4..8].try_into().unwrap()),
            mtu as u32
        );
        assert_eq!(icmp_msg.len(), 4 + 4 + 28);

        let exact = seq_packet(client_ip, remote, 1, mtu - 20);
        assert_eq!(exact.len(), mtu);
        assert_eq!(
            client.write_packet(&exact).await.unwrap(),
            WriteResult::Sent
        );
        let mut buf = vec![0u8; mtu + 10];
        let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, mtu);
        client.close().await;
        tunnel.close().await;
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[allow(deprecated)]
async fn masque_bad_certificate_and_server_alpn_mismatch() {
    timeout(LIMIT, async {
        // H2 bad certificate.
        let (server_tls, _cert) = tls_server(&["h2"]);
        let (_, other_cert) = tls_server(&["h2"]);
        let server_memory = memory(config("/connect-ip"), server_tls);
        let server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
        let addr = server.local_addrs()[0];
        let client_memory = memory(config("/connect-ip"), tls_client(&other_cert, &["h2"]));
        let err = MasqueClient::connect(&dial(addr, client_memory)).await;
        match err {
            Err(xrustcore_transport::TransportError::TlsHandshake(_)) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("bad certificate accepted"),
        }
        server.close().await;

        // H3 bad certificate.
        let (server_tls, _cert) = tls_server(&[]);
        let (_, other_cert) = tls_server(&[]);
        let server_memory = memory(config("/connect-ip"), server_tls);
        let server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
        let addr = server.local_addrs()[0];
        let client_memory = memory(config("/connect-ip"), tls_client(&other_cert, &[]));
        let err = MasqueClient::connect(&dial(addr, client_memory)).await;
        assert!(err.is_err());
        server.close().await;

        // Raw TCP TLS client offering h3 to an h2-only listener fails ALPN.
        let (server_tls, cert) = tls_server(&["h2"]);
        let server_memory = memory(config("/connect-ip"), server_tls);
        let server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
        let addr = server.local_addrs()[0];
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(cert))
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h3".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("loop.test").unwrap();
        assert!(connector.connect(name, tcp).await.is_err());
        server.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_close_timeout_and_cancel() {
    timeout(LIMIT, async {
        // H2 close.
        let (server, tunnel, client, _) = connect_pair(true, "/connect-ip", "/connect-ip").await;
        client.close().await;
        let mut buf = [0u8; 1500];
        let err = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.is_closed(), "{err:?}");
        tunnel.close().await;
        server.close().await;

        // H3 close.
        let (server, tunnel, client, _) = connect_pair(false, "/connect-ip", "/connect-ip").await;
        client.close().await;
        let err = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.is_closed(), "{err:?}");
        tunnel.close().await;
        server.close().await;

        // H3 handshake timeout against a silent UDP socket.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = blackhole.local_addr().unwrap();
        let alpn: &[&str] = &[];
        let (_, cert) = tls_server(alpn);
        let client_memory = memory(config("/connect-ip"), tls_client(&cert, alpn));
        let mut ctx = dial(addr, client_memory.clone());
        ctx.timeout = Duration::from_millis(300);
        let err = MasqueClient::connect(&ctx).await;
        match err {
            Err(xrustcore_transport::TransportError::TimedOut(_)) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("timeout not enforced"),
        }

        // Cancellation while connecting.
        let ctx = dial(addr, client_memory);
        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });
        let err = MasqueClient::connect(&ctx).await;
        match err {
            Err(xrustcore_transport::TransportError::Cancelled) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("cancel not enforced"),
        }
        drop(blackhole);

        // H2 handshake timeout against a silent TCP listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(socket);
        });
        let alpn: &[&str] = &["h2"];
        let (_, cert) = tls_server(alpn);
        let client_memory = memory(config("/connect-ip"), tls_client(&cert, alpn));
        let mut ctx = dial(addr, client_memory);
        ctx.timeout = Duration::from_millis(300);
        let err = MasqueClient::connect(&ctx).await;
        match err {
            Err(xrustcore_transport::TransportError::TimedOut(_)) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("timeout not enforced"),
        }
        hold.abort();
    })
    .await
    .unwrap();
}

async fn free_dual_port() -> u16 {
    for _ in 0..64 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
        drop(tcp);
    }
    panic!("no free port");
}

#[tokio::test]
async fn masque_server_dual_h2_h3_same_port() {
    timeout(LIMIT, async {
        let port = free_dual_port().await;
        let alpn = ["h2", "h3"];
        let (server_tls, cert) = tls_server(&alpn);
        let server_memory = memory(config("/connect-ip"), server_tls);
        let listen_ctx = ListenContext::new(
            format!("127.0.0.1:{port}").parse().unwrap(),
            Arc::new(server_memory),
            CancellationToken::new(),
        );
        let mut server = MasqueServer::listen(&listen_ctx).await.unwrap();
        assert_eq!(server.local_addrs().len(), 2);
        assert!(server.local_addrs().iter().all(|a| a.port() == port));

        for use_h2 in [true, false] {
            let client_alpn: &[&str] = if use_h2 { &["h2"] } else { &["h3"] };
            let client_memory = memory(config("/connect-ip"), tls_client(&cert, client_alpn));
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let client_task =
                tokio::spawn(
                    async move { MasqueClient::connect(&dial(addr, client_memory)).await },
                );
            let tunnel = timeout(Duration::from_secs(5), server.accept())
                .await
                .unwrap()
                .unwrap();
            let client_ip = "192.0.2.2".parse::<IpAddr>().unwrap();
            let prefix = IpPrefix::new(client_ip, 32).unwrap();
            tunnel
                .connectip()
                .advertise_route(&full_routes(true, false))
                .unwrap();
            let req = tunnel.connectip().receive_address_request().await.unwrap();
            req.respond(&[Some(prefix), None], &[]).unwrap();
            let client = timeout(Duration::from_secs(5), client_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let remote = "198.51.100.1".parse::<IpAddr>().unwrap();
            let packet = ipv4_packet(client_ip, remote, 17, 64, b"dual");
            assert_eq!(
                client.write_packet(&packet).await.unwrap(),
                WriteResult::Sent
            );
            let mut buf = [0u8; 1500];
            let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[20..n], b"dual");
            client.close().await;
            tunnel.close().await;
        }
        server.close().await;
    })
    .await
    .unwrap();
}

fn go_helper() -> Option<PathBuf> {
    std::env::var_os("XRUSTCORE_GO_MASQUE_HELPER").map(PathBuf::from)
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_MASQUE_HELPER pointing to the Go interop helper"]
async fn go_interop_rust_server_go_client() {
    timeout(LIMIT, async {
        let Some(helper) = go_helper() else {
            eprintln!("skipping Go interop: XRUSTCORE_GO_MASQUE_HELPER is not set");
            return;
        };
        for (proto, alpn) in [("h2", "h2"), ("h3", "h3")] {
            let (server_tls, cert) = tls_server(&[alpn]);
            let dir = tempfile::tempdir().unwrap();
            let cert_path = dir.path().join("server.der");
            std::fs::write(&cert_path, &cert).unwrap();
            let server_memory = memory(config("/connect-ip"), server_tls);
            let mut server = MasqueServer::listen(&listen(server_memory)).await.unwrap();
            let port = server.local_addrs()[0].port();
            let child = Command::new(&helper)
                .args(["client", proto, "127.0.0.1", &port.to_string()])
                .arg(&cert_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let tunnel = timeout(Duration::from_secs(10), server.accept())
                .await
                .unwrap()
                .unwrap();
            let client_ip: IpAddr = "192.0.2.2".parse().unwrap();
            let prefix = IpPrefix::new(client_ip, 32).unwrap();
            tunnel
                .connectip()
                .advertise_route(&full_routes(true, true))
                .unwrap();
            let req = timeout(
                Duration::from_secs(5),
                tunnel.connectip().receive_address_request(),
            )
            .await
            .unwrap()
            .unwrap();
            req.respond(&[Some(prefix), None], &[]).unwrap();
            let mut buf = [0u8; 1500];
            let n = timeout(Duration::from_secs(5), tunnel.read_packet(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf[8], 63, "{proto}: TTL");
            assert_eq!(&buf[20..n], b"ping", "{proto}: payload");
            let reply = ipv4_packet("198.51.100.1".parse().unwrap(), client_ip, 17, 64, b"pong");
            assert_eq!(
                tunnel.write_packet(&reply).await.unwrap(),
                WriteResult::Sent,
                "{proto}: reply"
            );
            let output = timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(move || child.wait_with_output().unwrap()),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                output.status.success(),
                "{proto}: helper failed: {:?}\nstderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("OK"), "{proto}: stdout: {stdout}");
            tunnel.close().await;
            server.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_MASQUE_HELPER pointing to the Go interop helper"]
async fn go_interop_go_server_rust_client() {
    timeout(LIMIT, async {
        let Some(helper) = go_helper() else {
            eprintln!("skipping Go interop: XRUSTCORE_GO_MASQUE_HELPER is not set");
            return;
        };
        for (proto, alpn) in [("h2", "h2"), ("h3", "h3")] {
            let dir = tempfile::tempdir().unwrap();
            let cert_path = dir.path().join("server.der");
            let mut child = Command::new(&helper)
                .args(["server", proto])
                .arg(&cert_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let (reader, line) = timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    let mut reader = BufReader::new(stdout);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    (reader, line)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            let port: u16 = line
                .strip_prefix("PORT ")
                .unwrap_or_else(|| panic!("{proto}: unexpected helper output: {line:?}"))
                .trim()
                .parse()
                .unwrap();
            let cert = std::fs::read(&cert_path).unwrap();
            let client_memory = memory(config("/connect-ip"), tls_client(&cert, &[alpn]));
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let client = MasqueClient::connect(&dial(addr, client_memory))
                .await
                .unwrap();
            let client_ip: IpAddr = "192.0.2.2".parse().unwrap();
            assert_eq!(client.local_addrs(), vec![client_ip], "{proto}: local");
            let up = ipv4_packet(client_ip, "198.51.100.1".parse().unwrap(), 17, 64, b"ping");
            assert_eq!(
                client.write_packet(&up).await.unwrap(),
                WriteResult::Sent,
                "{proto}: ping"
            );
            let mut buf = [0u8; 1500];
            let n = timeout(Duration::from_secs(5), client.read_packet(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[20..n], b"pong", "{proto}: payload");
            client.close().await;
            let _reader = reader;
            let status = timeout(
                Duration::from_secs(10),
                tokio::task::spawn_blocking(move || child.wait().unwrap()),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(status.success(), "{proto}: helper server failed: {status}");
        }
    })
    .await
    .unwrap();
}
