use std::{net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    vless::{
        Addons, RequestCommand, RequestHeader, Uuid, VLESS_VERSION, VlessClientConfig,
        VlessServerConfig, VlessStream, VlessUser, XRV_FLOW,
        client::connect_vless_with_flow_optimistic,
        connect_vless_udp, connect_vless_with_flow, decode_request_header, encode_request_header,
        encryption::{Client as EncryptionClient, EncryptionConfig, Server as EncryptionServer},
        handle_vless,
        vision::{TestSeed, wrap_server},
    },
};

const WAIT: Duration = Duration::from_secs(10);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const X_PUBLIC: &str = "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20";
const MIN_PAD: &str = "100-35-35";

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn vision_user() -> VlessUser {
    VlessUser::new(user_id()).with_flow(XRV_FLOW)
}

fn plain_user() -> VlessUser {
    VlessUser::new(user_id())
}

fn vision_server_config() -> VlessServerConfig {
    VlessServerConfig::new([vision_user()])
}

fn plain_server_config() -> VlessServerConfig {
    VlessServerConfig::new([plain_user()])
}

fn vision_client_config() -> VlessClientConfig {
    VlessClientConfig::new(user_id()).with_flow(XRV_FLOW)
}

#[tokio::test]
async fn vision_optimistic_uplink_precedes_response_header() {
    timeout(WAIT, async {
        let target = tcp_destination("127.0.0.1:9".parse().unwrap());
        let mut expected = Vec::new();
        encode_request_header(
            &RequestHeader {
                version: VLESS_VERSION,
                uuid: user_id(),
                addons: Addons {
                    flow: XRV_FLOW.into(),
                    ..Addons::default()
                },
                command: RequestCommand::Tcp,
                destination: target.clone(),
            },
            &mut expected,
        )
        .unwrap();
        let (io, mut peer) = tokio::io::duplex(8192);
        let server = async {
            let mut request = vec![0; expected.len()];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            let mut vision = wrap_server(peer, user_id().into_bytes(), TestSeed::DEFAULT);
            let mut data = [0; 5];
            vision.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
            let mut peer = vision.into_inner();
            peer.write_all(&[VLESS_VERSION, 0]).await.unwrap();
            let mut vision = wrap_server(peer, user_id().into_bytes(), TestSeed::DEFAULT);
            vision.write_all(b"world").await.unwrap();
            vision.shutdown().await.unwrap();
        };
        let client = async {
            let config = vision_client_config();
            let mut vision = connect_vless_with_flow_optimistic(io, &config, target, WAIT)
                .await
                .unwrap();
            assert!(vision.is_vision());
            vision.write_all(b"hello").await.unwrap();
            vision.flush().await.unwrap();
            let mut answer = Vec::new();
            vision.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"world");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

fn plain_client_config() -> VlessClientConfig {
    VlessClientConfig::new(user_id())
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn spawn_echo_after_eof(
    listener: TcpListener,
    connections: usize,
) -> JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let mut workers = Vec::new();
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().await.unwrap();
            workers.push(tokio::spawn(async move {
                let mut payload = Vec::new();
                stream.read_to_end(&mut payload).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                payload
            }));
        }
        let mut payloads = Vec::new();
        for worker in workers {
            payloads.push(worker.await.unwrap());
        }
        payloads
    })
}

async fn spawn_echo_chunked(listener: TcpListener, connections: usize) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut workers = Vec::new();
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().await.unwrap();
            workers.push(tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        stream.shutdown().await.unwrap();
                        break;
                    }
                    stream.write_all(&buffer[..read]).await.unwrap();
                }
            }));
        }
        for worker in workers {
            worker.await.unwrap();
        }
    })
}

fn spawn_proxy_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: VlessServerConfig,
    connections: usize,
) -> JoinHandle<Vec<Result<(), ProxyError>>>
where
    C: Connector + 'static,
{
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (stream, _) = listener.accept().await.unwrap();
            let connector = Arc::clone(&connector);
            let config = config.clone();
            workers.push(tokio::spawn(async move {
                handle_vless(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    })
}

struct ForbiddenConnector;

#[async_trait]
impl Connector for ForbiddenConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
        Err(ProxyError::Unsupported("dial called"))
    }
}

struct InspectingConnector {
    target: SocketAddr,
    peek: usize,
}

#[async_trait]
impl Connector for InspectingConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
        Err(ProxyError::Unsupported("connect without payload"))
    }

    fn inspects_payload(&self) -> bool {
        true
    }

    async fn connect_with_payload(
        &self,
        _dest: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        let mut peeked = vec![0u8; self.peek];
        uplink.read_exact(&mut peeked).await?;
        prefix.extend_from_slice(&peeked);
        let stream = TcpStream::connect(self.target).await?;
        Ok(Box::new(stream))
    }
}

fn request_header(command: RequestCommand, flow: &str, destination: Destination) -> Vec<u8> {
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons {
            flow: flow.to_owned(),
            seed: Vec::new(),
        },
        command,
        destination,
    };
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    wire
}

async fn run_rejected_header<C: Connector + 'static>(
    header: &[u8],
    config: VlessServerConfig,
    connector: Arc<C>,
) -> (Vec<u8>, Result<(), ProxyError>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(proxy, connector, config, 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert_eq!(results.len(), 1);
    (reply, results.into_iter().next().unwrap())
}

#[allow(deprecated)]
async fn start_tls_echo(
    cert: &CertifiedKey<KeyPair>,
    versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider);
    let builder = match versions {
        Some(versions) => builder.with_protocol_versions(versions).unwrap(),
        None => builder.with_safe_default_protocol_versions().unwrap(),
    };
    let server_config = builder
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = vec![0u8; 16384];
                loop {
                    match tls.read(&mut buffer).await {
                        Ok(0) => {
                            let _ = tls.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if tls.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (address, task)
}

#[allow(deprecated)]
fn tls_client_config(
    cert: &CertifiedKey<KeyPair>,
    versions: Option<&[&'static rustls::SupportedProtocolVersion]>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = match versions {
        Some(versions) => builder.with_protocol_versions(versions).unwrap(),
        None => builder.with_safe_default_protocol_versions().unwrap(),
    };
    builder.with_root_certificates(roots).with_no_client_auth()
}

#[tokio::test]
async fn vless_vision_tcp_echo_large_chunks_and_half_close() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config().with_testseed([900, 500, 900, 256]),
        1,
    );

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let config = vision_client_config().with_testseed([20, 7, 10, 3]);
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(raw, &config, tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(client.is_vision());
    assert!(client.state().is_some());

    let sizes = [1usize, 5, 1200, 8192, 9000, 4096, 25000];
    let mut payload = Vec::new();
    for (index, size) in sizes.into_iter().enumerate() {
        let chunk: Vec<u8> = (0..size).map(|i| ((i + index * 17) % 251) as u8).collect();
        payload.extend_from_slice(&chunk);
        timeout(WAIT, client.write_all(&chunk))
            .await
            .unwrap()
            .unwrap();
    }
    timeout(WAIT, client.flush()).await.unwrap().unwrap();
    // Plain non-TLS traffic ends padding early (Go 8-packet budget).
    assert!(
        !client.state().unwrap().outbound.is_padding,
        "plain Vision writer should have sent End after enough packets"
    );
    assert!(!client.is_vision_writer_direct());
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();

    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);

    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    let echoed = timeout(WAIT, echo).await.unwrap().unwrap();
    assert_eq!(echoed, vec![payload]);
}

#[tokio::test]
async fn vless_vision_interactive_chunked_echo_multiple_messages() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config(),
        1,
    );

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(raw, &vision_client_config(), tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();

    for (index, size) in [5usize, 17, 900, 5000, 12000].into_iter().enumerate() {
        let message: Vec<u8> = (0..size)
            .map(|i| ((i * 13 + index * 7) % 251) as u8)
            .collect();
        timeout(WAIT, client.write_all(&message))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, client.flush()).await.unwrap().unwrap();
        let mut reply = vec![0u8; message.len()];
        timeout(WAIT, client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, message);
    }
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();

    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    timeout(WAIT, echo).await.unwrap().unwrap();
}

#[tokio::test]
async fn vless_vision_inner_tls13_switches_direct_and_relays() {
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (target_addr, tls_target) = start_tls_echo(&cert, None).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config(),
        1,
    );

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let vless = timeout(
        WAIT,
        connect_vless_with_flow(raw, &vision_client_config(), tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    let connector = TlsConnector::from(Arc::new(tls_client_config(&cert, None)));
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = timeout(WAIT, connector.connect(server_name, vless))
        .await
        .unwrap()
        .unwrap();

    let first = b"hello over inner TLS 1.3";
    timeout(WAIT, tls.write_all(first)).await.unwrap().unwrap();
    timeout(WAIT, tls.flush()).await.unwrap().unwrap();
    let mut reply = vec![0u8; first.len()];
    timeout(WAIT, tls.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, first);

    let vless_ref: &VlessStream<TcpStream> = tls.get_ref().0;
    let state = vless_ref.state().unwrap();
    assert!(state.is_tls);
    assert!(state.is_tls12_or_above);
    assert!(state.enable_xtls);
    assert!(vless_ref.is_vision_writer_direct());
    assert!(vless_ref.is_vision_reader_direct());
    assert!(!state.outbound.is_padding);

    // Large transfer after the Vision Direct switch, with concurrent read.
    let large: Vec<u8> = (0..48_000u32).map(|i| ((i * 29) % 251) as u8).collect();
    let expected = large.clone();
    let expected_len = expected.len();
    let (mut read_half, mut write_half) = tokio::io::split(tls);
    let writer = tokio::spawn(async move {
        for chunk in large.chunks(4096) {
            write_half.write_all(chunk).await.unwrap();
        }
        write_half.flush().await.unwrap();
        write_half.shutdown().await.unwrap();
    });
    let reader = tokio::spawn(async move {
        let mut got = vec![0u8; expected_len];
        read_half.read_exact(&mut got).await.unwrap();
        got
    });
    timeout(WAIT, writer).await.unwrap().unwrap();
    let got = timeout(WAIT, reader).await.unwrap().unwrap();
    assert_eq!(got, expected);

    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    tls_target.abort();
}

#[tokio::test]
async fn vless_vision_inner_tls12_uses_end_without_direct_switch() {
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let versions: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let (target_addr, tls_target) = start_tls_echo(&cert, Some(versions)).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config(),
        1,
    );

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let vless = timeout(
        WAIT,
        connect_vless_with_flow(raw, &vision_client_config(), tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    let connector = TlsConnector::from(Arc::new(tls_client_config(&cert, Some(versions))));
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls = timeout(WAIT, connector.connect(server_name, vless))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );

    let payload: Vec<u8> = (0..16_000u32).map(|i| ((i * 11) % 251) as u8).collect();
    let expected = payload.clone();
    let expected_len = expected.len();
    let (mut read_half, mut write_half) = tokio::io::split(tls);
    let writer = tokio::spawn(async move {
        write_half.write_all(&payload).await.unwrap();
        write_half.flush().await.unwrap();
        write_half.shutdown().await.unwrap();
    });
    let reader = tokio::spawn(async move {
        let mut got = vec![0u8; expected_len];
        read_half.read_exact(&mut got).await.unwrap();
        got
    });
    timeout(WAIT, writer).await.unwrap().unwrap();
    let got = timeout(WAIT, reader).await.unwrap().unwrap();
    assert_eq!(got, expected);

    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    tls_target.abort();
}

#[tokio::test]
async fn vless_vision_inner_plain_http() {
    let http = listener().await;
    let http_addr = http.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        let (mut stream, _) = http.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        assert!(
            String::from_utf8_lossy(&request).starts_with("GET / HTTP/1.1\r\n"),
            "unexpected request: {request:?}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config(),
        1,
    );

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(raw, &vision_client_config(), tcp_destination(http_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"\r\n\r\nok"));
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();

    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    timeout(WAIT, http_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn vless_vision_flow_mismatch_invalid_flow_and_unsupported_commands() {
    // Client sends Vision but the server user is plain.
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(ForbiddenConnector),
        plain_server_config(),
        1,
    );
    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let result = timeout(
        WAIT,
        connect_vless_with_flow(
            raw,
            &vision_client_config(),
            "tcp:127.0.0.1:9".parse().unwrap(),
        ),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(
        matches!(&results[0], Err(ProxyError::Unsupported("VLESS flow"))),
        "{results:?}"
    );

    // Client sends plain flow but the server user requires Vision.
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(ForbiddenConnector),
        vision_server_config(),
        1,
    );
    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let result = timeout(
        WAIT,
        connect_vless_with_flow(
            raw,
            &plain_client_config(),
            "tcp:127.0.0.1:9".parse().unwrap(),
        ),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(
        matches!(&results[0], Err(ProxyError::Unsupported("VLESS flow"))),
        "{results:?}"
    );

    // Server user with outbound-only -udp443 flow is rejected as inbound flow.
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let bad_user = VlessUser::new(user_id()).with_flow("xtls-rprx-vision-udp443");
    let server = spawn_proxy_server(
        proxy,
        Arc::new(ForbiddenConnector),
        VlessServerConfig::new([bad_user]),
        1,
    );
    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let result = timeout(
        WAIT,
        connect_vless_with_flow(
            raw,
            &vision_client_config(),
            "tcp:127.0.0.1:9".parse().unwrap(),
        ),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(
        matches!(&results[0], Err(ProxyError::Unsupported("VLESS flow"))),
        "{results:?}"
    );

    // Invalid client flow string is rejected before writing.
    let (client_io, mut peer) = tokio::io::duplex(128);
    let config = VlessClientConfig::new(user_id()).with_flow("xtls-rprx-direct");
    let result =
        connect_vless_with_flow(client_io, &config, "tcp:127.0.0.1:9".parse().unwrap()).await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );

    // Vision UDP direction is rejected before writing on the client.
    let (client_io, mut peer) = tokio::io::duplex(128);
    let result = connect_vless_with_flow(
        client_io,
        &vision_client_config(),
        "udp:127.0.0.1:53".parse().unwrap(),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );

    // Raw wire unknown flow string ("other-flow" inside Addons).
    let mut unknown_addons = vec![VLESS_VERSION];
    unknown_addons.extend_from_slice(user_id().as_bytes());
    unknown_addons.push(7);
    unknown_addons.extend_from_slice(&[0x0a, 0x05, b'o', b't', b'h', b'e', b'r']);
    unknown_addons.push(RequestCommand::Tcp.as_u8());
    unknown_addons.extend_from_slice(&[0, 9, 1, 127, 0, 0, 1]);
    let (reply, result) = run_rejected_header(
        &unknown_addons,
        plain_server_config(),
        Arc::new(ForbiddenConnector),
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));

    // Vision request with Mux, UDP and Rvs commands is rejected before dial.
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let mux_header = request_header(RequestCommand::Mux, XRV_FLOW, target.clone());
    let (reply, result) = run_rejected_header(
        &mux_header,
        vision_server_config(),
        Arc::new(ForbiddenConnector),
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("VLESS flow with mux"))
    ));

    let udp_header = request_header(
        RequestCommand::Udp,
        XRV_FLOW,
        "udp:127.0.0.1:443".parse().unwrap(),
    );
    let (reply, result) = run_rejected_header(
        &udp_header,
        vision_server_config(),
        Arc::new(ForbiddenConnector),
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("VLESS flow with UDP"))
    ));

    let rvs_header = request_header(RequestCommand::Rvs, XRV_FLOW, target);
    let (reply, result) = run_rejected_header(
        &rvs_header,
        vision_server_config(),
        Arc::new(ForbiddenConnector),
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("VLESS flow with reverse"))
    ));

    // Vision UDP client helper still rejects a non-empty flow before writing.
    let (client_io, mut peer) = tokio::io::duplex(128);
    let result = connect_vless_udp(
        client_io,
        &vision_client_config(),
        "udp:127.0.0.1:53".parse().unwrap(),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );
}

#[tokio::test]
async fn vless_vision_udp443_alias_sends_canonical_wire_flow_and_multiple_clients() {
    // Wire check: xtls-rprx-vision-udp443 normalizes to xtls-rprx-vision.
    let fake = listener().await;
    let fake_addr = fake.local_addr().unwrap();
    let fake_task = tokio::spawn(async move {
        let (mut stream, _) = fake.accept().await.unwrap();
        let mut prefix = vec![0u8; 18];
        stream.read_exact(&mut prefix).await.unwrap();
        let addons_len = usize::from(prefix[17]);
        let mut header = prefix;
        let mut rest = vec![0u8; addons_len + 8];
        stream.read_exact(&mut rest).await.unwrap();
        header.extend_from_slice(&rest);
        let (decoded, consumed) = decode_request_header(&header).unwrap();
        assert_eq!(consumed, header.len());
        assert_eq!(decoded.addons.flow, XRV_FLOW);
        assert_eq!(decoded.command, RequestCommand::Tcp);
        stream.write_all(&[0, 0]).await.unwrap();
        stream.flush().await.unwrap();
    });
    let raw = TcpStream::connect(fake_addr).await.unwrap();
    let alias_config = VlessClientConfig::new(user_id()).with_flow("xtls-rprx-vision-udp443");
    let client = timeout(
        WAIT,
        connect_vless_with_flow(raw, &alias_config, "tcp:127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(client.is_vision());
    drop(client);
    timeout(WAIT, fake_task).await.unwrap().unwrap();

    // Multiple concurrent Vision clients against one server.
    const CLIENTS: usize = 4;
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, CLIENTS).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_proxy_server(
        proxy,
        Arc::new(DirectConnector::default()),
        vision_server_config(),
        CLIENTS,
    );
    let mut clients = Vec::new();
    for index in 0..CLIENTS {
        clients.push(tokio::spawn(async move {
            let raw = TcpStream::connect(proxy_addr).await.unwrap();
            let config = if index % 2 == 0 {
                vision_client_config()
            } else {
                VlessClientConfig::new(user_id()).with_flow("xtls-rprx-vision-udp443")
            };
            let mut stream = timeout(
                WAIT,
                connect_vless_with_flow(raw, &config, tcp_destination(target_addr)),
            )
            .await
            .unwrap()
            .unwrap();
            let message = format!("vision-client-{index}").into_bytes();
            stream.write_all(&message).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = vec![0u8; message.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, message);
            stream.shutdown().await.unwrap();
        }));
    }
    for client in clients {
        timeout(WAIT, client).await.unwrap().unwrap();
    }
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert_eq!(results.len(), CLIENTS);
    assert!(
        results.iter().all(Result::is_ok),
        "server results: {results:?}"
    );
    timeout(WAIT, echo).await.unwrap().unwrap();
}

#[tokio::test]
async fn vless_vision_works_over_vless_encryption() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();

    let client_enc = EncryptionClient::new(
        EncryptionConfig::parse_client(&format!(
            "mlkem768x25519plus.native.1rtt.{MIN_PAD}.{X_PUBLIC}"
        ))
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let server_enc = EncryptionServer::new(
        EncryptionConfig::parse_server(&format!(
            "mlkem768x25519plus.native.300s.{MIN_PAD}.{}",
            B64.encode([7u8; 32])
        ))
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    let server_task = tokio::spawn(async move {
        let (raw, _) = proxy.accept().await.unwrap();
        let encrypted = timeout(WAIT, server_enc.handshake(raw))
            .await
            .unwrap()
            .unwrap();
        handle_vless(
            encrypted,
            Arc::new(DirectConnector::default()),
            &vision_server_config(),
        )
        .await
    });

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let encrypted = timeout(WAIT, client_enc.handshake(raw))
        .await
        .unwrap()
        .unwrap();
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(
            encrypted,
            &vision_client_config(),
            tcp_destination(target_addr),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(client.is_vision());
    let payload: Vec<u8> = (0..20_000u32).map(|i| ((i * 37) % 251) as u8).collect();
    timeout(WAIT, client.write_all(&payload))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);

    let result = timeout(WAIT, server_task).await.unwrap().unwrap();
    assert!(result.is_ok(), "{result:?}");
    let echoed = timeout(WAIT, echo).await.unwrap().unwrap();
    assert_eq!(echoed, vec![payload]);
}

#[tokio::test]
async fn vless_vision_inspecting_connector_reads_decoded_prefix() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1).await;
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(InspectingConnector {
        target: target_addr,
        peek: 5,
    });
    let server = spawn_proxy_server(proxy, connector, vision_server_config(), 1);

    let raw = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(raw, &vision_client_config(), tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    let payload = b"prefix-check-payload-0123456789";
    timeout(WAIT, client.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
    let results = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(results.as_slice(), [Ok(())]), "{results:?}");
    assert_eq!(
        timeout(WAIT, echo).await.unwrap().unwrap(),
        vec![payload.to_vec()]
    );
}

#[test]
fn vless_user_and_client_testseed_configuration_matches_go_rules() {
    let user = VlessUser::new(user_id())
        .with_flow(XRV_FLOW)
        .with_testseed([1, 2, 3, 4]);
    assert_eq!(
        user.resolved_testseed(&[9, 9, 9, 9]),
        TestSeed::new([1, 2, 3, 4])
    );
    let short = VlessUser::new(user_id()).with_testseed([1, 2]);
    assert_eq!(
        short.resolved_testseed(&[5, 6, 7, 8]),
        TestSeed::new([5, 6, 7, 8])
    );
    assert_eq!(short.resolved_testseed(&[1, 2]), TestSeed::DEFAULT);
    let long = VlessUser::new(user_id()).with_testseed([1, 2, 3, 4, 5]);
    assert_eq!(long.resolved_testseed(&[]), TestSeed::new([1, 2, 3, 4]));
    let client = VlessClientConfig::new(user_id())
        .with_flow(XRV_FLOW)
        .with_timeout(WAIT)
        .with_testseed([4, 3, 2, 1]);
    assert_eq!(client.user.flow.as_deref(), Some(XRV_FLOW));
    assert_eq!(client.user.testseed, vec![4, 3, 2, 1]);
    let server = VlessServerConfig::new([vision_user()]).with_testseed([7, 7, 7, 7]);
    assert_eq!(server.testseed, vec![7, 7, 7, 7]);
}
