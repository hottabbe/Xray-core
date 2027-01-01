use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use xrustcore_net::{Address, AddressError, Destination, Network, Port, SocketError};
use xrustcore_proxy::{
    DirectConnector, ProxyError,
    vless::{
        Addons, MAX_UDP_PAYLOAD, RequestCommand, RequestHeader, Uuid, VLESS_VERSION, VlessError,
        XRV_FLOW,
        client::{VlessClientConfig, connect_vless_udp},
        encode_request_header,
        server::{VlessServerConfig, VlessUser, handle_vless},
    },
};

const WAIT: Duration = Duration::from_secs(3);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const GOLDEN_UDP_REQUEST: &str = "007ac4c931134f4380930de3b003600b290002003501c0000235";
const GOLDEN_UDP_FRAMING: &str = "00030001ff00066f7261636c65";

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn server_config() -> VlessServerConfig {
    VlessServerConfig::new(vec![VlessUser::new(user_id())])
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_header(uuid: &Uuid, destination: Destination) -> Vec<u8> {
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: *uuid,
        addons: Addons::default(),
        command: RequestCommand::Udp,
        destination,
    };
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    wire
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn spawn_server(
    listener: TcpListener,
    config: VlessServerConfig,
    connections: usize,
) -> JoinHandle<Vec<Result<(), ProxyError>>> {
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (stream, _) = listener.accept().await.unwrap();
            let config = config.clone();
            workers.push(tokio::spawn(async move {
                handle_vless(stream, Arc::new(DirectConnector::default()), &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    })
}

fn spawn_udp_echo(socket: UdpSocket) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    })
}

async fn stop_task(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

async fn start_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    (address, spawn_udp_echo(socket))
}

#[tokio::test]
async fn vless_udp_relays_packets_of_various_sizes_and_order() {
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut client = timeout(
        WAIT,
        connect_vless_udp(stream, &config, udp_destination(echo_address)),
    )
    .await
    .unwrap()
    .unwrap();

    assert!(matches!(
        client.send_packet(&[]).await,
        Err(ProxyError::Vless(VlessError::EmptyUdpPacket))
    ));
    let oversized = vec![0x5a; MAX_UDP_PAYLOAD + 1];
    assert!(matches!(
        client.send_packet(&oversized).await,
        Err(ProxyError::Vless(VlessError::UdpPacketTooLarge(size)))
            if size == MAX_UDP_PAYLOAD + 1
    ));

    let payloads = vec![
        b"one".to_vec(),
        vec![0x11; 1200],
        vec![0x22; 8000],
        vec![0x33; MAX_UDP_PAYLOAD],
        b"tail".to_vec(),
    ];
    for payload in &payloads {
        timeout(WAIT, client.send_packet(payload))
            .await
            .unwrap()
            .unwrap();
    }
    for expected in &payloads {
        let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
        assert_eq!(&reply, expected);
    }

    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_raw_stream_matches_golden_framing_and_skips_empty_frame() {
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let header = udp_header(&user_id(), udp_destination(echo_address));
    client.write_all(&header).await.unwrap();
    // Empty VLESS UDP frame is skipped like Go's LengthPacketReader copy loop.
    client.write_all(&[0, 0]).await.unwrap();
    client.write_all(&hex(GOLDEN_UDP_FRAMING)).await.unwrap();

    let mut response_header = [0u8; 2];
    timeout(WAIT, client.read_exact(&mut response_header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response_header, [0, 0]);

    let framing = hex(GOLDEN_UDP_FRAMING);
    let mut echoed = vec![0u8; framing.len()];
    timeout(WAIT, client.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, framing);

    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_multiple_clients_are_isolated() {
    const CLIENTS: usize = 3;
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), CLIENTS);

    let mut clients = Vec::new();
    for index in 0..CLIENTS {
        clients.push(tokio::spawn(async move {
            let stream = TcpStream::connect(proxy_address).await.unwrap();
            let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
            let mut client = timeout(
                WAIT,
                connect_vless_udp(stream, &config, udp_destination(echo_address)),
            )
            .await
            .unwrap()
            .unwrap();
            let first = format!("client-{index}-first");
            let second = format!("client-{index}-second");
            client.send_packet(first.as_bytes()).await.unwrap();
            client.send_packet(second.as_bytes()).await.unwrap();
            let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
            assert_eq!(reply, first.as_bytes());
            let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
            assert_eq!(reply, second.as_bytes());
            client.shutdown().await.unwrap();
        }));
    }
    for client in clients {
        timeout(WAIT, client).await.unwrap().unwrap();
    }

    let results = join(server).await;
    assert_eq!(results.len(), CLIENTS);
    assert!(results.iter().all(Result::is_ok));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_supports_domain_destination() {
    let resolved = timeout(WAIT, xrustcore_net::system_lookup("localhost", 0))
        .await
        .unwrap()
        .unwrap();
    let first = resolved.into_iter().next().unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(first.ip(), 0))
        .await
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let echo = spawn_udp_echo(socket);

    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let destination = Destination::new(
        Network::Udp,
        Address::Domain("localhost".into()),
        Port::new(port),
    )
    .unwrap();
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut client = timeout(WAIT, connect_vless_udp(stream, &config, destination))
        .await
        .unwrap()
        .unwrap();
    client.send_packet(b"via-domain").await.unwrap();
    let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(reply, b"via-domain");
    client.shutdown().await.unwrap();
    drop(client);

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_supports_ipv6_loopback_when_available() {
    let Ok(socket) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let echo_address = socket.local_addr().unwrap();
    assert!(echo_address.is_ipv6());
    let echo = spawn_udp_echo(socket);

    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut client = timeout(
        WAIT,
        connect_vless_udp(stream, &config, udp_destination(echo_address)),
    )
    .await
    .unwrap()
    .unwrap();
    client.send_packet(b"via-ipv6").await.unwrap();
    let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(reply, b"via-ipv6");
    client.shutdown().await.unwrap();
    drop(client);

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_eof_closes_server_session() {
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut client = timeout(
        WAIT,
        connect_vless_udp(stream, &config, udp_destination(echo_address)),
    )
    .await
    .unwrap()
    .unwrap();
    client.send_packet(b"before-eof").await.unwrap();
    let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(reply, b"before-eof");

    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_relay_timeout_closes_both_directions() {
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let config = VlessServerConfig {
        relay_timeout: Duration::from_millis(150),
        ..server_config()
    };
    let server = spawn_server(proxy, config, 1);

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client_config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut client = timeout(
        WAIT,
        connect_vless_udp(stream, &client_config, udp_destination(echo_address)),
    )
    .await
    .unwrap()
    .unwrap();

    let started = Instant::now();
    client.send_packet(b"before-timeout").await.unwrap();
    let reply = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(reply, b"before-timeout");

    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("relay"))]
    ));
    assert!(started.elapsed() >= Duration::from_millis(100));
    let error = timeout(WAIT, client.recv_packet()).await.unwrap();
    assert!(matches!(
        error,
        Err(ProxyError::Vless(VlessError::Truncated))
    ));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_rejects_incomplete_frames_and_bad_addresses() {
    let destination: Destination = "udp:127.0.0.1:9".parse().unwrap();
    for tail in [
        vec![0x00],
        vec![0xff, 0xff, 0x61],
        vec![0x00, 0x05, b'a', b'b'],
    ] {
        let proxy = listener().await;
        let proxy_address = proxy.local_addr().unwrap();
        let server = spawn_server(proxy, server_config(), 1);

        let mut client = TcpStream::connect(proxy_address).await.unwrap();
        let mut wire = udp_header(&user_id(), destination.clone());
        wire.extend_from_slice(&tail);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(WAIT, client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [0, 0]);
        let results = join(server).await;
        assert!(matches!(
            results.as_slice(),
            [Err(ProxyError::Vless(VlessError::Truncated))]
        ));
    }

    // Unknown address type is rejected while decoding the request header,
    // before any response header is sent.
    let mut bad_address = vec![VLESS_VERSION];
    bad_address.extend_from_slice(user_id().as_bytes());
    bad_address.push(0);
    bad_address.push(RequestCommand::Udp.as_u8());
    bad_address.extend_from_slice(&[0, 53]);
    bad_address.push(9);
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    client.write_all(&bad_address).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Vless(VlessError::Address(
            AddressError::Type(9)
        )))]
    ));

    // DNS failure closes the session without sending a response header or
    // panicking.
    let unresolved = Destination::new(
        Network::Udp,
        Address::Domain("nonexistent.invalid".into()),
        Port::new(53),
    )
    .unwrap();
    let wire = udp_header(&user_id(), unresolved);
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Socket(SocketError::Resolve { .. }))]
    ));
}

#[tokio::test]
async fn vless_udp_oversized_reply_is_dropped_without_closing_session() {
    let (echo_address, echo) = start_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, server_config(), 1);

    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let wire = udp_header(&user_id(), udp_destination(echo_address));
    client.write_all(&wire).await.unwrap();

    let mut response_header = [0u8; 2];
    timeout(WAIT, client.read_exact(&mut response_header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response_header, [0, 0]);

    let oversized = vec![0x44; MAX_UDP_PAYLOAD + 1];
    let mut frame = Vec::with_capacity(oversized.len() + 2);
    frame.extend_from_slice(&(oversized.len() as u16).to_be_bytes());
    frame.extend_from_slice(&oversized);
    client.write_all(&frame).await.unwrap();

    sleep(Duration::from_millis(100)).await;
    let mut byte = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(50), client.read(&mut byte))
            .await
            .is_err()
    );

    // The relay is still alive and echoes the next valid packet.
    client.write_all(b"\x00\x04ping").await.unwrap();
    let mut echoed = [0u8; 6];
    timeout(WAIT, client.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"\x00\x04ping");

    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_udp_accepts_unspecified_destination_header_without_panicking() {
    let destination: Destination = "udp:0.0.0.0:0".parse().unwrap();
    assert_eq!(destination.port, Port::new(0));
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons::default(),
        command: RequestCommand::Udp,
        destination: destination.clone(),
    };
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    let decoded = xrustcore_proxy::vless::decode_request_header(&wire)
        .unwrap()
        .0;
    assert_eq!(decoded.destination, destination);

    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let config = VlessServerConfig {
        relay_timeout: Duration::from_millis(200),
        ..server_config()
    };
    let server = spawn_server(proxy, config, 1);
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.write_all(&[0, 3, b'a', b'b', b'c']).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, [0, 0]);
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Ok(())] | [Err(ProxyError::Io(_))]
    ));
}

#[tokio::test]
async fn vless_udp_client_preserves_early_response_data_and_sends_golden_header() {
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let expected_request = hex(GOLDEN_UDP_REQUEST);
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected_request.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected_request);

        let mut burst = vec![0, 0, 0, 3, b'a', b'b', b'c'];
        stream.write_all(&burst).await.unwrap();
        stream.flush().await.unwrap();

        stream.write_all(&[0]).await.unwrap();
        stream.flush().await.unwrap();
        sleep(Duration::from_millis(2)).await;
        burst = vec![4, b'd', b'e'];
        stream.write_all(&burst).await.unwrap();
        stream.flush().await.unwrap();
        sleep(Duration::from_millis(2)).await;
        stream.write_all(b"fg").await.unwrap();
        stream.flush().await.unwrap();

        let mut ping = [0u8; 6];
        stream.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"\x00\x04ping");
        stream.shutdown().await.unwrap();
    });

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let target: Destination = "udp:192.0.2.53:53".parse().unwrap();
    let mut client = timeout(WAIT, connect_vless_udp(stream, &config, target))
        .await
        .unwrap()
        .unwrap();
    let first = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(first, b"abc");
    let second = timeout(WAIT, client.recv_packet()).await.unwrap().unwrap();
    assert_eq!(second, b"defg");
    client.send_packet(b"ping").await.unwrap();
    let eof = timeout(WAIT, client.recv_packet()).await.unwrap();
    assert!(matches!(eof, Err(ProxyError::Vless(VlessError::Truncated))));
    join(server).await;
}

#[tokio::test]
async fn vless_udp_client_rejects_invalid_inputs_before_writing() {
    let (client, mut peer) = tokio::io::duplex(128);
    let config = VlessClientConfig::new(user_id());
    let target: Destination = "tcp:127.0.0.1:53".parse().unwrap();
    let result = connect_vless_udp(client, &config, target).await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("VLESS UDP destination"))
    ));
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );

    let (client, mut peer) = tokio::io::duplex(128);
    let vision = VlessClientConfig {
        user: VlessUser::new(user_id()).with_flow(XRV_FLOW),
        handshake_timeout: WAIT,
        xrc_v1: false,
    };
    let target: Destination = "udp:127.0.0.1:53".parse().unwrap();
    let result = connect_vless_udp(client, &vision, target).await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );
}

#[tokio::test]
async fn vless_udp_client_response_timeout() {
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; hex(GOLDEN_UDP_REQUEST).len()];
        stream.read_exact(&mut request).await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
    });

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(Duration::from_millis(100));
    let target: Destination = "udp:192.0.2.53:53".parse().unwrap();
    let result = connect_vless_udp(stream, &config, target).await;
    assert!(matches!(result, Err(ProxyError::Timeout("VLESS response"))));
    join(server).await;
}
