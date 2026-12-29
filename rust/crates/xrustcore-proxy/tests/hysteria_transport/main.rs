//! Real QUIC + HTTP/3 + proxy tests. All sockets and certificate material
//! are local to the test. The optional Go pair consumes JSON through stdin.

mod go;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use xrustcore_net::Destination;
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{TransportConfig, hysteria::Config, tls},
};
use xrustcore_proxy::{
    BoxStream, DirectConnector, DirectUdpConnector, HysteriaClientConfig, HysteriaServerConfig,
    HysteriaUser, ProxyError, connect_hysteria, connect_hysteria_udp, handle_hysteria,
    handle_hysteria_udp, hysteria::protocol, udp::UdpSession,
};
use xrustcore_transport::{
    DialContext, ListenContext, Listener, MemoryStreamConfig, StreamAddr, StreamConfig,
    TransportError, TransportRegistry,
};

const WAIT: Duration = Duration::from_secs(10);
const HOST: &str = "loop.test";
const AUTH: &str = "loopback-token";

struct Identity {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

fn memory(auth: &str, tls: tls::Config) -> Arc<MemoryStreamConfig> {
    let settings = Config {
        auth: auth.into(),
        udp_idle_timeout: 2,
        ..Default::default()
    };
    Arc::new(
        MemoryStreamConfig::try_from(StreamConfig {
            protocol_name: "hysteria".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "hysteria".into(),
                settings: Some(TypedMessage::pack(&settings)),
            }],
            security_type: "tls".into(),
            security_settings: vec![TypedMessage::pack(&tls)],
            ..Default::default()
        })
        .unwrap(),
    )
}

impl Identity {
    fn new() -> Self {
        let pair = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
        Self {
            cert: pair.cert,
            key: pair.signing_key,
        }
    }

    fn dial(&self, addr: SocketAddr, auth: &str) -> DialContext {
        let tls = tls::Config {
            server_name: HOST.into(),
            disable_system_root: true,
            certificate: vec![tls::Certificate {
                certificate: self.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        DialContext::new(
            addr.to_string().parse().unwrap(),
            memory(auth, tls),
            Default::default(),
        )
    }

    async fn listen(&self, proxy: &HysteriaServerConfig) -> Box<dyn Listener> {
        let tls = tls::Config {
            certificate: vec![tls::Certificate {
                certificate: self.cert.der().to_vec(),
                key: self.key.serialize_der(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut ctx = ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            memory(AUTH, tls),
            Default::default(),
        );
        proxy.configure_listener(&mut ctx);
        TransportRegistry::new().listen(ctx).await.unwrap()
    }
}

fn ip(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(addr) => *addr,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected QUIC socket"),
    }
}

async fn tcp_echo(listener: &TcpListener) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut body = Vec::new();
    socket.read_to_end(&mut body).await.unwrap();
    socket.write_all(&body).await.unwrap();
    socket.write_all(b"tail").await.unwrap();
    socket.shutdown().await.unwrap();
}

async fn udp_echo(socket: &UdpSocket, count: usize) {
    let mut buf = [0; 8192];
    for _ in 0..count {
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        socket.send_to(&buf[..n], from).await.unwrap();
    }
}

async fn tcp_proxy(stream: BoxStream, proxy: &HysteriaServerConfig) {
    assert!(stream.hysteria_datagram().is_none());
    handle_hysteria(stream, Arc::new(DirectConnector::default()), proxy)
        .await
        .unwrap();
}

async fn tcp_client(stream: BoxStream, target: Destination, size: usize) {
    let mut stream = connect_hysteria(stream, &HysteriaClientConfig::default(), target)
        .await
        .unwrap();
    assert_eq!(stream.tls_info().unwrap().alpn, Some(&b"h3"[..]));
    let mut expected = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    stream.write_all(&expected).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    expected.extend_from_slice(b"tail");
    assert_eq!(reply, expected);
}

#[tokio::test]
async fn authenticated_users_concurrent_streams_two_clients_and_half_close() {
    timeout(WAIT, async {
        let pair = Identity::new();
        let proxy = HysteriaServerConfig::new([
            HysteriaUser::new("first").unwrap(),
            HysteriaUser::new("second").unwrap(),
        ]);
        let mut listener = pair.listen(&proxy).await;
        let addr = ip(listener.local_addr());
        let registry = TransportRegistry::new();
        // A nonempty user list takes precedence over the transport token.
        for token in [AUTH, "wrong"] {
            assert!(matches!(
                registry.dial(pair.dial(addr, token)).await,
                Err(TransportError::HttpStatus(404))
            ));
        }
        let ctx = pair.dial(addr, "first");
        let (a, b, c) = tokio::try_join!(
            registry.dial(ctx.clone()),
            registry.dial(ctx),
            registry.dial(pair.dial(addr, "second"))
        )
        .unwrap();
        let local = |s: &BoxStream| ip(&s.local_addr().unwrap().unwrap());
        assert_eq!(local(&a), local(&b));
        assert_ne!(local(&a), local(&c));
        let one = listener.accept().await.unwrap();
        let two = listener.accept().await.unwrap();
        let three = listener.accept().await.unwrap();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = echo.local_addr().unwrap().to_string().parse().unwrap();
        tokio::join!(
            tcp_echo(&echo),
            tcp_echo(&echo),
            tcp_echo(&echo),
            tcp_proxy(one, &proxy),
            tcp_proxy(two, &proxy),
            tcp_proxy(three, &proxy),
            tcp_client(a, target.clone(), 131_103),
            tcp_client(b, target.clone(), 4),
            tcp_client(c, target, 65_551),
        );
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_destination_returns_an_error_on_only_that_quic_stream() {
    timeout(WAIT, async {
        let pair = Identity::new();
        let proxy = HysteriaServerConfig::default();
        let mut listener = pair.listen(&proxy).await;
        let registry = TransportRegistry::new();
        let ctx = pair.dial(ip(listener.local_addr()), AUTH);
        let mut client = registry.dial(ctx.clone()).await.unwrap();
        let server = listener.accept().await.unwrap();
        protocol::write_tcp_request(&mut client, "bad-port:invalid")
            .await
            .unwrap();
        let result = handle_hysteria(server, Arc::new(DirectConnector::default()), &proxy).await;
        assert!(matches!(result, Err(ProxyError::InvalidMessage(_))));
        let reply = protocol::read_tcp_response(&mut client).await.unwrap();
        assert_eq!(reply.status, 1);
        assert_eq!(reply.message, b"invalid Hysteria destination");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        let other = registry.dial(ctx).await.unwrap();
        assert_eq!(
            ip(&client.local_addr().unwrap().unwrap()),
            ip(&other.local_addr().unwrap().unwrap())
        );
        assert!(connect_hysteria_udp(other, "udp:host:53".parse().unwrap()).is_err());
        listener.close().await;
    })
    .await
    .unwrap();
}

fn udp_destination(socket: &UdpSocket) -> Destination {
    format!("udp:{}", socket.local_addr().unwrap())
        .parse()
        .unwrap()
}

#[tokio::test]
async fn datagrams_fragment_reassemble_route_by_target_and_expire() {
    timeout(WAIT, async {
        let pair = Identity::new();
        let proxy = HysteriaServerConfig::default();
        let mut listener = pair.listen(&proxy).await;
        let registry = TransportRegistry::new();
        let mut ctx = pair.dial(ip(listener.local_addr()), AUTH);
        ctx.hysteria_datagram = true;
        let mut a = registry.dial(ctx.clone()).await.unwrap();
        let b = registry.dial(ctx).await.unwrap();
        assert_ne!(
            a.hysteria_datagram().unwrap().session_id,
            b.hysteria_datagram().unwrap().session_id
        );
        // Unparseable messages must not end a session or select a target.
        a.write_all(b"xxxxbad").await.unwrap();
        a.write_all(b"xxxx\x00\x00\x00\x01\x03bad!").await.unwrap();
        let first = listener.accept().await.unwrap();
        let one = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let two = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = udp_destination(&one);
        let second_addr = udp_destination(&two);
        let a = connect_hysteria_udp(a, first_addr.clone()).unwrap();
        let b = connect_hysteria_udp(b, second_addr.clone()).unwrap();
        b.send(b"second").await.unwrap();
        let second = listener.accept().await.unwrap();
        let client = async {
            let payload = (0..5003).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let mut buf = vec![0; 8192];
            let ((n, from), ()) =
                tokio::try_join!(a.recv_from(&mut buf), a.send(&payload)).unwrap();
            assert_eq!(from, first_addr);
            assert_eq!(&buf[..n], payload);
            a.send_to(&second_addr, b"redirect").await.unwrap();
            let (n, from) = a.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, second_addr);
            assert_eq!(&buf[..n], b"redirect");
            a.send(b"default").await.unwrap();
            let (n, from) = a.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, first_addr);
            assert_eq!(&buf[..n], b"default");
            let (n, from) = b.recv(&mut buf).await.unwrap();
            assert_eq!(from, two.local_addr().unwrap());
            assert_eq!(&buf[..n], b"second");
        };
        let (first, second, (), (), ()) = tokio::join!(
            handle_hysteria_udp(first, &DirectUdpConnector, &proxy),
            handle_hysteria_udp(second, &DirectUdpConnector, &proxy),
            udp_echo(&one, 2),
            udp_echo(&two, 2),
            client,
        );
        first.unwrap();
        second.unwrap();
        listener.close().await;
    })
    .await
    .unwrap();
}
