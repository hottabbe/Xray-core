use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time;
use xrustcore_dns::wire::{
    Header, Message, Name, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsDatagram, DnsError, DnsEventSink, DnsStatus, DnsStream,
    DomainStrategy, FakeDnsHolder, NameServer, TcpPoolConfig, UpstreamDispatcher,
};
use xrustcore_net::{Destination, Network, Port};

const IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

fn server(network: Network, addr: SocketAddr) -> NameServer {
    let destination = Destination::new(network, addr.ip().into(), Port::new(addr.port())).unwrap();
    let mut server = NameServer::new(destination);
    server.timeout = Duration::from_secs(2);
    server.retries = 0;
    server
}

fn client(name_servers: Vec<NameServer>, cache_capacity: usize) -> DnsClient {
    DnsClient::new(DnsClientConfig {
        name_servers,
        cache_capacity,
        strategy: DomainStrategy::UseIPv4,
        ..DnsClientConfig::default()
    })
    .unwrap()
}

async fn udp_server() -> (UdpSocket, NameServer) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server = server(Network::Udp, socket.local_addr().unwrap());
    (socket, server)
}

async fn udp_query(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut bytes = [0; 512];
    let (len, peer) = time::timeout(Duration::from_secs(5), socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    (Message::parse(&bytes[..len]).unwrap(), peer)
}

async fn send_udp(socket: &UdpSocket, peer: SocketAddr, response: &Message) {
    socket
        .send_to(&response.to_bytes().unwrap(), peer)
        .await
        .unwrap();
}

async fn tcp_query(stream: &mut TcpStream) -> Message {
    let len = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; usize::from(len)];
    stream.read_exact(&mut bytes).await.unwrap();
    Message::parse(&bytes).unwrap()
}

async fn send_tcp(stream: &mut TcpStream, response: &Message) {
    let bytes = response.to_bytes().unwrap();
    stream
        .write_u16(bytes.len().try_into().unwrap())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
}

fn response(mut query: Message) -> Message {
    query.header.flags |= Header::RESPONSE;
    query
}

fn answer(mut query: Message, ttl: u32) -> Message {
    let question = &query.questions[0];
    let data = match question.qtype {
        RecordType::A => RecordData::A(IPV4),
        RecordType::AAAA => RecordData::Aaaa(IPV6),
        other => panic!("unexpected query type {other:?}"),
    };
    query.answers.push(Record {
        name: question.name.clone(),
        class: RecordClass::IN,
        ttl,
        data,
    });
    response(query)
}

fn alias(owner: &Name, target: &str, ttl: u32) -> Record {
    Record {
        name: owner.clone(),
        class: RecordClass::IN,
        ttl,
        data: RecordData::Cname(Name::new(target).unwrap()),
    }
}

#[tokio::test]
async fn udp_a_and_aaaa_validate_id_question_and_response_flag() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (query, peer) = udp_query(&socket).await;
            assert_eq!(query.questions[0].name.as_str(), "example.test.");
            let good = answer(query.clone(), 60);
            let mut wrong_id = good.clone();
            wrong_id.header.id ^= 1;
            let mut wrong_name = good.clone();
            wrong_name.questions[0].name = Name::new("wrong.test").unwrap();
            let mut wrong_type = good.clone();
            wrong_type.questions[0].qtype = RecordType::TXT;
            let mut wrong_class = good.clone();
            wrong_class.questions[0].class = RecordClass(3);
            for reply in [
                &wrong_id,
                &wrong_name,
                &wrong_type,
                &wrong_class,
                &query,
                &good,
            ] {
                send_udp(&socket, peer, reply).await;
            }
        }
    });
    let client = client(vec![server], 0);
    assert_eq!(
        client
            .resolve_ip_with_strategy("Example.Test", DomainStrategy::UseIP)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4), IpAddr::V6(IPV6)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn cname_chain_checks_owner_class_and_alias_expiry() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        let (query, peer) = udp_query(&socket).await;
        let owner = query.questions[0].name.clone();
        let mut reply = answer(query, 60);
        let mut unrelated = reply.answers[0].clone();
        unrelated.name = Name::new("unrelated.test").unwrap();
        unrelated.data = RecordData::A(Ipv4Addr::LOCALHOST);
        reply.answers[0].name = Name::new("target.test").unwrap();
        let mut wrong_class = reply.answers[0].clone();
        wrong_class.class = RecordClass(3);
        wrong_class.data = RecordData::A(Ipv4Addr::UNSPECIFIED);
        reply
            .answers
            .extend([wrong_class, alias(&owner, "target.test", 1), unrelated]);
        send_udp(&socket, peer, &reply).await;

        let (query, peer) = udp_query(&socket).await;
        let mut reply = answer(query, 60);
        reply.answers[0].data = RecordData::A(Ipv4Addr::LOCALHOST);
        send_udp(&socket, peer, &reply).await;
    });
    let client = client(vec![server], 1);
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    time::pause();
    assert_eq!(
        client.resolve_ip("EXAMPLE.TEST.").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    time::advance(Duration::from_secs(2)).await;
    time::resume();
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn cname_only_response_triggers_target_query() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        let (query, peer) = udp_query(&socket).await;
        let mut reply = response(query);
        reply
            .answers
            .push(alias(&reply.questions[0].name, "target.test", 10));
        send_udp(&socket, peer, &reply).await;
        let (query, peer) = udp_query(&socket).await;
        assert_eq!(query.questions[0].name.as_str(), "target.test.");
        send_udp(&socket, peer, &answer(query, 60)).await;
    });
    assert_eq!(
        client(vec![server], 0)
            .resolve_ip("example.test")
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn cname_cycle_across_responses_is_rejected() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        for target in ["target.test", "example.test"] {
            let (query, peer) = udp_query(&socket).await;
            let mut reply = response(query);
            reply
                .answers
                .push(alias(&reply.questions[0].name, target, 60));
            send_udp(&socket, peer, &reply).await;
        }
    });
    assert!(matches!(
        client(vec![server], 0).resolve_ip("example.test").await,
        Err(DnsError::InvalidCnameChain)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn tc_with_incomplete_rr_falls_back_to_tcp() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    let task = tokio::spawn(async move {
        let mut stream = None;
        for _ in 0..2 {
            let (query, peer) = udp_query(&socket).await;
            let mut truncated = answer(query.clone(), 60).to_bytes().unwrap();
            truncated[2] |= 0x02;
            truncated.pop(); // Header and question still complete.
            socket.send_to(&truncated, peer).await.unwrap();

            if stream.is_none() {
                stream = Some(listener.accept().await.unwrap().0);
            }
            let stream = stream.as_mut().unwrap();
            let tcp = tcp_query(stream).await;
            assert_eq!(tcp, query);
            send_tcp(stream, &answer(tcp, 60)).await;
        }
    });
    let client = client(vec![server(Network::Udp, addr)], 0);
    assert_lookup(&client, "one.test").await;
    assert_lookup(&client, "two.test").await;
    task.await.unwrap();
}

async fn assert_lookup(client: &DnsClient, name: &str) {
    assert_eq!(client.resolve_ip(name).await.unwrap(), [IpAddr::V4(IPV4)]);
}

async fn expect_eof(stream: &mut TcpStream) {
    assert_eq!(
        time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
            .await
            .expect("DNS TCP socket should close")
            .unwrap(),
        0
    );
}

async fn reply_tcp(stream: &mut TcpStream) {
    let query = tcp_query(stream).await;
    send_tcp(stream, &answer(query, 60)).await;
}

fn assert_ecs_without_padding(query: &Message) {
    let mut option_codes = Vec::new();
    for record in &query.additionals {
        if let RecordData::Opt(options) = &record.data {
            assert_eq!(record.class, RecordClass(1350));
            assert_eq!(record.ttl, 0xe000_8000);
            option_codes.extend(options.iter().map(|option| option.code));
        }
    }
    assert_eq!(option_codes, [8]);
}

#[tokio::test]
async fn udp_and_tcp_queries_never_add_edns_padding() {
    let client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));

    let (socket, mut udp) = udp_server().await;
    udp.client_ip = client_ip;
    let task = tokio::spawn(async move {
        let (query, peer) = udp_query(&socket).await;
        assert_ecs_without_padding(&query);
        let mut reply = answer(query, 60);
        reply.additionals.clear();
        send_udp(&socket, peer, &reply).await;
    });
    assert_lookup(&client(vec![udp], 0), "udp.test").await;
    task.await.unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut tcp = server(Network::Tcp, listener.local_addr().unwrap());
    tcp.client_ip = client_ip;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = tcp_query(&mut stream).await;
        assert_ecs_without_padding(&query);
        let mut reply = answer(query, 60);
        reply.additionals.clear();
        send_tcp(&mut stream, &reply).await;
    });
    assert_lookup(&client(vec![tcp], 0), "tcp.test").await;
    task.await.unwrap();
}

#[tokio::test]
async fn tcp_reuses_one_connection_and_drop_closes_it() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = client(
        vec![server(Network::Tcp, listener.local_addr().unwrap())],
        0,
    );
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..3 {
            let query = tcp_query(&mut stream).await;
            let bytes = answer(query, 60).to_bytes().unwrap();
            let [high, low] = (bytes.len() as u16).to_be_bytes();
            stream.write_all(&[high]).await.unwrap();
            tokio::task::yield_now().await;
            stream.write_all(&[low]).await.unwrap();
            stream.write_all(&bytes[..1]).await.unwrap();
            tokio::task::yield_now().await;
            stream.write_all(&bytes[1..]).await.unwrap();
        }
        expect_eof(&mut stream).await;
    });
    for name in ["one.test", "two.test", "three.test"] {
        assert_lookup(&client, name).await;
    }
    drop(client);
    task.await.unwrap();
}

#[tokio::test]
async fn tcp_retries_stale_connection_even_with_normal_retries_disabled() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = client(
        vec![server(Network::Tcp, listener.local_addr().unwrap())],
        0,
    );
    let (closed, wait_closed) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        reply_tcp(&mut stream).await;
        drop(stream);
        closed.send(()).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        reply_tcp(&mut stream).await;
    });
    assert_lookup(&client, "one.test").await;
    wait_closed.await.unwrap();
    assert_lookup(&client, "two.test").await;
    task.await.unwrap();
}

fn pooled_client(listener: &TcpListener, max_idle: usize, idle_ttl: Duration) -> DnsClient {
    DnsClient::with_tcp_pool_config(
        DnsClientConfig {
            name_servers: vec![server(Network::Tcp, listener.local_addr().unwrap())],
            cache_capacity: 0,
            strategy: DomainStrategy::UseIPv4,
            ..DnsClientConfig::default()
        },
        TcpPoolConfig { max_idle, idle_ttl },
    )
    .unwrap()
}

#[tokio::test]
async fn tcp_idle_timeout_closes_socket_without_another_query() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = pooled_client(&listener, 4, Duration::from_millis(50));
    let (closed, wait_closed) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        reply_tcp(&mut stream).await;
        expect_eof(&mut stream).await;
        closed.send(()).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        reply_tcp(&mut stream).await;
    });
    assert_lookup(&client, "one.test").await;
    wait_closed.await.unwrap();
    assert_lookup(&client, "two.test").await;
    task.await.unwrap();
}

#[tokio::test]
async fn tcp_concurrent_lookups_use_exclusive_sockets_and_cap_idle() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = pooled_client(&listener, 1, Duration::from_secs(30));
    let (released, wait_released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let (mut second, _) = listener.accept().await.unwrap();
        let mut a = tcp_query(&mut first).await;
        let mut b = tcp_query(&mut second).await;
        if a.questions[0].name.as_str() != "one.test." {
            std::mem::swap(&mut first, &mut second);
            std::mem::swap(&mut a, &mut b);
        }
        assert_eq!(a.questions[0].name.as_str(), "one.test.");
        assert_eq!(b.questions[0].name.as_str(), "two.test.");
        send_tcp(&mut first, &answer(a, 60)).await;
        wait_released.await.unwrap();
        send_tcp(&mut second, &answer(b, 60)).await;
        expect_eof(&mut second).await;
        reply_tcp(&mut first).await;
    });
    tokio::join!(
        async {
            assert_lookup(&client, "one.test").await;
            released.send(()).unwrap();
        },
        assert_lookup(&client, "two.test"),
    );
    assert_lookup(&client, "three.test").await;
    task.await.unwrap();
}

#[tokio::test]
async fn tcp_close_or_timeout_discards_reused_socket_with_partial_response() {
    for close in [true, false] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = client(
            vec![server(Network::Tcp, listener.local_addr().unwrap())],
            0,
        );
        let (partial, wait_partial) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            reply_tcp(&mut stream).await;
            let _query = tcp_query(&mut stream).await;
            stream.write_u16(64).await.unwrap();
            stream.write_u8(0).await.unwrap();
            partial.send(()).unwrap();
            // The read starts before the client's own two-second deadline.
            // Give the client time to close instead of racing that deadline.
            match time::timeout(Duration::from_secs(5), stream.read(&mut [0]))
                .await
                .unwrap()
            {
                Ok(0) => {}
                // Closing with unread response bytes can reset the socket.
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                result => panic!("expected closed DNS socket, got {result:?}"),
            }
            let (mut stream, _) = listener.accept().await.unwrap();
            reply_tcp(&mut stream).await;
        });
        assert_lookup(&client, "one.test").await;
        if close {
            tokio::select! {
                result = client.resolve_ip("two.test") => panic!("unexpected reply: {result:?}"),
                result = wait_partial => result.unwrap(),
            }
            client.close_connections().await;
        } else {
            assert!(matches!(
                client.resolve_ip("two.test").await,
                Err(DnsError::Timeout)
            ));
        }
        assert_lookup(&client, "three.test").await;
        task.await.unwrap();
    }
}

#[tokio::test]
async fn direct_tcp_accepts_domain_endpoint_and_rejects_mismatched_response() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut server = server(Network::Tcp, listener.local_addr().unwrap());
    server.destination.address = "localhost".parse().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = tcp_query(&mut stream).await;
        let mut reply = answer(query, 60);
        reply.header.id ^= 1;
        send_tcp(&mut stream, &reply).await;
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = tcp_query(&mut stream).await;
        send_tcp(&mut stream, &answer(query, 60)).await;
    });
    let client = client(vec![server], 0);
    assert!(matches!(
        client.resolve_ip("example.test").await,
        Err(DnsError::ResponseMismatch)
    ));
    assert_eq!(
        client
            .resolve_ip_with_strategy("example.test", DomainStrategy::UseIPv6)
            .await
            .unwrap(),
        [IpAddr::V6(IPV6)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn udp_retries_after_timeout_and_reports_exhaustion() {
    let (socket, mut server) = udp_server().await;
    server.timeout = Duration::from_millis(150);
    server.retries = 1;
    let task = tokio::spawn(async move {
        let (first, _) = udp_query(&socket).await;
        let (second, peer) = udp_query(&socket).await;
        assert_eq!(first.questions, second.questions);
        send_udp(&socket, peer, &answer(second, 60)).await;
        for _ in 0..2 {
            let (query, _) = udp_query(&socket).await;
            assert_eq!(query.questions[0].name.as_str(), "timeout.test.");
        }
        // Keep the socket bound so the terminal failure is a timeout.
        socket
    });
    let client = client(vec![server], 0);
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert!(matches!(
        client.resolve_ip("timeout.test").await,
        Err(DnsError::Timeout)
    ));
    drop(task.await.unwrap());
}

#[tokio::test]
async fn sequential_nameserver_fallback_after_nxdomain() {
    let (first, mut first_server) = udp_server().await;
    let (second, mut second_server) = udp_server().await;
    first_server.final_query = true;
    second_server.skip_fallback = true;
    let task = tokio::spawn(async move {
        let (query, peer) = udp_query(&first).await;
        let mut reply = response(query);
        reply.header.flags |= RCode::NX_DOMAIN.0;
        send_udp(&first, peer, &reply).await;
        let (query, peer) = udp_query(&second).await;
        send_udp(&second, peer, &answer(query, 60)).await;
    });
    let client = client(vec![first_server, second_server], 0);
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn use_ip_accepts_partial_success() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (query, peer) = udp_query(&socket).await;
            let reply = if query.questions[0].qtype == RecordType::A {
                answer(query, 60)
            } else {
                response(query)
            };
            send_udp(&socket, peer, &reply).await;
        }
    });
    assert_eq!(
        client(vec![server], 0)
            .resolve_ip_with_strategy("example.test", DomainStrategy::AsIs)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn cache_is_bounded_and_zero_ttl_is_not_cached() {
    let (socket, server) = udp_server().await;
    let task = tokio::spawn(async move {
        for (name, ttl) in [
            ("a.test.", 60),
            ("b.test.", 60),
            ("a.test.", 0),
            ("a.test.", 60),
        ] {
            let (query, peer) = udp_query(&socket).await;
            assert_eq!(query.questions[0].name.as_str(), name);
            send_udp(&socket, peer, &answer(query, ttl)).await;
        }
    });
    let client = client(vec![server], 1);
    for name in ["a.test", "b.test", "A.TEST.", "a.test"] {
        assert_eq!(client.resolve_ip(name).await.unwrap(), [IpAddr::V4(IPV4)]);
    }
    task.await.unwrap();
}

// Exercise the real wire exchange without OS socket readiness advancing the
// paused clock. Each request stays pending until the test supplies a reply.
struct MockUpstream(mpsc::UnboundedSender<MockRequest>);

struct MockRequest {
    tag: String,
    query: Message,
    reply: oneshot::Sender<Message>,
}

impl MockRequest {
    fn answer(self, data: RecordData, ttl: u32) {
        let mut response = answer(self.query, ttl);
        response.answers[0].data = data;
        self.reply.send(response).unwrap();
    }

    fn negative(self, code: RCode, answers: Vec<Record>, authorities: Vec<Record>) {
        let mut response = response(self.query);
        response.header.flags |= code.0;
        response.answers = answers;
        response.authorities = authorities;
        self.reply.send(response).unwrap();
    }
}

struct MockDatagram {
    tag: String,
    requests: mpsc::UnboundedSender<MockRequest>,
    reply: Mutex<Option<oneshot::Receiver<Message>>>,
}

#[async_trait]
impl DnsDatagram for MockDatagram {
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        let query = Message::parse(bytes).unwrap();
        let (reply, receiver) = oneshot::channel();
        *self.reply.lock().await = Some(receiver);
        self.requests
            .send(MockRequest {
                tag: self.tag.clone(),
                query,
                reply,
            })
            .unwrap();
        Ok(())
    }

    async fn recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let receiver = self.reply.lock().await.take().unwrap();
        let response = receiver
            .await
            .map_err(|_| io::ErrorKind::ConnectionReset)?
            .to_bytes()
            .unwrap();
        bytes[..response.len()].copy_from_slice(&response);
        Ok(response.len())
    }
}

#[async_trait]
impl UpstreamDispatcher for MockUpstream {
    async fn tcp(&self, _: &str, _: &str, _: Destination) -> io::Result<Box<dyn DnsStream>> {
        unreachable!("mock upstream only uses UDP")
    }

    async fn udp(&self, tag: &str, _: Destination) -> io::Result<Box<dyn DnsDatagram>> {
        Ok(Box::new(MockDatagram {
            tag: tag.to_owned(),
            requests: self.0.clone(),
            reply: Mutex::default(),
        }))
    }
}

#[tokio::test(start_paused = true)]
async fn wire_negatives_cache_for_default_ttl_and_ignore_authority_soa() {
    for code in [
        RCode::NO_ERROR,
        RCode::NX_DOMAIN,
        RCode::SERV_FAIL,
        RCode::REFUSED,
    ] {
        let (events, mut logs) = mpsc::channel(8);
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server().with_tag("upstream".into())],
            event_sink: Some(DnsEventSink::new(move |event| {
                let _ = events.try_send(event);
            })),
            ..Default::default()
        });
        let name = Name::new("negative.test").unwrap();
        let lookup = |domain| client.resolve_query(domain, true, false, false);
        let (result, ()) = tokio::join!(lookup("Negative.test"), async {
            let request = mock_request(&mut requests).await;
            time::sleep(Duration::from_millis(23)).await;
            request.negative(
                code,
                vec![],
                vec![Record {
                    name: Name::new("test").unwrap(),
                    class: RecordClass::IN,
                    ttl: 2,
                    data: RecordData::Soa {
                        mname: Name::new("ns.test").unwrap(),
                        rname: Name::new("admin.test").unwrap(),
                        serial: 1,
                        refresh: 2,
                        retry: 2,
                        expire: 2,
                        minimum: 1,
                    },
                }],
            );
        });
        let expected = if code == RCode::NO_ERROR {
            assert!(matches!(result, Err(DnsError::NoRecords)));
            "app/dns/types: empty response".to_owned()
        } else {
            assert!(matches!(result, Err(DnsError::ResponseCode(rcode)) if rcode == code));
            format!("rcode: {}", code.0)
        };
        let event = logs.try_recv().unwrap();
        assert_eq!(event.tag, "upstream");
        assert_eq!(event.status, DnsStatus::Queried);
        assert_eq!(event.elapsed, Duration::from_millis(23));
        assert_eq!(
            event.to_string(),
            format!("UDP:127.0.0.1:53 got answer: Negative.test. -> [] 23ms <{expected}>")
        );

        time::advance(Duration::from_secs(299)).await;
        assert!(lookup("negative.test.").await.is_err());
        assert!(requests.try_recv().is_err());
        assert_eq!(
            logs.try_recv().unwrap().to_string(),
            format!("UDP:127.0.0.1:53 cache HIT: negative.test. -> [] <{expected}>")
        );

        time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            lookup_a_with_reply(&client, &name, &mut requests, IPV4, 60).await,
            (vec![IPV4.into()], 60)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn negative_cache_uses_answer_ttl_and_respects_rfc_zero_and_high_bit() {
    for ttl in [2, 0, 1 << 31, u32::MAX] {
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server()],
            serve_stale: ttl != 2,
            ..Default::default()
        });
        let name = Name::new("negative.test").unwrap();
        let lookup = || client.resolve_record(&name, RecordType::A);
        let (negative, ()) = tokio::join!(lookup(), async {
            let request = mock_request(&mut requests).await;
            request.negative(
                RCode::NX_DOMAIN,
                vec![
                    alias(&name, "target.test", ttl),
                    alias(&name, "target.test", 20),
                ],
                vec![],
            );
        });
        assert!(matches!(
            negative,
            Err(DnsError::ResponseCode(RCode::NX_DOMAIN))
        ));
        if ttl == 2 {
            time::advance(Duration::from_secs(1)).await;
            assert!(matches!(
                lookup().await,
                Err(DnsError::ResponseCode(RCode::NX_DOMAIN))
            ));
            time::advance(Duration::from_secs(1)).await;
        }
        assert_eq!(
            lookup_a_with_reply(&client, &name, &mut requests, IPV4, 60).await,
            (vec![IPV4.into()], 60)
        );
        assert!(requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn transport_timeout_emits_queried_error_without_negative_caching() {
    let (events, mut logs) = mpsc::channel(8);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    });
    let name = Name::new("timeout.test").unwrap();
    let (result, ()) = tokio::join!(client.resolve_record(&name, RecordType::A), async {
        mock_request(&mut requests).await.reply.closed().await;
    });
    assert!(matches!(result, Err(DnsError::Timeout)));
    assert_eq!(
        logs.try_recv().unwrap().to_string(),
        "UDP:127.0.0.1:53 got answer: timeout.test. -> [] 2s <app/dns: record not found>"
    );
    lookup_a_with_reply(&client, &name, &mut requests, IPV4, 60).await;
    assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Queried);
}

#[tokio::test]
async fn system_queries_log_success_while_fakedns_answers_do_not_log() {
    let (events, mut logs) = mpsc::channel(8);
    let fake = NameServer::fake_dns(
        mock_server().destination,
        Arc::new(FakeDnsHolder::default_ipv4().unwrap()),
    );
    let client = DnsClient::new(DnsClientConfig {
        name_servers: vec![fake, NameServer::system()],
        strategy: DomainStrategy::UseIPv4,
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    })
    .unwrap();
    assert!(
        client
            .resolve_query("fake.test", true, false, true)
            .await
            .is_ok()
    );
    assert!(logs.try_recv().is_err());
    assert!(
        client
            .resolve_ip("LocalHost")
            .await
            .unwrap()
            .iter()
            .all(IpAddr::is_loopback)
    );
    let event = logs.try_recv().unwrap();
    assert_eq!(event.server, "localhost");
    assert_eq!(event.domain, "LocalHost");
    assert_eq!(event.status, DnsStatus::Queried);
    assert!(logs.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn negative_and_positive_cache_entries_share_capacity() {
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        cache_capacity: 1,
        ..Default::default()
    });
    let positive = Name::new("positive.test").unwrap();
    let missing = Name::new("missing.test").unwrap();
    let lookup = || client.resolve_record(&missing, RecordType::A);
    lookup_a_with_reply(&client, &positive, &mut requests, IPV4, 60).await;
    let (negative, ()) = tokio::join!(lookup(), async {
        mock_request(&mut requests)
            .await
            .negative(RCode::NX_DOMAIN, vec![], vec![]);
    });
    assert!(matches!(
        negative,
        Err(DnsError::ResponseCode(RCode::NX_DOMAIN))
    ));
    assert!(lookup().await.is_err());

    lookup_a_with_reply(&client, &positive, &mut requests, IPV4, 60).await;
    lookup_a_with_reply(&client, &missing, &mut requests, IPV4, 60).await;
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn cached_negative_still_falls_back_in_selected_order() {
    for parallel_query in [false, true] {
        let (events, mut logs) = mpsc::channel(8);
        let mut matched = mock_server().with_tag("matched".into());
        matched.skip_fallback = true;
        let domains = xrustcore_geodata::GeoSiteMatcher::new([xrustcore_geodata::Domain {
            r#type: xrustcore_geodata::domain::Type::Full.into(),
            value: "ordered.test".into(),
            ..Default::default()
        }])
        .unwrap();
        matched.domains.push((Arc::new(domains), false));
        let mut fallback = mock_server().with_tag("fallback".into());
        fallback.policy_id = 1;
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![fallback, matched],
            apply_server_selection: true,
            parallel_query,
            event_sink: Some(DnsEventSink::new(move |event| {
                let _ = events.try_send(event);
            })),
            ..Default::default()
        });
        let name = Name::new("ordered.test").unwrap();
        let lookup = || client.resolve_record(&name, RecordType::A);
        let (result, ()) = tokio::join!(lookup(), async {
            // In parallel mode policy groups start together; the positive
            // result still waits for the selected group to fail.
            for _ in 0..2 {
                let request = mock_request(&mut requests).await;
                match request.tag.as_str() {
                    "matched" => request.negative(RCode::SERV_FAIL, vec![], vec![]),
                    "fallback" => request.answer(RecordData::A(IPV4), 60),
                    tag => panic!("unexpected server {tag}"),
                }
            }
        });
        assert_eq!(result.unwrap(), (vec![IPV4.into()], 60));
        let _ = logs.try_recv().unwrap();
        let _ = logs.try_recv().unwrap();
        assert_eq!(lookup().await.unwrap(), (vec![IPV4.into()], 60));
        for tag in ["matched", "fallback"] {
            let event = logs.try_recv().unwrap();
            assert_eq!(event.tag, tag);
            assert_eq!(event.status, DnsStatus::CacheHit);
        }
        assert!(requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn stale_negative_is_returned_and_refreshed_unless_cache_is_disabled() {
    for disable_cache in [false, true] {
        let (events, mut logs) = mpsc::channel(8);
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server()],
            serve_stale: true,
            disable_cache,
            event_sink: Some(DnsEventSink::new(move |event| {
                let _ = events.try_send(event);
            })),
            ..Default::default()
        });
        let name = Name::new("missing.test").unwrap();
        let (negative, ()) = tokio::join!(client.resolve_record(&name, RecordType::A), async {
            mock_request(&mut requests)
                .await
                .negative(RCode::NX_DOMAIN, vec![], vec![]);
        });
        assert!(matches!(
            negative,
            Err(DnsError::ResponseCode(RCode::NX_DOMAIN))
        ));
        assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Queried);
        time::advance(Duration::from_secs(300)).await;
        if disable_cache {
            lookup_a_with_reply(&client, &name, &mut requests, IPV4, 60).await;
            assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Queried);
        } else {
            assert!(matches!(
                client.resolve_record(&name, RecordType::A).await,
                Err(DnsError::ResponseCode(RCode::NX_DOMAIN))
            ));
            let event = logs.try_recv().unwrap();
            assert_eq!(event.status, DnsStatus::Optimiste);
            assert_eq!(event.error.as_deref(), Some("rcode: 3"));
            assert_eq!(event.elapsed, Duration::ZERO);
            mock_request(&mut requests)
                .await
                .answer(RecordData::A(IPV4), 60);
            assert_eq!(logs.recv().await.unwrap().status, DnsStatus::Queried);
            assert_eq!(
                client.resolve_record(&name, RecordType::A).await.unwrap(),
                (vec![IPV4.into()], 60)
            );
        }
    }
}

fn mock_server() -> NameServer {
    server(Network::Udp, (Ipv4Addr::LOCALHOST, 53).into())
}

fn stale_client(config: DnsClientConfig) -> (DnsClient, mpsc::UnboundedReceiver<MockRequest>) {
    let (requests, receiver) = mpsc::unbounded_channel();
    (
        DnsClient::with_upstream_dispatcher(config, Arc::new(MockUpstream(requests))).unwrap(),
        receiver,
    )
}

async fn mock_request(requests: &mut mpsc::UnboundedReceiver<MockRequest>) -> MockRequest {
    time::timeout(Duration::from_secs(1), requests.recv())
        .await
        .expect("expected an upstream query")
        .unwrap()
}

async fn lookup_a_with_reply(
    client: &DnsClient,
    name: &Name,
    requests: &mut mpsc::UnboundedReceiver<MockRequest>,
    ip: Ipv4Addr,
    ttl: u32,
) -> (Vec<IpAddr>, u32) {
    let (lookup, ()) = tokio::join!(client.resolve_record(name, RecordType::A), async {
        let request = mock_request(requests).await;
        assert_eq!(&request.query.questions[0].name, name);
        assert_eq!(request.query.questions[0].qtype, RecordType::A);
        request.answer(RecordData::A(ip), ttl);
    });
    lookup.unwrap()
}

#[tokio::test(start_paused = true)]
async fn expired_cache_entry_fetches_fresh_by_default() {
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        ..DnsClientConfig::default()
    });
    let name = Name::new("expiry.test").unwrap();
    assert_eq!(
        lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await,
        (vec![IPV4.into()], 2)
    );
    time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        lookup_a_with_reply(&client, &name, &mut requests, Ipv4Addr::LOCALHOST, 60).await,
        (vec![Ipv4Addr::LOCALHOST.into()], 60)
    );
    assert_eq!(
        client.resolve_record(&name, RecordType::A).await.unwrap(),
        (vec![Ipv4Addr::LOCALHOST.into()], 60)
    );
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn cold_miss_is_shared_after_the_first_waiter_leaves() {
    for (capacity, disable_cache, code, ttl) in [
        (1, false, RCode::NO_ERROR, 60),
        (1, false, RCode::NO_ERROR, 0),
        (1, true, RCode::NX_DOMAIN, 60),
        (0, false, RCode::REFUSED, 60),
    ] {
        let (events, mut logs) = mpsc::channel(8);
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server().with_tag("upstream".into())],
            cache_capacity: capacity,
            disable_cache,
            event_sink: Some(DnsEventSink::new(move |event| {
                let _ = events.try_send(event);
            })),
            ..Default::default()
        });
        let lookup = || client.resolve_query("Cold.Test", true, false, false);
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = Box::pin(lookup());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        let request = mock_request(&mut requests).await;
        drop(first);
        assert!(!request.reply.is_closed());
        time::advance(Duration::from_millis(120)).await;

        let (second, third, ()) = tokio::join!(lookup(), lookup(), async {
            if code == RCode::NO_ERROR {
                request.answer(RecordData::A(IPV4), ttl);
            } else {
                request.negative(code, vec![], vec![]);
            }
        });
        for result in [second, third] {
            if code == RCode::NO_ERROR {
                assert_eq!(result.unwrap(), (vec![IPV4.into()], ttl));
            } else {
                assert!(matches!(result, Err(DnsError::ResponseCode(rcode)) if rcode == code));
            }
        }
        let event = logs.try_recv().unwrap();
        assert_eq!(event.domain, "Cold.Test.");
        assert_eq!(event.tag, "upstream");
        assert_eq!(event.status, DnsStatus::Queried);
        assert_eq!(event.elapsed, Duration::from_millis(120));
        if code == RCode::NO_ERROR {
            assert_eq!(event.ips, [IpAddr::from(IPV4)]);
            assert!(event.error.is_none());
        } else {
            assert!(event.ips.is_empty());
            assert_eq!(event.error, Some(format!("rcode: {}", code.0)));
        }
        assert!(logs.try_recv().is_err());
        assert!(requests.try_recv().is_err());

        if code == RCode::NO_ERROR && ttl > 0 {
            let (a, b) = tokio::join!(lookup(), lookup());
            assert_eq!(a.unwrap(), b.unwrap());
            for _ in 0..2 {
                assert_eq!(logs.try_recv().unwrap().status, DnsStatus::CacheHit);
            }
            assert!(requests.try_recv().is_err());
        } else {
            // Completion removes even an uncacheable result from singleflight.
            let (next, ()) = tokio::join!(lookup(), async {
                mock_request(&mut requests)
                    .await
                    .answer(RecordData::A(Ipv4Addr::LOCALHOST), 60);
            });
            assert_eq!(next.unwrap().0, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn application_caller_deadline_does_not_limit_the_shared_fetch() {
    let (events, mut logs) = mpsc::channel(8);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()], // Two-second caller timeout.
        apply_server_selection: true,
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    });
    let lookup = || client.resolve_query("deadline.test", true, false, false);
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = Box::pin(lookup());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let request = mock_request(&mut requests).await;
    time::advance(Duration::from_millis(1500)).await;
    let mut late = Box::pin(lookup());
    assert!(late.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(first.await, Err(DnsError::Timeout)));
    assert!(logs.try_recv().is_err());
    assert!(!request.reply.is_closed());
    time::advance(Duration::from_millis(500)).await;
    request.answer(RecordData::A(IPV4), 60);
    assert_eq!(late.await.unwrap(), (vec![IPV4.into()], 60));
    let event = logs.try_recv().unwrap();
    assert_eq!(event.status, DnsStatus::Queried);
    assert!(event.elapsed >= Duration::from_millis(2500));
    assert!(event.error.is_none());
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn grouped_fetch_survives_cache_eviction_and_freezes_the_rounded_ttl() {
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        apply_server_selection: true,
        cache_capacity: 1,
        ..Default::default()
    });
    let lookup = || client.resolve_query("slow.test", true, true, false);
    let mut first = Box::pin(lookup());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let ipv4 = mock_request(&mut requests).await;
    let ipv6 = mock_request(&mut requests).await;
    ipv4.answer(RecordData::A(IPV4), 1);
    time::sleep(Duration::from_millis(500)).await;
    let name = Name::new("slow.test").unwrap();
    assert_eq!(
        client.resolve_record(&name, RecordType::A).await.unwrap(),
        (vec![IPV4.into()], 1)
    );
    lookup_a_with_reply(
        &client,
        &Name::new("evicts-a.test").unwrap(),
        &mut requests,
        IPV4,
        60,
    )
    .await;
    time::advance(Duration::from_millis(600)).await;

    let mut second = Box::pin(lookup());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    ipv6.answer(RecordData::Aaaa(IPV6), 60);
    let expected = (vec![IPV4.into(), IPV6.into()], 1);
    assert_eq!(first.await.unwrap(), expected);
    time::advance(Duration::from_secs(2)).await;
    assert_eq!(second.await.unwrap(), expected);
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn family_groups_send_separate_queries_but_share_family_publications() {
    let mut server = mock_server();
    server.disable_cache = Some(true);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        apply_server_selection: true,
        ..Default::default()
    });
    let name = Name::new("mixed.test").unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut one_family = Box::pin(client.resolve_record(&name, RecordType::A));
    assert!(one_family.as_mut().poll(&mut cx).is_pending());
    let mut first_a = mock_request(&mut requests).await;
    let mut both = Box::pin(client.resolve_query(name.as_str(), true, true, false));
    assert!(both.as_mut().poll(&mut cx).is_pending());
    let second_a = mock_request(&mut requests).await;
    let aaaa = mock_request(&mut requests).await;
    assert_eq!(first_a.query.questions[0].qtype, RecordType::A);
    assert_eq!(second_a.query.questions[0].qtype, RecordType::A);
    assert_eq!(aaaa.query.questions[0].qtype, RecordType::AAAA);
    second_a.answer(RecordData::A(IPV4), 9);
    assert_eq!(one_family.await.unwrap(), (vec![IPV4.into()], 9));
    time::timeout(Duration::from_millis(1), first_a.reply.closed())
        .await
        .unwrap();
    assert!(both.as_mut().poll(&mut cx).is_pending());
    aaaa.answer(RecordData::Aaaa(IPV6), 12);
    assert_eq!(both.await.unwrap(), (vec![IPV4.into(), IPV6.into()], 9));
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn cold_fetch_uses_one_deadline_and_logs_failure_without_waiters() {
    let mut server = mock_server();
    server.timeout = Duration::from_secs(30);
    let (events, mut logs) = mpsc::channel(8);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        apply_server_selection: true,
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    });
    let lookup = || client.resolve_query("timeout.test", true, true, false);
    let mut caller = Box::pin(lookup());
    assert!(
        caller
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let ipv4 = mock_request(&mut requests).await;
    let ipv6 = mock_request(&mut requests).await;
    ipv4.answer(RecordData::A(IPV4), 60);
    time::advance(Duration::from_secs(4)).await;
    assert!(logs.try_recv().is_err());
    drop(caller);
    assert!(!ipv6.reply.is_closed());
    let event = logs.recv().await.unwrap();
    assert_eq!(event.elapsed, Duration::from_secs(8));
    assert_eq!(event.status, DnsStatus::Queried);
    assert_eq!(event.error.as_deref(), Some("app/dns: record not found"));
    assert!(event.ips.is_empty());
    assert!(ipv6.reply.is_closed());
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn close_cancels_cold_waiters_and_drop_stops_an_abandoned_fetch() {
    let (events, mut logs) = mpsc::channel(8);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        disable_cache: true,
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    });
    let lookup = || client.resolve_query("close.test", true, false, false);
    let (a, b, ()) = tokio::join!(lookup(), lookup(), async {
        let request = mock_request(&mut requests).await;
        client.close_connections().await;
        assert!(request.reply.is_closed());
    });
    for reply in [a, b] {
        assert!(
            matches!(reply, Err(DnsError::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
        );
    }
    assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Queried);
    assert!(logs.try_recv().is_err());
    assert!(requests.try_recv().is_err());

    let mut caller = Box::pin(lookup());
    assert!(
        caller
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let mut request = mock_request(&mut requests).await;
    drop(caller);
    drop(client);
    time::timeout(Duration::from_millis(1), request.reply.closed())
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn unlimited_stale_refresh_is_deduplicated_and_survives_caller_cancellation() {
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        serve_stale: true,
        ..DnsClientConfig::default()
    });
    let name = Name::new("expiry.test").unwrap();
    lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
    time::advance(Duration::from_secs(86_400)).await;

    // The A hit schedules a refresh, while the AAAA miss keeps the caller
    // pending. Both fetches survive when that caller leaves.
    let mut canceled = Box::pin(client.resolve_query(name.as_str(), true, true, false));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(canceled.as_mut().poll(&mut cx).is_pending());
    drop(canceled);
    let refresh = mock_request(&mut requests).await;
    assert_eq!(refresh.query.questions[0].qtype, RecordType::A);
    assert!(!refresh.reply.is_closed());
    let miss = mock_request(&mut requests).await;
    assert_eq!(miss.query.questions[0].qtype, RecordType::AAAA);
    assert!(!miss.reply.is_closed());

    let (first, second) = tokio::join!(
        client.resolve_record(&name, RecordType::A),
        client.resolve_record(&name, RecordType::A),
    );
    assert_eq!(first.unwrap(), (vec![IPV4.into()], 1));
    assert_eq!(second.unwrap(), (vec![IPV4.into()], 1));
    tokio::task::yield_now().await;
    assert!(requests.try_recv().is_err());

    refresh.answer(RecordData::A(Ipv4Addr::LOCALHOST), 60);
    miss.answer(RecordData::Aaaa(IPV6), 60);
    time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        client.resolve_record(&name, RecordType::A).await.unwrap(),
        (vec![Ipv4Addr::LOCALHOST.into()], 60)
    );
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn stale_window_excludes_exact_limit() {
    let limit = Duration::from_secs(3);
    for (age, stale) in [
        (limit - Duration::from_nanos(1), true),
        (limit, false),
        (limit + Duration::from_secs(1), false),
    ] {
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server()],
            serve_stale: true,
            serve_expired_ttl: 3,
            ..DnsClientConfig::default()
        });
        let name = Name::new("expiry.test").unwrap();
        lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
        time::advance(Duration::from_secs(2) + age).await;
        if stale {
            assert_eq!(
                client.resolve_record(&name, RecordType::A).await.unwrap(),
                (vec![IPV4.into()], 1)
            );
            let refresh = mock_request(&mut requests).await;
            // Once the window closes, callers wait for this same refresh.
            time::advance(Duration::from_nanos(1)).await;
            let mut fresh = Box::pin(client.resolve_record(&name, RecordType::A));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fresh.as_mut().poll(&mut cx).is_pending());
            refresh.answer(RecordData::A(Ipv4Addr::LOCALHOST), 60);
            assert_eq!(fresh.await.unwrap(), (vec![Ipv4Addr::LOCALHOST.into()], 60));
        } else {
            assert_eq!(
                lookup_a_with_reply(&client, &name, &mut requests, Ipv4Addr::LOCALHOST, 60).await,
                (vec![Ipv4Addr::LOCALHOST.into()], 60)
            );
        }
        assert!(requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn stale_settings_and_disable_cache_respect_server_overrides() {
    for (
        global_stale,
        global_limit,
        server_stale,
        server_limit,
        disable_cache,
        server_cache,
        stale,
    ) in [
        (false, 0, Some(true), None, false, None, true),
        (true, 0, Some(false), None, false, None, false),
        (true, 0, None, Some(2), false, None, false),
        (true, 2, None, Some(0), false, None, true),
        (true, 2, None, Some(4), false, None, true),
        (true, 0, None, None, true, None, false),
        (true, 0, None, None, false, Some(true), false),
        (true, 0, None, None, true, Some(false), true),
    ] {
        let mut server = mock_server();
        server.serve_stale = server_stale;
        server.serve_expired_ttl = server_limit;
        server.disable_cache = server_cache;
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![server],
            serve_stale: global_stale,
            serve_expired_ttl: global_limit,
            disable_cache,
            ..DnsClientConfig::default()
        });
        let name = Name::new("expiry.test").unwrap();
        lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
        time::advance(Duration::from_secs(5)).await;
        if stale {
            assert_eq!(
                client.resolve_record(&name, RecordType::A).await.unwrap(),
                (vec![IPV4.into()], 1)
            );
            mock_request(&mut requests)
                .await
                .answer(RecordData::A(Ipv4Addr::LOCALHOST), 60);
        } else {
            assert_eq!(
                lookup_a_with_reply(&client, &name, &mut requests, Ipv4Addr::LOCALHOST, 60).await,
                (vec![Ipv4Addr::LOCALHOST.into()], 60)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_and_stale_address_families_merge_with_ttl_one() {
    let mut server = mock_server();
    server.timeout = Duration::from_secs(8);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        serve_stale: true,
        apply_server_selection: true,
        ..DnsClientConfig::default()
    });
    let ips = vec![IPV4.into(), IPV6.into()];
    let lookup = || client.resolve_query("expiry.test", true, true, false);
    let (fresh, ()) = tokio::join!(lookup(), async {
        for _ in 0..2 {
            let request = mock_request(&mut requests).await;
            if request.query.questions[0].qtype == RecordType::A {
                request.answer(RecordData::A(IPV4), 2);
            } else {
                request.answer(RecordData::Aaaa(IPV6), 4);
            }
        }
    });
    assert_eq!(fresh.unwrap(), (ips.clone(), 2));
    time::advance(Duration::from_secs(2)).await;
    assert_eq!(lookup().await.unwrap(), (ips.clone(), 1));
    let ipv4 = mock_request(&mut requests).await;
    assert_eq!(ipv4.query.questions[0].qtype, RecordType::A);
    let ipv6 = mock_request(&mut requests).await;
    assert_eq!(ipv6.query.questions[0].qtype, RecordType::AAAA);
    time::advance(Duration::from_secs(2)).await;
    assert_eq!(lookup().await.unwrap(), (ips, 1));
    ipv4.answer(RecordData::A(IPV4), 60);
    ipv6.answer(RecordData::Aaaa(IPV6), 60);
    time::sleep(Duration::from_millis(1)).await;
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn grouped_refresh_republishes_fresh_sibling_without_waiting_for_its_timeout() {
    let mut server = mock_server();
    server.timeout = Duration::from_secs(30);
    let (events, mut logs) = mpsc::channel(16);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        serve_stale: true,
        serve_expired_ttl: 1,
        apply_server_selection: true,
        event_sink: Some(DnsEventSink::new(move |event| {
            let _ = events.try_send(event);
        })),
        ..Default::default()
    });
    let lookup = || client.resolve_query("group.test", true, true, false);
    let (fresh, ()) = tokio::join!(lookup(), async {
        mock_request(&mut requests)
            .await
            .answer(RecordData::A(IPV4), 2);
        mock_request(&mut requests)
            .await
            .answer(RecordData::Aaaa(IPV6), 60);
    });
    assert_eq!(fresh.unwrap(), (vec![IPV4.into(), IPV6.into()], 2));
    assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Queried);
    time::advance(Duration::from_secs(2)).await;
    let (first, second) = tokio::join!(lookup(), lookup());
    for result in [first, second] {
        assert_eq!(result.unwrap(), (vec![IPV4.into(), IPV6.into()], 1));
        assert_eq!(logs.try_recv().unwrap().status, DnsStatus::Optimiste);
    }

    let ipv4 = mock_request(&mut requests).await;
    assert_eq!(ipv4.query.questions[0].qtype, RecordType::A);
    let mut ipv6 = mock_request(&mut requests).await;
    assert_eq!(ipv6.query.questions[0].qtype, RecordType::AAAA);
    time::advance(Duration::from_secs(1)).await;
    let mut waiter = Box::pin(lookup());
    assert!(
        waiter
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let mut canceled = Box::pin(lookup());
    assert!(
        canceled
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(canceled);
    assert!(!ipv4.reply.is_closed());
    assert!(!ipv6.reply.is_closed());
    assert!(requests.try_recv().is_err());
    ipv4.answer(RecordData::A(Ipv4Addr::LOCALHOST), 60);
    let ips = vec![Ipv4Addr::LOCALHOST.into(), IPV6.into()];
    assert_eq!(waiter.await.unwrap(), (ips.clone(), 57));
    time::timeout(Duration::from_millis(1), ipv6.reply.closed())
        .await
        .unwrap();

    let event = logs.recv().await.unwrap();
    assert_eq!(event.status, DnsStatus::Queried);
    assert_eq!(event.elapsed, Duration::from_secs(1));
    assert!(event.error.is_none());
    assert_eq!(event.ips, ips);
    assert_eq!(lookup().await.unwrap(), (ips, 57));
    assert_eq!(logs.try_recv().unwrap().status, DnsStatus::CacheHit);
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn only_a_fresh_negative_sibling_can_satisfy_the_other_family() {
    for (age, sibling_fresh) in [(2, true), (3, false)] {
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server()],
            apply_server_selection: true,
            ..Default::default()
        });
        let lookup = || client.resolve_query("negative-sibling.test", true, true, false);
        let (result, ()) = tokio::join!(lookup(), async {
            mock_request(&mut requests)
                .await
                .answer(RecordData::A(IPV4), 1);
            let ipv6 = mock_request(&mut requests).await;
            let cname = alias(&ipv6.query.questions[0].name, "target.test", 3);
            ipv6.negative(RCode::NX_DOMAIN, vec![cname], vec![]);
        });
        assert_eq!(result.unwrap(), (vec![IPV4.into()], 1));
        time::advance(Duration::from_secs(age)).await;

        let mut caller = Box::pin(lookup());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(caller.as_mut().poll(&mut cx).is_pending());
        mock_request(&mut requests)
            .await
            .answer(RecordData::A(IPV4), 60);
        let mut ipv6 = mock_request(&mut requests).await;
        if sibling_fresh {
            assert_eq!(caller.await.unwrap(), (vec![IPV4.into()], 1));
            ipv6.reply.closed().await;
        } else {
            time::sleep(Duration::from_millis(10)).await;
            assert!(caller.as_mut().poll(&mut cx).is_pending());
            drop(ipv6);
            assert!(
                matches!(caller.await, Err(DnsError::Io(error)) if error.kind() == io::ErrorKind::ConnectionReset)
            );
        }
        assert!(requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn callers_past_stale_window_share_the_refresh_failure() {
    let mut server = mock_server();
    server.timeout = Duration::from_secs(30);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        serve_stale: true,
        serve_expired_ttl: 1,
        ..Default::default()
    });
    let name = Name::new("expiry.test").unwrap();
    lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
    time::advance(Duration::from_secs(2)).await;
    let lookup = || client.resolve_record(&name, RecordType::A);
    assert_eq!(lookup().await.unwrap(), (vec![IPV4.into()], 1));
    let mut request = mock_request(&mut requests).await;
    time::advance(Duration::from_secs(1)).await;

    let (first, second, ()) = time::timeout(Duration::from_secs(8), async {
        tokio::join!(lookup(), lookup(), request.reply.closed())
    })
    .await
    .unwrap();
    for result in [first, second] {
        assert!(matches!(result, Err(DnsError::Timeout)));
    }
    assert!(requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn grouped_wire_negatives_merge_errors_and_contribute_to_positive_ttl() {
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![mock_server()],
        apply_server_selection: true,
        ..Default::default()
    });
    for (name, code) in [
        ("partial.test", RCode::NO_ERROR),
        ("conflict.test", RCode::NX_DOMAIN),
    ] {
        let lookup = || client.resolve_query(name, true, true, false);
        let (result, ()) = tokio::join!(lookup(), async {
            let ipv4 = mock_request(&mut requests).await;
            if code == RCode::NO_ERROR {
                ipv4.answer(RecordData::A(IPV4), 600);
            } else {
                ipv4.negative(code, vec![], vec![]);
            }
            let ipv6 = mock_request(&mut requests).await;
            let qname = &ipv6.query.questions[0].name;
            let short_answer = alias(qname, "target.test", 9);
            ipv6.negative(RCode::REFUSED, vec![short_answer], vec![]);
        });
        for result in [result, lookup().await] {
            if code == RCode::NO_ERROR {
                assert_eq!(result.unwrap(), (vec![IPV4.into()], 9));
            } else {
                assert!(matches!(
                    result,
                    Err(DnsError::ResponseCode(RCode::SERV_FAIL))
                ));
            }
        }
        assert!(requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn zero_and_high_bit_ttls_do_not_leave_stale_entries() {
    for ttl in [0, 1 << 31, u32::MAX] {
        let (client, mut requests) = stale_client(DnsClientConfig {
            name_servers: vec![mock_server()],
            serve_stale: true,
            ..DnsClientConfig::default()
        });
        let name = Name::new("expiry.test").unwrap();
        assert_eq!(
            lookup_a_with_reply(&client, &name, &mut requests, IPV4, ttl).await,
            (vec![IPV4.into()], 0)
        );
        lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
        time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            client.resolve_record(&name, RecordType::A).await.unwrap(),
            (vec![IPV4.into()], 1)
        );
        mock_request(&mut requests)
            .await
            .answer(RecordData::A(IPV4), ttl);
        time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            lookup_a_with_reply(&client, &name, &mut requests, Ipv4Addr::LOCALHOST, 60).await,
            (vec![Ipv4Addr::LOCALHOST.into()], 60)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn refresh_has_its_own_timeout_and_is_canceled_on_close() {
    let mut server = mock_server();
    server.timeout = Duration::from_secs(30);
    let (client, mut requests) = stale_client(DnsClientConfig {
        name_servers: vec![server],
        serve_stale: true,
        ..DnsClientConfig::default()
    });
    let name = Name::new("expiry.test").unwrap();
    lookup_a_with_reply(&client, &name, &mut requests, IPV4, 2).await;
    time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        client.resolve_record(&name, RecordType::A).await.unwrap(),
        (vec![IPV4.into()], 1)
    );
    let mut first = mock_request(&mut requests).await;
    time::timeout(Duration::from_secs(9), first.reply.closed())
        .await
        .expect("stale refresh should stop before the upstream timeout");
    assert_eq!(
        client.resolve_record(&name, RecordType::A).await.unwrap(),
        (vec![IPV4.into()], 1)
    );
    let second = mock_request(&mut requests).await;
    client.close_connections().await;
    assert!(second.reply.is_closed());
}

#[tokio::test]
async fn hosts_have_priority_and_respect_family_filter() {
    let (socket, server) = udp_server().await;
    let client = DnsClient::new(DnsClientConfig {
        hosts: HashMap::from([("ExAmPlE.Test.".to_owned(), vec![IpAddr::V6(IPV6)])]),
        name_servers: vec![server],
        ..DnsClientConfig::default()
    })
    .unwrap();
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V6(IPV6)]
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("example.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::NoRecords)
    ));
    let mut bytes = [0; 512];
    assert_eq!(
        socket.try_recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
