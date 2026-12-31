use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time;
use xrustcore_dns::wire::{
    Header, Message, Name, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsError, DomainStrategy, NameServer, TcpPoolConfig,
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
async fn tcp_cancel_or_timeout_discards_reused_socket_with_partial_response() {
    for cancel in [true, false] {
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
        if cancel {
            tokio::select! {
                result = client.resolve_ip("two.test") => panic!("unexpected reply: {result:?}"),
                result = wait_partial => result.unwrap(),
            }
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
