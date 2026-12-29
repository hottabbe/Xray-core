use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time;
use xrustcore_dns::wire::{
    Header, Message, Name, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_dns::{DnsClient, DnsClientConfig, DnsError, DomainStrategy, NameServer};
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
        let (query, peer) = udp_query(&socket).await;
        let mut truncated = answer(query.clone(), 60).to_bytes().unwrap();
        truncated[2] |= 0x02;
        truncated.pop(); // Header and question still complete.
        socket.send_to(&truncated, peer).await.unwrap();

        let (mut stream, _) = listener.accept().await.unwrap();
        let tcp = tcp_query(&mut stream).await;
        assert_eq!(tcp, query);
        send_tcp(&mut stream, &answer(tcp, 60)).await;
    });
    let client = client(vec![server(Network::Udp, addr)], 0);
    assert_eq!(
        client.resolve_ip("example.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    task.await.unwrap();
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
