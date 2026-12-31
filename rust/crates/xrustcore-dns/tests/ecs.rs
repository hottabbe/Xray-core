use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{net::UdpSocket, task::JoinHandle};
use xrustcore_dns::wire::{
    Header, Message, OptOption, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_dns::{DnsClient, DnsClientConfig, DomainStrategy, NameServer};
use xrustcore_net::{Destination, Network, Port};

fn server(addr: SocketAddr, client_ip: Option<IpAddr>) -> NameServer {
    let destination =
        Destination::new(Network::Udp, addr.ip().into(), Port::new(addr.port())).unwrap();
    let mut server = NameServer::new(destination);
    server.timeout = Duration::from_millis(500);
    server.retries = 0;
    server.client_ip = client_ip;
    server
}

fn dns_client(server: NameServer) -> DnsClient {
    DnsClient::new(DnsClientConfig {
        name_servers: vec![server],
        strategy: DomainStrategy::UseIPv4,
        cache_capacity: 16,
        ..DnsClientConfig::default()
    })
    .unwrap()
}

fn reply(query: &Message) -> Message {
    let mut reply = Message {
        header: Header {
            id: query.header.id,
            flags: query.header.flags | Header::RESPONSE,
        },
        questions: query.questions.clone(),
        ..Default::default()
    };
    for question in &query.questions {
        if question.qtype == RecordType::A {
            reply.answers.push(Record {
                name: question.name.clone(),
                class: RecordClass::IN,
                ttl: 60,
                data: RecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
            });
        }
    }
    reply
}

async fn serve(socket: UdpSocket, seen: Arc<Mutex<Vec<Message>>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            seen.lock().unwrap().push(query.clone());
            let bytes = reply(&query).to_bytes().unwrap();
            socket.send_to(&bytes, peer).await.unwrap();
        }
    })
}

#[tokio::test]
async fn client_subnet_is_sent_only_when_configured_and_is_cached() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task = serve(socket, seen.clone()).await;
    let client = dns_client(server(addr, Some(address)));
    let expected = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))];
    assert_eq!(client.resolve_ip("ecs.test").await.unwrap(), expected);
    assert_eq!(client.resolve_ip("ecs.test").await.unwrap(), expected);
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "second lookup must use cache"
    );
    let query = seen.lock().unwrap()[0].clone();
    assert_eq!(query.additionals.len(), 1);
    let opt = &query.additionals[0];
    assert_eq!(opt.class, RecordClass(1350));
    assert_eq!(opt.ttl, 0xe000_8000);
    assert_ne!(opt.ttl & 0x8000, 0);
    assert_eq!(
        opt.data,
        RecordData::Opt(vec![OptOption {
            code: 8,
            // family 1, source prefix 24, scope 0, masked 203.0.113
            data: vec![0x00, 0x01, 24, 0, 0xcb, 0x00, 0x71],
        }])
    );
    task.abort();

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task = serve(socket, seen.clone()).await;
    let client = dns_client(server(addr, None));
    assert_eq!(client.resolve_ip("plain.test").await.unwrap(), expected);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(
        seen.lock().unwrap()[0].additionals.is_empty(),
        "no ECS means no OPT record"
    );
    task.abort();
}

#[tokio::test]
async fn separate_servers_do_not_share_cached_answers() {
    let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    let first_seen = Arc::new(Mutex::new(Vec::new()));
    let second_seen = Arc::new(Mutex::new(Vec::new()));
    let first_task = serve(first, first_seen.clone()).await;
    let second_task = serve(second, second_seen.clone()).await;
    let client = DnsClient::new(DnsClientConfig {
        name_servers: vec![server(first_addr, Some(v4)), server(second_addr, Some(v6))],
        strategy: DomainStrategy::UseIPv4,
        cache_capacity: 16,
        ..DnsClientConfig::default()
    })
    .unwrap();
    let expected = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))];
    assert_eq!(client.resolve_ip("same.test").await.unwrap(), expected);
    assert_eq!(first_seen.lock().unwrap().len(), 1);
    assert!(second_seen.lock().unwrap().is_empty());
    assert_eq!(
        first_seen.lock().unwrap()[0].additionals[0],
        xrustcore_dns::wire::edns_client_subnet(v4)
    );
    first_task.abort();
    second_task.abort();
}

#[test]
fn edns_client_subnet_helper_ipv6_mask() {
    let ip: IpAddr = "2001:db8:abcd:ef01::42".parse().unwrap();
    let record = xrustcore_dns::wire::edns_client_subnet(ip);
    let RecordData::Opt(options) = &record.data else {
        panic!("unexpected record data");
    };
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].code, 8);
    assert_eq!(
        options[0].data,
        vec![
            0x00, 0x02, 96, 0, 0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0xef, 0x01, 0, 0, 0, 0
        ]
    );
}
