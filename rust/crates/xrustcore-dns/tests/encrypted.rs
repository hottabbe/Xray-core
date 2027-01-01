use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    header::{ACCEPT, CONTENT_TYPE},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::generate_simple_self_signed;
use rustls::{ServerConfig, SupportedProtocolVersion};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time,
};
use tokio_rustls::TlsAcceptor;
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsError, DomainStrategy, NameServer,
    wire::{Header, MAX_MESSAGE_SIZE, Message, RCode, Record, RecordClass, RecordData, RecordType},
};
use xrustcore_net::{Address, Network};

const IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

type ErrorCheck = fn(&DnsError) -> bool;
type DohErrorCase = (usize, ErrorCheck);
type DoqErrorCase = (usize, Duration, ErrorCheck);

const TLS_BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS_13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

struct TestCert {
    der: Vec<u8>,
    key: Vec<u8>,
}

fn test_cert(names: &[&str]) -> TestCert {
    let pair = generate_simple_self_signed(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    TestCert {
        der: pair.cert.der().to_vec(),
        key: pair.signing_key.serialize_der(),
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_tls(cert: &TestCert, alpn: &[&[u8]], tls13_only: bool) -> ServerConfig {
    let versions = if tls13_only { TLS_13 } else { TLS_BOTH };
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.key.clone())),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config
}

fn reply_for(query: &Message) -> Vec<u8> {
    let mut reply = query.clone();
    reply.header.flags |= Header::RESPONSE;
    // A response carries its own OPT (if any), not the query's OPT TTL.
    reply.additionals.clear();
    for question in &reply.questions {
        let data = match question.qtype {
            RecordType::A => RecordData::A(IPV4),
            RecordType::AAAA => RecordData::Aaaa(IPV6),
            _ => continue,
        };
        reply.answers.push(Record {
            name: question.name.clone(),
            class: RecordClass::IN,
            ttl: 60,
            data,
        });
    }
    reply.to_bytes().unwrap()
}

fn parsed_server(url: &str, timeout: Duration) -> NameServer {
    let mut server = NameServer::parse(url).unwrap();
    server.timeout = timeout;
    server.retries = 0;
    server
}

fn client_for(server: NameServer, roots: Vec<Vec<u8>>) -> DnsClient {
    DnsClient::new(DnsClientConfig {
        name_servers: vec![server],
        strategy: DomainStrategy::UseIP,
        cache_capacity: 0,
        tls_roots: roots,
        ..DnsClientConfig::default()
    })
    .unwrap()
}

#[derive(Clone)]
enum Action {
    Reply(Vec<u8>),
    ReplyAndClose(Vec<u8>),
    Reset,
    Stall,
}

struct ServerHandles {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for ServerHandles {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn send_tcp_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    reply: &[u8],
) -> std::io::Result<()> {
    let length =
        u16::try_from(reply.len()).map_err(|_| std::io::Error::other("response too large"))?;
    stream.write_u16(length).await?;
    stream.write_all(reply).await?;
    stream.flush().await
}

async fn spawn_dot_server<H>(
    cert: &TestCert,
    handler: H,
) -> (ServerHandles, Arc<Mutex<Vec<Message>>>)
where
    H: Fn(Message) -> Action + Send + Sync + 'static,
{
    let acceptor = TlsAcceptor::from(Arc::new(server_tls(cert, &[], false)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(handler);
    let conn_count = connections.clone();
    let query_log = queries.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            let query_log = query_log.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Ok(length) = stream.read_u16().await else {
                        return;
                    };
                    if length == 0 {
                        return;
                    }
                    let mut bytes = vec![0; usize::from(length)];
                    if stream.read_exact(&mut bytes).await.is_err() {
                        return;
                    }
                    let Ok(query) = Message::parse(&bytes) else {
                        return;
                    };
                    query_log.lock().unwrap().push(query.clone());
                    match handler(query) {
                        Action::Reply(reply) => {
                            if send_tcp_frame(&mut stream, &reply).await.is_err() {
                                return;
                            }
                        }
                        Action::ReplyAndClose(reply) => {
                            let _ = send_tcp_frame(&mut stream, &reply).await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                        Action::Stall => {
                            time::sleep(Duration::from_secs(2)).await;
                            return;
                        }
                        Action::Reset => unreachable!("only QUIC resets individual streams"),
                    }
                }
            });
        }
    });
    (
        ServerHandles {
            addr,
            connections,
            task,
        },
        queries,
    )
}

struct DohRequest {
    method: Method,
    path: String,
    version: Version,
    accept: Option<String>,
    content_type: Option<String>,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct DohReply {
    status: u16,
    content_type: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
    gzip: bool,
}

fn ok_reply(body: Vec<u8>) -> DohReply {
    DohReply {
        status: 200,
        content_type: Some("application/dns-message".into()),
        location: None,
        body,
        gzip: false,
    }
}

fn redirect(status: u16, location: impl Into<String>) -> DohReply {
    DohReply {
        status,
        content_type: None,
        location: Some(location.into()),
        body: b"redirecting".to_vec(),
        gzip: false,
    }
}

#[derive(Default)]
struct DohLog {
    queries: Mutex<Vec<Message>>,
    paths: Mutex<Vec<String>>,
    versions: Mutex<Vec<Version>>,
    methods: Mutex<Vec<Method>>,
    accepts: Mutex<Vec<Option<String>>>,
    content_types: Mutex<Vec<Option<String>>>,
    headers: Mutex<Vec<(HeaderMap, usize)>>,
}

impl DohLog {
    fn record(&self, request: &DohRequest) -> Message {
        self.methods.lock().unwrap().push(request.method.clone());
        self.paths.lock().unwrap().push(request.path.clone());
        self.versions.lock().unwrap().push(request.version);
        self.accepts.lock().unwrap().push(request.accept.clone());
        self.content_types
            .lock()
            .unwrap()
            .push(request.content_type.clone());
        self.headers
            .lock()
            .unwrap()
            .push((request.headers.clone(), request.body.len()));
        let query = Message::parse(&request.body).unwrap();
        self.queries.lock().unwrap().push(query.clone());
        query
    }
}

type DynDohHandler = Arc<dyn Fn(DohRequest) -> DohReply + Send + Sync>;

fn standard_doh_handler(log: Arc<DohLog>) -> impl Fn(DohRequest) -> DohReply + Send + Sync {
    move |request| {
        let query = log.record(&request);
        ok_reply(reply_for(&query))
    }
}

async fn doh_service_request(
    handler: DynDohHandler,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, 1024 * 1024)
        .collect()
        .await
        .map_err(|_| std::io::Error::other("request body"))?
        .to_bytes()
        .to_vec();
    let headers = parts.headers;
    let info = DohRequest {
        method: parts.method,
        path: parts
            .uri
            .path_and_query()
            .map(|path| path.as_str().to_owned())
            .unwrap_or_default(),
        version: parts.version,
        accept: headers
            .get(ACCEPT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        content_type: headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        headers,
        body,
    };
    let reply = handler(info);
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    if let Some(content_type) = reply.content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(location) = reply.location {
        builder = builder.header("location", location);
    }
    if reply.gzip {
        builder = builder.header("content-encoding", "GZip");
    }
    builder
        .body(Full::new(Bytes::from(reply.body)))
        .map_err(std::io::Error::other)
}

async fn spawn_https_doh_server<H>(cert: &TestCert, alpn: &[&[u8]], handler: H) -> ServerHandles
where
    H: Fn(DohRequest) -> DohReply + Send + Sync + 'static,
{
    let acceptor = TlsAcceptor::from(Arc::new(server_tls(cert, alpn, false)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let handler: DynDohHandler = Arc::new(handler);
    let conn_count = connections.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service =
                    service_fn(move |request| doh_service_request(handler.clone(), request));
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    ServerHandles {
        addr,
        connections,
        task,
    }
}

async fn spawn_h2c_doh_server<H>(handler: H) -> ServerHandles
where
    H: Fn(DohRequest) -> DohReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let handler: DynDohHandler = Arc::new(handler);
    let conn_count = connections.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move {
                let service =
                    service_fn(move |request| doh_service_request(handler.clone(), request));
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    ServerHandles {
        addr,
        connections,
        task,
    }
}

async fn send_quic_frame(send: &mut quinn::SendStream, reply: &[u8]) -> Result<(), String> {
    let length = u16::try_from(reply.len()).map_err(|error| error.to_string())?;
    send.write_all(&length.to_be_bytes())
        .await
        .map_err(|error| error.to_string())?;
    send.write_all(reply)
        .await
        .map_err(|error| error.to_string())?;
    send.finish().map_err(|error| error.to_string())?;
    Ok(())
}

async fn spawn_doq_server<H>(
    cert: &TestCert,
    alpn: &[u8],
    handler: H,
) -> (ServerHandles, Arc<Mutex<Vec<Message>>>)
where
    H: Fn(Message) -> Action + Send + Sync + 'static,
{
    let tls = server_tls(cert, &[alpn], true);
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let handler = Arc::new(handler);
    let conn_count = connections.clone();
    let query_log = queries.clone();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            let query_log = query_log.clone();
            let conn_count = conn_count.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                conn_count.fetch_add(1, Ordering::SeqCst);
                loop {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        return;
                    };
                    let handler = handler.clone();
                    let query_log = query_log.clone();
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        let mut length = [0u8; 2];
                        if recv.read_exact(&mut length).await.is_err() {
                            return;
                        }
                        let size = usize::from(u16::from_be_bytes(length));
                        if size == 0 {
                            return;
                        }
                        let mut bytes = vec![0; size];
                        if recv.read_exact(&mut bytes).await.is_err() {
                            return;
                        }
                        let Ok(query) = Message::parse(&bytes) else {
                            return;
                        };
                        query_log.lock().unwrap().push(query.clone());
                        match handler(query) {
                            Action::Reply(reply) => {
                                let _ = send_quic_frame(&mut send, &reply).await;
                            }
                            Action::ReplyAndClose(reply) => {
                                let _ = send_quic_frame(&mut send, &reply).await;
                                time::sleep(Duration::from_millis(30)).await;
                                conn.close(0u32.into(), b"");
                            }
                            Action::Stall => {
                                time::sleep(Duration::from_secs(2)).await;
                            }
                            Action::Reset => {
                                send.reset(1u32.into()).unwrap();
                            }
                        }
                    });
                }
            });
        }
    });
    (
        ServerHandles {
            addr,
            connections,
            task,
        },
        queries,
    )
}

fn host_address(host: &str) -> Address {
    match host.parse::<IpAddr>() {
        Ok(ip) => Address::from(ip),
        Err(_) => Address::Domain(host.to_owned()),
    }
}

#[test]
fn nameserver_url_parsing_and_validation() {
    let localhost = NameServer::parse("LOCALHOST").unwrap();
    assert_eq!(localhost.retries, 0);
    assert!(matches!(
        NameServer::parse("fakedns"),
        Err(DnsError::InvalidNameServerUrl(_))
    ));

    let valid = [
        ("udp://1.1.1.1", Network::Udp, 53, "1.1.1.1"),
        (
            "udp+local://[2001:db8::1]:5353",
            Network::Udp,
            5353,
            "2001:db8::1",
        ),
        ("tcp://dns.example", Network::Tcp, 53, "dns.example"),
        (
            "tcp+local://127.0.0.1:5300",
            Network::Tcp,
            5300,
            "127.0.0.1",
        ),
        ("tls://dns.example", Network::Tcp, 853, "dns.example"),
        ("tls://127.0.0.1:8853", Network::Tcp, 8853, "127.0.0.1"),
        (
            "https://dns.example/dns-query?x=1",
            Network::Tcp,
            443,
            "dns.example",
        ),
        (
            "https+local://[::1]:8443/dns-query",
            Network::Tcp,
            8443,
            "::1",
        ),
        (
            "h2c://dns.example:8080/query",
            Network::Tcp,
            8080,
            "dns.example",
        ),
        ("h2c+local://127.0.0.1", Network::Tcp, 443, "127.0.0.1"),
        ("quic://dns.example", Network::Udp, 853, "dns.example"),
        (
            "quic+local://127.0.0.1:8853",
            Network::Udp,
            8853,
            "127.0.0.1",
        ),
        ("1.1.1.1", Network::Udp, 53, "1.1.1.1"),
        ("1.1.1.1:5353", Network::Udp, 5353, "1.1.1.1"),
        ("dns.example:5353", Network::Udp, 5353, "dns.example"),
        ("[2001:db8::1]:5353", Network::Udp, 5353, "2001:db8::1"),
        ("2001:db8::1", Network::Udp, 53, "2001:db8::1"),
    ];
    for (text, network, port, host) in valid {
        let server = NameServer::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(server.destination.network, network, "{text}");
        assert_eq!(server.destination.port.get(), port, "{text}");
        assert_eq!(server.destination.address, host_address(host), "{text}");
    }

    for scheme in ["foo://1.1.1.1", "dot://1.1.1.1", "tls+local://1.1.1.1"] {
        assert!(
            matches!(
                NameServer::parse(scheme),
                Err(DnsError::UnsupportedNameServerScheme)
            ),
            "{scheme}"
        );
    }
    for invalid in [
        "",
        " host",
        "host ",
        "https://",
        "udp://:53",
        "tcp://host:0",
        "tcp://host:65536",
        "tcp://host:x",
        "https://user@host/dns-query",
        "https://host/dns-query#fragment",
        "https://host/bad path",
        "https://[::1/dns-query",
        "unix:/tmp/sock",
        "host:",
        "host:bad",
        "[::1",
        "host:53/path",
        "https://host:443/dns-query ",
    ] {
        assert!(NameServer::parse(invalid).is_err(), "{invalid:?}");
    }

    let error = DnsClient::new(DnsClientConfig {
        name_servers: vec![NameServer::parse("tls://127.0.0.1").unwrap()],
        tls_roots: vec![vec![1, 2, 3]],
        ..DnsClientConfig::default()
    })
    .unwrap_err();
    assert!(matches!(error, DnsError::Tls(_)), "{error:?}");
}

#[tokio::test]
async fn dot_resolves_a_aaaa_and_reuses_tls_connection() {
    let cert = test_cert(&["localhost"]);
    let (server, queries) = spawn_dot_server(&cert, |query| Action::Reply(reply_for(&query))).await;
    let name = parsed_server(
        &format!("tls://localhost:{}", server.addr.port()),
        Duration::from_secs(2),
    );
    let client = client_for(name, vec![cert.der.clone()]);

    let v4 = client
        .resolve_ip_with_strategy("dual.test", DomainStrategy::UseIPv4)
        .await
        .unwrap();
    let v6 = client
        .resolve_ip_with_strategy("dual.test", DomainStrategy::UseIPv6)
        .await
        .unwrap();
    assert_eq!(v4, [IpAddr::V4(IPV4)]);
    assert_eq!(v6, [IpAddr::V6(IPV6)]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    let queries = queries.lock().unwrap();
    assert_eq!(queries.len(), 2);
    assert_eq!(queries[0].questions[0].qtype, RecordType::A);
    assert_eq!(queries[1].questions[0].qtype, RecordType::AAAA);
}

#[tokio::test]
async fn dot_reconnects_after_close_and_times_out_silent_server() {
    let cert = test_cert(&["127.0.0.1"]);
    let (server, _) =
        spawn_dot_server(&cert, |query| Action::ReplyAndClose(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("tls://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("two.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);

    let (stall, _) = spawn_dot_server(&cert, |_| Action::Stall).await;
    let mut name = parsed_server(
        &format!("tls://127.0.0.1:{}", stall.addr.port()),
        Duration::from_millis(150),
    );
    name.retries = 0;
    let client = client_for(name, vec![cert.der.clone()]);
    assert!(matches!(
        client
            .resolve_ip_with_strategy("slow.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Timeout)
    ));
}

#[tokio::test]
async fn dot_rejects_untrusted_and_mismatched_certificates() {
    let good = test_cert(&["localhost", "127.0.0.1"]);
    let (server, _) = spawn_dot_server(&good, |query| Action::Reply(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("tls://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        Vec::new(),
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Tls(_))
    ));

    let wrong = test_cert(&["other.test"]);
    let (server, _) = spawn_dot_server(&wrong, |query| Action::Reply(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("tls://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![wrong.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Tls(_))
    ));
}

#[tokio::test]
async fn dot_rejects_wrong_id_and_truncated_response() {
    let cert = test_cert(&["127.0.0.1"]);
    let (bad_id, _) = spawn_dot_server(&cert, |query| {
        let mut bytes = reply_for(&query);
        bytes[0] ^= 1;
        Action::Reply(bytes)
    })
    .await;
    let client = client_for(
        parsed_server(
            &format!("tls://127.0.0.1:{}", bad_id.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("id.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::ResponseMismatch)
    ));

    let (truncated, _) = spawn_dot_server(&cert, |query| {
        let mut bytes = reply_for(&query);
        bytes[2] |= 0x02;
        Action::Reply(bytes)
    })
    .await;
    let client = client_for(
        parsed_server(
            &format!("tls://127.0.0.1:{}", truncated.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("tc.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::TruncatedTcpResponse)
    ));
}

#[tokio::test]
async fn doh_https_prefers_h2_and_reuses_connection() {
    let cert = test_cert(&["127.0.0.1"]);
    let log = Arc::new(DohLog::default());
    let server = spawn_https_doh_server(
        &cert,
        &[b"h2".as_slice(), b"http/1.1".as_slice()],
        standard_doh_handler(log.clone()),
    )
    .await;
    let client = client_for(
        parsed_server(
            &format!("https://127.0.0.1:{}/dns-query?test=1", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );

    assert_eq!(
        client.resolve_ip("dual.test").await.unwrap(),
        [IpAddr::V4(IPV4), IpAddr::V6(IPV6)]
    );
    let v4 = client
        .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
        .await
        .unwrap();
    let v6 = client
        .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv6)
        .await
        .unwrap();
    assert_eq!(v4, [IpAddr::V4(IPV4)]);
    assert_eq!(v6, [IpAddr::V6(IPV6)]);

    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert!(
        log.methods
            .lock()
            .unwrap()
            .iter()
            .all(|method| method == Method::POST)
    );
    assert!(
        log.paths
            .lock()
            .unwrap()
            .iter()
            .all(|path| path == "/dns-query?test=1")
    );
    assert!(
        log.versions
            .lock()
            .unwrap()
            .iter()
            .all(|version| *version == Version::HTTP_2)
    );
    assert!(
        log.accepts
            .lock()
            .unwrap()
            .iter()
            .all(|value| { value.as_deref() == Some("application/dns-message") })
    );
    assert!(
        log.content_types
            .lock()
            .unwrap()
            .iter()
            .all(|value| { value.as_deref() == Some("application/dns-message") })
    );
    assert!(
        log.queries
            .lock()
            .unwrap()
            .iter()
            .all(|query| query.header.id == 0)
    );
}

#[tokio::test]
async fn doh_https_falls_back_to_http1_and_uses_root_path() {
    let cert = test_cert(&["127.0.0.1"]);
    let log = Arc::new(DohLog::default());
    let server = spawn_https_doh_server(
        &cert,
        &[b"http/1.1".as_slice()],
        standard_doh_handler(log.clone()),
    )
    .await;
    let client = client_for(
        parsed_server(
            &format!("https://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("two.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!(log.paths.lock().unwrap().as_slice(), ["/"; 2]);
    assert_eq!(
        log.versions.lock().unwrap().as_slice(),
        [Version::HTTP_11; 2]
    );
}

#[tokio::test]
async fn doh_follows_relative_redirects_with_go_method_semantics() {
    for alpn in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        for status in [301, 302, 303, 307, 308] {
            let cert = test_cert(&["localhost"]);
            let reply = Arc::new(Mutex::new(Vec::new()));
            let server = spawn_https_doh_server(&cert, &[alpn], move |request| {
                if request.path == "/dir/start?x=1" {
                    assert_eq!(request.method, Method::POST);
                    *reply.lock().unwrap() = reply_for(&Message::parse(&request.body).unwrap());
                    return redirect(status, "../end?x=2#fragment");
                }
                assert_eq!(request.path, "/end?x=2");
                assert_eq!(request.accept.as_deref(), Some("application/dns-message"));
                if status < 307 {
                    assert_eq!(request.method, Method::GET);
                    assert!(request.body.is_empty());
                } else {
                    assert_eq!(request.method, Method::POST);
                    assert_eq!(
                        reply_for(&Message::parse(&request.body).unwrap()),
                        *reply.lock().unwrap()
                    );
                }
                ok_reply(reply.lock().unwrap().clone())
            })
            .await;
            let client = client_for(
                parsed_server(
                    &format!(
                        "https+local://localhost:{}/dir/start?x=1",
                        server.addr.port()
                    ),
                    Duration::from_secs(2),
                ),
                vec![cert.der],
            );
            assert_eq!(
                client
                    .resolve_ip_with_strategy("redirect.test", DomainStrategy::UseIPv4)
                    .await
                    .unwrap(),
                [IpAddr::V4(IPV4)]
            );
            assert_eq!(server.connections.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn doh_redirect_validates_new_authority_and_bounds_the_chain() {
    let first_cert = test_cert(&["127.0.0.1"]);
    let second_cert = test_cert(&["localhost"]);
    let second =
        spawn_https_doh_server(&second_cert, &[b"h2"], standard_doh_handler(Arc::default())).await;
    let second_port = second.addr.port();
    let first = spawn_https_doh_server(&first_cert, &[b"h2"], move |request| {
        match request.path.as_str() {
            "/cross" => redirect(307, format!("//localhost:{second_port}/dns-query")),
            "/cycle" => redirect(307, "/cycle"),
            "/downgrade" => redirect(307, format!("http://localhost:{second_port}/dns-query")),
            path => {
                let hop = path.trim_start_matches('/').parse::<u16>().unwrap();
                redirect(308, format!("/{}", hop + 1))
            }
        }
    })
    .await;
    for (path, roots) in [
        (
            "cross",
            vec![first_cert.der.clone(), second_cert.der.clone()],
        ),
        ("cross", vec![first_cert.der.clone()]),
        ("cycle", vec![first_cert.der.clone()]),
        ("downgrade", vec![first_cert.der.clone()]),
        ("0", vec![first_cert.der.clone()]),
    ] {
        let trusted = roots.len() == 2;
        let client = client_for(
            parsed_server(
                &format!("https://127.0.0.1:{}/{path}", first.addr.port()),
                Duration::from_secs(2),
            ),
            roots,
        );
        let answer = client
            .resolve_ip_with_strategy("redirect.test", DomainStrategy::UseIPv4)
            .await;
        match (path, trusted) {
            ("cross", true) => assert_eq!(answer.unwrap(), [IpAddr::V4(IPV4)]),
            ("cross", false) => assert!(matches!(answer, Err(DnsError::Tls(_))), "{answer:?}"),
            _ => assert!(matches!(answer, Err(DnsError::HttpRedirect)), "{answer:?}"),
        }
    }
}

#[tokio::test]
async fn doh_pools_redirect_authorities_and_allows_stateful_self_redirects() {
    let second = spawn_h2c_doh_server(standard_doh_handler(Arc::default())).await;
    let second_port = second.addr.port();
    let calls = AtomicUsize::new(0);
    let first = spawn_h2c_doh_server(move |request| match request.path.as_str() {
        "/repeat" if calls.fetch_add(1, Ordering::SeqCst) == 0 => redirect(307, "/repeat"),
        "/repeat" => redirect(308, format!("https://localhost:{second_port}/dns-query")),
        "/empty" => redirect(302, ""),
        path => panic!("unexpected path {path}"),
    })
    .await;
    let endpoint = |path| {
        parsed_server(
            &format!("h2c+local://127.0.0.1:{}/{path}", first.addr.port()),
            Duration::from_secs(2),
        )
    };
    let client = client_for(endpoint("repeat"), Vec::new());
    for domain in ["first.test", "second.test"] {
        assert_eq!(
            client
                .resolve_ip_with_strategy(domain, DomainStrategy::UseIPv4)
                .await
                .unwrap(),
            [IpAddr::V4(IPV4)]
        );
    }
    assert_eq!(first.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second.connections.load(Ordering::SeqCst), 1);
    let empty = client_for(endpoint("empty"), Vec::new());
    assert!(matches!(
        empty
            .resolve_ip_with_strategy("empty.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::HttpStatus(302))
    ));
}

#[tokio::test]
async fn doh_http1_drains_error_body_and_reuses_socket() {
    let cert = test_cert(&["127.0.0.1"]);
    let server = spawn_https_doh_server(&cert, &[b"http/1.1"], |request| {
        let query = Message::parse(&request.body).unwrap();
        if query.questions[0].name.as_str() == "failed.test." {
            DohReply {
                status: 503,
                ..ok_reply(vec![0; 8192])
            }
        } else {
            ok_reply(reply_for(&query))
        }
    })
    .await;
    let client = client_for(
        parsed_server(
            &format!("https://127.0.0.1:{}/dns-query", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("failed.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::HttpStatus(503))
    ));
    assert_eq!(
        client
            .resolve_ip_with_strategy("next.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doh_h2c_chromium_frames_and_dns_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = client_for(
        parsed_server(&format!("h2c://{addr}/dns-query"), Duration::from_secs(2)),
        Vec::new(),
    );
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut settings = [0; 33];
        socket.read_exact(&mut settings).await.unwrap();
        assert_eq!(
            &settings,
            &[
                0, 0, 24, 4, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 96, 0, 0,
                0, 6, 0, 4, 0, 0,
            ]
        );
        let mut window = [0; 13];
        socket.read_exact(&mut window).await.unwrap();
        assert_eq!(&window, &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 239, 0, 1]);
        socket
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut query_bytes = Vec::new();
        loop {
            let mut frame = [0; 9];
            socket.read_exact(&mut frame).await.unwrap();
            let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
            let mut bytes = vec![0; len];
            socket.read_exact(&mut bytes).await.unwrap();
            match frame[3] {
                1 => {
                    assert_eq!(frame[4] & 0x20, 0x20);
                    assert_eq!(&bytes[..4], &[0x80, 0, 0, 0]);
                }
                0 => {
                    query_bytes.extend_from_slice(&bytes);
                    if frame[4] & 1 != 0 {
                        break;
                    }
                }
                4 => assert_eq!(frame[4], 1),
                kind => panic!("unexpected HTTP/2 frame: {kind}"),
            }
        }
        let query = Message::parse(&query_bytes).unwrap();
        assert_eq!(query.questions[0].name.as_str(), "wire.test.");
        let answer = reply_for(&query);
        socket
            .write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
            .await
            .unwrap();
        socket
            .write_all(&[0, 0, answer.len() as u8, 0, 1, 0, 0, 0, 1])
            .await
            .unwrap();
        socket.write_all(&answer).await.unwrap();
    });
    assert_eq!(
        client
            .resolve_ip_with_strategy("wire.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)],
    );
    peer.await.unwrap();
}

#[tokio::test]
async fn doh_h2c_cleartext_reuses_connection() {
    let log = Arc::new(DohLog::default());
    let server = spawn_h2c_doh_server(standard_doh_handler(log.clone())).await;
    let client = client_for(
        parsed_server(
            &format!("h2c://127.0.0.1:{}/dns-query?x=1", server.addr.port()),
            Duration::from_secs(2),
        ),
        Vec::new(),
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("two.test", DomainStrategy::UseIPv6)
            .await
            .unwrap(),
        [IpAddr::V6(IPV6)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert!(
        log.versions
            .lock()
            .unwrap()
            .iter()
            .all(|version| *version == Version::HTTP_2)
    );
    assert!(
        log.paths
            .lock()
            .unwrap()
            .iter()
            .all(|path| path == "/dns-query?x=1")
    );
    assert!(
        log.queries
            .lock()
            .unwrap()
            .iter()
            .all(|query| query.header.id == 0)
    );
}

fn check_doh_padding_query(query: &Message, with_ecs: bool, lengths: &mut Vec<usize>) {
    assert_eq!(query.header.id, 0);
    assert_eq!(query.additionals.len(), 1);
    let opt = &query.additionals[0];
    assert_eq!(opt.name.as_str(), ".");
    assert_eq!(opt.class, RecordClass(1350));
    assert_eq!(opt.ttl, 0xe000_8000);
    let RecordData::Opt(options) = &opt.data else {
        panic!("expected OPT record");
    };
    let expected_codes: &[u16] = if with_ecs { &[8, 12] } else { &[12] };
    assert_eq!(
        options.iter().map(|option| option.code).collect::<Vec<_>>(),
        expected_codes
    );
    if with_ecs {
        assert_eq!(options[0].data, [0x00, 0x01, 24, 0, 0xcb, 0x00, 0x71]);
    }
    let padding = options.last().unwrap();
    assert_eq!(padding.code, 12);
    let len = padding.data.len();
    assert!(
        (100..300).contains(&len),
        "padding length {len} outside Go RandBetween(100, 300)"
    );
    assert!(padding.data.iter().all(|&byte| byte == 0));
    lengths.push(len);
}

#[tokio::test]
async fn doh_h2_and_h2c_queries_use_random_edns_padding() {
    let cert = test_cert(&["127.0.0.1"]);
    let log = Arc::new(DohLog::default());
    let server = spawn_https_doh_server(
        &cert,
        &[b"h2".as_slice()],
        standard_doh_handler(log.clone()),
    )
    .await;
    let mut http = parsed_server(
        &format!("https://127.0.0.1:{}/dns-query", server.addr.port()),
        Duration::from_secs(2),
    );
    http.client_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    let client = client_for(http, vec![cert.der.clone()]);
    for index in 0..8 {
        assert_eq!(
            client
                .resolve_ip_with_strategy(&format!("h2-{index}.test"), DomainStrategy::UseIPv4)
                .await
                .unwrap(),
            [IpAddr::V4(IPV4)]
        );
    }
    let mut lengths = Vec::new();
    {
        let queries = log.queries.lock().unwrap();
        assert_eq!(queries.len(), 8);
        for query in queries.iter() {
            check_doh_padding_query(query, true, &mut lengths);
        }
    }
    assert!(
        lengths.windows(2).any(|window| window[0] != window[1]),
        "padding lengths must vary across queries: {lengths:?}"
    );

    let log = Arc::new(DohLog::default());
    let server = spawn_h2c_doh_server(standard_doh_handler(log.clone())).await;
    let client = client_for(
        parsed_server(
            &format!("h2c://127.0.0.1:{}/dns-query", server.addr.port()),
            Duration::from_secs(2),
        ),
        Vec::new(),
    );
    for index in 0..8 {
        assert_eq!(
            client
                .resolve_ip_with_strategy(&format!("h2c-{index}.test"), DomainStrategy::UseIPv4)
                .await
                .unwrap(),
            [IpAddr::V4(IPV4)]
        );
    }
    let mut lengths = Vec::new();
    {
        let queries = log.queries.lock().unwrap();
        assert_eq!(queries.len(), 8);
        for query in queries.iter() {
            check_doh_padding_query(query, false, &mut lengths);
        }
    }
    assert!(
        lengths.windows(2).any(|window| window[0] != window[1]),
        "padding lengths must vary across queries: {lengths:?}"
    );
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    let values: Vec<_> = headers.get_all(name).iter().collect();
    assert_eq!(
        values.len(),
        1,
        "expected one {name} header, got {values:?}"
    );
    values[0].to_str().unwrap()
}

fn check_doh_post_headers(headers: &HeaderMap, body_len: usize) -> String {
    assert_eq!(single_header(headers, "accept"), "application/dns-message");
    assert_eq!(single_header(headers, "accept-encoding"), "gzip");
    assert_eq!(
        single_header(headers, "content-type"),
        "application/dns-message"
    );
    assert_eq!(single_header(headers, "cache-control"), "no-cache");
    assert_eq!(single_header(headers, "pragma"), "no-cache");
    assert_eq!(single_header(headers, "sec-fetch-mode"), "cors");
    assert_eq!(single_header(headers, "sec-fetch-dest"), "empty");
    assert_eq!(single_header(headers, "sec-fetch-site"), "same-origin");
    assert_eq!(single_header(headers, "priority"), "u=1, i");
    assert_eq!(single_header(headers, "sec-ch-ua-mobile"), "?0");
    assert_eq!(single_header(headers, "sec-ch-ua-platform"), "\"Windows\"");
    assert_eq!(single_header(headers, "dnt"), "1");
    assert_eq!(single_header(headers, "accept-language"), "en-US,en;q=0.9");
    assert_eq!(
        single_header(headers, "content-length"),
        body_len.to_string()
    );

    let ua = single_header(headers, "user-agent");
    let major = ua
        .strip_prefix(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
        )
        .and_then(|rest| rest.strip_suffix(".0.0.0 Safari/537.36"))
        .unwrap_or_else(|| panic!("unexpected Chrome User-Agent: {ua}"))
        .parse::<usize>()
        .unwrap();
    assert!(major >= 153, "Chrome major version {major}");

    let hints = single_header(headers, "sec-ch-ua");
    let mut seen_chromium = false;
    let mut seen_chrome = false;
    let mut seen_grease = false;
    const SEPARATORS: &[char] = &[' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'];
    for brand in hints.split(", ") {
        let (name, version) = brand
            .split_once(";v=")
            .unwrap_or_else(|| panic!("malformed Sec-CH-UA brand: {brand:?}"));
        let name = name.trim_matches('"');
        let version = version.trim_matches('"');
        match name {
            "Chromium" => {
                assert!(!seen_chromium);
                seen_chromium = true;
                assert_eq!(version, major.to_string());
            }
            "Google Chrome" => {
                assert!(!seen_chrome);
                seen_chrome = true;
                assert_eq!(version, major.to_string());
            }
            _ => {
                assert!(!seen_grease);
                seen_grease = true;
                let expected = format!(
                    "Not{}A{}Brand",
                    SEPARATORS[major % SEPARATORS.len()],
                    SEPARATORS[(major + 1) % SEPARATORS.len()]
                );
                assert_eq!(name, expected);
                assert_eq!(version, ["8", "99", "24"][major % 3]);
            }
        }
    }
    assert!(seen_chromium && seen_chrome && seen_grease, "{hints}");
    assert_eq!(ua, xrustcore_util::browser::chrome_user_agent());
    assert_eq!(hints, xrustcore_util::browser::chrome_client_hints());

    let padding = single_header(headers, "x-padding");
    assert!(
        (124..=1248).contains(&padding.len()),
        "X-Padding length {} outside Go H2Base62Pad(100..1000)",
        padding.len()
    );
    assert!(
        padding.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "X-Padding is not base62: {padding:?}"
    );
    assert!(!padding.contains('\0'));
    padding.to_owned()
}

async fn exercise_doh_headers(
    server: ServerHandles,
    url: String,
    roots: Vec<Vec<u8>>,
    log: Arc<DohLog>,
    expected_version: Version,
) {
    let client = client_for(parsed_server(&url, Duration::from_secs(2)), roots);
    for index in 0..4 {
        assert_eq!(
            client
                .resolve_ip_with_strategy(&format!("headers-{index}.test"), DomainStrategy::UseIPv4)
                .await
                .unwrap(),
            [IpAddr::V4(IPV4)]
        );
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert!(
        log.methods
            .lock()
            .unwrap()
            .iter()
            .all(|method| method == Method::POST)
    );
    assert!(
        log.versions
            .lock()
            .unwrap()
            .iter()
            .all(|version| *version == expected_version)
    );
    let recorded = log.headers.lock().unwrap().clone();
    assert_eq!(recorded.len(), 4);
    let mut paddings = Vec::new();
    for (headers, body_len) in &recorded {
        paddings.push(check_doh_post_headers(headers, *body_len));
    }
    assert!(
        paddings.iter().any(|padding| padding != &paddings[0]),
        "X-Padding must be freshly randomized per request: {paddings:?}"
    );
}

#[tokio::test]
async fn doh_requests_match_go_browser_headers_across_http_versions() {
    let cert = test_cert(&["127.0.0.1"]);

    let log = Arc::new(DohLog::default());
    let server = spawn_https_doh_server(
        &cert,
        &[b"h2".as_slice()],
        standard_doh_handler(log.clone()),
    )
    .await;
    let url = format!("https://127.0.0.1:{}/dns-query", server.addr.port());
    exercise_doh_headers(server, url, vec![cert.der.clone()], log, Version::HTTP_2).await;

    let log = Arc::new(DohLog::default());
    let server = spawn_https_doh_server(
        &cert,
        &[b"http/1.1".as_slice()],
        standard_doh_handler(log.clone()),
    )
    .await;
    let url = format!("https://127.0.0.1:{}/dns-query", server.addr.port());
    exercise_doh_headers(server, url, vec![cert.der.clone()], log, Version::HTTP_11).await;

    let log = Arc::new(DohLog::default());
    let server = spawn_h2c_doh_server(standard_doh_handler(log.clone())).await;
    let url = format!("h2c://127.0.0.1:{}/dns-query", server.addr.port());
    exercise_doh_headers(server, url, Vec::new(), log, Version::HTTP_2).await;
}

#[tokio::test]
async fn doh_redirects_match_go_header_rules() {
    let cert = test_cert(&["localhost"]);
    for alpn in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        for status in [301, 303, 307, 308] {
            let requests = Arc::new(Mutex::new(Vec::<DohRequest>::new()));
            let answer = Arc::new(Mutex::new(Vec::new()));
            let log_requests = requests.clone();
            let log_answer = answer.clone();
            let server = spawn_https_doh_server(&cert, &[alpn], move |request| {
                let path = request.path.clone();
                if path == "/dir/start?x=1" {
                    let query = Message::parse(&request.body).unwrap();
                    *log_answer.lock().unwrap() = reply_for(&query);
                    log_requests.lock().unwrap().push(request);
                    return redirect(status, "../end?x=2#fragment");
                }
                assert_eq!(path, "/end?x=2");
                log_requests.lock().unwrap().push(request);
                ok_reply(log_answer.lock().unwrap().clone())
            })
            .await;
            let port = server.addr.port();
            let start_url = format!("https://localhost:{port}/dir/start?x=1");
            let client = client_for(
                parsed_server(
                    &format!("https+local://localhost:{port}/dir/start?x=1"),
                    Duration::from_secs(2),
                ),
                vec![cert.der.clone()],
            );
            assert_eq!(
                client
                    .resolve_ip_with_strategy("redirect-headers.test", DomainStrategy::UseIPv4)
                    .await
                    .unwrap(),
                [IpAddr::V4(IPV4)]
            );
            let captured = requests.lock().unwrap();
            assert_eq!(captured.len(), 2);
            let first = &captured[0];
            let second = &captured[1];
            assert_eq!(first.path, "/dir/start?x=1");
            assert_eq!(first.method, Method::POST);
            let padding = check_doh_post_headers(&first.headers, first.body.len());
            assert!(!first.headers.contains_key("referer"));
            assert_eq!(second.path, "/end?x=2");
            assert_eq!(single_header(&second.headers, "referer"), start_url);
            assert_eq!(
                single_header(&second.headers, "accept"),
                "application/dns-message"
            );
            assert_eq!(single_header(&second.headers, "x-padding"), padding);
            assert_eq!(
                single_header(&second.headers, "user-agent"),
                xrustcore_util::browser::chrome_user_agent()
            );
            assert_eq!(
                single_header(&second.headers, "sec-ch-ua"),
                xrustcore_util::browser::chrome_client_hints()
            );
            assert_eq!(single_header(&second.headers, "sec-fetch-mode"), "cors");
            assert_eq!(single_header(&second.headers, "priority"), "u=1, i");
            if status < 307 {
                assert_eq!(second.method, Method::GET);
                assert!(second.body.is_empty());
                assert!(!second.headers.contains_key(CONTENT_TYPE));
                assert!(!second.headers.contains_key("content-length"));
            } else {
                assert_eq!(second.method, Method::POST);
                assert_eq!(second.body, first.body);
                assert_eq!(
                    single_header(&second.headers, "content-type"),
                    "application/dns-message"
                );
                assert_eq!(
                    single_header(&second.headers, "content-length"),
                    second.body.len().to_string()
                );
            }
        }
    }
}

#[tokio::test]
async fn doh_ignores_mime_and_validates_status_and_streaming_gzip_body() {
    let cert = test_cert(&["127.0.0.1"]);
    let log = Arc::new(DohLog::default());
    let mode = Arc::new(AtomicUsize::new(0));
    let log_handler = log.clone();
    let mode_handler = mode.clone();
    let handler = move |request: DohRequest| {
        let query = log_handler.record(&request);
        let valid = reply_for(&query);
        match mode_handler.load(Ordering::SeqCst) {
            1 => DohReply {
                status: 503,
                ..ok_reply(valid)
            },
            2 => DohReply {
                content_type: Some("text/plain".into()),
                ..ok_reply(valid)
            },
            3 => DohReply {
                content_type: None,
                ..ok_reply(valid)
            },
            4 => ok_reply(vec![0; MAX_MESSAGE_SIZE + 1]),
            5 => ok_reply(vec![0; MAX_MESSAGE_SIZE + 100]),
            6 => ok_reply(vec![0, 0]),
            7 => {
                let mut bad = valid;
                bad[0] ^= 1;
                ok_reply(bad)
            }
            8 => {
                let mut bad = valid;
                bad[2] |= 0x02;
                ok_reply(bad)
            }
            9 => {
                let mut failed = valid;
                failed[3] = (failed[3] & 0xf0) | RCode::SERV_FAIL.0 as u8;
                ok_reply(failed)
            }
            10 => {
                let mut missing = valid;
                missing[3] = (missing[3] & 0xf0) | RCode::NX_DOMAIN.0 as u8;
                ok_reply(missing)
            }
            11 => DohReply {
                gzip: true,
                content_type: None,
                ..ok_reply([gzip(&valid[..12]), gzip(&valid[12..])].concat())
            },
            12 => DohReply {
                gzip: true,
                ..ok_reply(b"not gzip".to_vec())
            },
            13 => DohReply {
                gzip: true,
                ..ok_reply(gzip(&vec![0; MAX_MESSAGE_SIZE + 1]))
            },
            14 => DohReply {
                gzip: true,
                ..ok_reply([gzip(&valid), vec![0x1f, 0x8b]].concat())
            },
            _ => ok_reply(valid),
        }
    };
    let server = spawn_https_doh_server(&cert, &[b"h2".as_slice()], handler).await;
    let url = format!("https://127.0.0.1:{}/dns-query", server.addr.port());
    for mode_value in [2, 3, 11] {
        mode.store(mode_value, Ordering::SeqCst);
        let client = client_for(
            parsed_server(&url, Duration::from_secs(2)),
            vec![cert.der.clone()],
        );
        assert_eq!(
            client
                .resolve_ip_with_strategy("mime.test", DomainStrategy::UseIPv4)
                .await
                .unwrap(),
            [IpAddr::V4(IPV4)],
            "mode {mode_value}",
        );
    }
    let cases: [DohErrorCase; 11] = [
        (1, |error| matches!(error, DnsError::HttpStatus(503))),
        (4, |error| matches!(error, DnsError::MessageTooLarge)),
        (5, |error| matches!(error, DnsError::MessageTooLarge)),
        (6, |error| matches!(error, DnsError::Truncated)),
        (7, |error| matches!(error, DnsError::ResponseMismatch)),
        (8, |error| matches!(error, DnsError::Truncated)),
        (9, |error| {
            matches!(error, DnsError::ResponseCode(RCode::SERV_FAIL))
        }),
        (10, |error| {
            matches!(error, DnsError::ResponseCode(RCode::NX_DOMAIN))
        }),
        (12, |error| matches!(error, DnsError::Io(_))),
        (13, |error| matches!(error, DnsError::MessageTooLarge)),
        (14, |error| matches!(error, DnsError::Io(_))),
    ];
    for (mode_value, matches_error) in cases {
        mode.store(mode_value, Ordering::SeqCst);
        let client = client_for(
            parsed_server(&url, Duration::from_secs(2)),
            vec![cert.der.clone()],
        );
        let error = client
            .resolve_ip_with_strategy("errors.test", DomainStrategy::UseIPv4)
            .await
            .unwrap_err();
        assert!(matches_error(&error), "mode {mode_value}: {error:?}");
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn doh_retries_5xx_times_out_and_caches_answers() {
    let cert = test_cert(&["127.0.0.1"]);
    let requests = Arc::new(AtomicUsize::new(0));
    let log = Arc::new(DohLog::default());
    let counter = requests.clone();
    let log_handler = log.clone();
    let handler = move |request: DohRequest| {
        let query = log_handler.record(&request);
        let index = counter.fetch_add(1, Ordering::SeqCst);
        if index == 0 {
            DohReply {
                status: 503,
                ..ok_reply(reply_for(&query))
            }
        } else {
            ok_reply(reply_for(&query))
        }
    };
    let server = spawn_https_doh_server(&cert, &[b"h2".as_slice()], handler).await;
    let url = format!("https://127.0.0.1:{}/dns-query", server.addr.port());
    let mut name = parsed_server(&url, Duration::from_secs(2));
    name.retries = 1;
    let client = client_for(name, vec![cert.der.clone()]);
    assert_eq!(
        client
            .resolve_ip_with_strategy("retry.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    let cached = DnsClient::new(DnsClientConfig {
        name_servers: vec![parsed_server(&url, Duration::from_secs(2))],
        strategy: DomainStrategy::UseIPv4,
        cache_capacity: 4,
        tls_roots: vec![cert.der.clone()],
        ..DnsClientConfig::default()
    })
    .unwrap();
    let before = log.queries.lock().unwrap().len();
    assert_eq!(
        cached.resolve_ip("cached.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(
        cached.resolve_ip("cached.test").await.unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(log.queries.lock().unwrap().len(), before + 1);

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let silent_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let client = client_for(
        parsed_server(
            &format!("https://{silent_addr}/dns-query"),
            Duration::from_millis(150),
        ),
        Vec::new(),
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("slow.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Timeout)
    ));
    silent_task.abort();
}

#[tokio::test]
async fn doh_rejects_mismatched_and_untrusted_certificates() {
    let wrong = test_cert(&["other.test"]);
    let server = spawn_https_doh_server(
        &wrong,
        &[b"h2".as_slice()],
        standard_doh_handler(Arc::new(DohLog::default())),
    )
    .await;
    let client = client_for(
        parsed_server(
            &format!("https://127.0.0.1:{}/dns-query", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![wrong.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Tls(_))
    ));

    let good = test_cert(&["127.0.0.1"]);
    let server = spawn_https_doh_server(
        &good,
        &[b"h2".as_slice()],
        standard_doh_handler(Arc::new(DohLog::default())),
    )
    .await;
    let client = client_for(
        parsed_server(
            &format!("https://127.0.0.1:{}/dns-query", server.addr.port()),
            Duration::from_secs(2),
        ),
        Vec::new(),
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Tls(_))
    ));
}

#[tokio::test]
async fn doq_resolves_and_reuses_connection() {
    let cert = test_cert(&["localhost"]);
    let (server, queries) =
        spawn_doq_server(&cert, b"doq", |query| Action::Reply(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("quic+local://localhost:{}", server.addr.port()),
            Duration::from_secs(4),
        ),
        vec![cert.der.clone()],
    );
    assert_eq!(
        client.resolve_ip("dual.test").await.unwrap(),
        [IpAddr::V4(IPV4), IpAddr::V6(IPV6)]
    );
    let v4 = client
        .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
        .await
        .unwrap();
    let v6 = client
        .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv6)
        .await
        .unwrap();
    assert_eq!(v4, [IpAddr::V4(IPV4)]);
    assert_eq!(v6, [IpAddr::V6(IPV6)]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    let queries = queries.lock().unwrap();
    assert_eq!(queries.len(), 4);
    assert!(queries.iter().all(|query| query.header.id == 0));
    assert_eq!(queries[2].questions[0].qtype, RecordType::A);
    assert_eq!(queries[3].questions[0].qtype, RecordType::AAAA);
}

#[tokio::test]
async fn doq_reconnects_after_connection_close() {
    let cert = test_cert(&["127.0.0.1"]);
    let first = Arc::new(AtomicUsize::new(0));
    let first_handler = first.clone();
    let (server, queries) = spawn_doq_server(&cert, b"doq", move |query| {
        if first_handler.fetch_add(1, Ordering::SeqCst) == 0 {
            Action::ReplyAndClose(reply_for(&query))
        } else {
            Action::Reply(reply_for(&query))
        }
    })
    .await;
    let client = client_for(
        parsed_server(
            &format!("quic://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert_eq!(
        client
            .resolve_ip_with_strategy("one.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        client
            .resolve_ip_with_strategy("two.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    assert_eq!(queries.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn doq_stream_reset_does_not_replay_or_drop_the_connection() {
    let cert = test_cert(&["127.0.0.1"]);
    let (server, queries) = spawn_doq_server(&cert, b"doq", |query| {
        if query.questions[0].name.as_str() == "reset.test." {
            Action::Reset
        } else {
            Action::Reply(reply_for(&query))
        }
    })
    .await;
    let client = client_for(
        parsed_server(
            &format!("quic+local://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("reset.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Quic(_))
    ));
    assert_eq!(
        client
            .resolve_ip_with_strategy("healthy.test", DomainStrategy::UseIPv4)
            .await
            .unwrap(),
        [IpAddr::V4(IPV4)]
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!(queries.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn doq_rejects_mismatched_certificate_and_alpn() {
    let wrong = test_cert(&["other.test"]);
    let (server, _) =
        spawn_doq_server(&wrong, b"doq", |query| Action::Reply(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("quic://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![wrong.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Quic(_))
    ));

    let cert = test_cert(&["127.0.0.1"]);
    let (server, _) =
        spawn_doq_server(&cert, b"h3", |query| Action::Reply(reply_for(&query))).await;
    let client = client_for(
        parsed_server(
            &format!("quic://127.0.0.1:{}", server.addr.port()),
            Duration::from_secs(2),
        ),
        vec![cert.der.clone()],
    );
    assert!(matches!(
        client
            .resolve_ip_with_strategy("x.test", DomainStrategy::UseIPv4)
            .await,
        Err(DnsError::Quic(_))
    ));
}

#[tokio::test]
async fn doq_times_out_and_rejects_malformed_responses() {
    let cert = test_cert(&["127.0.0.1"]);
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_handler = mode.clone();
    let (server, _) = spawn_doq_server(&cert, b"doq", move |query| {
        match mode_handler.load(Ordering::SeqCst) {
            1 => Action::Stall,
            2 => {
                let mut bytes = reply_for(&query);
                bytes[0] ^= 1;
                Action::Reply(bytes)
            }
            3 => Action::Reply(Vec::new()),
            4 => {
                let mut bytes = reply_for(&query);
                bytes[2] |= 0x02;
                Action::Reply(bytes)
            }
            _ => Action::Reply(reply_for(&query)),
        }
    })
    .await;
    let url = format!("quic://127.0.0.1:{}", server.addr.port());
    let cases: [DoqErrorCase; 4] = [
        (1, Duration::from_millis(150), |error| {
            matches!(error, DnsError::Timeout)
        }),
        (2, Duration::from_secs(2), |error| {
            matches!(error, DnsError::ResponseMismatch)
        }),
        (3, Duration::from_secs(2), |error| {
            matches!(error, DnsError::Truncated)
        }),
        (4, Duration::from_secs(2), |error| {
            matches!(error, DnsError::Truncated)
        }),
    ];
    for (mode_value, timeout, matches_error) in cases {
        mode.store(mode_value, Ordering::SeqCst);
        let client = client_for(parsed_server(&url, timeout), vec![cert.der.clone()]);
        let error = client
            .resolve_ip_with_strategy("errors.test", DomainStrategy::UseIPv4)
            .await
            .unwrap_err();
        assert!(matches_error(&error), "mode {mode_value}: {error:?}");
    }
}
