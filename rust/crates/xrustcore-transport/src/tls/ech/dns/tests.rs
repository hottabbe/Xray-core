use std::{
    io::{self, Write as _},
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use http::{HeaderMap, Response};
use http_body_util::{BodyExt as _, Full};
use hyper::{body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{net::TcpListener, task::JoinSet};
use xrustcore_proto::xray::transport::internet::{DomainStrategy, SocketConfig};

use super::*;
use crate::{BoxStream, DialerProxy};

const DOMAIN: &str = "resolver.test";
const ECH: &[u8] = &[1, 2, 3];

fn dialer(settings: Option<&SocketConfig>, source: Option<&str>) -> ResolverDialer {
    ResolverDialer::new(settings, source.map(|ip| ip.parse().unwrap()), None).unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn reply() -> Vec<u8> {
    let mut msg = Message::query(DOMAIN, RecordType::HTTPS).unwrap();
    msg.header.flags |= xrustcore_dns::wire::Header::RESPONSE;
    msg.answers.push(Record {
        name: msg.questions[0].name.clone(),
        class: RecordClass::IN,
        ttl: 7,
        data: RecordData::Https([&[0, 1, 0, 0, 5, 0, 3], ECH].concat()),
    });
    msg.to_bytes().unwrap()
}

struct Received {
    peer: SocketAddr,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
    bytes: Bytes,
}

async fn server(
    handler: impl Fn(&Received) -> Response<Full<Bytes>> + Send + Sync + 'static,
) -> (SocketAddr, Arc<Mutex<Vec<Received>>>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_for_server = seen.clone();
    let handler = Arc::new(handler);
    let mut server = JoinSet::new();
    server.spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Ok((tcp, peer)) = listener.accept() => {
                    let (handler, seen) = (handler.clone(), seen_for_server.clone());
                    connections.spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| {
                            let (handler, seen) = (handler.clone(), seen.clone());
                            async move {
                                let (parts, body) = request.into_parts();
                                let received = Received {
                                    peer,
                                    uri: parts.uri,
                                    method: parts.method,
                                    headers: parts.headers,
                                    bytes: body.collect().await.map_err(io::Error::other)?.to_bytes(),
                                };
                                let response = handler(&received);
                                seen.lock().unwrap().push(received);
                                Ok::<_, io::Error>(response)
                            }
                        });
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tcp), service)
                            .await;
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
            }
        }
    });
    (addr, seen, server)
}

#[tokio::test]
async fn follows_relative_and_cross_authority_redirects_without_resetting_method_or_socket_settings()
 {
    let (other, other_seen, _other_task) = server(|request| match request.uri.path() {
        "/keep" => Response::builder()
            .status(303)
            .header("location", "get")
            .body(Full::default())
            .unwrap(),
        "/get" => Response::builder()
            .status(307)
            .header("location", "/answer?q=1")
            .body(Full::default())
            .unwrap(),
        "/answer" => Response::builder()
            .header("content-encoding", "gzip")
            .body(Full::new(gzip(&reply()).into()))
            .unwrap(),
        path => panic!("unexpected redirect path: {path}"),
    })
    .await;
    let (addr, seen, _task) = server(move |_| {
        Response::builder()
            .status(308)
            .header("location", format!("https://{other}/keep"))
            .body(Full::default())
            .unwrap()
    })
    .await;
    let source = if cfg!(target_os = "linux") {
        "127.0.0.2"
    } else {
        "127.0.0.1"
    };
    let sockopt = SocketConfig {
        // Linux rejects this idle value at setsockopt; Go still dials.
        tcp_keep_alive_idle: i32::MAX,
        ..Default::default()
    };
    let (config, ttl) = timeout(
        Duration::from_secs(5),
        lookup(
            DOMAIN,
            &format!("h2c://{addr}/start"),
            dialer(Some(&sockopt), Some(source)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(config, ECH);
    assert_eq!(ttl, Duration::from_secs(7));

    let first = &seen.lock().unwrap()[0];
    let other_seen = other_seen.lock().unwrap();
    let [keep, get, answer] = other_seen.as_slice() else {
        panic!("expected three redirected hops")
    };
    for (request, method) in [
        (first, Method::POST),
        (keep, Method::POST),
        (get, Method::GET),
        (answer, Method::GET),
    ] {
        assert_eq!(request.uri.scheme_str(), Some("https"));
        assert_eq!(request.peer.ip().to_string(), source);
        assert_eq!(request.method, method);
        assert_eq!(request.headers["accept-encoding"], "gzip");
        assert_eq!(request.headers["x-padding"], first.headers["x-padding"]);
        assert_eq!(
            request.headers.contains_key("content-type"),
            method == Method::POST
        );
        assert_eq!(request.bytes.is_empty(), method == Method::GET);
    }
    assert_eq!(first.bytes, keep.bytes);
    assert_eq!(keep.peer, get.peer);
    assert_eq!(get.peer, answer.peer, "redirects share one HTTP/2 socket");
    assert_eq!(answer.uri.path_and_query().unwrap(), "/answer?q=1");
    assert_eq!(keep.headers["referer"], format!("https://{addr}/start"));
    assert_eq!(get.headers["referer"], format!("https://{other}/keep"));
}

#[tokio::test]
async fn h2c_sends_chromium_settings() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("h2c://{}/dns-query", listener.local_addr().unwrap());
    timeout(Duration::from_secs(5), async {
        let query = tokio::spawn(async move {
            lookup(DOMAIN, &url, dialer(Some(&SocketConfig::default()), None)).await
        });
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut header = [0; 9];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0, 0, 24, 4, 0, 0, 0, 0, 0]);
        let mut settings = [0; 24];
        socket.read_exact(&mut settings).await.unwrap();
        assert!(settings.as_chunks::<6>().0.contains(&[0, 4, 0, 96, 0, 0]));
        query.abort();
        assert!(query.await.unwrap_err().is_cancelled());
        // Dropping discovery must also release the HTTP/2 driver and socket.
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn default_resolver_reuses_h2c_across_discovery_queries() {
    let (addr, seen, _server) = server(|_| Response::new(Full::new(reply().into()))).await;
    let url = format!("h2c://{addr}/dns-query");
    timeout(Duration::from_secs(5), async {
        for _ in 0..2 {
            assert_eq!(
                lookup(DOMAIN, &url, dialer(None, None)).await.unwrap().0,
                ECH
            );
        }
    })
    .await
    .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].peer, seen[1].peer);
}

#[tokio::test]
async fn loop_limit_invalid_locations_and_gzip_failures() {
    let (addr, seen, _task) = server(|request| {
        let response = Response::builder();
        match request.uri.path() {
            "/loop" => response
                .status(308)
                .header("location", "/loop")
                .body(Full::default()),
            "/invalid" => response
                .status(302)
                .header("location", "/%xy")
                .body(Full::default()),
            "/downgrade" => response
                .status(302)
                .header("location", "http://localhost/")
                .body(Full::default()),
            "/missing" => response.status(302).body(Full::default()),
            "/malformed" => response
                .header("content-encoding", "gzip")
                .body(Full::new(Bytes::from_static(b"bad gzip"))),
            "/too-big" => response
                .header("content-encoding", "gzip")
                .body(Full::new(gzip(&vec![0; MAX_MESSAGE_SIZE + 1]).into())),
            path => panic!("unexpected path {path}"),
        }
        .unwrap()
    })
    .await;
    for (path, error_matches) in [
        (
            "loop",
            (|err| {
                matches!(
                    err,
                    TransportError::InvalidConfig("stopped after 10 ECH DoH redirects")
                )
            }) as fn(TransportError) -> bool,
        ),
        (
            "invalid",
            |err| matches!(err, TransportError::Io(e) if e.to_string().contains("Location")),
        ),
        ("downgrade", |err| {
            matches!(
                err,
                TransportError::InvalidConfig("unsupported ECH DoH redirect scheme")
            )
        }),
        ("missing", |err| {
            matches!(err, TransportError::HttpStatus(302))
        }),
        (
            "malformed",
            |err| matches!(err, TransportError::Io(e) if e.kind() != io::ErrorKind::FileTooLarge),
        ),
        (
            "too-big",
            |err| matches!(err, TransportError::Io(e) if e.kind() == io::ErrorKind::FileTooLarge),
        ),
    ] {
        let error = timeout(
            Duration::from_secs(5),
            lookup(DOMAIN, &format!("h2c://{addr}/{path}"), dialer(None, None)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(error_matches(error), "{path}");
    }
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .filter(|r| r.uri.path() == "/loop")
            .count(),
        10
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn missing_interface_is_fatal_on_both_udp_and_h2c() {
    let sockopt = SocketConfig {
        interface: "m13missing0".into(),
        ..Default::default()
    };
    for scheme in ["udp", "h2c"] {
        let error = lookup(
            DOMAIN,
            &format!("{scheme}://127.0.0.1:53"),
            dialer(Some(&sockopt), None),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, TransportError::Socket(_)));
        assert!(
            error.to_string().contains("failed to bind to interface"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn proxy_h2c_resolves_the_dial_address_and_preserves_the_logical_host() {
    struct Proxy;
    #[xrustcore_core::async_trait]
    impl DialerProxy for Proxy {
        async fn lookup_socket_ips(
            &self,
            destination: &Destination,
            strategy: DomainStrategy,
            source: Option<std::net::IpAddr>,
        ) -> io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(
                destination.address,
                Address::Domain("proxy-resolver.test".into())
            );
            assert_eq!(strategy, DomainStrategy::ForceIp4);
            assert!(
                source.is_none(),
                "Go suppresses source binding with dialerProxy"
            );
            Ok(vec!["127.0.0.1".parse().unwrap()])
        }

        async fn dial_proxy(
            &self,
            _: &str,
            _: Destination,
            _: CancellationToken,
        ) -> Result<BoxStream, TransportError> {
            panic!("h2c must use the MITM-aware redirect hook");
        }

        async fn dial_proxy_h2c_target(
            &self,
            tag: &str,
            destination: Destination,
            server_name: &Address,
            _: CancellationToken,
        ) -> Result<BoxStream, TransportError> {
            assert_eq!(tag, "resolver-out");
            assert_eq!(*server_name, Address::Domain("proxy-resolver.test".into()));
            Ok(Box::new(
                tokio::net::TcpStream::connect(destination.socket_addr().unwrap()).await?,
            ))
        }
    }

    let (addr, _, _task) = server(|request| {
        assert_eq!(request.uri.host(), Some("proxy-resolver.test"));
        Response::new(Full::new(reply().into()))
    })
    .await;
    let sockopt = SocketConfig {
        dialer_proxy: "resolver-out".into(),
        domain_strategy: DomainStrategy::ForceIp4.into(),
        interface: "ignored-on-proxy".into(),
        ..Default::default()
    };
    let dialer = ResolverDialer::new(
        Some(&sockopt),
        Some("192.0.2.1".parse().unwrap()),
        Some(Arc::new(Proxy)),
    )
    .unwrap();
    let (config, _) = timeout(
        Duration::from_secs(5),
        lookup(
            DOMAIN,
            &format!("h2c://proxy-resolver.test:{}/dns-query", addr.port()),
            dialer,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(config, ECH);
}
