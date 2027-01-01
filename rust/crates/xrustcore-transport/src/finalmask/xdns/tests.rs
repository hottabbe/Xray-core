use super::*;
use bytes::Buf;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io::Write as _;
use std::sync::Arc;
use xrustcore_dns::wire::RCode;
use xrustcore_proto::xray::transport::internet::tls;

fn domain(qtype: i32) -> XdnsDomain {
    XdnsDomain {
        name: "demo.test".into(),
        len_limit: 255,
        label_limit: 7,
        types: vec![qtype],
        edns0: 4096,
        alphabet: String::new(),
    }
}

#[test]
fn go_name_capacity_alphabet_and_case() {
    let mut cfg = domain(16);
    let d = Domain::new(&cfg).unwrap();
    assert_eq!(d.capacity(), 133);
    let name = "mfrggzb.qgezdgn.bvgy3tq.oi.demo.test.";
    assert_eq!(d.encode(b"abcd0123456789").unwrap(), name);
    assert_eq!(
        d.decode(&name.to_ascii_uppercase()).unwrap(),
        b"abcd0123456789"
    );
    assert!(d.decode("qnotdemo.test").is_none());
    assert!(d.encode(&[1; 134]).is_err());
    cfg.alphabet = "ZYXWVUTSRQPONMLKJIHGFEDCBA765432".into();
    let custom = Domain::new(&cfg).unwrap();
    assert_ne!(custom.encode(b"abcd0123456789").unwrap(), name);
    for len in 1..=133 {
        let data = vec![len as u8; len];
        assert_eq!(custom.decode(&custom.encode(&data).unwrap()), Some(data));
    }
    cfg.alphabet = "a".repeat(32);
    assert!(Domain::new(&cfg).is_err());
    cfg.alphabet.clear();
    cfg.name = "пример.рф".into();
    assert!(
        Domain::new(&cfg)
            .unwrap()
            .encode(b"ok")
            .unwrap()
            .ends_with(".xn--e1afmkfd.xn--p1ai.")
    );
    cfg.label_limit = 0;
    assert!(Domain::new(&cfg).is_err());
}

#[test]
fn rrsets_reorder_padding_edns_and_batch() {
    for qtype in [1, 5, 16, 28] {
        let domains = [Domain::new(&domain(qtype)).unwrap()];
        let d = &domains[0];
        let query = d.queries([0; 8], &mut 1, b"uplink").unwrap().remove(0);
        let mut bytes = query.to_bytes().unwrap();
        assert_eq!(bytes[2], 1);
        bytes[13].make_ascii_uppercase();
        let req = wire::request(&domains, &bytes).unwrap();
        assert_eq!(req.payload, b"uplink");
        assert_eq!(req.client, [0; 8]);
        let n = req.response.capacity - 7;
        let payload = vec![0x42; n];
        let mut batch = vec![0, 3, 1, 2, 3];
        batch.extend_from_slice(&(0xc000 | n as u16).to_be_bytes());
        batch.extend_from_slice(&payload);
        let wire = req.response.encode(&domains, &batch).unwrap();
        assert_eq!(wire[13], bytes[13]);
        assert!(wire.len() <= 4096);
        let mut reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.header.id, query.header.id);
        assert_eq!(reply.additionals[0].class.0, 4096);
        reply.answers.reverse();
        assert_eq!(
            d.answers(reply.clone()).unwrap(),
            vec![vec![1, 2, 3], payload]
        );
        if qtype != 16 {
            reply.answers.remove(0);
            assert!(d.answers(reply).is_none());
        } else {
            reply.answers.push(reply.answers[0].clone());
            assert!(d.answers(reply).is_none());
        }
        let poll = d.queries([0; 8], &mut 0, &[]).unwrap().remove(0);
        let req = wire::request(&domains, &poll.to_bytes().unwrap()).unwrap();
        assert!(req.payload.is_empty());
        let empty = req.response.encode(&domains, &[]).unwrap();
        if qtype == 16 {
            // Go emits a zero-RDLENGTH TXT on timeout. The strict DNS
            // decoder rejects this, which also prevents another poll.
            assert_eq!(&empty[6..8], [0, 1]);
            assert_eq!(&empty[empty.len() - 13..empty.len() - 11], [0, 0]);
        } else {
            assert!(d.answers(Message::parse(&empty).unwrap()).is_none());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reply_must_match_resolver_question_and_live_id() {
    let (tx, mut queries) = mpsc::channel(2);
    let (out, mut replies) = mpsc::channel(2);
    let peer = "127.0.0.1:42".parse().unwrap();
    let mut client = Client {
        id: [4; 8],
        domains: vec![Domain::new(&domain(16)).unwrap()],
        resolvers: vec![Resolver { tx, sends: 0 }],
        index: 0,
        serial: 0,
        extra: 0,
        peer,
        pending: HashMap::new(),
        history: VecDeque::new(),
    };
    for late in [true, false] {
        client.send(b"up").await.unwrap();
        let query = queries.recv().await.unwrap();
        let req = wire::request(&client.domains, &query).unwrap();
        let good = req
            .response
            .encode(&client.domains, b"\xc0\x04down")
            .unwrap();
        let mut wrong = good.clone();
        wrong[0] ^= 1;
        assert!(client.receive(0, &wrong, None, &out).is_none());
        wrong = good.clone();
        wrong[13] = if wrong[13] == b'a' { b'b' } else { b'a' };
        assert!(client.receive(0, &wrong, None, &out).is_none());
        assert!(client.receive(1, &good, None, &out).is_none());
        if late {
            time::advance(MAX_DELAY + Duration::from_secs(1)).await;
        } else {
            assert!(client.receive(0, &good, None, &out).is_some());
            assert_eq!(
                replies.try_recv().unwrap(),
                (Bytes::from_static(b"down"), peer)
            );
        }
        assert!(client.receive(0, &good, None, &out).is_none());
        assert!(replies.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn fragments_out_of_order_duplicate_expiry_and_wrap() {
    let domains = [Domain::new(&domain(16)).unwrap()];
    let data: Vec<_> = (0..4096).map(|i| i as u8).collect();
    let mut serial = 255;
    let frames = domains[0].queries([4; 8], &mut serial, &data).unwrap();
    assert_eq!(serial, 0);
    let mut f = Fragments::default();
    let mut result = None;
    for q in frames.iter().rev() {
        let req = wire::request(&domains, &q.to_bytes().unwrap()).unwrap();
        let frag = req.fragment.unwrap();
        result = f.feed(req.client, frag, req.payload.clone());
        if result.is_none() {
            assert!(f.feed(req.client, frag, req.payload).is_none());
        }
    }
    assert_eq!(result, Some(data));
    assert!(f.feed([4; 8], [1, 0, 2], vec![1]).is_none());
    time::advance(TTL).await;
    assert!(f.feed([4; 8], [1, 1, 2], vec![2]).is_none());
    assert!(f.feed([4; 8], [1, 0, 3], vec![1]).is_none());
    assert!(f.feed([4; 8], [1, 2, 2], vec![1]).is_none());
    assert!(f.feed([4; 8], [1, 0, 2], vec![1; 4096]).is_none());
    assert_eq!(f.feed([4; 8], [1, 0, 2], vec![3]), Some(vec![3, 2]));
}

#[test]
fn bad_dns_requests_and_answers() {
    let domains = [Domain::new(&domain(16)).unwrap()];
    let mut msg = domains[0]
        .queries([0; 8], &mut 0, b"payload")
        .unwrap()
        .remove(0);
    let good = msg.to_bytes().unwrap();
    for n in 0..good.len() {
        assert!(wire::request(&domains, &good[..n]).is_err());
    }
    let error = |m: &Message| {
        let b = wire::request(&domains, &m.to_bytes().unwrap())
            .err()
            .unwrap();
        Message::parse(&b).unwrap().rcode()
    };
    msg.additionals[0].ttl = 1 << 16;
    assert_eq!(error(&msg), RCode(16));
    msg.additionals[0].ttl = 0;
    msg.additionals.push(msg.additionals[0].clone());
    assert_eq!(error(&msg), RCode::FORM_ERR);
    msg.additionals.clear();
    msg.questions[0].name = "bad.domain".parse().unwrap();
    assert_eq!(error(&msg), RCode::NX_DOMAIN);
    msg.header.flags = 1 << 11;
    assert_eq!(error(&msg), RCode::NOT_IMP);
    let mut rng = fastrand::Rng::with_seed(11);
    for i in 0..2048 {
        let mut b = good.clone();
        let index = i % b.len();
        b[index] ^= rng.u8(..);
        let _ = wire::request(&domains, &b);
        if let Ok(msg) = Message::parse(&b) {
            let _ = domains[0].answers(msg);
        }
    }
}

fn doh_response<B>(request: &Request<B>, wire: &[u8]) -> Bytes {
    assert_eq!(request.method(), "POST");
    assert_eq!(request.uri().path_and_query().unwrap(), "/dns-query?test=1");
    assert_eq!(request.headers()["content-type"], "application/dns-message");
    assert_eq!(request.headers()["accept"], "application/dns-message");
    assert_eq!(request.headers()["accept-encoding"], "gzip");
    assert!(!request.headers().contains_key(http::header::USER_AGENT));
    let domains = [Domain::new(&domain(16)).unwrap()];
    let req = wire::request(&domains, wire).unwrap();
    assert_eq!(req.payload, b"one");
    let reply = req.response.encode(&domains, b"\xc0\x03two").unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&reply).unwrap();
    gzip.finish().unwrap().into()
}

async fn doh_client(addr: SocketAddr, ca: Vec<u8>, protocol: &str) {
    let config = XdnsConfig {
        domains: vec![domain(16)],
        resolvers: vec![XdnsResolver {
            r#type: "https".into(),
            addr: format!("https://{addr}/dns-query?test=1"),
            worker: 2,
            tls_config: Some(tls::Config {
                server_name: "loop.test".into(),
                disable_system_root: true,
                next_protocol: vec![protocol.into()],
                certificate: vec![tls::Certificate {
                    certificate: ca,
                    usage: tls::certificate::Usage::AuthorityVerify.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }],
        extra_poll: 0,
    };
    let tunnel = Plan::new(config, 0, &Default::default())
        .unwrap()
        .dial(
            &"udp:remote.invalid:53".parse().unwrap(),
            &BaseDialer::default(),
            false,
        )
        .await
        .unwrap();
    tunnel.send(b"one", None).await.unwrap();
    let mut b = [0; 64];
    let (n, _) = std::future::poll_fn(|cx| tunnel.inbox.poll_recv(cx, &mut b))
        .await
        .unwrap();
    assert_eq!(&b[..n], b"two");
}

#[tokio::test]
async fn doh_tls_http1_h2_and_h3() {
    time::timeout(Duration::from_secs(8), async {
        let pair = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        let ca = pair.cert.der().to_vec();
        for protocol in ["http/1.1", "h2", "h3"] {
            let tls = crate::tls::h3_server(
                tls::Config {
                    next_protocol: vec![protocol.into()],
                    certificate: vec![tls::Certificate {
                        certificate: ca.clone(),
                        key: pair.signing_key.serialize_der(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                false,
            )
            .unwrap();
            if protocol == "h3" {
                let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
                let endpoint = quinn::Endpoint::server(
                    quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                    "127.0.0.1:0".parse().unwrap(),
                )
                .unwrap();
                let server = async {
                    let conn = endpoint.accept().await.unwrap().await.unwrap();
                    let mut h3 =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                            .unwrap();
                    let (req, mut s) = h3
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    let mut b = Vec::new();
                    while let Some(mut data) = s.recv_data().await.unwrap() {
                        b.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                    }
                    let response = Response::builder()
                        .header("content-encoding", "gzip")
                        .body(())
                        .unwrap();
                    s.send_response(response).await.unwrap();
                    s.send_data(doh_response(&req, &b)).await.unwrap();
                    s.finish().await.unwrap();
                    h3.accept().await
                };
                tokio::select! {
                    () = doh_client(endpoint.local_addr().unwrap(),ca.clone(),protocol) => {},
                    _ = server => panic!("early H3 close"),
                }
            } else {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let server = async {
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    if protocol == "http/1.1" {
                        let (s, _) = listener.accept().await.unwrap();
                        let mut first = acceptor.accept(s).await.unwrap();
                        assert_eq!(first.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                        use tokio::io::AsyncReadExt;
                        assert!(matches!(first.read_u8().await, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
                    }
                    let (s, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(s).await.unwrap();
                    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(protocol.as_bytes()));
                    let service = hyper::service::service_fn(
                        |mut req: Request<hyper::body::Incoming>| async move {
                            let raw = req.body_mut().collect().await.unwrap().to_bytes();
                            if !req.headers().contains_key(http::header::REFERER) {
                                assert_eq!(req.method(), "POST");
                                return Ok::<_, io::Error>(
                                    Response::builder()
                                        .status(307)
                                        .header("location", "/dns-query?test=1")
                                        .body(Full::new(Bytes::from_static(b"try again")))
                                        .unwrap(),
                                );
                            }
                            Ok::<_, io::Error>(
                                Response::builder()
                                    .header("content-encoding", "gzip")
                                    .body(Full::new(doh_response(&req, &raw)))
                                    .unwrap(),
                            )
                        },
                    );
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await
                };
                tokio::select! {
                    () = doh_client(listener.local_addr().unwrap(),ca.clone(),protocol) => {},
                    r = server => panic!("early HTTPS close: {r:?}"),
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh_fingerprint_selects_firefox_http2_settings() {
    use tokio::io::AsyncReadExt;

    time::timeout(Duration::from_secs(5), async {
        let pair = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        let ca = pair.cert.der().to_vec();
        let server = crate::tls::h3_server(
            tls::Config {
                next_protocol: vec!["h2".into()],
                certificate: vec![tls::Certificate {
                    certificate: ca.clone(),
                    key: pair.signing_key.serialize_der(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            false,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (incoming, _answers) = mpsc::channel(1);
        let mut workers = JoinSet::new();
        let tx = resolver::start(
            &mut workers,
            &BaseDialer::default(),
            XdnsResolver {
                r#type: "https".into(),
                addr: format!("https://{}/dns-query", listener.local_addr().unwrap()),
                worker: 1,
                tls_config: Some(tls::Config {
                    fingerprint: "firefox".into(),
                    server_name: "loop.test".into(),
                    next_protocol: vec!["h2".into()],
                    disable_system_root: true,
                    certificate: vec![tls::Certificate {
                        certificate: ca,
                        usage: tls::certificate::Usage::AuthorityVerify.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            },
            0,
            incoming,
            &Default::default(),
        )
        .await
        .unwrap();
        tx.send(b"dns".to_vec()).await.unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(socket)
            .await
            .unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut header = [0; 9];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header[3], 4);
        let mut settings = vec![0; usize::from(header[2])];
        socket.read_exact(&mut settings).await.unwrap();
        assert!(settings.as_chunks::<6>().0.contains(&[0, 4, 0, 2, 0, 0]));
    })
    .await
    .unwrap();
}
