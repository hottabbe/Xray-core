use super::*;
use data_encoding::BASE64;
use std::io::Write as _;
use tokio::net::UdpSocket;
use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};
use xrustcore_proto::xray::transport::internet::{
    CustomSockopt, HappyEyeballsConfig, SocketConfig,
};

const OUTER: &str = "public.test";

fn tls_error(result: StreamResult) -> std::io::Error {
    match result {
        Err(TransportError::TlsHandshake(err)) => err,
        Err(err) => panic!("unexpected failure: {err}"),
        Ok(_) => panic!("unexpected TLS success"),
    }
}

fn vector(out: &mut Vec<u8>, value: &[u8]) {
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}

pub(super) fn configs(aead: u8) -> (Config, Config) {
    let (identity, root) = issued(NAME);
    let mut server = server(identity);
    // The outer name is intentionally absent from the certificate.
    server.reject_unknown_sni = true;
    let mut client = client(vec![root]);
    let mut sk = [0; 32];
    getrandom::fill(&mut sk).unwrap();
    let pk =
        xrustcore_tls::RealityServerConfig::new(String::new(), vec![], sk, vec![]).public_key();
    let mut body = vec![42, 0, 32];
    vector(&mut body, &pk);
    vector(&mut body, &[0, 1, 0, aead]);
    body.extend([32, OUTER.len() as u8]);
    body.extend(OUTER.as_bytes());
    body.extend([0, 0]);
    let mut config = vec![0xfe, 0x0d];
    vector(&mut config, &body);
    let mut list = Vec::new();
    vector(&mut list, &config);
    client.ech_config_list = BASE64.encode(&list);
    vector(&mut server.ech_server_keys, &sk);
    vector(&mut server.ech_server_keys, &config);
    (client, server)
}

#[tokio::test]
async fn encrypted_inner_name_and_ordinary_tls_share_the_listener() {
    for aead in 1..=3 {
        let (mut client, server) = configs(aead);
        let mut listener = listen(&server).await;
        let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
        let s = s.unwrap();
        let c = c.unwrap();
        let info = s.tls_info().unwrap();
        assert_eq!(info.server_name, Some(NAME));
        assert_eq!(info.version, TlsVersion::Tls13);
        assert_eq!(info.alpn, Some(b"h2".as_slice()));
        exchange(c, s).await;
        client.ech_config_list.clear();
        if aead == 1 {
            client.max_version = "1.2".into();
        }
        let (c, s) = handshake(&mut *listener, &client).await;
        exchange(c, s).await;
    }
}

#[tokio::test]
async fn tickets_are_opt_in_renewed_and_listener_scoped() {
    for (incoming, outgoing) in [(true, true), (true, false), (false, true)] {
        let (mut client, mut server) = configs(1);
        client.enable_session_resumption = outgoing;
        server.enable_session_resumption = incoming;
        let settings = Arc::new(memory(&client));
        for _ in 0..2 {
            let mut listener = listen(&server).await;
            for attempt in 0..3 {
                let (c, s) = pair(&mut *listener, settings.clone()).await;
                let (c, s) = (c.unwrap(), s.unwrap());
                let resumed = incoming && outgoing && attempt != 0;
                let info = s.tls_info().unwrap();
                assert_eq!(info.server_name, Some(NAME));
                assert_eq!(info.resumed, resumed);
                assert_eq!(c.tls_info().unwrap().resumed, resumed);
                assert!(matches!(info.cipher_suite, Some(0x1301..=0x1303)));
                assert_eq!(info.cipher_suite, c.tls_info().unwrap().cipher_suite);
                exchange(c, s).await;
            }
        }
    }
}

#[tokio::test]
async fn from_mitm_forwards_inner_name_and_protocol_without_reusing_another_session() {
    let (mut client, mut server) = configs(1);
    client.enable_session_resumption = true;
    server.enable_session_resumption = true;
    let mut listener = listen(&server).await;
    client.server_name = "fromMitm".into();
    client.verify_peer_cert_by_name = vec!["fromMitm".into()];
    client.next_protocol = vec!["fromMitm".into()];
    let profile = Arc::new(memory(&client));
    let registry = TransportRegistry::new();
    for (name, http11, resumed) in [
        (NAME, false, false),
        ("wrong.example", false, false),
        (NAME, true, false),
        (NAME, false, true),
        (NAME, true, true),
    ] {
        let mut ctx = dial_ctx(tcp(listener.local_addr()), profile.clone());
        ctx.mitm.server_name = name.into();
        ctx.mitm.http11 = http11;
        let (dial, accept) = tokio::join!(registry.dial(ctx), listener.accept());
        if name != NAME {
            assert!(
                tls_error(dial)
                    .to_string()
                    .contains("Domain Fronting certificate from wrong.example")
            );
            continue;
        }
        let accepted = accept.unwrap();
        let info = accepted.tls_info().unwrap();
        assert_eq!(info.server_name, Some(NAME));
        assert_eq!(info.resumed, resumed);
        assert_eq!(
            info.alpn.unwrap(),
            if http11 { &b"http/1.1"[..] } else { b"h2" }
        );
        exchange(dial.unwrap(), accepted).await;
    }
}

#[tokio::test]
async fn encrypted_handshake_respects_configured_groups() {
    let (mut client, mut server) = configs(1);
    server.curve_preferences = vec!["X25519MLKEM768".into()];
    let mut listener = listen(&server).await;
    client.curve_preferences = vec!["CurveP256".into()];
    let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    assert!(c.is_err() && s.is_err());
    client.curve_preferences = vec!["X25519MLKEM768".into()];
    let (c, s) = handshake(&mut *listener, &client).await;
    exchange(c, s).await;
}

#[tokio::test]
async fn browser_grease_uses_ordinary_tls_on_ech_listener() {
    for unsupported in [None, Some(1), Some(3)] {
        browser_grease(unsupported).await;
    }
}

async fn browser_grease(unsupported: Option<usize>) {
    use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, build_client_hello};

    let (client, server) = configs(1);
    let mut listener = listen(&server).await;
    let addr = tcp(listener.local_addr());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(client.certificate[0].certificate.clone().into())
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
    let browser = xrustcore_tls::browser::Client::new(NAME.try_into().unwrap(), verifier);
    let spec = ClientHelloSpec::Chrome155;
    let mut params = ClientHelloParams::new(spec, NAME).unwrap();
    params.ech.config_id = 42;
    let mut raw = build_client_hello(spec, &params).unwrap();
    let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
    let ech = hello.extension(0xfe0d).unwrap();
    if let Some(field) = unsupported {
        let start = raw.windows(ech.len()).position(|v| v == ech).unwrap();
        raw[start + field] = 0xff; // unsupported KDF or AEAD, known config_id
    }
    let dial = async {
        let io = TcpStream::connect(addr).await.unwrap();
        browser
            .connect(io, &raw, Some(params.keys), None)
            .await
            .unwrap()
            .0
    };
    timeout(LIMIT, async {
        let (mut client, stream) = tokio::join!(dial, listener.accept());
        let mut server = stream.unwrap();
        assert_eq!(server.tls_info().unwrap().server_name, Some(NAME));
        client.write_all(b"ok").await.unwrap();
        client.flush().await.unwrap();
        let mut data = [0; 2];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plaintext_inner_is_rejected_before_selecting_a_matching_certificate() {
    use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, build_client_hello};
    let (_, server) = configs(1);
    let mut listener = listen(&server).await;
    let spec = ClientHelloSpec::Chrome155;
    let params = ClientHelloParams::new(spec, NAME).unwrap();
    let raw = build_client_hello(spec, &params).unwrap();
    let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
    let mut body = hello.raw[4..38].to_vec();
    body.push(hello.session_id.len() as u8);
    body.extend(hello.session_id);
    vector(&mut body, hello.cipher_suites);
    body.extend([1, 0]);
    let mut exts = Vec::new();
    for (id, value) in hello.extensions {
        exts.extend(id.to_be_bytes());
        vector(
            &mut exts,
            match id {
                43 => &[2, 3, 4],
                0xfe0d => &[1],
                _ => value,
            },
        );
    }
    vector(&mut body, &exts);
    let mut inner = vec![1, 0];
    vector(&mut inner, &body);
    let addr = tcp(listener.local_addr());
    let dial = async {
        let mut io = TcpStream::connect(addr).await.unwrap();
        io.write_all(&xrustcore_utls::record(&inner).unwrap())
            .await
            .unwrap();
        let mut alert = [0; 7];
        io.read_exact(&mut alert).await.unwrap();
        assert_eq!(alert, [21, 3, 3, 0, 2, 2, 47]);
    };
    let (_, result) = timeout(LIMIT, async { tokio::join!(dial, listener.accept()) })
        .await
        .unwrap();
    assert_eq!(
        tls_error(result).to_string(),
        "TLS: expected outer ECH extension"
    );
}

#[tokio::test]
async fn stale_keys_get_authenticated_public_retry_configs() {
    use rustls::{PeerIncompatible, internal::msgs::codec::Codec};
    let (mut client, _) = configs(1);
    let (current, mut server) = configs(3);
    let (identity, root) = self_signed(OUTER);
    server.certificate = vec![identity];
    client.certificate = vec![root];
    let mut listener = listen(&server).await;
    let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    let err = tls_error(c);
    let Some(rustls::Error::PeerIncompatible(
        PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
    )) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    else {
        panic!("missing authenticated retry configs: {err:?}");
    };
    assert_eq!(
        BASE64.encode(&configs.get_encoding()),
        current.ech_config_list
    );
    // rustls sends Finished before ech_required, under application keys.
    let mut outer = s.unwrap();
    assert_eq!(outer.tls_info().unwrap().server_name, Some(OUTER));
    let err = outer.read_u8().await.unwrap_err();
    assert_eq!(err.to_string(), "TLS peer alert 121");
}

#[tokio::test]
async fn ech_authority_issue_selects_the_inner_identity() {
    let (mut client, mut server) = configs(1);
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    server.certificate = vec![
        self_signed(OUTER).0,
        Certificate {
            usage: Usage::AuthorityIssue.into(),
            certificate: cert.der().to_vec(),
            key: key.serialize_der(),
            build_chain: true,
            ..Default::default()
        },
    ];
    client.certificate = vec![trust(cert.der())];
    let mut listener = listen(&server).await;
    let (c, s) = handshake(&mut *listener, &client).await;
    assert_eq!(s.tls_info().unwrap().server_name, Some(NAME));
    exchange(c, s).await;
}

#[tokio::test]
async fn rejected_ech_never_delivers_a_stream_or_retries_with_the_private_name() {
    let (mut client, ech_server) = configs(1);
    let (identity, root) = self_signed(OUTER);
    // Even an otherwise trusted public site cannot complete a required ECH dial.
    client.certificate.push(root);
    let mut listener = listen(&server(identity)).await;
    let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    assert!(
        tls_error(s)
            .to_string()
            .contains("EncryptedClientHelloRequired")
    );
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = dial_ctx(sink.local_addr().unwrap(), Arc::new(memory(&client)));
    let inspect = async {
        let (mut io, _) = sink.accept().await.unwrap();
        let (mut raw, _) = xrustcore_tls::browser::read_client_hello(&mut io)
            .await
            .unwrap();
        let outer = xrustcore_utls::parse_client_hello(&raw).unwrap();
        assert_eq!(outer.server_name, Some(OUTER));
        assert!(outer.extension(0xfe0d).is_some());
        assert!(
            !raw.windows(NAME.len())
                .any(|bytes| bytes == NAME.as_bytes())
        );
        let keys = xrustcore_tls::ech::ServerKeys::parse(&ech_server.ech_server_keys).unwrap();
        let inner = keys.open(&raw).unwrap().expect("authenticated inner hello");
        assert_eq!(inner.server_name().unwrap(), Some(NAME));
        // The entire outer hello, including its random, is authenticated.
        raw[6] ^= 1;
        assert!(keys.open(&raw).unwrap().is_none());
    };
    let registry = TransportRegistry::new();
    let (dial, _) = tokio::join!(registry.dial(ctx), inspect);
    assert!(dial.is_err());
}

fn answer(bytes: &[u8], list: &[u8], ttl: u32) -> Vec<u8> {
    let mut query = Message::parse(bytes).unwrap();
    let q = &query.questions[0];
    assert_eq!(q.name.as_str(), "lookup.test.");
    assert_eq!(q.qtype, RecordType::HTTPS);
    query.header.flags |= Header::RESPONSE;
    let mut rdata = vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 5];
    vector(&mut rdata, list);
    query.answers.push(Record {
        name: q.name.clone(),
        class: RecordClass::IN,
        ttl,
        data: RecordData::Https(rdata),
    });
    query.to_bytes().unwrap()
}

#[tokio::test]
async fn udp_https_lookup_is_cached_by_profile_until_ttl() {
    let (mut client, server) = configs(1);
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let list = BASE64.decode(client.ech_config_list.as_bytes()).unwrap();
    client.ech_config_list = format!("lookup.test+udp://{}", dns.local_addr().unwrap());
    let config = Arc::new(memory(&client));
    let mut listener = listen(&server).await;
    let resolve = async {
        let mut buf = vec![0; 1024];
        for ttl in [0, 60] {
            let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
            dns.send_to(&answer(&buf[..n], &list, ttl), peer)
                .await
                .unwrap();
        }
    };
    let dial = async {
        for _ in 0..3 {
            let (c, s) = pair(&mut *listener, config.clone()).await;
            exchange(c.unwrap(), s.unwrap()).await;
        }
    };
    timeout(LIMIT, async {
        tokio::join!(resolve, dial);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_dns_response_and_cancelled_lookup_never_dial_target() {
    let (mut client, _) = configs(1);
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let list = BASE64.decode(client.ech_config_list.as_bytes()).unwrap();
    client.ech_config_list = format!("lookup.test+udp://{}", dns.local_addr().unwrap());
    let config = Arc::new(memory(&client));
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = TransportRegistry::new();
    timeout(LIMIT, async {
        for case in 0..4 {
            let ctx = dial_ctx(target.local_addr().unwrap(), config.clone());
            let cancel = ctx.cancel.clone();
            let resolve = async {
                let mut buf = [0; 1024];
                let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
                let mut reply = Message::parse(&answer(&buf[..n], &list, 60)).unwrap();
                match case {
                    0 => reply.header.id ^= 1,
                    1 => reply.header.flags |= Header::TRUNCATED,
                    2 => reply.answers[0].data = RecordData::Https(vec![0, 1, 0, 0, 5, 0, 2, 1]),
                    _ => return cancel.cancel(),
                }
                dns.send_to(&reply.to_bytes().unwrap(), peer).await.unwrap();
            };
            let (result, _) = tokio::join!(registry.dial(ctx), resolve);
            if case == 3 {
                assert!(matches!(result, Err(TransportError::Cancelled)));
            } else {
                assert!(matches!(result, Err(TransportError::InvalidConfig(_))));
            }
        }
    })
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_millis(10), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn h2c_dns_post_selects_ech_from_matching_question() {
    let (mut client, server) = configs(1);
    let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let list = BASE64.decode(client.ech_config_list.as_bytes()).unwrap();
    client.ech_config_list = format!("lookup.test+h2c://{}/dns-query", dns.local_addr().unwrap());
    client.ech_socket_settings = Some(SocketConfig {
        dialer_proxy: "required-route".into(),
        ..Default::default()
    });
    assert!(matches!(
        invalid_dial(memory(&client)).await,
        TransportError::UnsupportedDialerProxy(tag) if tag == "required-route"
    ));
    client.ech_socket_settings = Some(SocketConfig {
        happy_eyeballs: Some(HappyEyeballsConfig {
            interleave: 1,
            max_concurrent_try: 4,
            ..Default::default()
        }),
        tcp_keep_alive_idle: 60,
        tcp_keep_alive_interval: 30,
        mark: 131,
        tfo: -1,
        custom_sockopt: vec![CustomSockopt {
            // Go logs the callback error and still dials.
            opt: "999999".into(),
            r#type: "int".into(),
            value: "1".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let mut listener = listen(&server).await;
    let resolve = async {
        let mut conn = h2::server::handshake(dns.accept().await.unwrap().0)
            .await
            .unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri().scheme_str(), Some("https"));
        assert_eq!(req.uri().path(), "/dns-query");
        assert_eq!(req.headers()["content-type"], "application/dns-message");
        assert_eq!(req.headers()["accept-encoding"], "gzip");
        let mut stream = req.into_body();
        let mut query = Vec::new();
        while let Some(bytes) = stream.data().await {
            query.extend(bytes.unwrap());
        }
        assert_eq!(&query[..2], &[0, 0]);
        let payload = answer(&query, &list, 60);
        let mut compressed = Vec::new();
        for part in [&payload[..12], &payload[12..]] {
            let mut member = flate2::write::GzEncoder::new(compressed, flate2::Compression::fast());
            member.write_all(part).unwrap();
            compressed = member.finish().unwrap();
        }
        let response = http::Response::builder()
            .header("content-encoding", "gzip")
            .header("content-length", compressed.len())
            .body(())
            .unwrap();
        let mut body = respond.send_response(response, false).unwrap();
        body.send_data(compressed.into(), true).unwrap();
        let _ = conn.accept().await;
    };
    let dial = async {
        let (c, s) = handshake(&mut *listener, &client).await;
        exchange(c, s).await;
    };
    timeout(LIMIT, async {
        tokio::join!(resolve, dial);
    })
    .await
    .unwrap();
}

#[test]
fn malformed_key_sets_and_list_suffixes_fail_closed() {
    let (client, mut server) = configs(1);
    let mut list = BASE64.decode(client.ech_config_list.as_bytes()).unwrap();
    for n in 0..list.len() {
        assert!(xrustcore_tls::ech::client_config(&list[..n]).is_err());
    }
    list.push(0);
    assert!(xrustcore_tls::ech::client_config(&list).is_err());
    for n in 0..server.ech_server_keys.len() {
        assert!(xrustcore_tls::ech::ServerKeys::parse(&server.ech_server_keys[..n]).is_err());
    }
    server.ech_server_keys[10] ^= 1;
    assert!(xrustcore_tls::ech::ServerKeys::parse(&server.ech_server_keys).is_err());
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY and XRUSTCORE_GO_ECH (Go TLS helper)"]
async fn xray_generated_keys_go_tls_both_directions() {
    use std::{env::var_os, process::Stdio};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        process::Command,
    };

    timeout(Duration::from_secs(20), async {
        let output = Command::new(var_os("XRUSTCORE_GO_XRAY").unwrap())
            .args(["tls", "ech", "--serverName", OUTER])
            .output()
            .await
            .unwrap();
        assert!(output.status.success());
        let out = String::from_utf8(output.stdout).unwrap();
        let mut lines = out.lines();
        let list = lines
            .find(|line| line.starts_with("ECH config list:"))
            .and_then(|_| lines.next())
            .unwrap();
        let keys = lines
            .find(|line| line.starts_with("ECH server keys:"))
            .and_then(|_| lines.next())
            .unwrap();

        let helper = var_os("XRUSTCORE_GO_ECH").unwrap();
        let mut peer = Command::new(&helper)
            .args(["server", NAME])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        peer.stdin
            .take()
            .unwrap()
            .write_all(format!("{keys}\n").as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
        let leaf = BASE64
            .decode(lines.next_line().await.unwrap().unwrap().as_bytes())
            .unwrap();
        let addr = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        let mut cfg = client(vec![trust(&leaf)]);
        cfg.ech_config_list = list.into();
        let ctx = dial_ctx(addr, Arc::new(memory(&cfg)));
        let mut stream = TransportRegistry::new().dial(ctx).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut response = [0; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
        assert!(peer.wait().await.unwrap().success());

        let (identity, root) = self_signed(NAME);
        let mut cfg = server(identity);
        cfg.ech_server_keys = BASE64.decode(keys.as_bytes()).unwrap();
        cfg.reject_unknown_sni = true;
        let mut listener = listen(&cfg).await;
        let mut peer = Command::new(&helper)
            .args(["client", NAME, &tcp(listener.local_addr()).to_string()])
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let root = BASE64.encode(&root.certificate);
        peer.stdin
            .take()
            .unwrap()
            .write_all(format!("{list}\n{root}\n").as_bytes())
            .await
            .unwrap();
        let mut stream = listener.accept().await.unwrap();
        assert_eq!(stream.tls_info().unwrap().server_name, Some(NAME));
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
        assert!(peer.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_ech_client_certificate_authentication_requires_explicit_ca() {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate().unwrap();
    let server_leaf = CertificateParams::new(vec![NAME.into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let server_identity = Certificate {
        certificate: (server_leaf.pem() + &ca.pem()).into_bytes(),
        key: server_key.serialize_der(),
        ..Default::default()
    };
    let client_key = KeyPair::generate().unwrap();
    let client_leaf = CertificateParams::new(vec!["client.test".into()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .unwrap();
    let client_identity = Certificate {
        certificate: (client_leaf.pem() + &ca.pem()).into_bytes(),
        key: client_key.serialize_der(),
        ..Default::default()
    };
    let ca_root = trust(ca.der());
    let (mut client, mut server_cfg) = configs(1);
    server_cfg.certificate = vec![server_identity, ca_root.clone()];
    server_cfg.reject_unknown_sni = true;
    let mut settings = memory(&server_cfg);
    settings.tls.require_client_certificate = true;
    let mut listener = TransportRegistry::new()
        .listen(listen_ctx(settings))
        .await
        .unwrap();

    client.certificate = vec![ca_root.clone()];
    let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    assert_eq!(tls_error(s).to_string(), "TLS: client certificate required");
    let err = c.unwrap().read_u8().await.unwrap_err();
    assert!(
        matches!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::CertificateRequired
            ))
        ),
        "{err:?}"
    );

    // Same issuer DN as the trusted CA, but a different signing key.
    let (other, _) = issued("other.test");
    client.certificate = vec![ca_root.clone(), other];
    let (_, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    let err = tls_error(s);
    assert!(
        matches!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<xrustcore_tls::Error>()),
            Some(xrustcore_tls::Error::Verification(
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            ))
        ),
        "{err:?}"
    );

    client.certificate = vec![ca_root, client_identity];
    let (c, s) = handshake(&mut *listener, &client).await;
    exchange(c, s).await;
}

#[tokio::test]
async fn ech_server_keys_allow_ordinary_tls12_listener() {
    let (mut keyed_client, keyed_server) = configs(1);
    let (identity, root) = self_signed(NAME);
    let mut server_cfg = server(identity);
    server_cfg.ech_server_keys = keyed_server.ech_server_keys;
    server_cfg.max_version = "1.2".into();
    let mut listener = listen(&server_cfg).await;

    let mut cfg = client(vec![root.clone()]);
    cfg.max_version = "1.2".into();
    let (c, s) = handshake(&mut *listener, &cfg).await;
    assert_eq!(c.tls_info().unwrap().version, TlsVersion::Tls12);
    exchange(c, s).await;

    let mut ech = client(vec![root]);
    ech.ech_config_list = std::mem::take(&mut keyed_client.ech_config_list);
    let (_, s) = pair(&mut *listener, Arc::new(memory(&ech))).await;
    assert_eq!(tls_error(s).to_string(), "TLS: ECH requires TLS 1.3");
}
