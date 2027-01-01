use std::{fs, net::SocketAddr, sync::Arc, time::Duration};

#[path = "tls/ech.rs"]
mod ech;

#[path = "tls/ocsp.rs"]
mod ocsp;

#[path = "tls/profiles.rs"]
mod profiles;

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, generate_simple_self_signed,
};
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::tls::{Certificate, Config, certificate::Usage},
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry,
    tls::{PeerVerification, SecurityLayer, TlsSecurity, TlsVersion},
};

const NAME: &str = "transport.test";
const LIMIT: Duration = Duration::from_secs(5);
type StreamResult = Result<BoxStream, TransportError>;

fn trust(der: &[u8]) -> Certificate {
    Certificate {
        usage: Usage::AuthorityVerify.into(),
        certificate: der.to_vec(),
        ..Default::default()
    }
}

fn self_signed(name: &str) -> (Certificate, Certificate) {
    let pair = generate_simple_self_signed(vec![name.into()]).unwrap();
    let identity = Certificate {
        certificate: pair.cert.pem().into_bytes(),
        key: pair.signing_key.serialize_pem().into_bytes(),
        ..Default::default()
    };
    (identity, trust(pair.cert.der()))
}

fn issued(name: &str) -> (Certificate, Certificate) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, &Issuer::new(params, ca_key))
        .unwrap();
    let identity = Certificate {
        certificate: (leaf.pem() + &ca.pem()).into_bytes(),
        key: key.serialize_der(),
        ..Default::default()
    };
    (identity, trust(ca.der()))
}

fn server(identity: Certificate) -> Config {
    Config {
        certificate: vec![identity],
        ..Default::default()
    }
}

fn client(roots: Vec<Certificate>) -> Config {
    Config {
        server_name: NAME.into(),
        certificate: roots,
        disable_system_root: true,
        ..Default::default()
    }
}

fn memory(config: &Config) -> MemoryStreamConfig {
    let settings = TypedMessage::pack(config);
    MemoryStreamConfig::try_from(StreamConfig {
        security_type: settings.r#type.clone(),
        security_settings: vec![settings],
        ..Default::default()
    })
    .unwrap()
}

fn listen_ctx(config: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(config),
        CancellationToken::new(),
    )
}

async fn listen(config: &Config) -> Box<dyn Listener> {
    TransportRegistry::new()
        .listen(listen_ctx(memory(config)))
        .await
        .unwrap()
}

fn tcp(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(addr) => *addr,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected TCP"),
    }
}

fn dial_ctx(addr: SocketAddr, config: Arc<MemoryStreamConfig>) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        config,
        CancellationToken::new(),
    )
}

async fn pair(
    listener: &mut dyn Listener,
    config: Arc<MemoryStreamConfig>,
) -> (StreamResult, StreamResult) {
    let ctx = dial_ctx(tcp(listener.local_addr()), config);
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        tokio::join!(registry.dial(ctx), listener.accept())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn proxy_and_fragment_wrap_tcp_below_tls() {
    use xrustcore_proto::xray::transport::internet::finalmask::{fragment, proxyprotocol};
    let (identity, root) = self_signed(NAME);
    let mut inbound = memory(&server(identity));
    let mut outbound = memory(&client(vec![root]));
    let masks = vec![
        TypedMessage::pack(&fragment::Config {
            packets_to: 1,
            lengths_min: vec![31],
            lengths_max: vec![31],
            delays_min: vec![0],
            delays_max: vec![0],
            ..Default::default()
        }),
        TypedMessage::pack(&proxyprotocol::Config { version: 2 }),
    ];
    inbound.finalmask.tcp = masks.clone();
    outbound.finalmask.tcp = masks;
    let mut listener = TransportRegistry::new()
        .listen(listen_ctx(inbound))
        .await
        .unwrap();
    let (client, server) = pair(&mut *listener, Arc::new(outbound)).await;
    let client = client.unwrap();
    let server = server.unwrap();
    assert!(client.tls_info().is_some() && server.tls_info().is_some());
    exchange(client, server).await;
}

async fn handshake(listener: &mut dyn Listener, config: &Config) -> (BoxStream, BoxStream) {
    let (client, server) = pair(listener, Arc::new(memory(config))).await;
    (client.unwrap(), server.unwrap())
}

async fn exchange(mut client: BoxStream, mut server: BoxStream) {
    timeout(LIMIT, async {
        let mut bytes = [0; 4];
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        server.write_all(b"pong").await.unwrap();
        server.flush().await.unwrap();
        let (mut reader, mut writer) = client.split();
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        writer.shutdown().await.unwrap();
        assert_eq!(server.read(&mut bytes).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_keeps_logical_domain_metadata_default_alpn_and_shutdown() {
    let (identity, root) = self_signed(NAME);
    let mut listener = listen(&server(identity)).await;
    let bound = tcp(listener.local_addr());
    let mut config = client(vec![root]);
    config.server_name.clear();
    config.fingerprint = "yandex".into();
    let mut ctx = DialContext::new(
        format!("{NAME}:{}", bound.port()).parse().unwrap(),
        Arc::new(memory(&config)),
        CancellationToken::new(),
    );
    ctx.resolved_addr = Some(bound.ip());
    let registry = TransportRegistry::new();
    let (c, s) = tokio::try_join!(registry.dial(ctx), listener.accept()).unwrap();
    let info = c.tls_info().unwrap();
    assert_eq!(info.version, TlsVersion::Tls13);
    assert_eq!(info.alpn, Some(b"h2".as_slice()));
    assert_eq!(s.tls_info().unwrap().server_name, Some(NAME));
    assert_eq!(tcp(&c.peer_addr().unwrap().unwrap()), bound);
    assert_eq!(tcp(&s.local_addr().unwrap().unwrap()), bound);
    assert_eq!(
        tcp(&s.peer_addr().unwrap().unwrap()),
        tcp(&c.local_addr().unwrap().unwrap())
    );
    drop(listener);
    exchange(c, s).await;
}

#[tokio::test]
async fn security_layer_wraps_tcp_with_pem_files_and_ip_without_sni() {
    let (identity, root) = self_signed("127.0.0.1");
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    fs::write(&cert, &identity.certificate).unwrap();
    fs::write(&key, &identity.key).unwrap();
    let server = server(Certificate {
        certificate_path: cert.to_string_lossy().into_owned(),
        key_path: key.to_string_lossy().into_owned(),
        ..Default::default()
    });
    let mut config = client(vec![root]);
    config.server_name.clear();
    config.next_protocol = vec!["http/1.1".into()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = dial_ctx(addr, Arc::new(memory(&config)));
    let incoming = listen_ctx(memory(&server));
    let (c, (s, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    let (c, s) = tokio::try_join!(
        TlsSecurity.connect(Box::new(c), &ctx),
        TlsSecurity.accept(Box::new(s), &incoming),
    )
    .unwrap();
    let info = s.tls_info().unwrap();
    assert_eq!(info.server_name, None);
    assert_eq!(info.alpn, Some(b"http/1.1".as_slice()));
    exchange(c, s).await;
}

#[tokio::test]
async fn authority_issue_takes_precedence_over_static_certificates() {
    use rcgen::KeyUsagePurpose;

    let (static_identity, _static_root) = self_signed("static.example");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();
    let authority = Certificate {
        usage: Usage::AuthorityIssue.into(),
        certificate: ca_der.clone(),
        key: ca_key.serialize_der(),
        build_chain: true,
        ..Default::default()
    };
    let mut server_config = Config {
        certificate: vec![static_identity, authority],
        reject_unknown_sni: true,
        ..Default::default()
    };
    server_config.master_key_log = "none".into();
    let mut listener = listen(&server_config).await;

    for name in [
        "static.example",
        "dynamic.example",
        "other-dynamic.example",
        "dynamic.example",
    ] {
        let mut client_config = Config {
            server_name: name.into(),
            disable_system_root: true,
            certificate: vec![trust(&ca_der)],
            ..Default::default()
        };
        client_config.master_key_log = "none".into();
        let (c, s) = handshake(&mut *listener, &client_config).await;
        assert_eq!(s.tls_info().unwrap().server_name, Some(name));
        exchange(c, s).await;
    }
}

#[tokio::test]
async fn master_key_log_writes_nss_secrets_and_unopenable_path_does_not_fail() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let (identity, root) = self_signed(NAME);
    let dir = tempfile::tempdir().unwrap();
    let server_log = dir.path().join("server.keys");
    let client_log = dir.path().join("client.keys");
    let mut server_config = server(identity);
    server_config.master_key_log = server_log.to_string_lossy().into_owned();
    let mut client_config = client(vec![root]);
    client_config.master_key_log = client_log.to_string_lossy().into_owned();
    let mut listener = listen(&server_config).await;
    let (c, s) = handshake(&mut *listener, &client_config).await;
    exchange(c, s).await;
    for path in [&server_log, &client_log] {
        let text = fs::read_to_string(path).unwrap();
        assert!(!text.is_empty(), "{path:?} was not written");
        for line in text.lines() {
            let fields: Vec<_> = line.split(' ').collect();
            assert_eq!(fields.len(), 3, "unexpected key log line {line:?}");
            assert!(fields[0].contains("SECRET"), "unexpected label {line:?}");
            assert_eq!(fields[1].len(), 64);
            assert!(!fields[2].is_empty() && fields[2].len() % 2 == 0);
        }
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(listener);

    // Go logs an open failure and continues without a key log writer.
    let (identity, root) = self_signed(NAME);
    let mut failed_log = server(identity);
    failed_log.master_key_log = dir
        .path()
        .join("missing-dir")
        .join("keys.log")
        .to_string_lossy()
        .into_owned();
    let mut listener = listen(&failed_log).await;
    let (c, s) = handshake(&mut *listener, &client(vec![root])).await;
    exchange(c, s).await;
}

#[tokio::test]
async fn inline_der_and_go_mislabeled_pkcs8() {
    let pair = generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let der = pair.cert.der().to_vec();
    for key in [
        pair.signing_key.serialize_der(),
        pair.signing_key
            .serialize_pem()
            .replace("PRIVATE KEY", "RSA PRIVATE KEY")
            .into_bytes(),
    ] {
        let mut listener = listen(&server(Certificate {
            certificate: der.clone(),
            key,
            ..Default::default()
        }))
        .await;
        let (c, s) = handshake(&mut *listener, &client(vec![trust(&der)])).await;
        exchange(c, s).await;
    }
}

#[tokio::test]
async fn unknown_ca_and_wrong_name_fail_even_for_standard_go_fingerprint() {
    let (identity, root) = self_signed(NAME);
    let mut listener = listen(&server(identity)).await;
    let mut config = client(vec![]);
    config.fingerprint = "unsafe".into();
    for disable in [false, true] {
        config.disable_system_root = disable;
        let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
        assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    }
    config.certificate.push(root);
    config.server_name = "wrong.test".into();
    let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    config.verify_peer_cert_by_name = vec!["other.test".into(), NAME.into()];
    let (_, s) = handshake(&mut *listener, &config).await;
    assert_eq!(s.tls_info().unwrap().server_name, Some("wrong.test"));
    config.certificate.clear();
    let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
}

#[tokio::test]
async fn allow_insecure_is_explicit_and_never_ignores_pins() {
    let (identity, root) = self_signed(NAME);
    let mut listener = listen(&server(identity)).await;
    let mut config = client(vec![]);
    config.server_name = "wrong.test".into();
    let mut settings = Arc::new(memory(&config));
    Arc::get_mut(&mut settings).unwrap().tls.verification = PeerVerification::AllowInsecure;
    let (c, s) = pair(&mut *listener, settings.clone()).await;
    exchange(c.unwrap(), s.unwrap()).await;
    // Mutating a formerly shared configuration must invalidate the verifier.
    config.pinned_peer_cert_sha256 = vec![vec![0; 32]];
    Arc::get_mut(&mut settings).unwrap().security_settings = Some(TypedMessage::pack(&config));
    let (c, _) = pair(&mut *listener, settings.clone()).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    config
        .pinned_peer_cert_sha256
        .push(digest(&SHA256, &root.certificate).as_ref().to_vec());
    Arc::get_mut(&mut settings).unwrap().security_settings = Some(TypedMessage::pack(&config));
    let (c, s) = pair(&mut *listener, settings.clone()).await;
    exchange(c.unwrap(), s.unwrap()).await;
    Arc::get_mut(&mut settings).unwrap().tls.verification = PeerVerification::Strict;
    let (c, _) = pair(&mut *listener, settings).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
}

#[tokio::test]
async fn xray_leaf_pin_is_direct_trust_but_strict_requires_chain_and_name() {
    let (identity, root) = self_signed(NAME);
    let mut listener = listen(&server(identity)).await;
    let mut config = client(vec![]);
    config.pinned_peer_cert_sha256 = vec![digest(&SHA256, &root.certificate).as_ref().to_vec()];
    config.server_name = "wrong.test".into();
    handshake(&mut *listener, &config).await;
    for (name, trusted, matches_pin, success) in [
        (NAME, true, true, true),
        ("wrong.test", true, true, false),
        (NAME, false, true, false),
        (NAME, true, false, false),
    ] {
        let mut candidate = config.clone();
        candidate.server_name = name.into();
        if trusted {
            candidate.certificate.push(root.clone());
        }
        if !matches_pin {
            candidate.pinned_peer_cert_sha256[0][0] ^= 1;
        }
        let mut settings = memory(&candidate);
        settings.tls.verification = PeerVerification::Strict;
        let (c, _) = pair(&mut *listener, Arc::new(settings)).await;
        if success {
            c.unwrap();
        } else {
            assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
        }
    }
}

#[tokio::test]
async fn pinned_ca_must_sign_the_leaf_and_match_a_verification_name() {
    let (identity, ca) = issued(NAME);
    let mut listener = listen(&server(identity.clone())).await;
    let mut config = client(vec![]);
    config.pinned_peer_cert_sha256 = vec![digest(&SHA256, &ca.certificate).as_ref().to_vec()];
    handshake(&mut *listener, &config).await;
    config.server_name = "wrong.test".into();
    let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    config.verify_peer_cert_by_name = vec![NAME.into()];
    handshake(&mut *listener, &config).await;

    let (mut unrelated, _) = self_signed(NAME);
    unrelated.certificate.extend(identity.certificate);
    let mut other = listen(&server(unrelated)).await;
    let (c, _) = pair(&mut *other, Arc::new(memory(&config))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    config.pinned_peer_cert_sha256[0][0] ^= 1;
    config.certificate.push(ca);
    let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
}

#[tokio::test]
async fn reject_unknown_sni_normalizes_the_offer_but_not_stored_sans() {
    for (san, sni, accepted) in [
        ("Test.example", "test.example", false),
        ("test.example", "Test.example", true),
        ("*.Example", "www.example", false),
        ("*", "localhost", true),
        ("*", "www.example", false),
    ] {
        let (identity, root) = self_signed(san);
        let mut cfg = server(identity);
        cfg.reject_unknown_sni = true;
        let mut listener = listen(&cfg).await;
        let mut outbound = client(vec![root]);
        outbound.server_name = sni.into();
        let mut settings = memory(&outbound);
        // Exercise selection independently of webpki's hostname checks.
        settings.tls.verification = PeerVerification::AllowInsecure;
        let (c, s) = pair(&mut *listener, Arc::new(settings)).await;
        assert_eq!(s.is_ok(), accepted, "SAN={san}, SNI={sni}");
        assert_eq!(c.is_ok(), accepted, "SAN={san}, SNI={sni}");
    }
}

#[tokio::test]
async fn sni_selects_wildcard_key_and_rejects_unknown_or_absent_name() {
    let (first, _) = self_signed("default.test");
    let (second, root) = self_signed("*.transport.test");
    let mut config = server(first);
    config.certificate.push(second);
    config.reject_unknown_sni = true;
    let mut listener = listen(&config).await;
    let mut client = client(vec![root]);
    client.server_name = "inner.transport.test".into();
    handshake(&mut *listener, &client).await;
    for name in ["unrelated.test", "a.b.transport.test", "127.0.0.1"] {
        client.server_name = name.into();
        let mut settings = memory(&client);
        settings.tls.verification = PeerVerification::AllowInsecure;
        let (_, s) = pair(&mut *listener, Arc::new(settings)).await;
        assert!(matches!(s, Err(TransportError::TlsHandshake(_))));
    }
}

#[tokio::test]
async fn versions_and_alpn_are_negotiated_by_both_sides() {
    let (identity, root) = self_signed(NAME);
    let mut config = server(identity);
    config.next_protocol = vec!["custom".into(), "h2".into()];
    let mut listener = listen(&config).await;
    let mut client = client(vec![root]);
    client.next_protocol = vec!["h2".into(), "custom".into()];
    client.fingerprint = "yandex".into();
    for (min, max, version) in [
        ("", "1.2", TlsVersion::Tls12),
        ("1.2", "1.2", TlsVersion::Tls12),
        ("1.3", "", TlsVersion::Tls13),
    ] {
        client.min_version = min.into();
        client.max_version = max.into();
        let (c, s) = handshake(&mut *listener, &client).await;
        assert_eq!(c.tls_info().unwrap().version, version);
        assert_eq!(s.tls_info().unwrap().version, version);
        assert_eq!(c.tls_info().unwrap().alpn, Some(b"custom".as_slice()));
        exchange(c, s).await;
    }
    config.max_version = "1.2".into();
    let mut listener = listen(&config).await;
    let (c, s) = pair(&mut *listener, Arc::new(memory(&client))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    assert!(matches!(s, Err(TransportError::TlsHandshake(_))));
}

#[tokio::test]
async fn resumption_needs_opt_in_on_both_sides_and_a_shared_config() {
    let (identity, root) = self_signed(NAME);
    for version in ["1.2", "1.3"] {
        for (incoming, outgoing) in [(true, true), (true, false), (false, true)] {
            let mut config = server(identity.clone());
            config.enable_session_resumption = incoming;
            let mut listener = listen(&config).await;
            let mut config = client(vec![root.clone()]);
            config.enable_session_resumption = outgoing;
            config.min_version = version.into();
            config.max_version = version.into();
            let shared = Arc::new(memory(&config));
            for attempt in 0..3 {
                let settings = if attempt == 2 {
                    Arc::new((*shared).clone())
                } else {
                    shared.clone()
                };
                let (c, s) = pair(&mut *listener, settings).await;
                let (c, s) = (c.unwrap(), s.unwrap());
                let resumed = incoming && outgoing && attempt == 1;
                assert_eq!(
                    c.tls_info().unwrap().resumed,
                    resumed,
                    "TLS {version} attempt {attempt}"
                );
                assert_eq!(s.tls_info().unwrap().resumed, resumed);
                exchange(c, s).await;
            }
        }
    }
}

#[tokio::test]
async fn mtls_requires_a_client_signed_by_the_explicit_ca() {
    let (identity, root) = self_signed(NAME);
    let (credential, ca) = issued("client.test");
    let mut config = server(identity);
    config.certificate.push(ca);
    let mut settings = memory(&config);
    settings.tls.require_client_certificate = true;
    let mut listener = TransportRegistry::new()
        .listen(listen_ctx(settings))
        .await
        .unwrap();
    let mut config = client(vec![root]);
    let (_, s) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(s, Err(TransportError::TlsHandshake(_))));
    config.certificate.push(issued("other.test").0);
    let (_, s) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(matches!(s, Err(TransportError::TlsHandshake(_))));
    config.certificate[1] = credential;
    let (c, s) = handshake(&mut *listener, &config).await;
    exchange(c, s).await;
}

#[tokio::test]
async fn invalid_material_fails_before_bind() {
    let (identity, _) = self_signed(NAME);
    let malformed = b"-----BEGIN CERTIFICATE-----\n??\n-----END CERTIFICATE-----\n";
    let dir = tempfile::tempdir().unwrap();
    for certificate in [
        Certificate::default(),
        Certificate {
            certificate: malformed.to_vec(),
            ..identity.clone()
        },
        Certificate {
            certificate: vec![0x30, 0x80],
            ..identity.clone()
        },
        Certificate {
            key: Vec::new(),
            ..identity.clone()
        },
        Certificate {
            key: vec![0x30, 0xff],
            ..identity.clone()
        },
        Certificate {
            key: b"bad PEM".to_vec(),
            ..identity.clone()
        },
        Certificate {
            key: self_signed(NAME).0.key,
            ..identity.clone()
        },
        Certificate {
            certificate_path: dir
                .path()
                .join("missing.pem")
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        },
        Certificate {
            usage: i32::MAX,
            ..identity
        },
    ] {
        let ctx = listen_ctx(memory(&server(certificate)));
        assert!(matches!(
            TransportRegistry::new().listen(ctx).await,
            Err(TransportError::Certificate(_))
        ));
    }
    let ctx = listen_ctx(memory(&Config::default()));
    assert!(matches!(
        TransportRegistry::new().listen(ctx).await,
        Err(TransportError::Certificate(_))
    ));
}

async fn invalid_dial(config: MemoryStreamConfig) -> TransportError {
    let ctx = dial_ctx("127.0.0.1:0".parse().unwrap(), Arc::new(config));
    TransportRegistry::new().dial(ctx).await.err().unwrap()
}

#[tokio::test]
async fn tls12_preferences_are_per_profile_and_server_peer_checks_do_not_request_auth() {
    let (identity, root) = self_signed(NAME);
    let mut inbound = server(identity);
    inbound.max_version = "1.2".into();
    inbound.cipher_suites =
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into();
    inbound.curve_preferences = vec!["unknown".into(), "cUrVeP256".into()];
    inbound.verify_peer_cert_by_name = vec!["fromMitm".into()];
    inbound.pinned_peer_cert_sha256 = vec![vec![0; 32]];
    let mut listener = listen(&inbound).await;
    let mut outbound = client(vec![root]);
    outbound.curve_preferences = vec!["CurveP521".into(), "CURVEP256".into()];
    outbound.cipher_suites = format!(
        "unknown: {} :{}",
        inbound.cipher_suites, inbound.cipher_suites
    );
    let (c, s) = handshake(&mut *listener, &outbound).await;
    assert_eq!(c.tls_info().unwrap().version, TlsVersion::Tls12);
    assert_eq!(s.tls_info().unwrap().cipher_suite, Some(0xc02b));
    exchange(c, s).await;
    outbound.curve_preferences = vec!["X25519".into()];
    let (c, _) = pair(&mut *listener, Arc::new(memory(&outbound))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    outbound.curve_preferences = vec!["unknown".into()];
    outbound.cipher_suites = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into();
    let (c, _) = pair(&mut *listener, Arc::new(memory(&outbound))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
    outbound.cipher_suites = "not-a-suite:tls_ecdhe_rsa_with_aes_128_gcm_sha256".into();
    handshake(&mut *listener, &outbound).await;
}

#[tokio::test]
async fn tls12_client_filters_fixed_go_preference_order() {
    let key = generate_simple_self_signed(vec![NAME.into()]).unwrap();
    #[allow(deprecated, reason = "use the same provider as the transport")]
    let provider = rustls::crypto::ring::default_provider();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![key.cert.der().clone()], key.signing_key.into())
            .unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = TransportRegistry::new();
    for (first, last, expected) in [
        ("CurveP256", "X25519", rustls::NamedGroup::X25519),
        ("X25519", "CurveP256", rustls::NamedGroup::X25519),
    ] {
        let mut config = client(vec![trust(key.cert.der())]);
        config.curve_preferences = vec!["unknown".into(), first.into(), last.into()];
        let ctx = dial_ctx(listener.local_addr().unwrap(), Arc::new(memory(&config)));
        let accept = async {
            let (socket, _) = listener.accept().await.unwrap();
            acceptor.accept(socket).await.unwrap()
        };
        let (c, s) = tokio::join!(registry.dial(ctx), accept);
        c.unwrap();
        assert_eq!(
            s.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            expected
        );
    }
}

#[tokio::test]
async fn additional_go_groups_negotiate_in_isolation() {
    let (identity, root) = self_signed(NAME);
    for (name, version) in [
        ("CurveP521", "1.2"),
        ("curvep521", "1.3"),
        ("SecP256r1MLKEM768", "1.3"),
        ("SecP384r1MLKEM1024", "1.3"),
        ("MLKEM1024", "1.3"),
    ] {
        let mut inbound = server(identity.clone());
        let mut outbound = client(vec![root.clone()]);
        for tls in [&mut inbound, &mut outbound] {
            tls.min_version = version.into();
            tls.max_version = version.into();
            tls.curve_preferences = vec![name.into()];
        }
        let mut listener = listen(&inbound).await;
        let (c, s) = handshake(&mut *listener, &outbound).await;
        exchange(c, s).await;
    }
}

#[tokio::test]
async fn hybrid_tls13_group_and_fixed_tls13_suites() {
    let (identity, root) = self_signed(NAME);
    let mut inbound = server(identity);
    inbound.curve_preferences = vec!["X25519MLKEM768".into()];
    inbound.cipher_suites = "TLS_AES_128_GCM_SHA256".into();
    let mut listener = listen(&inbound).await;
    let mut outbound = client(vec![root]);
    outbound.cipher_suites = "TLS_RSA_WITH_AES_128_CBC_SHA".into();
    outbound.curve_preferences = vec!["x25519mlkem768".into()];
    let (c, s) = handshake(&mut *listener, &outbound).await;
    assert_eq!(c.tls_info().unwrap().version, TlsVersion::Tls13);
    exchange(c, s).await;
    outbound.curve_preferences = vec!["X25519".into()];
    let (c, _) = pair(&mut *listener, Arc::new(memory(&outbound))).await;
    assert!(matches!(c, Err(TransportError::TlsHandshake(_))));
}

#[tokio::test]
async fn rejects_bad_tls_settings_before_dial() {
    for config in [
        Config {
            cipher_suites: "unknown:TLS_AES_128_GCM_SHA256".into(),
            max_version: "1.2".into(),
            ..Default::default()
        },
        Config {
            cipher_suites: "TLS_RSA_WITH_AES_128_GCM_SHA256".into(),
            max_version: "1.2".into(),
            ..Default::default()
        },
        Config {
            curve_preferences: vec!["X25519MLKEM768".into()],
            max_version: "1.2".into(),
            ..Default::default()
        },
        Config {
            min_version: "1.3".into(),
            max_version: "1.2".into(),
            ..Default::default()
        },
        Config {
            min_version: "1.0".into(),
            ..Default::default()
        },
        Config {
            max_version: "TLS1.3".into(),
            ..Default::default()
        },
        Config {
            server_name: "bad name".into(),
            ..Default::default()
        },
        Config {
            next_protocol: vec![String::new()],
            ..Default::default()
        },
        Config {
            next_protocol: vec!["a".repeat(256)],
            ..Default::default()
        },
        Config {
            next_protocol: vec!["b".repeat(255); 260],
            ..Default::default()
        },
        Config {
            next_protocol: vec!["h3".into()],
            max_version: "1.2".into(),
            ..Default::default()
        },
        Config {
            pinned_peer_cert_sha256: vec![vec![0; 31]],
            ..Default::default()
        },
    ] {
        assert!(matches!(
            invalid_dial(memory(&config)).await,
            TransportError::InvalidConfig(_)
        ));
    }
    let mut broken = memory(&Config::default());
    broken.security_settings.as_mut().unwrap().value = vec![0xff];
    assert!(matches!(
        invalid_dial(broken).await,
        TransportError::TypedMessage(_)
    ));
    let config = client(vec![trust(&[1, 2, 3])]);
    assert!(matches!(
        invalid_dial(memory(&config)).await,
        TransportError::Certificate(_)
    ));
}

#[tokio::test]
async fn ech_and_reality_never_fall_back_to_tls_or_cleartext() {
    for config in [
        Config {
            ech_config_list: "not-an-ech-list".into(),
            ..Default::default()
        },
        Config {
            ech_server_keys: vec![1],
            ..Default::default()
        },
    ] {
        assert!(matches!(
            invalid_dial(memory(&config)).await,
            TransportError::UnsupportedSecurity(SecurityType::Ech)
        ));
        assert!(matches!(
            TransportRegistry::new()
                .listen(listen_ctx(memory(&config)))
                .await,
            Err(TransportError::UnsupportedSecurity(SecurityType::Ech))
        ));
    }
    let config = MemoryStreamConfig::try_from(StreamConfig {
        security_type: "reality".into(),
        security_settings: vec![TypedMessage::pack(
            &xrustcore_proto::xray::transport::internet::reality::Config::default(),
        )],
        ..Default::default()
    })
    .unwrap();
    assert!(matches!(
        invalid_dial(config).await,
        TransportError::InvalidConfig("REALITY publicKey must be 32 bytes")
    ));
}

#[tokio::test]
async fn ech_socket_settings_are_unused_without_discovery() {
    let (identity, root) = issued(NAME);
    let mut server = server(identity);
    let mut client = client(vec![root]);
    let sockopt = xrustcore_proto::xray::transport::internet::SocketConfig {
        dialer_proxy: "missing-ech-resolver-route".into(),
        ..Default::default()
    };
    server.ech_socket_settings = Some(sockopt.clone());
    client.ech_socket_settings = Some(sockopt);
    let mut listener = listen(&server).await;
    let (stream, accepted) = handshake(&mut *listener, &client).await;
    exchange(stream, accepted).await;
}

#[tokio::test]
async fn dial_timeout_and_cancellation_drop_the_handshaking_socket() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = Arc::new(memory(&client(vec![])));
        for cancel in [true, false] {
            let mut ctx = dial_ctx(listener.local_addr().unwrap(), config.clone());
            if !cancel {
                ctx.timeout = Duration::from_millis(100);
            }
            let token = ctx.cancel.clone();
            let peer = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert_eq!(socket.read_u8().await.unwrap(), 0x16);
                if cancel {
                    token.cancel();
                }
                socket.read_to_end(&mut Vec::new()).await.unwrap();
            };
            let registry = TransportRegistry::new();
            let (result, ()) = tokio::join!(registry.dial(ctx), peer);
            if cancel {
                assert!(matches!(result, Err(TransportError::Cancelled)));
            } else {
                assert!(matches!(result, Err(TransportError::TimedOut(_))));
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listener_enforces_handshake_deadline_and_can_accept_again() {
    timeout(LIMIT, async {
        let (identity, _) = self_signed(NAME);
        let mut ctx = listen_ctx(memory(&server(identity)));
        ctx.handshake_timeout = Duration::from_millis(100);
        let mut listener = TransportRegistry::new().listen(ctx).await.unwrap();
        let addr = tcp(listener.local_addr());
        let mut silent = TcpStream::connect(addr).await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::TimedOut(_))
        ));
        assert_eq!(silent.read(&mut [0]).await.unwrap(), 0);
        let mut bad = TcpStream::connect(addr).await.unwrap();
        bad.write_all(b"not TLS").await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::TlsHandshake(_))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn silent_peer_does_not_block_accept_and_is_closed_on_cancel() {
    timeout(LIMIT, async {
        let (identity, root) = self_signed(NAME);
        let ctx = listen_ctx(memory(&server(identity)));
        let cancel = ctx.cancel.clone();
        let mut listener = TransportRegistry::new().listen(ctx).await.unwrap();
        let mut silent = TcpStream::connect(tcp(listener.local_addr()))
            .await
            .unwrap();
        let (c, s) = handshake(&mut *listener, &client(vec![root])).await;
        cancel.cancel();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::Cancelled)
        ));
        assert_eq!(silent.read(&mut [0]).await.unwrap(), 0);
        exchange(c, s).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn from_mitm_without_inbound_context_does_not_fall_back_for_explicit_verification() {
    let (identity, root) = self_signed(NAME);
    let mut listener = listen(&server(identity)).await;
    let bound = tcp(listener.local_addr());
    for server_name in ["fromMitm", "FROMMITM"] {
        let mut config = client(vec![root.clone()]);
        config.server_name = server_name.into();
        let mut ctx = DialContext::new(
            format!("{NAME}:{}", bound.port()).parse().unwrap(),
            Arc::new(memory(&config)),
            CancellationToken::new(),
        );
        ctx.resolved_addr = Some(bound.ip());
        let registry = TransportRegistry::new();
        let err = registry.dial(ctx).await.err().unwrap();
        assert!(
            err.to_string()
                .contains("either ServerName or InsecureSkipVerify")
        );
        // A separate verification name allows the handshake, but the
        // destination name must not leak into SNI in place of the override.
        config.verify_peer_cert_by_name = vec![NAME.into()];
        let mut ctx = DialContext::new(
            format!("{NAME}:{}", bound.port()).parse().unwrap(),
            Arc::new(memory(&config)),
            CancellationToken::new(),
        );
        ctx.resolved_addr = Some(bound.ip());
        let (c, s) = tokio::try_join!(registry.dial(ctx), listener.accept()).unwrap();
        assert_eq!(s.tls_info().unwrap().server_name, None);
        exchange(c, s).await;
    }
    let mut config = client(vec![root.clone()]);
    config.verify_peer_cert_by_name = vec!["fromMitm".into()];
    let (c, _) = pair(&mut *listener, Arc::new(memory(&config))).await;
    assert!(
        c.err()
            .unwrap()
            .to_string()
            .contains("MITM freedom RAW TLS: failed to verify Domain Fronting certificate from ")
    );
    config.verify_peer_cert_by_name.push(NAME.into());
    handshake(&mut *listener, &config).await;
    config.verify_peer_cert_by_name.pop();
    config.pinned_peer_cert_sha256 = vec![digest(&SHA256, &root.certificate).as_ref().to_vec()];
    handshake(&mut *listener, &config).await;
}

#[tokio::test]
async fn from_mitm_chrome_offer_forwards_sni_and_removes_h2_settings_for_http11() {
    let (_, root) = self_signed(NAME);
    let mut config = client(vec![root]);
    config.server_name = "fromMitm".into();
    config.fingerprint = "chrome".into();
    config.next_protocol = vec!["fromMitm".into()];
    config.verify_peer_cert_by_name = vec!["fromMitm".into()];
    let settings = Arc::new(memory(&config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for http11 in [true, false] {
        let mut ctx = dial_ctx(listener.local_addr().unwrap(), settings.clone());
        ctx.mitm.server_name = "sub.transport.test".into();
        ctx.mitm.http11 = http11;
        let registry = TransportRegistry::new();
        let inspect = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut socket)
                .await
                .unwrap();
            let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
            assert_eq!(hello.server_name, Some("sub.transport.test"));
            assert!(hello.extension(0xfe0d).is_some()); // browser ECH GREASE
            assert_eq!(hello.extension(xrustcore_utls::ALPS_NEW).is_some(), !http11);
            assert_eq!(
                hello.extension(16).unwrap(),
                if http11 {
                    &b"\x00\x09\x08http/1.1"[..]
                } else {
                    b"\x00\x0c\x02h2\x08http/1.1"
                }
            );
        };
        let (result, ()) = timeout(LIMIT, async { tokio::join!(registry.dial(ctx), inspect) })
            .await
            .unwrap();
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn from_mitm_suffixes_and_negotiated_alpn_are_isolated_across_cached_dials() {
    let (identity, root) = self_signed(NAME);
    let mut inbound = server(identity);
    inbound.enable_session_resumption = true;
    let mut listener = listen(&inbound).await;
    let mut config = client(vec![root]);
    config.enable_session_resumption = true;
    config.fingerprint = "chrome".into();
    config.server_name = "front.test".into();
    config.next_protocol = vec!["fromMitm".into()];
    config.verify_peer_cert_by_name = vec!["wrong.test".into(), "FROMMITM".into()];
    let memory = Arc::new(memory(&config));
    let registry = TransportRegistry::new();
    for (name, http11, ok, resumed) in [
        ("deep.sub.transport.test", true, true, false),
        ("unrelated.test", true, false, false),
        (NAME, true, true, false),
        (NAME, false, true, false),
        ("deep.sub.transport.test", true, true, true),
        (NAME, true, true, true),
        (NAME, false, true, true),
    ] {
        let mut ctx = dial_ctx(tcp(listener.local_addr()), memory.clone());
        ctx.mitm.server_name = name.into();
        ctx.mitm.http11 = http11;
        let (c, s) = tokio::join!(registry.dial(ctx), listener.accept());
        if ok {
            let s = s.unwrap();
            let info = s.tls_info().unwrap();
            assert_eq!(info.server_name, Some("front.test"));
            assert_eq!(info.resumed, resumed, "{name} http11={http11}");
            assert_eq!(
                info.alpn.unwrap(),
                if http11 { &b"http/1.1"[..] } else { b"h2" }
            );
            exchange(c.unwrap(), s).await;
        } else {
            assert!(c.err().unwrap().to_string().contains("MITM freedom RAW TLS: failed to verify Domain Fronting certificate from unrelated.test"));
        }
    }
}

#[tokio::test]
async fn from_mitm_alpn_rejects_multi_lists_and_requires_default_h2() {
    const MULTI_FROM_MITM: &str =
        "only one element is allowed in \"alpn\" when using \"fromMitm\" in it";
    for config in [
        Config {
            next_protocol: vec!["h2".into(), "fromMitm".into()],
            ..Default::default()
        },
        Config {
            next_protocol: vec!["fromMitm".into(), "mirror".into()],
            ..Default::default()
        },
    ] {
        assert!(matches!(
            invalid_dial(memory(&config)).await,
            TransportError::InvalidConfig(MULTI_FROM_MITM)
        ));
        assert!(matches!(
            TransportRegistry::new()
                .listen(listen_ctx(memory(&config)))
                .await,
            Err(TransportError::InvalidConfig(MULTI_FROM_MITM))
        ));
    }

    let (identity, root) = self_signed(NAME);
    let mut server_config = server(identity);
    server_config.next_protocol = vec!["h2".into(), "http/1.1".into()];
    let mut listener = listen(&server_config).await;
    let mut client_config = client(vec![root.clone()]);
    client_config.next_protocol = vec!["fromMitm".into()];
    let (c, s) = handshake(&mut *listener, &client_config).await;
    assert_eq!(c.tls_info().unwrap().alpn, Some(b"h2".as_slice()));
    assert_eq!(s.tls_info().unwrap().alpn, Some(b"h2".as_slice()));
    exchange(c, s).await;

    let (identity, root) = self_signed(NAME);
    let mut server_config = server(identity);
    server_config.next_protocol = vec!["http/1.1".into()];
    let mut listener = listen(&server_config).await;
    let mut client_config = client(vec![root]);
    client_config.next_protocol = vec!["fromMitm".into()];
    let (c, _s) = pair(&mut *listener, Arc::new(memory(&client_config))).await;
    assert!(
        c.err()
            .unwrap()
            .to_string()
            .contains("MITM freedom RAW TLS: unexpected Negotiated Protocol (http/1.1) with ")
    );
}

#[tokio::test]
async fn from_mitm_alpn_is_preserved_verbatim_on_server() {
    let (identity, root) = self_signed(NAME);
    let mut config = server(identity);
    config.next_protocol = vec!["fromMitm".into()];
    let mut listener = listen(&config).await;
    let addr = tcp(listener.local_addr());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            root.certificate.clone(),
        ))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"fromMitm".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let tcp_stream = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(NAME.to_owned()).unwrap();
    let (client, server) = tokio::join!(
        timeout(LIMIT, connector.connect(name, tcp_stream)),
        timeout(LIMIT, listener.accept()),
    );
    let client = client.unwrap().unwrap();
    let server = server.unwrap().unwrap();
    assert_eq!(
        client.get_ref().1.alpn_protocol(),
        Some(b"fromMitm".as_slice())
    );
    assert_eq!(
        server.tls_info().unwrap().alpn,
        Some(b"fromMitm".as_slice())
    );
}
