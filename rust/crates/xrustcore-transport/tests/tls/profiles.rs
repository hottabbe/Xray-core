use super::*;
use xrustcore_utls::{ClientHello, parse_client_hello};

async fn capture(memory: Arc<MemoryStreamConfig>) -> Vec<u8> {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = dial_ctx(socket.local_addr().unwrap(), memory);
    let registry = TransportRegistry::new();
    let read = async {
        let (mut stream, _) = socket.accept().await.unwrap();
        let (_, wire) = xrustcore_tls::browser::read_client_hello(&mut stream)
            .await
            .unwrap();
        wire
    };
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            wire=read=>wire,
            result=registry.dial(ctx)=>panic!("missing first flight: {:?}", result.err()),
        }
    })
    .await
    .unwrap()
}

fn normalize(id: u16) -> u16 {
    if id & 0x0f0f == 0x0a0a && (id >> 8) == (id & 255) {
        0x0a0a
    } else {
        id
    }
}

fn ids(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| normalize(u16::from_be_bytes(*p)))
        .collect()
}

fn extensions(hello: &ClientHello<'_>, shuffled: bool) -> Vec<(u16, Vec<u8>)> {
    let mut list = hello
        .extensions
        .iter()
        .map(|&(id, data)| {
            let value = match id {
                10 | 13 => ids(data).into_iter().flat_map(u16::to_be_bytes).collect(),
                43 => hello
                    .supported_versions
                    .iter()
                    .copied()
                    .map(normalize)
                    .flat_map(u16::to_be_bytes)
                    .collect(),
                51 => hello
                    .key_shares
                    .iter()
                    .flat_map(|k| [normalize(k.group), k.data.len() as u16])
                    .flat_map(u16::to_be_bytes)
                    .collect(),
                0xfe0d => {
                    assert_eq!(&data[6..8], &[0, 32]);
                    assert!(matches!(data.len() - 42, 144 | 176 | 208 | 239 | 240));
                    data[..4].to_vec()
                }
                _ => data.to_vec(),
            };
            (normalize(id), value)
        })
        .collect::<Vec<_>>();
    if shuffled {
        assert_eq!(list.first(), Some(&(0x0a0a, vec![])));
        assert_eq!(
            list.iter().rfind(|(id, _)| *id != 21),
            Some(&(0x0a0a, vec![0]))
        );
        list.sort();
    }
    list
}

#[tokio::test]
async fn ordinary_first_flights_match_go_utls() {
    // The historical probe-* records are Xray tls.UClient, a13c59ffe98b,
    // net.Pipe, entry.test, NextProtos=["h2"]. Fixed browser IDs replace
    // NextProtos with their preset ALPN. Ignore only per-dial randomness.
    macro_rules! go {
        ($name:literal) => {
            include_bytes!(concat!("../../../xrustcore-utls/tests/go/", $name, ".bin")).as_slice()
        };
    }
    macro_rules! historical {
        ($name:literal,$shuffled:literal) => {
            (
                $name,
                include_bytes!(concat!(
                    "../../../xrustcore-utls/tests/go/probe-",
                    $name,
                    ".bin"
                ))
                .as_slice(),
                $shuffled,
            )
        };
    }
    for (name, wire, shuffle) in [
        ("", go!("chrome155"), true),
        ("yandex", go!("chrome155"), true),
        ("hellochrome_131", go!("chrome131"), true),
        ("hellochrome_133", go!("chrome133"), true),
        ("firefox", go!("firefox148"), false),
        ("safari", go!("safari26"), false),
        ("ios", go!("ios14"), false),
        ("android", go!("android11"), false),
        ("edge", go!("edge85"), false),
        ("qq", go!("qq"), false),
        ("360", go!("360"), false),
        historical!("hellochrome_58", false),
        historical!("hellochrome_70", false),
        historical!("hellochrome_72", false),
        historical!("hellochrome_100", false),
        historical!("hellochrome_106_shuffle", true),
        historical!("hellochrome_115_pq", true),
        historical!("hellochrome_120", true),
        historical!("hellochrome_120_pq", true),
        historical!("hellofirefox_55", false),
        historical!("hellofirefox_63", false),
        historical!("hellofirefox_99", false),
        historical!("hellofirefox_102", false),
        historical!("hellofirefox_105", false),
        historical!("hellofirefox_120", false),
        historical!("helloios_11_1", false),
        historical!("helloios_12_1", false),
        historical!("helloios_13", false),
        historical!("hellosafari_16_0", false),
        historical!("hello360_11_0", false),
    ] {
        let mut cfg = client(vec![]);
        cfg.fingerprint = name.into();
        cfg.server_name = "entry.test".into();
        let actual = capture(Arc::new(memory(&cfg))).await;
        assert_eq!(&actual[..3], &wire[..3]);
        let got = parse_client_hello(&actual).unwrap();
        let want = parse_client_hello(wire).unwrap();
        assert_eq!(got.session_id.len(), want.session_id.len(), "{name}");
        assert_eq!(ids(got.cipher_suites), ids(want.cipher_suites), "{name}");
        assert_eq!(
            extensions(&got, shuffle),
            extensions(&want, shuffle),
            "{name}"
        );
        if let (Some(hybrid), Some(classical)) = (got.key_share(4588), got.key_share(29)) {
            assert_eq!(hybrid.ends_with(classical), name == "firefox");
        }
    }
}

#[tokio::test]
async fn tcp_carriers_use_the_selected_profile_and_required_alpn() {
    for (protocol, alpn) in [
        ("raw", &b"\x00\x0c\x02h2\x08http/1.1"[..]),
        ("xhttp", b"\x00\x0c\x02h2\x08http/1.1"),
        ("ws", b"\x00\x09\x08http/1.1"),
        ("httpupgrade", b"\x00\x09\x08http/1.1"),
        ("grpc", b"\x00\x03\x02h2"),
    ] {
        let mut config = client(vec![]);
        config.enable_session_resumption = true;
        config.pinned_peer_cert_sha256 = vec![vec![7; 32]];
        let mut settings = memory(&config);
        settings.protocol_name = protocol.into();
        settings.transport_settings = None;
        let settings = Arc::new(settings);
        let first = capture(settings.clone()).await;
        let second = capture(settings).await;
        let hello = parse_client_hello(&first).unwrap();
        let next = parse_client_hello(&second).unwrap();
        assert_eq!(hello.extension(16), Some(alpn), "{protocol}");
        assert_eq!(
            hello.extension(17613).is_none(),
            matches!(protocol, "ws" | "httpupgrade")
        );
        assert!(hello.extension(0xca34).is_some());
        assert_ne!(hello.extension(0xfe0d), next.extension(0xfe0d));
        assert_ne!(hello.key_share(29), next.key_share(29));
    }
}

#[tokio::test]
async fn standard_exceptions_and_go_curve_order() {
    for (fp, max) in [("unsafe", ""), ("hellogolang", ""), ("chrome", "1.2")] {
        let mut cfg = client(vec![]);
        cfg.fingerprint = fp.into();
        cfg.max_version = max.into();
        cfg.curve_preferences = ["CurveP521", "CurveP256", "X25519", "CurveP256"]
            .map(String::from)
            .to_vec();
        let wire = capture(Arc::new(memory(&cfg))).await;
        let h = parse_client_hello(&wire).unwrap();
        assert_eq!(ids(&h.extension(10).unwrap()[2..]), [29, 23, 25]);
        assert!(h.extension(0xca34).is_none());
        assert_eq!(h.key_shares.is_empty(), max == "1.2");
    }
}

#[tokio::test]
async fn group_defaults_hybrid_fallback_and_explicit_version_limits() {
    let mut cfg = client(vec![]);
    cfg.fingerprint = "unsafe".into();
    cfg.curve_preferences = vec!["unknown".into()];
    let wire = capture(Arc::new(memory(&cfg))).await;
    let h = parse_client_hello(&wire).unwrap();
    assert_eq!(
        ids(&h.extension(10).unwrap()[2..]),
        [4588, 4587, 4589, 29, 23, 24, 25]
    );
    assert!(
        h.key_share(4588)
            .unwrap()
            .ends_with(h.key_share(29).unwrap())
    );
    assert_eq!(h.key_shares.len(), 2);

    cfg.fingerprint = "chrome".into();
    cfg.min_version = "1.3".into();
    for (hybrid, curve, group, component) in [
        ("SecP256r1MLKEM768", "CurveP256", 4587, 23),
        ("SecP384r1MLKEM1024", "CurveP384", 4589, 24),
    ] {
        cfg.curve_preferences = vec![curve.into(), "X25519".into(), hybrid.into()];
        let wire = capture(Arc::new(memory(&cfg))).await;
        let h = parse_client_hello(&wire).unwrap();
        assert_eq!(
            ids(&h.extension(10).unwrap()[2..]),
            [0x0a0a, group, 29, component]
        );
        assert!(
            h.key_share(group)
                .unwrap()
                .starts_with(h.key_share(component).unwrap())
        );
        assert!(h.key_share(29).is_none());
        assert_eq!(ids(h.cipher_suites), [0x0a0a, 0x1301, 0x1302, 0x1303]);
        assert_eq!(
            h.supported_versions
                .iter()
                .copied()
                .map(normalize)
                .collect::<Vec<_>>(),
            [0x0a0a, 0x0304]
        );
    }
}

#[tokio::test]
async fn psk_beta_profiles_fail_before_sending_a_cold_offer() {
    for name in [
        "hellochrome_100_psk",
        "hellochrome_112_psk_shuf",
        "hellochrome_114_padding_psk_shuf",
        "hellochrome_115_pq_psk",
    ] {
        let mut cfg = client(vec![]);
        cfg.fingerprint = name.into();
        assert!(xrustcore_utls::known_fingerprint(name));
        assert!(matches!(
            invalid_dial(memory(&cfg)).await,
            TransportError::InvalidConfig("empty PSK in uTLS beta preset")
        ));
    }
}

#[tokio::test]
async fn extra_groups_work_through_encrypted_inner_and_retry() {
    for group in [
        "CurveP521",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM1024",
    ] {
        let (mut cfg, mut inbound) = ech::configs(1);
        inbound.curve_preferences = vec![group.into()];
        // The extra X25519 share forces a retry for P-521.
        cfg.curve_preferences = vec!["X25519".into(), group.into()];
        let mut listener = listen(&inbound).await;
        let (c, s) = handshake(&mut *listener, &cfg).await;
        exchange(c, s).await;
    }
    let (mut cfg, inbound) = ech::configs(1);
    let mut listener = listen(&inbound).await;
    for group in ["CurveP521", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
        cfg.curve_preferences = vec![group.into()];
        let (c, s) = handshake(&mut *listener, &cfg).await;
        exchange(c, s).await;
    }
}

#[tokio::test]
async fn browser_families_negotiate_and_preserve_session_policy() {
    let (identity, root) = self_signed(NAME);
    let mut inbound = server(identity);
    inbound.enable_session_resumption = true;
    let mut listener = listen(&inbound).await;
    for (name, version) in [
        ("chrome", TlsVersion::Tls13),
        ("firefox", TlsVersion::Tls13),
        ("safari", TlsVersion::Tls13),
        ("ios", TlsVersion::Tls13),
        ("android", TlsVersion::Tls12),
        ("hellochrome_58", TlsVersion::Tls12),
        ("hellofirefox_63", TlsVersion::Tls13),
        ("hellochrome_120_pq", TlsVersion::Tls13),
        ("randomized", TlsVersion::Tls13),
        ("randomizednoalpn", TlsVersion::Tls13),
    ] {
        let mut cfg = client(vec![root.clone()]);
        cfg.fingerprint = name.into();
        cfg.enable_session_resumption = true;
        let profile = Arc::new(memory(&cfg));
        for resumed in [false, true] {
            let (c, s) = pair(&mut *listener, profile.clone()).await;
            let c = c.unwrap();
            let tls = c.tls_info().unwrap();
            assert_eq!(tls.version, version, "{name}");
            assert_eq!(tls.resumed, resumed, "{name}");
            assert_eq!(
                tls.alpn.is_none(),
                matches!(name, "android" | "randomizednoalpn")
            );
            exchange(c, s.unwrap()).await;
        }
    }
}

#[tokio::test]
#[ignore = "requires Go 1.27 or newer"]
async fn go_crypto_tls_groups_both_directions() {
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        process::Command,
    };
    let dir = tempfile::tempdir().unwrap();
    let (identity, root) = self_signed(NAME);
    fs::write(dir.path().join("cert"), &identity.certificate).unwrap();
    fs::write(dir.path().join("key"), &identity.key).unwrap();
    let groups = [
        "CurveP521",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM1024",
        "X25519MLKEM768",
    ];
    let mut inbound = server(identity);
    inbound.curve_preferences = groups.map(String::from).to_vec();
    let mut listener = listen(&inbound).await;
    let mut peer = Command::new("go")
        .args(["run", "tests/tls/groups.go"])
        .arg(dir.path())
        .arg(tcp(listener.local_addr()).to_string())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut address = String::new();
    BufReader::new(peer.stdout.take().unwrap())
        .read_line(&mut address)
        .await
        .unwrap();
    let address = address.trim().parse().unwrap();
    for group in groups {
        let mut cfg = client(vec![root.clone()]);
        cfg.curve_preferences = vec![group.into()];
        let ctx = dial_ctx(address, Arc::new(memory(&cfg)));
        timeout(LIMIT, async {
            for side in [true, false] {
                let mut stream = if side {
                    TransportRegistry::new().dial(ctx.clone()).await.unwrap()
                } else {
                    listener.accept().await.unwrap()
                };
                let mut msg = [0; 4];
                stream.read_exact(&mut msg).await.unwrap();
                assert_eq!(&msg, b"ping");
                stream.write_all(b"pong").await.unwrap();
                stream.flush().await.unwrap();
            }
        })
        .await
        .unwrap();
    }
    assert!(peer.wait().await.unwrap().success());
}
