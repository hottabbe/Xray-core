use std::{io, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_kem::{DecapsulationKey768, KeyExport};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proto::xray::proxy::vless::{Account, inbound};
use xrustcore_proxy::{
    AsyncStream, DirectConnector,
    vless::{
        Uuid, VlessClientConfig, VlessServerConfig, VlessUser, connect_vless,
        encryption::{
            CipherSuite, Client, EncryptionConfig, EncryptionError, Mode, Server, Timing,
        },
        handle_vless,
    },
};

const WAIT: Duration = Duration::from_secs(10);
const MIN_PAD: &str = "100-35-35";
// Go crypto/ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{7}, 32)).PublicKey()
const X_PUBLIC: &str = "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20";

fn kem_public() -> String {
    let kem = DecapsulationKey768::from_seed([41; 64].into());
    B64.encode(kem.encapsulation_key().to_bytes())
}

fn client(raw: &str) -> Client {
    Client::new(EncryptionConfig::parse_client(raw).unwrap().unwrap()).unwrap()
}

fn server(raw: &str) -> Server {
    Server::new(EncryptionConfig::parse_server(raw).unwrap().unwrap()).unwrap()
}

fn endpoints(mode: &str, rtt: &str, seconds: &str, pad: &str) -> (Client, Server) {
    let prefix = format!("mlkem768x25519plus.{mode}");
    (
        client(&format!("{prefix}.{rtt}.{pad}.{X_PUBLIC}")),
        server(&format!("{prefix}.{seconds}.{pad}.{}", B64.encode([7; 32]))),
    )
}

#[test]
fn go_config_examples_and_raw_url_rules() {
    // Public test fixture from infra/conf/transport_test.go, xdriveEnc.
    let cfg = EncryptionConfig::parse_client(
        "mlkem768x25519plus.native.0rtt.XKbaq1BuzJKKKPxZbwgRpn-gYQbnhrYketgezASCL1I",
    )
    .unwrap()
    .unwrap();
    assert_eq!(cfg.mode(), Mode::Native);
    assert_eq!(cfg.timing(), Timing::ZeroRtt);
    assert_eq!(cfg.relay_count(), 1);
    let pq = kem_public();
    let private = B64.encode([41; 64]);
    for (mode, expected) in [
        ("native", Mode::Native),
        ("xorpub", Mode::XorPub),
        ("random", Mode::Random),
    ] {
        let s = format!(
            "mlkem768x25519plus.{mode}.300-600s.100-70-35.20-0-1.10-0-30.{private}.{private}"
        );
        let cfg = EncryptionConfig::parse_server(&s).unwrap().unwrap();
        assert_eq!((cfg.mode(), cfg.relay_count()), (expected, 2));
        assert_eq!(cfg.timing(), Timing::Server { from: 300, to: 600 });
        let cfg = EncryptionConfig::parse_client(&format!(
            "mlkem768x25519plus.{mode}.1rtt.{pq}.{X_PUBLIC}"
        ))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.timing(), Timing::OneRtt);
        assert_eq!(cfg.relay_count(), 2);
    }
    // RawURLEncoding allows CR/LF and non-zero unused trailing bits.
    let raw = format!("mlkem768x25519plus.native.600.{}\r\nB", "A".repeat(42));
    let cfg = EncryptionConfig::parse_server(&raw).unwrap().unwrap();
    assert_eq!(cfg.timing(), Timing::Server { from: 600, to: 0 });
    for parse in [
        EncryptionConfig::parse_client,
        EncryptionConfig::parse_server,
    ] {
        assert!(parse("none").unwrap().is_none());
        assert!(parse("").is_err());
    }
}

#[test]
fn invalid_modes_timing_keys_and_padding_rejected_without_leaking_keys() {
    for raw in [
        "none.extra",
        "mlkem768x25519plus",
        "other.native.1rtt",
        "mlkem768x25519plus.Native.1rtt",
        "mlkem768x25519plus.native.2rtt",
        "mlkem768x25519plus.native.600s",
        "mlkem768x25519plus.native.1rtt.99-40-40",
        "mlkem768x25519plus.native.1rtt.100-34-100",
        "mlkem768x25519plus.native.1rtt.100-65554-65554",
        "mlkem768x25519plus.native.1rtt.100-35-35.50-1-2.100-65519-0",
        "mlkem768x25519plus.native.1rtt.100-35-35.50--3",
        "mlkem768x25519plus.native.1rtt.abc",
    ] {
        let error = EncryptionConfig::parse_client(&format!("{raw}.{X_PUBLIC}"))
            .err()
            .unwrap();
        assert!(!error.to_string().contains(X_PUBLIC));
    }
    let prefix = "mlkem768x25519plus.native.1rtt";
    for key in [
        "".into(),
        "short".into(),
        "+".repeat(43),
        "a".repeat(44),
        format!("{X_PUBLIC}="),
        format!("{X_PUBLIC}."),
        format!("{X_PUBLIC}.100-35-35"),
        B64.encode([42; 31]),
        B64.encode([42; 33]),
        B64.encode([42; 64]),
        B64.encode([42; 1183]),
        B64.encode([42; 1185]),
    ] {
        assert!(EncryptionConfig::parse_client(&format!("{prefix}.{key}")).is_err());
    }
    for time in [
        "0rtt",
        "1rtt",
        "1-2-3s",
        "s",
        "a",
        "-2",
        "1-",
        "9223372036854775808",
    ] {
        assert!(
            EncryptionConfig::parse_server(&format!("mlkem768x25519plus.native.{time}.{X_PUBLIC}"))
                .is_err()
        );
    }
    assert!(
        EncryptionConfig::parse_server(&format!("mlkem768x25519plus.native.10s.{}", kem_public()))
            .is_err()
    );
    let bad_kem = EncryptionConfig::parse_client(&format!("{prefix}.{}", B64.encode([255; 1184])))
        .unwrap()
        .unwrap();
    assert!(matches!(Client::new(bad_kem), Err(EncryptionError::KemKey)));
    let weak_peer = client(&format!("{prefix}.{}", B64.encode([0; 32])));
    assert!(matches!(
        weak_peer.encode_hello(),
        Err(EncryptionError::X25519)
    ));
}

#[test]
fn split_proto_settings_match_dot_strings_and_reject_fallbacks() {
    assert!(
        EncryptionConfig::from_account(&Account::default())
            .unwrap()
            .is_none()
    );
    let account = Account {
        encryption: X_PUBLIC.into(),
        xor_mode: 2,
        seconds: 1,
        padding: MIN_PAD.into(),
        ..Default::default()
    };
    let mut inbound = inbound::Config {
        decryption: B64.encode([7; 32]),
        xor_mode: 2,
        seconds_from: 600,
        padding: MIN_PAD.into(),
        ..Default::default()
    };
    let c = Client::new(EncryptionConfig::from_account(&account).unwrap().unwrap()).unwrap();
    let s = Server::new(EncryptionConfig::from_inbound(&inbound).unwrap().unwrap()).unwrap();
    let (hello, pending) = c.encode_hello().unwrap();
    let (reply, _) = s.decode_hello(&hello, ()).unwrap();
    pending.decode_response(&reply, ()).unwrap();
    assert_eq!(c.encode_hello().unwrap().0.len(), 16 + 32 + 18 + 32);
    inbound.fallbacks.push(inbound::Fallback::default());
    assert!(EncryptionConfig::from_inbound(&inbound).is_err());
}

#[test]
fn parser_handles_all_prefixes_unicode_and_mutations() {
    let raw = format!(
        "mlkem768x25519plus.xorpub.1rtt.100-60-60.{X_PUBLIC}.{}",
        kem_public()
    );
    for i in 0..raw.len() {
        let _ = EncryptionConfig::parse_client(&raw[..i]);
        let mut mutated = raw.clone();
        mutated.replace_range(i..i + 1, "🦀");
        let _ = EncryptionConfig::parse_client(&mutated);
    }
}

#[test]
fn synchronous_flights_wire_lengths_and_ticket_replay() {
    let (c, s) = endpoints("random", "0rtt", "120-120s", MIN_PAD);
    let (hello, pending) = c.encode_hello().unwrap();
    assert_eq!(hello.len(), 16 + 32 + 18 + 1232 + 35);
    let (reply, server) = s.decode_hello(&hello, ()).unwrap();
    assert!(!server.is_resumed());
    assert_eq!(reply.len(), 1136 + 32 + 35);
    assert!(!pending.decode_response(&reply, ()).unwrap().is_resumed());
    let (early, pending) = c.encode_hello().unwrap();
    assert_eq!(early.len(), 16 + 32 + 18 + 32);
    let (reply, server) = s.decode_hello(&early, ()).unwrap();
    assert_eq!(reply.len(), 16);
    assert!(server.is_resumed());
    assert!(pending.decode_response(&reply, ()).unwrap().is_resumed());
    assert!(matches!(
        s.decode_hello(&early, ()),
        Err(EncryptionError::Replay)
    ));
    let (other, _) = c.encode_hello().unwrap();
    assert_ne!(other, early);
    assert!(s.decode_hello(&other, ()).is_ok());
    let (_, disabled) = endpoints("random", "0rtt", "0s", MIN_PAD);
    assert!(matches!(
        disabled.decode_hello(&other, ()),
        Err(EncryptionError::Invalid(_))
    ));
}

#[test]
fn one_rtt_or_disabled_tickets_always_do_full_pfs_with_max_padding() {
    for (rtt, seconds) in [("1rtt", "600s"), ("0rtt", "0")] {
        let (client, server) = endpoints("native", rtt, seconds, "100-65553-65553");
        for _ in 0..2 {
            let (wire, pending) = client.encode_hello().unwrap();
            assert_eq!(wire.len(), 16 + 32 + 18 + 1232 + 65553);
            let (reply, _) = server.decode_hello(&wire, ()).unwrap();
            assert_eq!(reply.len(), 1136 + 32 + 65553);
            assert!(!pending.decode_response(&reply, ()).unwrap().is_resumed());
        }
    }
}

#[test]
fn malformed_handshakes_wrong_keys_and_relay_hashes() {
    let (c, s) = endpoints("native", "1rtt", "0", MIN_PAD);
    let (hello, _) = c.encode_hello().unwrap();
    for len in 0..hello.len() {
        assert!(s.decode_hello(&hello[..len], ()).is_err());
    }
    for i in [
        0,
        15,
        16,
        47,
        48,
        65,
        66,
        1297,
        1298,
        1315,
        1316,
        hello.len() - 1,
    ] {
        let mut bad = hello.clone();
        bad[i] ^= 0x80;
        assert!(s.decode_hello(&bad, ()).is_err());
    }
    let wrong = server(&format!(
        "mlkem768x25519plus.native.0s.{}",
        B64.encode([8; 32])
    ));
    assert!(matches!(
        wrong.decode_hello(&hello, ()),
        Err(EncryptionError::Authentication)
    ));
    for i in [0, 1135, 1136, 1167, 1168, 1185, 1186, 1202] {
        let (wire, pending) = c.encode_hello().unwrap();
        let (mut reply, _) = s.decode_hello(&wire, ()).unwrap();
        reply[i] ^= 1;
        assert!(matches!(
            pending.decode_response(&reply, ()),
            Err(EncryptionError::Authentication)
        ));
    }
    let c = client(&format!(
        "mlkem768x25519plus.xorpub.1rtt.{MIN_PAD}.{}.{X_PUBLIC}",
        kem_public()
    ));
    let s = server(&format!(
        "mlkem768x25519plus.xorpub.0s.{MIN_PAD}.{}.{}",
        B64.encode([41; 64]),
        B64.encode([7; 32])
    ));
    let (mut hello, pending) = c.encode_hello().unwrap();
    let (reply, _) = s.decode_hello(&hello, ()).unwrap();
    pending.decode_response(&reply, ()).unwrap();
    hello[16 + 1088] ^= 1;
    assert!(matches!(
        s.decode_hello(&hello, ()),
        Err(EncryptionError::Authentication)
    ));
}

async fn roundtrip(c: &Client, s: &Server, resumed: bool, suite: CipherSuite) {
    let (left, right) = duplex(67);
    let request: Vec<_> = (0..100_001).map(|i| (i % 251) as u8).collect();
    let response = b"multiple records after EOF".repeat(2000);
    let send = async {
        let mut io = c.handshake(left).await.unwrap();
        assert_eq!(io.is_resumed(), resumed);
        assert_eq!(io.cipher_suite(), suite);
        for part in [&request[..1], &request[1..8193], &request[8193..]] {
            io.write_all(part).await.unwrap();
        }
        io.shutdown().await.unwrap();
        let mut data = vec![0; response.len()];
        for part in data.chunks_mut(31) {
            io.read_exact(part).await.unwrap();
        }
        assert_eq!(data, response);
        assert_eq!(io.read(&mut [0]).await.unwrap(), 0);
    };
    let receive = async {
        let mut io = s.handshake(right).await.unwrap();
        assert_eq!(io.is_resumed(), resumed);
        assert_eq!(io.cipher_suite(), suite);
        let mut data = Vec::new();
        io.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, request);
        io.write_all(&response).await.unwrap();
        io.shutdown().await.unwrap();
    };
    timeout(WAIT, async { tokio::join!(send, receive) })
        .await
        .unwrap();
}

#[tokio::test]
async fn one_byte_window_fragments_padding_and_masked_headers() {
    let (client, server) = endpoints("random", "1rtt", "0s", "100-255-255");
    let (a, b) = duplex(1);
    timeout(WAIT, async {
        let (mut client, mut server) =
            tokio::try_join!(client.handshake(a), server.handshake(b)).unwrap();
        let send = async {
            client.write_all(b"first").await.unwrap();
            client.write_all(b"second").await.unwrap();
            client.shutdown().await.unwrap();
        };
        let recv = async {
            let mut plain = Vec::new();
            server.read_to_end(&mut plain).await.unwrap();
            assert_eq!(plain, b"firstsecond");
        };
        tokio::join!(send, recv);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn early_uplink_precedes_delayed_server_padding_and_bad_tag_is_fatal() {
    let (client, server) = endpoints("random", "1rtt", "0s", MIN_PAD);
    let (a, b) = duplex(64);
    timeout(WAIT, async {
        let send = async {
            let mut io = client.handshake_early(a).await.unwrap();
            io.write_all(b"early").await.unwrap();
            io.flush().await.unwrap();
            assert_eq!(
                io.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        };
        let receive = async {
            let (mut reader, mut writer) = tokio::io::split(b);
            let mut hello = [0; 16 + 32 + 18 + 1232 + 35];
            reader.read_exact(&mut hello).await.unwrap();
            let (mut reply, mut io) = server.decode_hello(&hello, reader).unwrap();
            let (head, pad) = reply.split_at_mut(1136 + 32 + 18);
            writer.write_all(head).await.unwrap();
            let mut early = [0; 5];
            io.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            pad[0] ^= 0x80;
            writer.write_all(pad).await.unwrap();
        };
        tokio::join!(send, receive);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_and_resumed_duplex_all_modes_suites_hybrid_chain() {
    for mode in ["native", "xorpub", "random"] {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let prefix = format!("mlkem768x25519plus.{mode}");
            let padding = "100-35-35.100-1-1.100-37-37";
            let c = client(&format!(
                "{prefix}.0rtt.{padding}.{X_PUBLIC}.{}",
                kem_public()
            ))
            .with_cipher_suite(suite);
            let s = server(&format!(
                "{prefix}.90-90s.{padding}.{}.{}",
                B64.encode([7; 32]),
                B64.encode([41; 64])
            ));
            roundtrip(&c, &s, false, suite).await;
            roundtrip(&c, &s, true, suite).await;
        }
    }
}

#[tokio::test]
async fn unknown_ticket_noise_invalidates_cache_and_next_connection_does_full_exchange() {
    let (client, original) = endpoints("native", "0rtt", "600s", MIN_PAD);
    let (wire, pending) = client.encode_hello().unwrap();
    let (reply, _) = original.decode_hello(&wire, ()).unwrap();
    pending.decode_response(&reply, ()).unwrap();
    let (_, restarted) = endpoints("native", "0rtt", "600s", MIN_PAD);
    let (client_io, server_io) = duplex(4096);
    timeout(WAIT, async {
        let mut io = client.handshake(client_io).await.unwrap();
        assert!(io.is_resumed());
        io.write_all(b"early").await.unwrap();
        io.flush().await.unwrap();
        assert!(matches!(
            restarted.handshake(server_io).await,
            Err(EncryptionError::ExpiredTicket)
        ));
        let err = io.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref::<EncryptionError>(),
            Some(EncryptionError::NewHandshake)
        ));
        roundtrip(&client, &restarted, false, CipherSuite::default()).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_stream_composes_with_existing_tcp_handlers() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let dest =
            Destination::new(Network::Tcp, addr.ip().into(), Port::new(addr.port())).unwrap();
        let (c, s) = endpoints("random", "1rtt", "0", MIN_PAD);
        let id = Uuid::from_bytes([41; 16]);
        let outbound = async {
            let raw = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let io = c.handshake(raw).await.unwrap();
            assert!(AsyncStream::peer_addr(&io).unwrap().is_some());
            let mut plain = connect_vless(io, &VlessClientConfig::new(id), dest)
                .await
                .unwrap();
            plain.write_all(b"hello").await.unwrap();
            plain.shutdown().await.unwrap();
            let mut response = Vec::new();
            plain.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"reply");
        };
        let inbound = async {
            let (raw, _) = listener.accept().await.unwrap();
            let io = s.handshake(raw).await.unwrap();
            let cfg = VlessServerConfig::new(vec![VlessUser::new(id)]);
            handle_vless(io, Arc::new(DirectConnector::default()), &cfg)
                .await
                .unwrap();
        };
        let echo = async {
            let (mut io, _) = target.accept().await.unwrap();
            let mut request = Vec::new();
            io.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"hello");
            io.write_all(b"reply").await.unwrap();
            io.shutdown().await.unwrap();
        };
        tokio::join!(outbound, inbound, echo);
    })
    .await
    .unwrap();
}
