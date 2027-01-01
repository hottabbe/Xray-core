use super::*;
use crate::{CipherSuite, X25519, record::APP};

const CLIENT: &[u8] = include_bytes!("../../../xrustcore-utls/tests/go/chrome155.bin");
const SERVER: &[u8] = include_bytes!("../../../xrustcore-utls/tests/go/sh.bin");

fn keys(suite: CipherSuite) -> Handshake {
    Handshake::new(suite, &[0x42; 64], &CLIENT[5..], SERVER).unwrap()
}

#[tokio::test]
async fn reality_client_completes_classical_x25519_transcript() -> Result<()> {
    let server = RealityServer::new(crate::RealityServerConfig::new(
        "entry.test:443".into(),
        vec!["entry.test".into()],
        [11; 32],
        vec![[1; 8]],
    ))?;
    let mut config =
        RealityClientConfig::new("entry.test".into(), server.config.public_key(), [1; 8]);
    for name in ["ios", "edge", "qq"] {
        config.fingerprint = name.into();
        let params = ClientHelloParams::new(config.spec()?, &config.server_name)?;
        let sealed = config.seal(params, 1_700_000_000)?;
        let hello = parse_client_hello(&sealed.raw)?;

        // Model a server that accepts a standalone share. Use the sealed
        // auth key for the leaf, but derive the TLS secrets independently.
        let (suite, group) = messages::select(&hello, &server.options)?;
        assert_eq!(group, X25519);
        let share = server_key_share(group, hello.key_share(group).unwrap())?;
        let sh = messages::server_hello(&hello, suite, group, &share.data)?;
        let mut peer = Handshake::new(suite, &share.secret, hello.raw, &sh)?;
        let der = server
            .identity
            .certificate(&sealed.auth_key, hello.raw, &sh)?;
        let established =
            crate::retry::client(&mut tokio::io::empty(), &hello, sealed.keys, sh).await?;
        let mut client = established.hs;
        let leaf =
            config.verify_certificate(&sealed.auth_key, hello.raw, &established.proof_sh, &der)?;
        for msg in [
            messages::encrypted_extensions(true, None, None)?,
            messages::certificate(&der)?,
        ] {
            peer.update(&msg);
            client.update(&msg);
        }
        let sig = server
            .identity
            .sign_certificate_verify(peer.hash().as_ref())?;
        leaf.verify_certificate_verify(client.hash().as_ref(), &sig)?;
        let cv = messages::certificate_verify(&sig)?;
        peer.update(&cv);
        client.update(&cv);
        let fin = finished(&peer.server, &peer)?;
        verify_finished(&client.server, &client, &fin)?;
        peer.update(&fin);
        client.update(&fin);
        let reply = client_reply(&mut client, false, None, false)?;
        let fin = Flight::default()
            .read(&mut reply.as_slice(), Some(&mut peer.client), FINISHED)
            .await?;
        verify_finished(&peer.client, &peer, &fin)?;
    }
    Ok(())
}

#[test]
fn alps_response_matches_the_offered_codepoint_and_alpn() {
    let offer = parse_client_hello(CLIENT).unwrap();
    assert_eq!(offer.extension(17613), Some(b"\x00\x03\x02h2".as_slice()));
    assert_eq!(offer.extension(27), Some(b"\x02\x00\x02".as_slice()));
    let data = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let ee = messages::encrypted_extensions(false, Some(b"h2"), Some((17613, data))).unwrap();
    let extensions = messages::parse_encrypted_extensions(&ee[4..], &offer).unwrap();
    assert_eq!(extensions.alps, Some((17613, data.as_slice())));
    assert_eq!(
        messages::encrypted_extensions(false, None, Some((17613, &[]))).unwrap(),
        [8, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0]
    );
    for (alpn, code) in [
        (None, 17613),
        (Some(b"http/1.1".as_slice()), 17613),
        (Some(b"h2".as_slice()), 17513),
    ] {
        let ee = messages::encrypted_extensions(false, alpn, Some((code, data))).unwrap();
        assert!(messages::parse_encrypted_extensions(&ee[4..], &offer).is_err());
    }
}

#[test]
fn go_brotli_certificate_rejects_mismatched_sizes_trailing_input_and_wrong_algorithm() {
    let hello = parse_client_hello(CLIENT).unwrap();
    // github.com/molecule-man/go-brrr v1.2.0 Compress(Certificate.body, 4)
    let mut raw =
        base16ct::lower::decode_vec(b"1900001900020000490000111b480000a40180848a9624ff0452e23400")
            .unwrap();
    let der = crate::compression::body(&hello, &raw).unwrap();
    assert_eq!(messages::leaf(&der).unwrap(), [0x42; 64]);
    for n in 0..raw.len() {
        assert!(crate::compression::body(&hello, &raw[..n]).is_err());
    }
    for (i, v) in [(5, 1), (6, 1), (8, 72), (8, 74), (11, 0)] {
        let mut bad = raw.clone();
        bad[i] = v;
        assert!(crate::compression::body(&hello, &bad).is_err());
    }
    raw.push(0);
    raw[11] += 1;
    assert!(crate::compression::body(&hello, &raw).is_err());
}

#[test]
fn go_tls13_application_records_before_and_after_update() {
    // github.com/xtls/reality/tls13 4bb46b2afd8b, synthetic shared secret.
    // Transcript: the two Go fixtures, then server Finished. Client app
    // epoch 0, seq=1 and epoch 1, seq=0, including the record headers.
    let vectors = [
        [
            "1703030017a2884e15a953236d05e4f91264f6576fea0e93dff15420",
            "1703030017b57df9bed9a39d1f00a4ec8fd650a3197801246c56d890",
        ],
        [
            "1703030017e5d949ac637c228664375b04780a8a670efe2ebf48d564",
            "17030300171e61396f6e42d29e83cd4fe641ce4c0aba6fb88264c77c",
        ],
        [
            "170303001767fc8c750acb8e89a6ef44c6134090e0d06a62dcf4d25c",
            "17030300179426b39f0ee63f9f461661e708c0611a0671092a4fc447",
        ],
    ];
    for (suite, expected) in CipherSuite::ALL.into_iter().zip(vectors) {
        let mut hs = keys(suite);
        hs.update(&finished(&hs.server, &hs).unwrap());
        let (mut client, _) = hs.application().unwrap();
        record::seal(&mut client, APP, b"", &mut Vec::new()).unwrap();
        for ciphertext in expected {
            let mut out = vec![];
            record::seal(&mut client, APP, b"golden", &mut out).unwrap();
            assert_eq!(base16ct::lower::encode_string(&out), ciphertext);
            client.update().unwrap();
        }
    }
}

#[test]
fn finished_binds_role_and_exact_transcript() {
    for suite in CipherSuite::ALL {
        let mut hs = keys(suite);
        let mut fin = finished(&hs.server, &hs).unwrap();
        verify_finished(&hs.server, &hs, &fin).unwrap();
        assert!(verify_finished(&hs.client, &hs, &fin).is_err());
        fin[4] ^= 0x80;
        assert!(verify_finished(&hs.server, &hs, &fin).is_err());
        fin[4] ^= 0x80;
        hs.update(b"\0");
        assert!(verify_finished(&hs.server, &hs, &fin).is_err());
    }
}

#[tokio::test]
async fn coalesced_and_fragmented_encrypted_handshake_with_ccs() {
    let mut tx = keys(CipherSuite::Aes256GcmSha384).server;
    let mut rx = keys(CipherSuite::Aes256GcmSha384).server;
    let mut wire = DUMMY_CCS.to_vec();
    let messages = [
        messages::encrypted_extensions(true, Some(b"h2"), None).unwrap(),
        messages::certificate(&[0x42; 4000]).unwrap(),
        messages::certificate_verify(&[3; 64]).unwrap(),
        messages::message(FINISHED, &[0; 48]).unwrap(),
    ];
    let raw = messages.concat();
    for part in [&raw[..2], &raw[2..15], &raw[15..150], &raw[150..]] {
        record::seal(&mut tx, HANDSHAKE, part, &mut wire).unwrap();
    }
    let mut reader = &wire[..];
    let mut flight = Flight::default();
    for msg in messages {
        assert_eq!(
            flight
                .read(&mut reader, Some(&mut rx), msg[0])
                .await
                .unwrap(),
            msg
        );
    }
    assert!(reader.is_empty());
}

#[tokio::test]
async fn fragmented_client_chain_coalesces_with_verify_and_finished() {
    let suite = CipherSuite::Aes128GcmSha256;
    let mut sender = keys(suite);
    let mut receiver = keys(suite);
    let chain = [vec![1; 70000], vec![2; 3000]];
    let cert = messages::certificate_chain(chain.iter().map(Vec::as_slice)).unwrap();
    let cv = messages::certificate_verify(&[7; 64]).unwrap();
    sender.update(&cert);
    sender.update(&cv);
    let fin = finished(&sender.client, &sender).unwrap();
    let mut wire = Vec::new();
    for chunk in [cert, cv, fin].concat().chunks(record::MAX_PLAIN) {
        record::seal(&mut sender.client, HANDSHAKE, chunk, &mut wire).unwrap();
    }
    let mut io = wire.as_slice();
    let mut flight = Flight::default();
    for kind in [CERTIFICATE, CERTIFICATE_VERIFY, FINISHED] {
        let raw = flight
            .read(&mut io, Some(&mut receiver.client), kind)
            .await
            .unwrap();
        if kind == CERTIFICATE {
            assert_eq!(messages::client_certificate(&raw[4..]).unwrap(), chain);
        }
        if kind == FINISHED {
            verify_finished(&receiver.client, &receiver, &raw).unwrap();
        }
        receiver.update(&raw);
    }
    assert!(io.is_empty());
    assert_eq!(messages::size(&[CERTIFICATE, 4, 0, 0]).unwrap(), 262148);
    assert!(messages::size(&[CERTIFICATE, 4, 0, 1]).is_err());
    assert!(messages::size(&[CERTIFICATE_VERIFY, 1, 0, 1]).is_err());
    assert!(messages::size(&[1, 0, 64, 0]).is_err());
}

#[tokio::test]
async fn rejects_interleaving_and_data_across_key_boundary() {
    let mut tx = keys(CipherSuite::Aes128GcmSha256).client;
    let mut rx = keys(CipherSuite::Aes128GcmSha256).client;
    for records in [
        vec![(HANDSHAKE, vec![20, 0, 0, 1, 0, 11])],
        vec![(HANDSHAKE, vec![20, 0]), (APP, b"data".to_vec())],
        vec![(HANDSHAKE, vec![20, 1, 0, 0])],
    ] {
        let mut wire = vec![];
        for (kind, data) in records {
            record::seal(&mut tx, kind, &data, &mut wire).unwrap();
        }
        let mut reader = &wire[..];
        let err = Flight::default()
            .read(&mut reader, Some(&mut rx), FINISHED)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
    }
}

#[test]
fn rejects_truncated_or_inconsistent_server_messages() {
    let offer = parse_client_hello(CLIENT).unwrap();
    let raw =
        messages::server_hello(&offer, CipherSuite::Aes128GcmSha256, X25519, &[1; 32]).unwrap();
    messages::parse_server_hello(&raw[4..], &offer).unwrap();
    for n in 4..raw.len() {
        assert!(messages::parse_server_hello(&raw[4..n], &offer).is_err());
    }
    for index in [4, 38, 39, 71, 73, 75, 81, 86] {
        let mut changed = raw.clone();
        changed[index] ^= 0x80;
        assert!(messages::parse_server_hello(&changed[4..], &offer).is_err());
    }
    let mut downgrade = raw;
    downgrade[30..38].copy_from_slice(b"DOWNGRD\x01");
    assert!(messages::parse_server_hello(&downgrade[4..], &offer).is_err());
    let unoffered = messages::encrypted_extensions(true, Some(b"other"), None).unwrap();
    assert!(messages::parse_encrypted_extensions(&unoffered[4..], &offer).is_err());
    assert!(messages::parse_encrypted_extensions(&[0, 8, 0, 0, 0, 0, 0, 0, 0, 0], &offer).is_err());
    let mut cv = messages::certificate_verify(&[1; 64]).unwrap();
    cv[5] = 4;
    assert!(messages::signature(&cv[4..]).is_err());
}

#[tokio::test]
async fn arbitrary_input_and_truncations_are_bounded() {
    let offer = parse_client_hello(CLIENT).unwrap();
    let mut state = 0x1234_5678u32;
    for n in 0..1024 {
        let mut bytes = vec![0; n];
        for b in &mut bytes {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (state >> 24) as u8;
        }
        let _ = messages::parse_server_hello(&bytes, &offer);
        let _ = messages::parse_encrypted_extensions(&bytes, &offer);
        let _ = messages::leaf(&bytes);
        if n >= 5 && n % 2 == 0 {
            bytes[..3].copy_from_slice(&[HANDSHAKE, 3, 3]);
            bytes[3..5].copy_from_slice(&((n - 5) as u16).to_be_bytes());
        }
        let _ = Flight::default()
            .read(&mut &bytes[..], None, SERVER_HELLO)
            .await;
        let mut prefix = vec![];
        let _ = fallback::receive(&mut &bytes[..], &mut prefix).await;
        assert!(bytes.starts_with(&prefix));
    }
}
