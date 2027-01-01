mod common;

use common::params;
use xrustcore_utls::{ClientHelloSpec::*, *};

const GOLDENS: &[(ClientHelloSpec, &[u8])] = &[
    (Chrome131, include_bytes!("go/chrome131.bin")),
    (Chrome133, include_bytes!("go/chrome133.bin")),
    (Chrome155, include_bytes!("go/chrome155.bin")),
    (Firefox148, include_bytes!("go/firefox148.bin")),
    (Safari26_3, include_bytes!("go/safari26.bin")),
    (Ios14, include_bytes!("go/ios14.bin")),
    (Android11OkHttp, include_bytes!("go/android11.bin")),
    (Edge85, include_bytes!("go/edge85.bin")),
    (Browser360_7_5, include_bytes!("go/360.bin")),
    (Qq11_1, include_bytes!("go/qq.bin")),
];

#[test]
fn all_presets_match_full_go_records() {
    for &(spec, golden) in GOLDENS {
        let inputs = params(spec);
        let raw = build_client_hello(spec, &inputs).unwrap();
        assert_eq!(record(&raw).unwrap(), golden, "{spec:?}");
        assert_eq!(build_client_hello(spec, &inputs).unwrap(), raw);
        assert_eq!(agent_len(&golden[..5]).unwrap(), golden.len());
        assert_eq!(agent_len(&raw[..4]).unwrap(), raw.len());
        let parsed = parse_client_hello(golden).unwrap();
        assert_eq!(parsed.raw, raw);
        assert_eq!(parsed.session_id, inputs.session_id);
        assert_eq!(parsed.server_name, Some("entry.test"));
        assert_eq!(parsed.random, &inputs.random);
    }
}

#[test]
fn xray_aliases_and_process_random() {
    for name in SUPPORTED_FINGERPRINTS {
        let spec = ClientHelloSpec::from_fingerprint(&name.to_uppercase()).unwrap();
        let wire = record(&build_client_hello(spec, &params(spec)).unwrap()).unwrap();
        let hello = parse_client_hello(&wire).unwrap();
        assert_eq!(
            hello.supported_versions.contains(&0x0304),
            spec.supports_reality(),
            "{name}"
        );
        assert_eq!(
            hello.extension(16).is_some(),
            !spec.protocols().is_empty(),
            "{name}"
        );
        if let Some((_, golden)) = GOLDENS.iter().find(|(s, _)| *s == spec) {
            assert_eq!(wire, *golden);
        }
    }
    for (name, spec) in [
        ("", Chrome155),
        ("Chrome", Chrome155),
        ("Yandex", Chrome155),
        ("HelloChrome_131", Chrome131),
        ("hellochrome_133", Chrome133),
        ("Firefox", Firefox148),
        ("safari", Safari26_3),
        ("ios", Ios14),
        ("android", Android11OkHttp),
        ("edge", Edge85),
        ("360", Browser360_7_5),
        ("qq", Qq11_1),
    ] {
        assert_eq!(ClientHelloSpec::from_fingerprint(name), Ok(spec));
    }
    let chosen = ClientHelloSpec::from_fingerprint("random").unwrap();
    assert!(chosen.supports_reality());
    assert_eq!(ClientHelloSpec::from_fingerprint("RANDOM").unwrap(), chosen);
    for name in ["unsafe", "HelloGolang", "unknown"] {
        assert_eq!(
            ClientHelloSpec::from_fingerprint(name),
            Err(Error::UnsupportedFingerprint)
        );
    }
}

#[test]
fn randomized_layout_is_process_scoped_and_alpn_is_explicit() {
    for name in ["randomized", "randomizednoalpn"] {
        let spec = ClientHelloSpec::from_fingerprint(name).unwrap();
        assert_eq!(spec, ClientHelloSpec::from_fingerprint(name).unwrap());
        assert!(spec.supports_reality());
        assert_eq!(spec.protocols().is_empty(), name == "randomizednoalpn");
    }
    for seed in 0..16 {
        let spec = Randomized {
            seed,
            alpn: seed % 2 == 0,
            tls13: true,
        };
        let p = params(spec);
        let wire = build_client_hello(spec, &p).unwrap();
        let h = parse_client_hello(&wire).unwrap();
        assert_eq!(
            h.key_shares.iter().map(|k| k.group).collect::<Vec<_>>(),
            spec.key_share_groups()
        );
        assert_eq!(h.extension(16).is_some(), seed % 2 == 0);
        assert_eq!(build_client_hello(spec, &p).unwrap(), wire);
    }
}

#[test]
fn shuffle_grease_and_ech_candidates() {
    for spec in [Chrome131, Chrome133, Chrome155, Firefox148] {
        for choice in 0..4 {
            let mut p = ClientHelloParams::new(spec, "entry.test").unwrap();
            p.ech.choice = choice;
            let wire = build_client_hello(spec, &p).unwrap();
            let hello = parse_client_hello(&wire).unwrap();
            let ech = hello.extension(0xfe0d).unwrap();
            assert_eq!(ech[5], p.ech.config_id);
            assert_eq!(&ech[8..40], &p.ech.encapsulated_key);
            if spec == Firefox148 {
                assert_eq!(ech.len(), 42 + 239);
                assert_eq!(ech[4], 1 + 2 * (choice & 1));
                assert_eq!(hello.extensions[0].0, 0);
            } else {
                assert_eq!(ech.len(), 42 + 144 + 32 * usize::from(choice));
                assert_eq!(ech[4], 1);
                let &(first, payload) = hello.extensions.first().unwrap();
                assert!(payload.is_empty());
                let &(last, payload) = hello.extensions.last().unwrap();
                assert_eq!(payload, [0]);
                assert_ne!(first, last);
                for code in [first, last, hello.key_shares[0].group] {
                    assert_eq!(code & 0x0f0f, 0x0a0a);
                    assert_eq!(code >> 8, code & 0xff);
                }
                assert_eq!(
                    &hello.extension(10).unwrap()[2..4],
                    &hello.key_shares[0].group.to_be_bytes()
                );
            }
        }
    }
}

#[test]
fn sni_alpn_ws_and_padding() {
    for spec in [Chrome131, Chrome155, Android11OkHttp] {
        let mut p = params(spec);
        p.server_name = "example.test.";
        p.alpn = Some(&["h2"]);
        let wire = build_client_hello(spec, &p).unwrap();
        let h = parse_client_hello(&wire).unwrap();
        assert_eq!(h.server_name, Some("example.test"));
        assert_eq!(h.extension(16).unwrap(), b"\x00\x03\x02h2");
        p.websocket = true;
        p.server_name = "[::1]";
        let wire = build_client_hello(spec, &p).unwrap();
        let h = parse_client_hello(&wire).unwrap();
        assert!(h.server_name.is_none());
        assert_eq!(h.extension(16).unwrap(), b"\x00\x09\x08http/1.1");
        assert!(h.extension(17613).is_none());
        assert_eq!(h.extension(17513).is_some(), spec == Chrome131);
        p.alpn = Some(&["h2", "http/1.1"]);
        let wire = build_client_hello(spec, &p).unwrap();
        let h = parse_client_hello(&wire).unwrap();
        assert_eq!(h.extension(16).unwrap(), b"\x00\x0c\x02h2\x08http/1.1");
        assert_eq!(h.extension(17613).is_some(), spec == Chrome155);
    }
    let mut p = params(Edge85);
    let long = "a".repeat(240);
    p.server_name = &long;
    let wire = build_client_hello(Edge85, &p).unwrap();
    assert!(wire.len() > 512);
    assert!(parse_client_hello(&wire).unwrap().extension(21).is_none());
}

#[test]
fn invalid_params_are_fallible() {
    let mut p = params(Chrome155);
    assert!(build_client_hello(Firefox148, &p).is_err());
    let over = "a".repeat(256);
    p.server_name = &over;
    assert!(build_client_hello(Chrome155, &p).is_err());
    p.server_name = "entry.test";
    let oversized_protocol = [over.as_str()];
    for protocols in [&[""][..], &oversized_protocol] {
        p.alpn = Some(protocols);
        assert!(build_client_hello(Chrome155, &p).is_err());
    }
    let many = vec!["h2"; 6000];
    p.alpn = Some(&many);
    assert_eq!(build_client_hello(Chrome155, &p), Err(Error::TooLarge));
    p.alpn = Some(&[]);
    let raw = build_client_hello(Chrome155, &p).unwrap();
    assert!(parse_client_hello(&raw).unwrap().extension(16).is_none());
    p.shuffle[5] = 100;
    assert!(build_client_hello(Chrome155, &p).is_err());
}

#[test]
fn negotiated_keys_for_every_offered_group() {
    for spec in [Firefox148, Chrome155, Safari26_3, Ios14] {
        for group in [X25519, X25519_MLKEM768, P256] {
            let p = ClientHelloParams::new(spec, "entry.test").unwrap();
            let wire = build_client_hello(spec, &p).unwrap();
            let h = parse_client_hello(&wire).unwrap();
            if let Some(hybrid) = h.key_share(X25519_MLKEM768) {
                assert_eq!(hybrid.len(), 1216);
                assert_eq!(
                    &hybrid[1184..] == h.key_share(X25519).unwrap(),
                    spec == Firefox148
                );
            }
            if let Some(offer) = h.key_share(group) {
                let response = server_key_share(group, offer).unwrap();
                let secret = p.keys.complete(group, &response.data).unwrap();
                assert_eq!(*secret, *response.secret);
                assert_eq!(secret.len(), if group == X25519_MLKEM768 { 64 } else { 32 });
                assert_eq!(
                    response.data.len(),
                    match group {
                        X25519 => 32,
                        P256 => 65,
                        _ => 1120,
                    }
                );
            }
        }
    }
}

#[test]
fn decapsulates_go_hybrid_response() {
    // Frozen Go crypto/mlkem Encapsulate output and crypto/ecdh X25519
    // public key. Check both secrets and their order independently of Rust's
    // server implementation.
    let response = include_bytes!("go/kem-response.bin");
    let shared = params(Chrome155)
        .keys
        .complete(X25519_MLKEM768, response)
        .unwrap();
    assert_eq!(
        *shared,
        common::hex::<64>(concat!(
            "f3763de9941606a404d3a2820072676c382ac79245b633716fecbda4879a679f",
            "5244e6c331a49b499a6ddee8b2f66feb4f2f53d1c44d96ceaae8e4563a388845"
        ))
    );
}

#[test]
fn invalid_key_shares() {
    for (group, size) in [
        (X25519, 32),
        (X25519_MLKEM768, 1216),
        (P256, 65),
        (0xffff, 32),
    ] {
        assert!(server_key_share(group, &vec![0; size]).is_err());
        assert!(server_key_share(group, &vec![0xff; size - 1]).is_err());
        assert!(server_key_share(group, &vec![0xff; size + 1]).is_err());
        assert!(params(Chrome155).keys.complete(group, &[]).is_err());
    }
    let mut invalid = [0xff; 1216];
    invalid[1184..].fill(42);
    assert!(server_key_share(X25519_MLKEM768, &invalid).is_err());
    assert!(params(Chrome155).keys.complete(X25519, &[0; 32]).is_err());
    assert!(
        params(Chrome155)
            .keys
            .complete(X25519_MLKEM768, &[0; 1120])
            .is_err()
    );
}

#[test]
fn framing_and_truncation() {
    for &(_, record_bytes) in GOLDENS {
        for input in [record_bytes, &record_bytes[5..]] {
            for len in 0..input.len() {
                assert!(parse_client_hello(&input[..len]).is_err());
            }
            let mut trailing = input.to_vec();
            trailing.push(0);
            assert!(parse_client_hello(&trailing).is_err());
        }
    }
    assert!(record(&[]).is_err());
    assert_eq!(agent_len(&[1, 0xff, 0xff, 0xff]), Err(Error::TooLarge));
    assert_eq!(agent_len(&[22, 3, 1, 0xff, 0xff]), Err(Error::TooLarge));
    assert!(parse_client_hello(&vec![0; MAX_HELLO_LEN + 6]).is_err());
}

#[test]
fn parser_mutations_and_arbitrary_inputs_do_not_panic() {
    let mut state = 0x8325_669b_u32;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state as usize
    };
    for i in 0..4096 {
        let (_, golden) = GOLDENS[next() % GOLDENS.len()];
        let mut v = golden[5..].to_vec();
        if i % 2 == 0 {
            v.truncate(next() % v.len());
            if v.len() >= 4 {
                // Repair the outer length so even truncations reach nested fields.
                let n = (v.len() - 4) as u16;
                v[2..4].copy_from_slice(&n.to_be_bytes());
            }
        } else {
            for _ in 0..=next() % 8 {
                let at = next() % v.len();
                v[at] ^= next() as u8;
            }
        }
        let _ = parse_client_hello(&v);
        for byte in &mut v {
            *byte = next() as u8;
        }
        let _ = parse_client_hello(&v);
    }
}
