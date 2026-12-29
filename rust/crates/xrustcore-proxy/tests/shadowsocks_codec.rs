mod vectors;

use std::net::{Ipv4Addr, Ipv6Addr};

use vectors::*;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::shadowsocks::{
    AeadStreamReader, AeadStreamWriter, DecodedChunk, LegacyMethod, MAX_CHUNK_PAYLOAD,
    STREAM_CHUNK_PAYLOAD, ShadowsocksError, decode_tcp_request_header, decode_udp_packet,
    derive_key, derive_key_for_method, derive_subkey, encode_tcp_request_header, encode_udp_packet,
    increment_nonce,
};

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn seq(len: usize, start: u8) -> Vec<u8> {
    (0..len)
        .map(|i| start.wrapping_add(u8::try_from(i).unwrap()))
        .collect()
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Address {
    Address::Ipv4(Ipv4Addr::new(a, b, c, d))
}

fn ipv6(text: &str) -> Address {
    Address::Ipv6(text.parse::<Ipv6Addr>().unwrap())
}

fn tcp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Tcp, address, Port::new(port)).unwrap()
}

fn udp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Udp, address, Port::new(port)).unwrap()
}

fn method_vectors() -> [(
    LegacyMethod,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
); 4] {
    [
        (
            LegacyMethod::Aes128Gcm,
            LEGACY_AES_128_GCM_MASTERKEY,
            LEGACY_AES_128_GCM_SUBKEY,
            LEGACY_AES_128_GCM_TCPSTREAM,
            LEGACY_AES_128_GCM_UDP,
        ),
        (
            LegacyMethod::Aes256Gcm,
            LEGACY_AES_256_GCM_MASTERKEY,
            LEGACY_AES_256_GCM_SUBKEY,
            LEGACY_AES_256_GCM_TCPSTREAM,
            LEGACY_AES_256_GCM_UDP,
        ),
        (
            LegacyMethod::ChaCha20Poly1305,
            LEGACY_CHACHA20_POLY1305_MASTERKEY,
            LEGACY_CHACHA20_POLY1305_SUBKEY,
            LEGACY_CHACHA20_POLY1305_TCPSTREAM,
            LEGACY_CHACHA20_POLY1305_UDP,
        ),
        (
            LegacyMethod::XChaCha20Poly1305,
            LEGACY_XCHACHA20_IETF_POLY1305_MASTERKEY,
            LEGACY_XCHACHA20_IETF_POLY1305_SUBKEY,
            LEGACY_XCHACHA20_IETF_POLY1305_TCPSTREAM,
            LEGACY_XCHACHA20_IETF_POLY1305_UDP,
        ),
    ]
}

#[test]
fn legacy_methods_and_key_derivation_match_go() {
    assert_eq!(
        LegacyMethod::ALL,
        [
            LegacyMethod::Aes128Gcm,
            LegacyMethod::Aes256Gcm,
            LegacyMethod::ChaCha20Poly1305,
            LegacyMethod::XChaCha20Poly1305
        ]
    );
    for (alias, method) in [
        ("aes-128-gcm", LegacyMethod::Aes128Gcm),
        ("AEAD_AES_128_GCM", LegacyMethod::Aes128Gcm),
        ("AES-256-GCM", LegacyMethod::Aes256Gcm),
        ("aead_aes_256_gcm", LegacyMethod::Aes256Gcm),
        ("chacha20-poly1305", LegacyMethod::ChaCha20Poly1305),
        ("AEAD_CHACHA20_POLY1305", LegacyMethod::ChaCha20Poly1305),
        ("chacha20-ietf-poly1305", LegacyMethod::ChaCha20Poly1305),
        ("xchacha20-poly1305", LegacyMethod::XChaCha20Poly1305),
        ("aead_xchacha20_poly1305", LegacyMethod::XChaCha20Poly1305),
        ("xchacha20-ietf-poly1305", LegacyMethod::XChaCha20Poly1305),
    ] {
        assert_eq!(LegacyMethod::parse(alias), Ok(method), "{alias}");
    }
    assert_eq!(
        LegacyMethod::parse("aes-192-gcm"),
        Err(ShadowsocksError::UnsupportedMethod(
            "aes-192-gcm".to_owned()
        ))
    );
    assert_eq!(LegacyMethod::Aes128Gcm.name(), "aes-128-gcm");
    assert_eq!(LegacyMethod::Aes256Gcm.name(), "aes-256-gcm");
    assert_eq!(LegacyMethod::ChaCha20Poly1305.name(), "chacha20-poly1305");
    assert_eq!(
        LegacyMethod::XChaCha20Poly1305.name(),
        "xchacha20-ietf-poly1305"
    );
    assert_eq!(
        (
            LegacyMethod::Aes128Gcm.key_len(),
            LegacyMethod::Aes128Gcm.iv_len(),
            LegacyMethod::Aes128Gcm.nonce_len()
        ),
        (16, 16, 12)
    );
    for method in [LegacyMethod::Aes256Gcm, LegacyMethod::ChaCha20Poly1305] {
        assert_eq!(
            (method.key_len(), method.iv_len(), method.nonce_len()),
            (32, 32, 12)
        );
    }
    assert_eq!(
        (
            LegacyMethod::XChaCha20Poly1305.key_len(),
            LegacyMethod::XChaCha20Poly1305.iv_len(),
            LegacyMethod::XChaCha20Poly1305.nonce_len()
        ),
        (32, 32, 24)
    );

    assert_eq!(
        hex_bytes(LEGACY_KEY16_PASSWORD),
        derive_key(b"password", 16).unwrap()
    );
    assert_eq!(
        hex_bytes(LEGACY_KEY32_PASSWORD),
        derive_key(b"password", 32).unwrap()
    );
    assert_eq!(
        hex_bytes(LEGACY_KEY16_TCP_PASSWORD),
        derive_key(b"tcp-password", 16).unwrap()
    );
    assert_eq!(
        hex_bytes(LEGACY_KEY32_TEST_PASSWORD),
        derive_key(b"test-password", 32).unwrap()
    );
    assert_eq!(
        derive_key_for_method(b"password", LegacyMethod::Aes128Gcm),
        derive_key(b"password", 16).unwrap()
    );
    assert_eq!(
        derive_key_for_method(b"password", LegacyMethod::Aes256Gcm),
        derive_key(b"password", 32).unwrap()
    );
    assert_eq!(
        derive_key(b"password", 0),
        Err(ShadowsocksError::InvalidKeyLength {
            expected: 16,
            actual: 0
        })
    );
    assert_eq!(
        derive_key(b"password", 17),
        Err(ShadowsocksError::InvalidKeyLength {
            expected: 16,
            actual: 17
        })
    );

    let salt = seq(32, 0x10);
    for (method, _, subkey_hex, _, _) in method_vectors() {
        let key = derive_key_for_method(b"password", method);
        assert_eq!(
            hex_bytes(subkey_hex),
            derive_subkey(&key, &salt[..method.iv_len()], method.key_len()).unwrap()
        );
    }
    assert!(matches!(
        derive_subkey(&[0u8; 16], &[0u8; 16], 0),
        Err(ShadowsocksError::InvalidKeyLength { .. })
    ));
    assert!(derive_subkey(&[0u8; 16], &[0u8; 16], 33).is_err());

    let mut nonce = [0u8; 12];
    increment_nonce(&mut nonce);
    assert_eq!(nonce, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut wrap = [0xffu8; 3];
    increment_nonce(&mut wrap);
    assert_eq!(wrap, [0, 0, 0]);
    let mut carry = [0xff, 0x00, 0x00, 0x00];
    increment_nonce(&mut carry);
    assert_eq!(carry, [0, 1, 0, 0]);
}

#[test]
fn tcp_stream_vectors_match_go() {
    let salt_seed = seq(32, 0x10);
    let destination = tcp(ipv4(127, 0, 0, 1), 1234);
    let payloads: [&[u8]; 2] = [b"hello shadowsocks", &[0x00, 0xff, 0x7f]];
    for (method, master_hex, _, stream_hex, _) in method_vectors() {
        let key = derive_key_for_method(b"password", method);
        assert_eq!(key, hex_bytes(master_hex));
        let salt = &salt_seed[..method.iv_len()];
        let expected = hex_bytes(stream_hex);

        let mut encoded = Vec::new();
        let mut writer =
            encode_tcp_request_header(method, &key, salt, &destination, &mut encoded).unwrap();
        assert_eq!(writer.method(), method);
        assert_eq!(writer.nonce()[0], 2);
        assert!(writer.nonce()[1..].iter().all(|&byte| byte == 0));
        writer.seal_chunk(payloads[0], &mut encoded).unwrap();
        writer.seal_chunk(payloads[1], &mut encoded).unwrap();
        assert_eq!(encoded, expected, "encode {method:?}");
        assert_eq!(&encoded[..method.iv_len()], salt);
        assert_eq!(writer.nonce()[0], 6);

        let decoded = decode_tcp_request_header(method, &key, &expected).unwrap();
        assert_eq!(decoded.destination, destination);
        assert!(decoded.early_data.is_empty());
        let header_wire_len = method.iv_len() + 18 + 7 + 16;
        assert_eq!(decoded.consumed, header_wire_len);
        assert_eq!(decoded.reader.method(), method);

        let mut reader = decoded.reader;
        let rest = &expected[decoded.consumed..];
        let mut got_payloads = Vec::new();
        let mut consumed = 0usize;
        for payload in payloads {
            let decoded_chunk = reader
                .open_chunk(&rest[consumed..], &mut got_payloads)
                .unwrap();
            let DecodedChunk::Data {
                consumed: chunk_consumed,
                payload_len,
            } = decoded_chunk
            else {
                panic!("unexpected end chunk");
            };
            assert_eq!(payload_len, payload.len());
            consumed += chunk_consumed;
        }
        assert_eq!(consumed, rest.len());
        assert_eq!(got_payloads, payloads.concat());
        assert_eq!(reader.nonce()[0], 6);
        assert_eq!(
            reader.open_chunk(&[], &mut Vec::new()),
            Err(ShadowsocksError::Truncated)
        );

        // from_password derives the same master key.
        let mut from_password = Vec::new();
        let mut pw_writer = AeadStreamWriter::from_password(method, b"password", salt).unwrap();
        pw_writer
            .seal_chunk(&[1, 2, 3], &mut from_password)
            .unwrap();
        let mut direct = Vec::new();
        AeadStreamWriter::new(method, &key, salt)
            .unwrap()
            .seal_chunk(&[1, 2, 3], &mut direct)
            .unwrap();
        assert_eq!(from_password, direct);
        let mut pw_reader = AeadStreamReader::from_password(method, b"password", salt).unwrap();
        let mut opened = Vec::new();
        pw_reader.open_chunk(&from_password, &mut opened).unwrap();
        assert_eq!(opened, [1, 2, 3]);

        for prefix in 0..header_wire_len {
            assert!(
                decode_tcp_request_header(method, &key, &expected[..prefix]).is_err(),
                "prefix {prefix} of {method:?} must not decode"
            );
        }
    }
}

#[test]
fn tcp_stream_chunk_limits_and_errors() {
    let salt = seq(16, 0x10);
    let key = derive_key_for_method(b"password", LegacyMethod::Aes128Gcm);

    // Maximum protocol chunk payload (65519) roundtrips and nonce advances twice.
    let mut writer = AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let big: Vec<u8> = (0..MAX_CHUNK_PAYLOAD).map(|i| (i * 13) as u8).collect();
    let mut wire = Vec::new();
    writer.seal_chunk(&big, &mut wire).unwrap();
    assert_eq!(wire.len(), 18 + MAX_CHUNK_PAYLOAD + 16);
    assert_eq!(writer.nonce()[0], 2);
    let mut reader = AeadStreamReader::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let mut opened = Vec::new();
    let chunk = reader.open_chunk(&wire, &mut opened).unwrap();
    assert_eq!(
        chunk,
        DecodedChunk::Data {
            consumed: wire.len(),
            payload_len: MAX_CHUNK_PAYLOAD
        }
    );
    assert_eq!(opened, big);
    assert_eq!(reader.nonce()[0], 2);

    // Oversized payload is rejected atomically.
    let mut output = vec![0xaa];
    let too_big = vec![0u8; MAX_CHUNK_PAYLOAD + 1];
    let err = writer.seal_chunk(&too_big, &mut output).unwrap_err();
    assert_eq!(
        err,
        ShadowsocksError::ChunkTooLarge {
            length: MAX_CHUNK_PAYLOAD + 1,
            max: MAX_CHUNK_PAYLOAD
        }
    );
    assert_eq!(output, [0xaa]);
    assert_eq!(writer.nonce()[0], 2);

    // Empty chunk encodes a zero length plus an empty payload tag (34 bytes);
    // the reader reports End after consuming the 18-byte length block.
    let mut empty_wire = Vec::new();
    writer.seal_chunk(&[], &mut empty_wire).unwrap();
    assert_eq!(empty_wire.len(), 18 + 16);
    assert_eq!(writer.nonce()[0], 4);
    let mut empty_out = vec![9u8];
    let end = reader.open_chunk(&empty_wire, &mut empty_out).unwrap();
    assert_eq!(end, DecodedChunk::End { consumed: 18 });
    assert_eq!(empty_out, [9]);
    assert_eq!(reader.nonce()[0], 3);

    // Go writer splits 9000 bytes into 8174 + 826 byte chunks.
    let mut split_writer = AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let data: Vec<u8> = (0..9000).map(|i| (i * 7) as u8).collect();
    let mut split_wire = Vec::new();
    split_writer.seal_data(&data, &mut split_wire).unwrap();
    assert_eq!(split_wire.len() + 16, LEGACY_STREAM_SPLIT_9000_LEN);
    let mut split_reader = AeadStreamReader::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let mut rest = split_wire.as_slice();
    let mut recovered = Vec::new();
    let sizes = [STREAM_CHUNK_PAYLOAD, 9000 - STREAM_CHUNK_PAYLOAD];
    for expected_size in sizes {
        let chunk = split_reader.open_chunk(rest, &mut recovered).unwrap();
        let DecodedChunk::Data {
            consumed,
            payload_len,
        } = chunk
        else {
            panic!("unexpected end");
        };
        assert_eq!(payload_len, expected_size);
        rest = &rest[consumed..];
    }
    assert!(rest.is_empty());
    assert_eq!(recovered, data);

    // Truncated chunk / wrong key / wrong tags fail without changing output or nonce.
    let mut fresh = AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let mut valid = Vec::new();
    fresh.seal_chunk(b"payload", &mut valid).unwrap();
    let mut fresh_reader = AeadStreamReader::new(LegacyMethod::Aes128Gcm, &key, &salt).unwrap();
    let before_nonce = fresh_reader.nonce().to_vec();
    for prefix in 0..valid.len() {
        let mut out = vec![0x55];
        assert!(fresh_reader.open_chunk(&valid[..prefix], &mut out).is_err());
        assert_eq!(out, [0x55]);
        assert_eq!(fresh_reader.nonce(), before_nonce.as_slice());
    }
    let mut corrupted = valid.clone();
    *corrupted.last_mut().unwrap() ^= 0x01;
    let mut out = vec![0x55];
    assert_eq!(
        fresh_reader.open_chunk(&corrupted, &mut out),
        Err(ShadowsocksError::Authentication)
    );
    assert_eq!(out, [0x55]);
    assert_eq!(fresh_reader.nonce(), &before_nonce);
    let wrong_key = derive_key(b"wrong-password", 16).unwrap();
    let mut wrong_reader =
        AeadStreamReader::new(LegacyMethod::Aes128Gcm, &wrong_key, &salt).unwrap();
    assert!(wrong_reader.open_chunk(&valid, &mut Vec::new()).is_err());

    // Constructor validation.
    assert!(matches!(
        AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &key[..15], &salt),
        Err(ShadowsocksError::InvalidKeyLength {
            expected: 16,
            actual: 15
        })
    ));
    assert!(matches!(
        AeadStreamWriter::new(LegacyMethod::Aes128Gcm, &key, &salt[..15]),
        Err(ShadowsocksError::InvalidSaltLength {
            expected: 16,
            actual: 15
        })
    ));
    let mut untouched = vec![7u8];
    assert!(
        encode_tcp_request_header(
            LegacyMethod::Aes128Gcm,
            &key,
            &salt[..15],
            &tcp(ipv4(127, 0, 0, 1), 80),
            &mut untouched
        )
        .is_err()
    );
    assert_eq!(untouched, [7]);
    assert!(matches!(
        encode_tcp_request_header(
            LegacyMethod::Aes256Gcm,
            &key[..16],
            &salt,
            &tcp(ipv4(127, 0, 0, 1), 80),
            &mut Vec::new()
        ),
        Err(ShadowsocksError::InvalidKeyLength {
            expected: 32,
            actual: 16
        })
    ));
}

#[test]
fn tcp_address_split_across_chunks_and_early_data() {
    let method = LegacyMethod::Aes128Gcm;
    let key = derive_key_for_method(b"password", method);
    let salt = seq(16, 0x10);
    let mut writer = AeadStreamWriter::new(method, &key, &salt).unwrap();
    let destination = tcp(Address::Domain("example.com".to_owned()), 443);
    let mut addr = Vec::new();
    xrustcore_net::AddressCodec::Socks
        .encode(&destination.address, destination.port, &mut addr)
        .unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&salt);
    writer.seal_chunk(&addr[..2], &mut wire).unwrap();
    let mut second = addr[2..].to_vec();
    second.extend_from_slice(b"early-data");
    writer.seal_chunk(&second, &mut wire).unwrap();
    writer.seal_chunk(b"body", &mut wire).unwrap();

    let decoded = decode_tcp_request_header(method, &key, &wire).unwrap();
    assert_eq!(decoded.destination, destination);
    assert_eq!(decoded.early_data, b"early-data");
    assert_eq!(
        decoded.consumed,
        salt.len() + (18 + 2 + 16) + (18 + second.len() + 16)
    );
    let mut reader = decoded.reader;
    let mut body = Vec::new();
    let rest = &wire[decoded.consumed..];
    let chunk = reader.open_chunk(rest, &mut body).unwrap();
    assert_eq!(
        chunk,
        DecodedChunk::Data {
            consumed: rest.len(),
            payload_len: 4
        }
    );
    assert_eq!(body, b"body");

    // Address parsing rejects truncated/unknown wire types without panic.
    let err = decode_tcp_request_header(method, &key, &[]).unwrap_err();
    assert_eq!(err, ShadowsocksError::Truncated);
    let mut bad_wire = Vec::new();
    let mut bad_writer = AeadStreamWriter::new(method, &key, &salt).unwrap();
    bad_wire.extend_from_slice(&salt);
    bad_writer
        .seal_chunk(&[0x09, 1, 2, 3], &mut bad_wire)
        .unwrap();
    assert!(matches!(
        decode_tcp_request_header(method, &key, &bad_wire),
        Err(ShadowsocksError::Address(_))
    ));
}

#[test]
fn udp_packets_match_go_vectors() {
    let salt_seed = seq(32, 0x10);
    let destination = udp(ipv4(127, 0, 0, 1), 1234);
    let payload = b"hello udp";
    for (method, master_hex, _, _, udp_hex) in method_vectors() {
        let key = derive_key_for_method(b"password", method);
        assert_eq!(key, hex_bytes(master_hex));
        let salt = &salt_seed[..method.iv_len()];
        let expected = hex_bytes(udp_hex);

        let mut encoded = Vec::new();
        encode_udp_packet(method, &key, salt, &destination, payload, &mut encoded).unwrap();
        assert_eq!(encoded, expected, "encode UDP {method:?}");

        let decoded = decode_udp_packet(method, &key, &expected).unwrap();
        assert_eq!(decoded.destination, destination);
        assert_eq!(decoded.payload, payload);

        // Wrong key and every truncation/corruption fail.
        let wrong_key = derive_key(b"not-password", method.key_len()).unwrap();
        assert!(decode_udp_packet(method, &wrong_key, &expected).is_err());
        for prefix in 0..expected.len() {
            assert!(
                decode_udp_packet(method, &key, &expected[..prefix]).is_err(),
                "prefix {prefix} of UDP {method:?} must not decode"
            );
        }
        for index in 0..expected.len() {
            let mut mutated = expected.clone();
            mutated[index] ^= 0x80;
            assert!(
                decode_udp_packet(method, &key, &mutated).is_err(),
                "mutation at {index} of UDP {method:?} must not decode"
            );
        }

        // Encoder validation is atomic.
        let mut output = vec![0x33u8];
        assert!(matches!(
            encode_udp_packet(
                method,
                &key,
                &salt[..salt.len() - 1],
                &destination,
                payload,
                &mut output
            ),
            Err(ShadowsocksError::InvalidSaltLength { .. })
        ));
        assert_eq!(output, [0x33]);
        assert!(matches!(
            encode_udp_packet(
                method,
                &key[..key.len() - 1],
                salt,
                &destination,
                payload,
                &mut output
            ),
            Err(ShadowsocksError::InvalidKeyLength { .. })
        ));
        assert_eq!(output, [0x33]);
    }

    // Domain and IPv6 destinations roundtrip.
    let method = LegacyMethod::ChaCha20Poly1305;
    let key = derive_key_for_method(b"password", method);
    let salt = &salt_seed[..method.iv_len()];
    for dest in [
        udp(Address::Domain("example.com".to_owned()), 5353),
        udp(ipv6("2001:db8::1"), 53),
    ] {
        let mut packet = Vec::new();
        encode_udp_packet(method, &key, salt, &dest, b"", &mut packet).unwrap();
        let decoded = decode_udp_packet(method, &key, &packet).unwrap();
        assert_eq!(decoded.destination, dest);
        assert!(decoded.payload.is_empty());
    }
}

#[test]
fn udp_decoder_is_safe_on_untrusted_input() {
    let key = derive_key_for_method(b"password", LegacyMethod::Aes128Gcm);
    let salt = seq(16, 0x10);
    let destination = udp(ipv4(127, 0, 0, 1), 1234);
    let mut packet = Vec::new();
    encode_udp_packet(
        LegacyMethod::Aes128Gcm,
        &key,
        &salt,
        &destination,
        b"payload",
        &mut packet,
    )
    .unwrap();
    for len in 0..=64 {
        let input: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
        assert!(decode_udp_packet(LegacyMethod::Aes128Gcm, &key, &input).is_err());
        assert!(decode_tcp_request_header(LegacyMethod::Aes128Gcm, &key, &input).is_err());
    }
    for seed in 0..255u8 {
        let mut mutated = packet.clone();
        for (index, byte) in mutated.iter_mut().enumerate() {
            *byte ^= seed.wrapping_mul(u8::try_from(index % 17).unwrap() + 1);
        }
        if mutated != packet {
            assert!(decode_udp_packet(LegacyMethod::Aes128Gcm, &key, &mutated).is_err());
        }
    }
}
