mod vectors;

use std::net::Ipv4Addr;

use vectors::*;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::shadowsocks_2022::{
    CipherMethod, MAX_PACKET_SIZE, MAX_PADDING_LENGTH, METHOD_AES_128_GCM, METHOD_AES_256_GCM,
    METHOD_CHACHA20_POLY1305, PACKET_NONCE_SIZE, SaltReplayFilter, Shadowsocks2022Error,
    SlidingWindow, StreamReader, StreamWriter, decode_client_request,
    decode_client_request_with_user_psk, decode_client_udp_packet, decode_client_udp_packet_multi,
    decode_server_response, decode_server_udp_packet, decrypt_eih, decrypt_udp_eih,
    derive_identity_subkey, derive_session_subkey, derive_user_psk_hash, encode_client_request,
    encode_client_udp_packet, encode_server_response, encode_server_udp_packet, encrypt_eih,
    encrypt_udp_eih, increment_nonce, parse_key, parse_psk_list, validate_timestamp,
};

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    hex_bytes(text).try_into().unwrap()
}

fn psk16() -> Vec<u8> {
    hex_bytes(S2022_PSK16)
}

fn psk32() -> Vec<u8> {
    hex_bytes(S2022_PSK32)
}

fn salt16() -> Vec<u8> {
    hex_bytes(S2022_SALT16)
}

fn salt32() -> Vec<u8> {
    hex_bytes(S2022_SALT32)
}

fn next_psk16() -> Vec<u8> {
    hex_bytes(S2022_NEXT_PSK16)
}

fn next_psk32() -> Vec<u8> {
    hex_bytes(S2022_NEXT_PSK32)
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Address {
    Address::Ipv4(Ipv4Addr::new(a, b, c, d))
}

fn tcp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Tcp, address, Port::new(port)).unwrap()
}

fn udp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Udp, address, Port::new(port)).unwrap()
}

fn aes128() -> CipherMethod {
    CipherMethod::parse(METHOD_AES_128_GCM).unwrap()
}

fn aes256() -> CipherMethod {
    CipherMethod::parse(METHOD_AES_256_GCM).unwrap()
}

fn chacha() -> CipherMethod {
    CipherMethod::parse(METHOD_CHACHA20_POLY1305).unwrap()
}

#[test]
fn methods_keys_and_kdf_match_go() {
    let method = aes128();
    assert_eq!(method.name(), METHOD_AES_128_GCM);
    assert_eq!(method.key_salt_length(), 16);
    assert!(!method.is_chacha());
    assert_eq!(aes256().key_salt_length(), 32);
    assert!(!aes256().is_chacha());
    assert_eq!(chacha().key_salt_length(), 32);
    assert!(chacha().is_chacha());
    assert_eq!(CipherMethod::parse("2022-BLAKE3-AES-128-GCM"), Ok(method));
    assert_eq!(
        CipherMethod::parse("bad"),
        Err(Shadowsocks2022Error::UnsupportedMethod("bad".to_owned()))
    );

    assert_eq!(parse_key(S2022_PSK16_B64, 16).unwrap(), psk16());
    assert_eq!(parse_key(S2022_PSK32_B64, 32).unwrap(), psk32());
    assert_eq!(parse_key("", 16), Err(Shadowsocks2022Error::BadKey));
    assert_eq!(parse_key("c2hvcnQ=", 16), Err(Shadowsocks2022Error::BadKey));
    // Valid base64 of the wrong length is rejected rather than retried as raw.
    assert_eq!(
        parse_key("0123456789abcdef", 16),
        Err(Shadowsocks2022Error::BadKey)
    );
    assert_eq!(
        parse_key("0123456789abcdef0123456789abcdef", 32),
        Err(Shadowsocks2022Error::BadKey)
    );
    assert_eq!(
        parse_key("!!!!!!!!!!!!!!!!", 16).unwrap(),
        b"!!!!!!!!!!!!!!!!".to_vec()
    );
    assert_eq!(
        parse_key("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", 32).unwrap(),
        b"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!".to_vec()
    );
    let list = parse_psk_list(
        &format!(
            "{}:{}",
            S2022_PSK16_B64,
            xrustcore_util::base64::STANDARD.encode(&next_psk16())
        ),
        16,
    )
    .unwrap();
    assert_eq!(list, vec![psk16(), next_psk16()]);
    assert_eq!(
        parse_psk_list(&format!("{S2022_PSK16_B64}:"), 16),
        Err(Shadowsocks2022Error::BadKey)
    );
    assert_eq!(parse_key("x", 0), Err(Shadowsocks2022Error::BadKey));

    assert_eq!(
        derive_session_subkey(&psk16(), &salt16(), 16).unwrap(),
        hex_bytes(S2022_AES128_SUBKEY)
    );
    assert_eq!(
        derive_identity_subkey(&psk16(), &salt16(), 16).unwrap(),
        hex_bytes(S2022_AES128_IDENTITY)
    );
    assert_ne!(
        derive_session_subkey(&psk16(), &salt16(), 16).unwrap(),
        derive_identity_subkey(&psk16(), &salt16(), 16).unwrap()
    );
    assert_eq!(
        derive_user_psk_hash(&psk16()),
        hex_array::<16>(S2022_AES128_PSK_HASH)
    );
    assert_eq!(
        derive_user_psk_hash(&next_psk16()),
        hex_array::<16>(S2022_AES128_NEXT_PSK_HASH)
    );
    assert_eq!(
        derive_session_subkey(&psk32(), &salt32(), 32).unwrap(),
        hex_bytes(S2022_AES256_SUBKEY)
    );
    assert_eq!(
        derive_identity_subkey(&psk32(), &salt32(), 32).unwrap(),
        hex_bytes(S2022_AES256_IDENTITY)
    );
    assert_eq!(
        derive_user_psk_hash(&psk32()),
        hex_array::<16>(S2022_AES256_PSK_HASH)
    );
    assert_eq!(
        derive_user_psk_hash(&next_psk32()),
        hex_array::<16>(S2022_AES256_NEXT_PSK_HASH)
    );
    assert!(derive_session_subkey(&[], &[], 0).is_err());

    let next_hash = derive_user_psk_hash(&next_psk16());
    let eih = encrypt_eih(aes128(), &psk16(), &salt16(), &next_hash).unwrap();
    assert_eq!(eih, hex_array::<16>(S2022_AES128_TCP_EIH_ENCRYPT));
    assert_eq!(
        decrypt_eih(aes128(), &psk16(), &salt16(), &eih).unwrap(),
        next_hash
    );
    assert_eq!(
        decrypt_eih(aes128(), &psk16(), &salt16(), &eih[..15]),
        Err(Shadowsocks2022Error::PacketTooShort)
    );

    let next_hash32 = derive_user_psk_hash(&next_psk32());
    let eih32 = encrypt_eih(aes256(), &psk32(), &salt32(), &next_hash32).unwrap();
    assert_eq!(eih32, hex_array::<16>(S2022_AES256_TCP_EIH_ENCRYPT));
    assert_eq!(
        decrypt_eih(aes256(), &psk32(), &salt32(), &eih32).unwrap(),
        next_hash32
    );

    // UDP EIH uses the PSK block cipher directly (no identity subkey).
    let raw_header = hex_array::<16>("000102030405060708090a0b0c0d0e0f");
    let udp_eih = encrypt_udp_eih(aes128(), &psk16(), &raw_header, &next_hash).unwrap();
    assert_ne!(udp_eih, eih);
    assert_eq!(
        decrypt_udp_eih(aes128(), &psk16(), &raw_header, &udp_eih).unwrap(),
        next_hash
    );
    assert_ne!(
        decrypt_udp_eih(aes128(), &psk16(), &raw_header, &eih).unwrap(),
        next_hash
    );
    assert_eq!(
        encrypt_eih(aes128(), &psk16()[..15], &salt16(), &next_hash),
        Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: 16,
            actual: 15
        })
    );
}

#[test]
#[allow(clippy::type_complexity)]
fn stream_chunks_match_go_and_roundtrip() {
    let aes128_key = hex_bytes("303132333435363738393a3b3c3d3e3f");
    let aes256_key = hex_bytes("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    let cases: [(CipherMethod, &[u8], [&[u8]; 2], &str); 3] = [
        (
            aes128(),
            &aes128_key,
            [b"first chunk", b"second chunk"],
            S2022_STREAM_AES128_CHUNKS,
        ),
        (
            aes256(),
            &aes256_key,
            [b"alpha", b"beta"],
            S2022_STREAM_AES256_CHUNKS,
        ),
        (
            chacha(),
            &aes256_key,
            [b"gamma", b"delta"],
            S2022_STREAM_CHACHA_CHUNKS,
        ),
    ];
    for (method, key, chunks, expected_hex) in cases {
        let mut writer = StreamWriter::with_session_key(method, key).unwrap();
        assert_eq!(writer.method(), method);
        assert_eq!(writer.nonce()[0], 0);
        let mut wire = Vec::new();
        for chunk in chunks {
            writer.seal_chunk(chunk, &mut wire).unwrap();
        }
        assert_eq!(wire, hex_bytes(expected_hex), "{method:?}");
        assert_eq!(writer.nonce()[0], 4);
        assert!(writer.nonce()[1..].iter().all(|&byte| byte == 0));

        let mut reader = StreamReader::with_session_key(method, key).unwrap();
        let mut rest = wire.as_slice();
        let mut plaintext = Vec::new();
        for chunk in chunks {
            let decoded = reader.open_chunk(rest, &mut plaintext).unwrap();
            assert_eq!(decoded.payload_len, chunk.len());
            rest = &rest[decoded.consumed..];
        }
        assert!(rest.is_empty());
        assert_eq!(plaintext, chunks.concat());
        assert_eq!(reader.nonce()[0], 4);

        // Empty chunk is a no-op, matching Go WriteChunk.
        let nonce_before = *writer.nonce();
        let len_before = wire.len();
        writer.seal_chunk(&[], &mut wire).unwrap();
        assert_eq!(wire.len(), len_before);
        assert_eq!(writer.nonce(), &nonce_before);

        // StreamReader::new with psk/salt matches with_session_key/derive.
        let salt = salt16();
        let psk = psk16();
        let mut w_new = StreamWriter::new(aes128(), &psk, &salt).unwrap();
        let mut w_key = StreamWriter::with_session_key(
            aes128(),
            &derive_session_subkey(&psk, &salt, 16).unwrap(),
        )
        .unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        w_new.seal_chunk(b"hello", &mut a).unwrap();
        w_key.seal_chunk(b"hello", &mut b).unwrap();
        assert_eq!(a, b);
        let mut r_new = StreamReader::new(aes128(), &psk, &salt).unwrap();
        let mut out = Vec::new();
        r_new.open_chunk(&a, &mut out).unwrap();
        assert_eq!(out, b"hello");

        // Wrong key / mutations / truncations fail without advancing state.
        let mut wrong_reader =
            StreamReader::with_session_key(method, &vec![0u8; key.len()]).unwrap();
        assert!(wrong_reader.open_chunk(&wire, &mut Vec::new()).is_err());
        let first_chunk_wire_len = 18 + chunks[0].len() + 16;
        let mut fresh_reader = StreamReader::with_session_key(method, key).unwrap();
        let before = *fresh_reader.nonce();
        for prefix in 0..first_chunk_wire_len {
            let mut out = vec![0x55u8];
            assert!(fresh_reader.open_chunk(&wire[..prefix], &mut out).is_err());
            assert_eq!(out, [0x55]);
            assert_eq!(fresh_reader.nonce(), &before);
        }
        let mut first_only = Vec::new();
        let info = fresh_reader
            .open_chunk(&wire[..first_chunk_wire_len], &mut first_only)
            .unwrap();
        assert_eq!(info.payload_len, chunks[0].len());
        assert_eq!(first_only, chunks[0]);
        for index in 0..wire.len() {
            let mut mutated = wire.clone();
            mutated[index] ^= 0x01;
            let mut reset_reader = StreamReader::with_session_key(method, key).unwrap();
            let mut out = Vec::new();
            match reset_reader.open_chunk(&mutated, &mut out) {
                Err(_) => assert_eq!(reset_reader.nonce(), &[0u8; 12]),
                Ok(info) => assert!(
                    reset_reader
                        .open_chunk(&mutated[info.consumed..], &mut Vec::new())
                        .is_err(),
                    "mutation at {index} must fail before end of stream"
                ),
            }
        }
    }

    // Oversized chunk is rejected atomically; max chunk roundtrips.
    let key = &aes128_key;
    let mut writer = StreamWriter::with_session_key(aes128(), key).unwrap();
    let mut output = vec![9u8];
    let too_big = vec![0u8; MAX_PACKET_SIZE + 1];
    assert_eq!(
        writer.seal_chunk(&too_big, &mut output),
        Err(Shadowsocks2022Error::PayloadTooLarge {
            length: MAX_PACKET_SIZE + 1,
            max: MAX_PACKET_SIZE
        })
    );
    assert_eq!(output, [9]);
    let max_payload: Vec<u8> = (0..MAX_PACKET_SIZE).map(|i| (i * 3) as u8).collect();
    let mut max_wire = Vec::new();
    writer.seal_chunk(&max_payload, &mut max_wire).unwrap();
    assert_eq!(max_wire.len(), 18 + MAX_PACKET_SIZE + 16);
    let mut reader = StreamReader::with_session_key(aes128(), key).unwrap();
    let mut decoded = Vec::new();
    let info = reader.open_chunk(&max_wire, &mut decoded).unwrap();
    assert_eq!(info.payload_len, MAX_PACKET_SIZE);
    assert_eq!(decoded, max_payload);

    // seal_data splits large buffers at 65535 bytes.
    let mut writer = StreamWriter::with_session_key(aes128(), key).unwrap();
    let data: Vec<u8> = (0..70_000).map(|i| (i * 11) as u8).collect();
    let mut wire = Vec::new();
    writer.seal_data(&data, &mut wire).unwrap();
    assert_eq!(writer.nonce()[0], 4);
    let mut reader = StreamReader::with_session_key(aes128(), key).unwrap();
    let mut rest = wire.as_slice();
    let mut recovered = Vec::new();
    for expected_len in [65_535usize, 70_000 - 65_535] {
        let info = reader.open_chunk(rest, &mut recovered).unwrap();
        assert_eq!(info.payload_len, expected_len);
        rest = &rest[info.consumed..];
    }
    assert!(rest.is_empty());
    assert_eq!(recovered, data);

    // Nonce increment semantics.
    let mut nonce = [0u8; 12];
    increment_nonce(&mut nonce);
    assert_eq!(nonce, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut wrap = [0xffu8; 12];
    increment_nonce(&mut wrap);
    assert_eq!(wrap, [0u8; 12]);

    // Constructor validation.
    assert!(matches!(
        StreamWriter::new(aes128(), &psk16()[..15], &salt16()),
        Err(Shadowsocks2022Error::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        StreamWriter::new(aes128(), &psk16(), &salt16()[..15]),
        Err(Shadowsocks2022Error::InvalidSaltLength { .. })
    ));
    assert!(matches!(
        StreamReader::new(aes128(), &psk16(), &salt16()[..15]),
        Err(Shadowsocks2022Error::InvalidSaltLength { .. })
    ));
    assert!(matches!(
        StreamWriter::with_session_key(aes128(), &[0u8; 15]),
        Err(Shadowsocks2022Error::InvalidKeyLength { .. })
    ));
}

#[test]
#[allow(clippy::type_complexity)]
fn tcp_request_vectors_match_go() {
    let cases: [(
        CipherMethod,
        Vec<Vec<u8>>,
        Destination,
        Vec<u8>,
        &str,
        u64,
        usize,
        &str,
        usize,
        Option<&str>,
    ); 4] = [
        (
            aes128(),
            vec![psk16()],
            tcp(ipv4(127, 0, 0, 1), 8080),
            salt16(),
            SS2022_TCP_REQ_AES128_WIRE,
            SS2022_TCP_REQ_AES128_TIMESTAMP,
            SS2022_TCP_REQ_AES128_PADDING_LEN,
            SS2022_TCP_REQ_AES128_EARLY,
            SS2022_TCP_REQ_AES128_VAR_LEN,
            None,
        ),
        (
            aes256(),
            vec![psk32()],
            tcp(Address::Domain("example.com".to_owned()), 443),
            salt32(),
            SS2022_TCP_REQ_AES256_WIRE,
            SS2022_TCP_REQ_AES256_TIMESTAMP,
            SS2022_TCP_REQ_AES256_PADDING_LEN,
            SS2022_TCP_REQ_AES256_EARLY,
            SS2022_TCP_REQ_AES256_VAR_LEN,
            None,
        ),
        (
            chacha(),
            vec![psk32()],
            tcp(Address::Ipv6("2001:db8::1".parse().unwrap()), 53),
            salt32(),
            SS2022_TCP_REQ_CHACHA_WIRE,
            SS2022_TCP_REQ_CHACHA_TIMESTAMP,
            SS2022_TCP_REQ_CHACHA_PADDING_LEN,
            SS2022_TCP_REQ_CHACHA_EARLY,
            SS2022_TCP_REQ_CHACHA_VAR_LEN,
            None,
        ),
        (
            aes128(),
            vec![psk16(), next_psk16()],
            tcp(ipv4(127, 0, 0, 1), 8388),
            salt16(),
            SS2022_TCP_REQ_AES128_MULTI_WIRE,
            SS2022_TCP_REQ_AES128_MULTI_TIMESTAMP,
            SS2022_TCP_REQ_AES128_MULTI_PADDING_LEN,
            SS2022_TCP_REQ_AES128_MULTI_EARLY,
            SS2022_TCP_REQ_AES128_MULTI_VAR_LEN,
            Some(SS2022_TCP_REQ_AES128_MULTI_EIH),
        ),
    ];

    for (
        method,
        psk_list,
        destination,
        salt,
        wire_hex,
        timestamp,
        padding_len,
        early,
        var_len,
        eih_hex,
    ) in cases
    {
        let expected = hex_bytes(wire_hex);
        let padding = vec![0u8; padding_len];
        let mut encoded = Vec::new();
        let mut writer = encode_client_request(
            method,
            &psk_list,
            &destination,
            &salt,
            timestamp,
            &padding,
            early.as_bytes(),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded, expected, "encode {wire_hex}");
        assert_eq!(writer.method(), method);
        assert_eq!(writer.nonce()[0], 2);
        assert!(writer.nonce()[1..].iter().all(|&byte| byte == 0));

        // Appending a body chunk uses the returned writer at nonce 2.
        let mut with_body = encoded.clone();
        writer.seal_chunk(b"extra body", &mut with_body).unwrap();
        assert_eq!(writer.nonce()[0], 4);

        let final_psk = psk_list.last().unwrap();
        if eih_hex.is_none() {
            let decoded =
                decode_client_request(method, final_psk, &expected, timestamp as i64).unwrap();
            assert_eq!(decoded.salt, salt);
            assert_eq!(decoded.timestamp, timestamp);
            assert_eq!(decoded.destination, destination);
            assert_eq!(decoded.early_data, early.as_bytes());
            assert_eq!(decoded.padding_len, padding_len);
            assert_eq!(decoded.var_header_len, var_len);
            assert_eq!(decoded.consumed, expected.len());
            assert_eq!(decoded.reader.nonce()[0], 2);
            assert_eq!(decoded.reader.method(), method);

            // Decoding with trailing body chunk leaves it for the reader.
            let mut trailing_decoded =
                decode_client_request(method, final_psk, &with_body, timestamp as i64).unwrap();
            assert_eq!(trailing_decoded.consumed, expected.len());
            let mut body = Vec::new();
            let rest = &with_body[trailing_decoded.consumed..];
            let chunk = trailing_decoded.reader.open_chunk(rest, &mut body).unwrap();
            assert_eq!(chunk.consumed, rest.len());
            assert_eq!(body, b"extra body");

            // ±30 seconds accepted, ±31 rejected.
            assert!(
                decode_client_request(method, final_psk, &expected, timestamp as i64 + 30).is_ok()
            );
            assert!(
                decode_client_request(method, final_psk, &expected, timestamp as i64 - 30).is_ok()
            );
            assert_eq!(
                decode_client_request(method, final_psk, &expected, timestamp as i64 + 31).err(),
                Some(Shadowsocks2022Error::BadTimestamp)
            );
            assert_eq!(
                decode_client_request(method, final_psk, &expected, timestamp as i64 - 31).err(),
                Some(Shadowsocks2022Error::BadTimestamp)
            );

            // Truncation and corruption.
            for prefix in 0..expected.len() {
                assert!(
                    decode_client_request(method, final_psk, &expected[..prefix], timestamp as i64)
                        .is_err(),
                    "prefix {prefix} must not decode"
                );
            }
            for index in 0..expected.len() {
                let mut mutated = expected.clone();
                mutated[index] ^= 0x01;
                assert!(
                    decode_client_request(method, final_psk, &mutated, timestamp as i64).is_err(),
                    "mutation at {index} must not decode"
                );
            }
            assert!(decode_client_request(method, final_psk, &expected, timestamp as i64).is_ok());
        }

        if let Some(eih_hex) = eih_hex {
            let salt_len = method.key_salt_length();
            assert_eq!(
                &expected[salt_len..salt_len + 16],
                hex_bytes(eih_hex).as_slice()
            );
            let hash = decrypt_eih(
                method,
                &psk_list[0],
                &salt,
                &expected[salt_len..salt_len + 16],
            )
            .unwrap();
            let user_psk = &psk_list[1];
            assert_eq!(hash, derive_user_psk_hash(user_psk));
            let decoded_multi = decode_client_request_with_user_psk(
                method,
                &psk_list[0],
                &expected,
                timestamp as i64,
                |candidate| {
                    if *candidate == derive_user_psk_hash(user_psk) {
                        Some(user_psk.clone())
                    } else {
                        None
                    }
                },
            )
            .unwrap();
            assert_eq!(decoded_multi.destination, destination);
            assert_eq!(decoded_multi.early_data, early.as_bytes());
            assert_eq!(decoded_multi.consumed, expected.len());
            assert_eq!(
                decode_client_request_with_user_psk(
                    method,
                    &psk_list[0],
                    &expected,
                    timestamp as i64,
                    |_| None,
                )
                .err(),
                Some(Shadowsocks2022Error::InvalidRequest)
            );
        }
    }

    // Encoding/validation errors and atomic output.
    let dest = tcp(ipv4(127, 0, 0, 1), 80);
    let salt = salt16();
    let mut output = vec![0x77u8];
    assert_eq!(
        encode_client_request(aes128(), &[], &dest, &salt, 1, &[0], b"", &mut output).err(),
        Some(Shadowsocks2022Error::EmptyPskList)
    );
    assert_eq!(
        encode_client_request(
            chacha(),
            &[psk32(), next_psk32()],
            &dest,
            &salt32(),
            1,
            &[0],
            b"",
            &mut output
        )
        .err(),
        Some(Shadowsocks2022Error::MultiKeyChaCha)
    );
    assert!(matches!(
        encode_client_request(
            aes128(),
            &[psk16()],
            &dest,
            &salt,
            1,
            &vec![0u8; MAX_PADDING_LENGTH + 1],
            b"",
            &mut output
        ),
        Err(Shadowsocks2022Error::PaddingTooLarge { .. })
    ));
    assert!(matches!(
        encode_client_request(
            aes128(),
            &[psk16()],
            &dest,
            &salt,
            1,
            &[0],
            &vec![0u8; 70_000],
            &mut output
        ),
        Err(Shadowsocks2022Error::HeaderTooLarge(_))
    ));
    assert!(matches!(
        encode_client_request(
            aes128(),
            &[psk16()[..15].to_vec()],
            &dest,
            &salt,
            1,
            &[0],
            b"",
            &mut output
        ),
        Err(Shadowsocks2022Error::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        encode_client_request(
            aes128(),
            &[psk16()],
            &dest,
            &salt[..15],
            1,
            &[0],
            b"",
            &mut output
        ),
        Err(Shadowsocks2022Error::InvalidSaltLength { .. })
    ));
    assert_eq!(output, [0x77]);

    // A request with neither padding nor payload is rejected by the decoder.
    let mut empty_request = Vec::new();
    encode_client_request(
        aes128(),
        &[psk16()],
        &dest,
        &salt,
        1_700_000_000,
        &[],
        b"",
        &mut empty_request,
    )
    .unwrap();
    assert_eq!(
        decode_client_request(aes128(), &psk16(), &empty_request, 1_700_000_000).err(),
        Some(Shadowsocks2022Error::EmptyRequest)
    );
    // Early data alone satisfies the non-empty requirement.
    let mut early_only = Vec::new();
    encode_client_request(
        aes128(),
        &[psk16()],
        &dest,
        &salt,
        1_700_000_000,
        &[],
        b"x",
        &mut early_only,
    )
    .unwrap();
    assert_eq!(
        decode_client_request(aes128(), &psk16(), &early_only, 1_700_000_000)
            .unwrap()
            .early_data,
        b"x"
    );
    assert_eq!(
        decode_client_request(aes128(), &psk32(), &early_only, 1_700_000_000).err(),
        Some(Shadowsocks2022Error::InvalidKeyLength {
            expected: 16,
            actual: 32
        })
    );
    assert_eq!(
        decode_client_request(aes128(), &psk16(), &early_only[..3], 1_700_000_000).err(),
        Some(Shadowsocks2022Error::PacketTooShort)
    );
    assert!(decode_client_request(aes128(), &psk16(), &early_only, 1).is_err());
}

#[test]
fn tcp_response_vectors_match_go() {
    let method = aes128();
    let psk = psk16();
    let client_salt = salt16();
    let server_salt = hex_bytes(SS2022_TCP_RESP_AES128_SERVER_SALT);
    let timestamp = SS2022_TCP_RESP_AES128_TIMESTAMP;
    let expected = hex_bytes(SS2022_TCP_RESP_AES128_WIRE);

    let mut encoded = Vec::new();
    let mut writer = encode_server_response(
        method,
        &psk,
        &client_salt,
        &server_salt,
        timestamp,
        b"response initial",
        &mut encoded,
    )
    .unwrap();
    assert_eq!(writer.nonce()[0], 2);
    writer.seal_chunk(b"next response", &mut encoded).unwrap();
    assert_eq!(writer.nonce()[0], 4);
    assert_eq!(encoded, expected);

    let mut decoded =
        decode_server_response(method, &psk, &client_salt, &expected, timestamp as i64).unwrap();
    assert_eq!(decoded.salt, server_salt);
    assert_eq!(decoded.timestamp, timestamp);
    assert_eq!(decoded.initial_payload, b"response initial");
    assert_eq!(decoded.reader.nonce()[0], 2);
    let header_len = expected.len() - (18 + "next response".len() + 16);
    assert_eq!(decoded.consumed, header_len);
    let mut body = Vec::new();
    let rest = &expected[decoded.consumed..];
    let chunk = decoded.reader.open_chunk(rest, &mut body).unwrap();
    assert_eq!(chunk.consumed, rest.len());
    assert_eq!(body, b"next response");
    assert_eq!(decoded.reader.nonce()[0], 4);

    // Response without initial payload: fixed header only, writer stays at nonce 1.
    let mut header_only = Vec::new();
    let mut writer = encode_server_response(
        method,
        &psk,
        &client_salt,
        &server_salt,
        timestamp,
        b"",
        &mut header_only,
    )
    .unwrap();
    assert_eq!(writer.nonce()[0], 1);
    let header_len = server_salt.len() + 27 + 16;
    assert_eq!(header_only.len(), header_len);
    writer.seal_chunk(b"payload", &mut header_only).unwrap();
    let mut decoded =
        decode_server_response(method, &psk, &client_salt, &header_only, timestamp as i64).unwrap();
    assert!(decoded.initial_payload.is_empty());
    assert_eq!(decoded.consumed, header_len);
    assert_eq!(decoded.reader.nonce()[0], 1);
    let mut body = Vec::new();
    decoded
        .reader
        .open_chunk(&header_only[decoded.consumed..], &mut body)
        .unwrap();
    assert_eq!(body, b"payload");

    // Wrong client salt, key and timestamp.
    let wrong_salt = vec![0u8; 16];
    assert_eq!(
        decode_server_response(method, &psk, &wrong_salt, &expected, timestamp as i64).err(),
        Some(Shadowsocks2022Error::BadRequestSalt)
    );
    assert!(
        decode_server_response(
            method,
            &hex_bytes(S2022_NEXT_PSK16),
            &client_salt,
            &expected,
            timestamp as i64
        )
        .is_err()
    );
    assert_eq!(
        decode_server_response(method, &psk, &client_salt, &expected, timestamp as i64 + 31).err(),
        Some(Shadowsocks2022Error::BadTimestamp)
    );
    assert_eq!(
        decode_server_response(method, &psk, &client_salt, &expected, timestamp as i64 - 31).err(),
        Some(Shadowsocks2022Error::BadTimestamp)
    );
    assert!(
        decode_server_response(method, &psk, &client_salt, &expected, timestamp as i64 + 30)
            .is_ok()
    );
    assert!(
        decode_server_response(method, &psk, &client_salt, &expected, timestamp as i64 - 30)
            .is_ok()
    );

    for prefix in 0..decoded_header_len() {
        assert!(
            decode_server_response(
                method,
                &psk,
                &client_salt,
                &expected[..prefix],
                timestamp as i64
            )
            .is_err(),
            "prefix {prefix} must not decode"
        );
    }
    let header_len = decoded_header_len();
    for index in 0..header_len {
        let mut mutated = expected.clone();
        mutated[index] ^= 0x01;
        assert!(
            decode_server_response(method, &psk, &client_salt, &mutated, timestamp as i64).is_err(),
            "mutation at {index} must not decode"
        );
    }
    let mut trailing_mutation = expected.clone();
    trailing_mutation[header_len] ^= 0x01;
    let mut decoded_mut = decode_server_response(
        method,
        &psk,
        &client_salt,
        &trailing_mutation,
        timestamp as i64,
    )
    .unwrap();
    assert!(
        decoded_mut
            .reader
            .open_chunk(&trailing_mutation[decoded_mut.consumed..], &mut Vec::new())
            .is_err()
    );

    let mut untouched = vec![1u8];
    assert!(matches!(
        encode_server_response(
            method,
            &psk,
            &client_salt,
            &server_salt,
            timestamp,
            &vec![0u8; MAX_PACKET_SIZE + 1],
            &mut untouched
        ),
        Err(Shadowsocks2022Error::PayloadTooLarge { .. })
    ));
    assert_eq!(untouched, [1]);
    assert!(matches!(
        encode_server_response(
            method,
            &psk,
            &client_salt[..15],
            &server_salt,
            timestamp,
            b"",
            &mut untouched
        ),
        Err(Shadowsocks2022Error::InvalidSaltLength { .. })
    ));
    assert!(matches!(
        encode_server_response(
            method,
            &psk,
            &client_salt,
            &server_salt[..15],
            timestamp,
            b"",
            &mut untouched
        ),
        Err(Shadowsocks2022Error::InvalidSaltLength { .. })
    ));
    assert!(matches!(
        encode_server_response(
            method,
            &psk[..15],
            &client_salt,
            &server_salt,
            timestamp,
            b"",
            &mut untouched
        ),
        Err(Shadowsocks2022Error::InvalidKeyLength { .. })
    ));
    assert_eq!(untouched, [1]);
}

#[test]
fn udp_client_and_server_vectors_match_go() {
    struct ClientCase {
        method: CipherMethod,
        psk_list: Vec<Vec<u8>>,
        session_id: u64,
        packet_id: u64,
        timestamp: u64,
        padding_len: usize,
        destination: Destination,
        payload: &'static str,
        nonce: Option<&'static str>,
        wire: &'static str,
    }
    let client_cases = [
        ClientCase {
            method: aes128(),
            psk_list: vec![psk16()],
            session_id: SS2022_UDP_CLIENT_AES128_SESSION_ID,
            packet_id: SS2022_UDP_CLIENT_AES128_PACKET_ID,
            timestamp: SS2022_UDP_CLIENT_AES128_TIMESTAMP,
            padding_len: SS2022_UDP_CLIENT_AES128_PADDING_LEN,
            destination: udp(ipv4(127, 0, 0, 1), 5353),
            payload: SS2022_UDP_CLIENT_AES128_PAYLOAD,
            nonce: None,
            wire: SS2022_UDP_CLIENT_AES128_WIRE,
        },
        ClientCase {
            method: aes256(),
            psk_list: vec![psk32()],
            session_id: SS2022_UDP_CLIENT_AES256_SESSION_ID,
            packet_id: SS2022_UDP_CLIENT_AES256_PACKET_ID,
            timestamp: SS2022_UDP_CLIENT_AES256_TIMESTAMP,
            padding_len: SS2022_UDP_CLIENT_AES256_PADDING_LEN,
            destination: udp(Address::Domain("dns.example".to_owned()), 53),
            payload: SS2022_UDP_CLIENT_AES256_PAYLOAD,
            nonce: None,
            wire: SS2022_UDP_CLIENT_AES256_WIRE,
        },
        ClientCase {
            method: chacha(),
            psk_list: vec![psk32()],
            session_id: SS2022_UDP_CLIENT_CHACHA_SESSION_ID,
            packet_id: SS2022_UDP_CLIENT_CHACHA_PACKET_ID,
            timestamp: SS2022_UDP_CLIENT_CHACHA_TIMESTAMP,
            padding_len: SS2022_UDP_CLIENT_CHACHA_PADDING_LEN,
            destination: udp(Address::Ipv6("2001:db8::53".parse().unwrap()), 5353),
            payload: SS2022_UDP_CLIENT_CHACHA_PAYLOAD,
            nonce: Some(SS2022_UDP_CLIENT_CHACHA_NONCE),
            wire: SS2022_UDP_CLIENT_CHACHA_WIRE,
        },
        ClientCase {
            method: aes128(),
            psk_list: vec![psk16(), next_psk16()],
            session_id: SS2022_UDP_CLIENT_AES128_MULTI_SESSION_ID,
            packet_id: SS2022_UDP_CLIENT_AES128_MULTI_PACKET_ID,
            timestamp: SS2022_UDP_CLIENT_AES128_MULTI_TIMESTAMP,
            padding_len: SS2022_UDP_CLIENT_AES128_MULTI_PADDING_LEN,
            destination: udp(ipv4(127, 0, 0, 1), 5353),
            payload: SS2022_UDP_CLIENT_AES128_MULTI_PAYLOAD,
            nonce: None,
            wire: SS2022_UDP_CLIENT_AES128_MULTI_WIRE,
        },
    ];

    for case in client_cases {
        let expected = hex_bytes(case.wire);
        let nonce = case.nonce.map(hex_array::<PACKET_NONCE_SIZE>);
        let padding = vec![0u8; case.padding_len];
        let mut encoded = Vec::new();
        encode_client_udp_packet(
            case.method,
            &case.psk_list,
            case.session_id,
            case.packet_id,
            case.timestamp,
            &padding,
            &case.destination,
            case.payload.as_bytes(),
            nonce.as_ref(),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded, expected, "encode {}", case.payload);

        let final_psk = case.psk_list.last().unwrap();
        if case.psk_list.len() == 1 {
            let decoded =
                decode_client_udp_packet(case.method, final_psk, &expected, case.timestamp as i64)
                    .unwrap();
            assert_eq!(decoded.session_id, case.session_id);
            assert_eq!(decoded.packet_id, case.packet_id);
            assert_eq!(decoded.header_type, 0);
            assert_eq!(decoded.timestamp, case.timestamp);
            assert_eq!(decoded.client_session_id, 0);
            assert_eq!(decoded.destination, case.destination);
            assert_eq!(decoded.payload, case.payload.as_bytes());

            // Wrong key, timestamps, truncations and corruptions.
            let wrong_key = if case.method.key_salt_length() == 16 {
                hex_bytes(S2022_NEXT_PSK16)
            } else {
                hex_bytes(S2022_NEXT_PSK32)
            };
            assert!(
                decode_client_udp_packet(case.method, &wrong_key, &expected, case.timestamp as i64)
                    .is_err()
            );
            assert_eq!(
                decode_client_udp_packet(
                    case.method,
                    final_psk,
                    &expected,
                    case.timestamp as i64 + 31
                )
                .err(),
                Some(Shadowsocks2022Error::BadTimestamp)
            );
            assert!(
                decode_client_udp_packet(
                    case.method,
                    final_psk,
                    &expected,
                    case.timestamp as i64 + 30
                )
                .is_ok()
            );
            assert!(
                decode_client_udp_packet(
                    case.method,
                    final_psk,
                    &expected,
                    case.timestamp as i64 - 30
                )
                .is_ok()
            );
            for prefix in 0..expected.len() {
                assert!(
                    decode_client_udp_packet(
                        case.method,
                        final_psk,
                        &expected[..prefix],
                        case.timestamp as i64
                    )
                    .is_err(),
                    "prefix {prefix} must not decode"
                );
            }
            for index in 0..expected.len() {
                let mut mutated = expected.clone();
                mutated[index] ^= 0x01;
                assert!(
                    decode_client_udp_packet(
                        case.method,
                        final_psk,
                        &mutated,
                        case.timestamp as i64
                    )
                    .is_err(),
                    "mutation at {index} must not decode"
                );
            }
        }

        if case.psk_list.len() > 1 {
            let master = &case.psk_list[0];
            let user_psk = &case.psk_list[1];
            let decoded = decode_client_udp_packet_multi(
                case.method,
                master,
                &expected,
                case.timestamp as i64,
                |hash| {
                    if *hash == derive_user_psk_hash(user_psk) {
                        Some(user_psk.clone())
                    } else {
                        None
                    }
                },
            )
            .unwrap();
            assert_eq!(decoded.session_id, case.session_id);
            assert_eq!(decoded.packet_id, case.packet_id);
            assert_eq!(decoded.header_type, 0);
            assert_eq!(decoded.timestamp, case.timestamp);
            assert_eq!(decoded.client_session_id, 0);
            assert_eq!(decoded.destination, case.destination);
            assert_eq!(decoded.payload, case.payload.as_bytes());
            assert_eq!(
                decode_client_udp_packet_multi(
                    case.method,
                    master,
                    &expected,
                    case.timestamp as i64,
                    |_| None
                )
                .err(),
                Some(Shadowsocks2022Error::UserNotFound)
            );
            assert!(
                decode_client_udp_packet(case.method, master, &expected, case.timestamp as i64)
                    .is_err()
            );
        }
    }

    struct ServerCase {
        method: CipherMethod,
        psk: Vec<u8>,
        server_session_id: u64,
        packet_id: u64,
        client_session_id: u64,
        timestamp: u64,
        destination: Destination,
        payload: &'static str,
        nonce: Option<&'static str>,
        wire: &'static str,
    }
    let server_cases = [
        ServerCase {
            method: aes128(),
            psk: psk16(),
            server_session_id: SS2022_UDP_SERVER_AES128_SERVER_SESSION_ID,
            packet_id: SS2022_UDP_SERVER_AES128_PACKET_ID,
            client_session_id: SS2022_UDP_SERVER_AES128_CLIENT_SESSION_ID,
            timestamp: SS2022_UDP_SERVER_AES128_TIMESTAMP,
            destination: udp(ipv4(127, 0, 0, 1), 5353),
            payload: SS2022_UDP_SERVER_AES128_PAYLOAD,
            nonce: None,
            wire: SS2022_UDP_SERVER_AES128_WIRE,
        },
        ServerCase {
            method: aes256(),
            psk: psk32(),
            server_session_id: SS2022_UDP_SERVER_AES256_SERVER_SESSION_ID,
            packet_id: SS2022_UDP_SERVER_AES256_PACKET_ID,
            client_session_id: SS2022_UDP_SERVER_AES256_CLIENT_SESSION_ID,
            timestamp: SS2022_UDP_SERVER_AES256_TIMESTAMP,
            destination: udp(Address::Domain("dns.example".to_owned()), 53),
            payload: SS2022_UDP_SERVER_AES256_PAYLOAD,
            nonce: None,
            wire: SS2022_UDP_SERVER_AES256_WIRE,
        },
        ServerCase {
            method: chacha(),
            psk: psk32(),
            server_session_id: SS2022_UDP_SERVER_CHACHA_SERVER_SESSION_ID,
            packet_id: SS2022_UDP_SERVER_CHACHA_PACKET_ID,
            client_session_id: SS2022_UDP_SERVER_CHACHA_CLIENT_SESSION_ID,
            timestamp: SS2022_UDP_SERVER_CHACHA_TIMESTAMP,
            destination: udp(Address::Ipv6("2001:db8::53".parse().unwrap()), 5353),
            payload: SS2022_UDP_SERVER_CHACHA_PAYLOAD,
            nonce: Some(SS2022_UDP_SERVER_CHACHA_NONCE),
            wire: SS2022_UDP_SERVER_CHACHA_WIRE,
        },
    ];
    for case in server_cases {
        let expected = hex_bytes(case.wire);
        let nonce = case.nonce.map(hex_array::<PACKET_NONCE_SIZE>);
        let mut encoded = Vec::new();
        encode_server_udp_packet(
            case.method,
            &case.psk,
            case.server_session_id,
            case.packet_id,
            case.client_session_id,
            case.timestamp,
            &[],
            &case.destination,
            case.payload.as_bytes(),
            nonce.as_ref(),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded, expected, "encode server reply");

        let decoded = decode_server_udp_packet(
            case.method,
            &case.psk,
            &expected,
            case.client_session_id,
            case.timestamp as i64,
        )
        .unwrap();
        assert_eq!(decoded.session_id, case.server_session_id);
        assert_eq!(decoded.packet_id, case.packet_id);
        assert_eq!(decoded.header_type, 1);
        assert_eq!(decoded.client_session_id, case.client_session_id);
        assert_eq!(decoded.timestamp, case.timestamp);
        assert_eq!(decoded.destination, case.destination);
        assert_eq!(decoded.payload, case.payload.as_bytes());

        assert_eq!(
            decode_server_udp_packet(
                case.method,
                &case.psk,
                &expected,
                case.client_session_id ^ 1,
                case.timestamp as i64
            ),
            Err(Shadowsocks2022Error::ClientSessionMismatch)
        );
        assert_eq!(
            decode_server_udp_packet(
                case.method,
                &case.psk,
                &expected,
                case.client_session_id,
                case.timestamp as i64 + 31
            ),
            Err(Shadowsocks2022Error::BadTimestamp)
        );
        for prefix in 0..expected.len() {
            assert!(
                decode_server_udp_packet(
                    case.method,
                    &case.psk,
                    &expected[..prefix],
                    case.client_session_id,
                    case.timestamp as i64
                )
                .is_err(),
                "prefix {prefix} must not decode server reply"
            );
        }
        for index in 0..expected.len() {
            let mut mutated = expected.clone();
            mutated[index] ^= 0x01;
            assert!(
                decode_server_udp_packet(
                    case.method,
                    &case.psk,
                    &mutated,
                    case.client_session_id,
                    case.timestamp as i64
                )
                .is_err(),
                "mutation at {index} must not decode server reply"
            );
        }
    }

    // Encoder validation and packet-size limits.
    let dest = udp(ipv4(127, 0, 0, 1), 5353);
    let mut output = vec![0x44u8];
    assert_eq!(
        encode_client_udp_packet(aes128(), &[], 1, 0, 1, &[], &dest, b"x", None, &mut output),
        Err(Shadowsocks2022Error::EmptyPskList)
    );
    assert_eq!(
        encode_client_udp_packet(
            chacha(),
            &[psk32(), next_psk32()],
            1,
            0,
            1,
            &[],
            &dest,
            b"x",
            Some(&[0u8; PACKET_NONCE_SIZE]),
            &mut output
        ),
        Err(Shadowsocks2022Error::MultiKeyChaCha)
    );
    assert_eq!(
        encode_client_udp_packet(
            chacha(),
            &[psk32()],
            1,
            0,
            1,
            &[],
            &dest,
            b"x",
            None,
            &mut output
        ),
        Err(Shadowsocks2022Error::MissingNonce)
    );
    assert!(matches!(
        encode_client_udp_packet(
            aes128(),
            &[psk16()],
            1,
            0,
            1,
            &vec![0u8; MAX_PADDING_LENGTH + 1],
            &dest,
            b"x",
            None,
            &mut output
        ),
        Err(Shadowsocks2022Error::PaddingTooLarge { .. })
    ));
    assert!(matches!(
        encode_client_udp_packet(
            aes128(),
            &[psk16()],
            1,
            0,
            1,
            &[],
            &dest,
            &vec![0u8; 9000],
            None,
            &mut output
        ),
        Err(Shadowsocks2022Error::PacketTooLarge)
    ));
    assert!(matches!(
        encode_client_udp_packet(
            aes128(),
            &[psk16()[..15].to_vec()],
            1,
            0,
            1,
            &[],
            &dest,
            b"x",
            None,
            &mut output
        ),
        Err(Shadowsocks2022Error::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        encode_server_udp_packet(
            aes128(),
            &psk16(),
            1,
            0,
            2,
            1,
            &vec![0u8; MAX_PADDING_LENGTH + 1],
            &dest,
            b"x",
            None,
            &mut output
        ),
        Err(Shadowsocks2022Error::PaddingTooLarge { .. })
    ));
    assert_eq!(output, [0x44]);
    assert!(matches!(
        decode_client_udp_packet(aes128(), &psk16(), &[0u8; 29], 0),
        Err(Shadowsocks2022Error::PacketTooShort)
    ));
    assert!(matches!(
        decode_server_udp_packet(aes128(), &psk16(), &[0u8; 29], 0, 0),
        Err(Shadowsocks2022Error::PacketTooShort)
    ));
    assert!(matches!(
        decode_client_udp_packet(chacha(), &psk32(), &[0u8; 30], 0),
        Err(Shadowsocks2022Error::PacketTooShort) | Err(Shadowsocks2022Error::Authentication)
    ));
}

#[test]
fn replay_window_replay_filter_and_timestamps() {
    // Timestamp boundaries: ±30 accepted, ±31 rejected.
    assert!(validate_timestamp(1000, 1000).is_ok());
    assert!(validate_timestamp(1000, 1030).is_ok());
    assert!(validate_timestamp(1000, 970).is_ok());
    assert_eq!(
        validate_timestamp(1000, 1031),
        Err(Shadowsocks2022Error::BadTimestamp)
    );
    assert_eq!(
        validate_timestamp(1000, 969),
        Err(Shadowsocks2022Error::BadTimestamp)
    );
    assert_eq!(
        validate_timestamp(u64::MAX, 0),
        Err(Shadowsocks2022Error::BadTimestamp)
    );
    assert!(validate_timestamp(0, 0).is_ok());

    // Matches Go TestSlidingWindow plus boundary and wrap checks.
    let mut window = SlidingWindow::new();
    assert!(window.check(1));
    window.add(1);
    assert!(!window.check(1));
    assert!(window.check(100));
    window.add(100);
    assert!(!window.check(100));
    assert!(window.check(50));
    window.add(50);
    assert!(!window.check(50));
    window.add(10000);
    assert!(!window.check(1));
    assert!(!window.check(10000));
    assert!(window.check(10001));
    assert!(window.check_and_add(20000));
    assert!(!window.check_and_add(20000));
    assert!(!window.check(10001 - 8129));
    assert!(window.check(20000 - 8128));
    assert!(window.check_and_add(20000 - 8128));
    assert!(!window.check(20000 - 8128));
    window.reset();
    assert!(window.check(0));
    assert!(window.check_and_add(0));
    assert!(!window.check(0));
    window.add(1u64 << 40);
    assert!(!window.check(0));
    assert!(!window.check(1u64 << 40));
    assert!(window.check((1u64 << 40) - 1));
    assert!(!window.check((1u64 << 40) - 9000));
    // Wrap ring blocks with consecutive large jumps.
    window.add((1u64 << 40) + 100_000);
    assert!(!window.check(1u64 << 40));
    assert!(!window.check((1u64 << 40) + 100_000));
    assert!(window.check((1u64 << 40) + 100_001));
    assert_eq!(SlidingWindow::default(), SlidingWindow::new());

    // Two-generation salt replay filter matching Go MapFilter.
    let mut filter = SaltReplayFilter::new(60);
    assert!(filter.is_empty());
    assert!(filter.check(b"a", 0));
    assert!(!filter.check(b"a", 10));
    assert!(filter.check(b"b", 10));
    assert_eq!(filter.len(), 2);
    assert!(!filter.check(b"a", 59));
    assert!(!filter.check(b"a", 60)); // rotates a,b into pool B
    assert!(filter.check(b"c", 60));
    assert!(!filter.check(b"a", 119));
    assert!(filter.check(b"b", 120)); // rotates c into pool B, drops a,b
    assert!(!filter.check(b"c", 120));
    assert!(filter.check(b"a", 120));
    assert!(!filter.check(b"a", 120));
    assert!(!filter.check(b"a", 1000));
    assert!(filter.check(b"a", 1060));
}

fn decoded_header_len() -> usize {
    let server_salt_len = 16usize;
    let fixed_plain_len = 1 + 8 + server_salt_len + 2;
    let header_len = server_salt_len + fixed_plain_len + 16;
    let initial_len = 16usize;
    header_len + initial_len + 16
}
