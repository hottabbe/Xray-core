use std::net::{Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proxy::trojan::{
    COMMAND_TCP, COMMAND_UDP, CRLF, MAX_UDP_PAYLOAD, PASSWORD_HASH_LEN, RequestHeader,
    TrojanCommand, TrojanError, UdpPacket, decode_request_header, decode_udp_packet,
    encode_request_header, encode_udp_packet, hash_password, hash_password_hex,
    parse_password_hash, verify_password_hash,
};

const PASSWORD_HASH: &str = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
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

#[test]
fn password_hash_matches_go_and_validates_hex() {
    let hash = hash_password("password");
    assert_eq!(hash.len(), PASSWORD_HASH_LEN);
    assert_eq!(String::from_utf8(hash.to_vec()).unwrap(), PASSWORD_HASH);
    assert_eq!(hash_password_hex("password"), PASSWORD_HASH);
    assert_eq!(parse_password_hash(PASSWORD_HASH.as_bytes()).unwrap(), hash);
    assert_eq!(
        verify_password_hash(&hash, PASSWORD_HASH.as_bytes()),
        Ok(())
    );

    for password in ["", "pässwörd", &"x".repeat(1024)] {
        let digest = hash_password(password);
        let text = std::str::from_utf8(&digest).unwrap();
        assert_eq!(text.len(), 56);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(parse_password_hash(&digest).unwrap(), digest);
    }

    assert_eq!(
        parse_password_hash(&hash[..55]),
        Err(TrojanError::InvalidHashLength(55))
    );
    let mut too_long = hash.to_vec();
    too_long.push(b'a');
    assert_eq!(
        parse_password_hash(&too_long),
        Err(TrojanError::InvalidHashLength(57))
    );

    let mut uppercase = hash;
    uppercase[0] = b'D';
    assert_eq!(
        parse_password_hash(&uppercase),
        Err(TrojanError::InvalidHashHex)
    );
    assert_eq!(
        verify_password_hash(&hash, &uppercase),
        Err(TrojanError::InvalidHashHex)
    );

    let mut non_hex = hash;
    non_hex[10] = b'g';
    assert_eq!(
        parse_password_hash(&non_hex),
        Err(TrojanError::InvalidHashHex)
    );

    let other = hash_password("other");
    assert_eq!(
        verify_password_hash(&hash, &other),
        Err(TrojanError::HashMismatch)
    );
    assert_eq!(
        verify_password_hash(&hash, b"short"),
        Err(TrojanError::InvalidHashLength(5))
    );

    assert_eq!(COMMAND_TCP, 1);
    assert_eq!(COMMAND_UDP, 3);
    assert_eq!(CRLF, *b"\r\n");
    assert_eq!(TrojanCommand::Tcp.as_u8(), 1);
    assert_eq!(TrojanCommand::Udp.as_u8(), 3);
    assert_eq!(TrojanCommand::Tcp.network(), Network::Tcp);
    assert_eq!(TrojanCommand::Udp.network(), Network::Udp);
    assert_eq!(TrojanCommand::try_from(1), Ok(TrojanCommand::Tcp));
    assert_eq!(TrojanCommand::try_from(3), Ok(TrojanCommand::Udp));
    for invalid in [0, 2, 4, 0xff] {
        assert_eq!(
            TrojanCommand::try_from(invalid),
            Err(TrojanError::UnknownCommand(invalid))
        );
    }
}

#[test]
fn tcp_headers_match_go_vectors() {
    let expected_hash = hash_password("password");
    let vectors = [
        (
            "ipv4",
            tcp(ipv4(127, 0, 0, 1), 1234),
            "64363364633931396532303164376263346338323536333064326366323566646339336434623266306434363730366432393033386430310d0a01017f00000104d20d0a",
        ),
        (
            "domain",
            tcp(Address::Domain("example.com".to_owned()), 443),
            "64363364633931396532303164376263346338323536333064326366323566646339336434623266306434363730366432393033386430310d0a01030b6578616d706c652e636f6d01bb0d0a",
        ),
        (
            "ipv6",
            tcp(ipv6("2001:db8::1"), 8443),
            "64363364633931396532303164376263346338323536333064326366323566646339336434623266306434363730366432393033386430310d0a010420010db800000000000000000000000120fb0d0a",
        ),
    ];

    for (name, destination, hex) in vectors {
        let expected = hex_bytes(hex);
        let header = RequestHeader::new("password", TrojanCommand::Tcp, destination);
        let mut encoded = Vec::new();
        encode_request_header(&header, &mut encoded).unwrap();
        assert_eq!(encoded, expected, "encode {name}");

        let mut with_trailing = expected.clone();
        with_trailing.extend_from_slice(b"stream payload");
        let (decoded, consumed) = decode_request_header(&with_trailing, &expected_hash).unwrap();
        assert_eq!(consumed, expected.len(), "consumed {name}");
        assert_eq!(&with_trailing[consumed..], b"stream payload");
        assert_eq!(decoded, header, "decode {name}");

        let mut roundtrip = Vec::new();
        encode_request_header(&decoded, &mut roundtrip).unwrap();
        assert_eq!(roundtrip, expected, "roundtrip {name}");

        for prefix in 0..expected.len() {
            assert!(
                decode_request_header(&expected[..prefix], &expected_hash).is_err(),
                "prefix {prefix} of {name} must not decode"
            );
        }
    }
}

#[test]
fn udp_packets_match_go_vectors() {
    let vectors: [(&str, Destination, &[u8], &str); 3] = [
        (
            "ipv4",
            udp(ipv4(192, 0, 2, 53), 53),
            b"hello",
            "01c0000235003500050d0a68656c6c6f",
        ),
        (
            "domain",
            udp(Address::Domain("example.com".to_owned()), 5353),
            b"test string",
            "030b6578616d706c652e636f6d14e9000b0d0a7465737420737472696e67",
        ),
        (
            "ipv6",
            udp(ipv6("2001:db8::1"), 5353),
            b"",
            "0420010db800000000000000000000000114e900000d0a",
        ),
    ];

    for (name, destination, payload, hex) in vectors {
        let expected = hex_bytes(hex);
        let mut encoded = Vec::new();
        encode_udp_packet(&destination, payload, &mut encoded).unwrap();
        assert_eq!(encoded, expected, "encode packet {name}");

        let mut with_trailing = expected.clone();
        with_trailing.extend_from_slice(b"tail");
        let (decoded, consumed) = decode_udp_packet(&with_trailing).unwrap();
        assert_eq!(
            decoded,
            UdpPacket {
                destination: destination.clone(),
                payload,
            }
        );
        assert_eq!(consumed, expected.len(), "consumed {name}");
        assert_eq!(&with_trailing[consumed..], b"tail");

        for prefix in 0..expected.len() {
            assert!(
                decode_udp_packet(&expected[..prefix]).is_err(),
                "prefix {prefix} of {name} must not decode"
            );
        }
    }

    let full = hex_bytes(
        "64363364633931396532303164376263346338323536333064326366323566646339336434623266306434363730366432393033386430310d0a03017f00000104d20d0a017f00000104d2000b0d0a7465737420737472696e67",
    );
    let expected_hash = hash_password("password");
    let (header, header_len) = decode_request_header(&full, &expected_hash).unwrap();
    assert_eq!(header.command, TrojanCommand::Udp);
    assert_eq!(header.destination, udp(ipv4(127, 0, 0, 1), 1234));
    assert_eq!(
        header,
        RequestHeader::new(
            "password",
            TrojanCommand::Udp,
            udp(ipv4(127, 0, 0, 1), 1234)
        )
    );

    let (packet, packet_len) = decode_udp_packet(&full[header_len..]).unwrap();
    assert_eq!(packet.destination, udp(ipv4(127, 0, 0, 1), 1234));
    assert_eq!(packet.payload, b"test string");
    assert_eq!(header_len + packet_len, full.len());

    let mut rebuilt = Vec::new();
    encode_request_header(&header, &mut rebuilt).unwrap();
    encode_udp_packet(&packet.destination, packet.payload, &mut rebuilt).unwrap();
    assert_eq!(rebuilt, full);
}

#[test]
fn rejects_malformed_headers_and_packets() {
    let expected_hash = hash_password("password");
    let header = RequestHeader::new(
        "password",
        TrojanCommand::Tcp,
        tcp(ipv4(127, 0, 0, 1), 1234),
    );
    let mut valid = Vec::new();
    encode_request_header(&header, &mut valid).unwrap();

    let mut bad = valid.clone();
    bad[PASSWORD_HASH_LEN] = b'X';
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::InvalidCrlf)
    );

    let mut bad = valid.clone();
    *bad.last_mut().unwrap() = b'X';
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::InvalidCrlf)
    );

    let mut bad = valid.clone();
    bad[0] = b'D';
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::InvalidHashHex)
    );

    let mut bad = valid.clone();
    bad[0] = b'z';
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::InvalidHashHex)
    );

    assert_eq!(
        decode_request_header(&valid, &hash_password("other")),
        Err(TrojanError::HashMismatch)
    );

    let mut bad = valid.clone();
    bad[PASSWORD_HASH_LEN + 2] = 2;
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::UnknownCommand(2))
    );

    let mut bad = valid.clone();
    bad[PASSWORD_HASH_LEN + 3] = 5;
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::Address(AddressError::Type(5)))
    );

    let mut bad = valid.clone();
    bad.truncate(PASSWORD_HASH_LEN + 3);
    assert_eq!(
        decode_request_header(&bad, &expected_hash),
        Err(TrojanError::Truncated)
    );

    let mut output = vec![0x55];
    let mut bad_header = header.clone();
    bad_header.hash[0] = b'D';
    assert_eq!(
        encode_request_header(&bad_header, &mut output),
        Err(TrojanError::InvalidHashHex)
    );
    assert_eq!(output, [0x55]);

    let mut output = vec![0x55];
    let mismatch = RequestHeader::new("password", TrojanCommand::Tcp, udp(ipv4(192, 0, 2, 1), 53));
    assert_eq!(
        encode_request_header(&mismatch, &mut output),
        Err(TrojanError::NetworkMismatch(Network::Udp))
    );
    assert_eq!(output, [0x55]);

    let mut output = vec![0x55];
    let long_domain = RequestHeader::new(
        "password",
        TrojanCommand::Tcp,
        tcp(Address::Domain("a".repeat(256)), 443),
    );
    assert_eq!(
        encode_request_header(&long_domain, &mut output),
        Err(TrojanError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [0x55]);

    let mut output = vec![0x55];
    let empty_domain = RequestHeader::new(
        "password",
        TrojanCommand::Tcp,
        tcp(Address::Domain(String::new()), 443),
    );
    assert_eq!(
        encode_request_header(&empty_domain, &mut output),
        Err(TrojanError::Address(AddressError::Address))
    );
    assert_eq!(output, [0x55]);

    let destination = udp(ipv4(192, 0, 2, 1), 53);
    let mut output = vec![0x55];
    assert_eq!(
        encode_udp_packet(&tcp(ipv4(192, 0, 2, 1), 53), b"x", &mut output),
        Err(TrojanError::NetworkMismatch(Network::Tcp))
    );
    assert_eq!(output, [0x55]);

    let too_big = vec![0u8; MAX_UDP_PAYLOAD + 1];
    assert_eq!(
        encode_udp_packet(&destination, &too_big, &mut output),
        Err(TrojanError::PayloadTooLarge(MAX_UDP_PAYLOAD + 1))
    );
    assert_eq!(output, [0x55]);

    let max_payload = vec![0xab; MAX_UDP_PAYLOAD];
    let mut encoded = Vec::new();
    encode_udp_packet(&destination, &max_payload, &mut encoded).unwrap();
    let (decoded, consumed) = decode_udp_packet(&encoded).unwrap();
    assert_eq!(decoded.payload.len(), MAX_UDP_PAYLOAD);
    assert_eq!(decoded.payload, max_payload);
    assert_eq!(consumed, encoded.len());

    let mut oversize = Vec::new();
    encode_udp_packet(&destination, b"", &mut oversize).unwrap();
    let length_offset = oversize.len() - 4;
    oversize[length_offset..length_offset + 2]
        .copy_from_slice(&(MAX_UDP_PAYLOAD as u16 + 1).to_be_bytes());
    assert_eq!(
        decode_udp_packet(&oversize),
        Err(TrojanError::PayloadTooLarge(MAX_UDP_PAYLOAD + 1))
    );
    oversize[length_offset..length_offset + 2].copy_from_slice(&0xffffu16.to_be_bytes());
    assert_eq!(
        decode_udp_packet(&oversize),
        Err(TrojanError::PayloadTooLarge(usize::from(u16::MAX)))
    );

    let mut bad_crlf = Vec::new();
    encode_udp_packet(&destination, b"abc", &mut bad_crlf).unwrap();
    let crlf_offset = bad_crlf.len() - 5;
    bad_crlf[crlf_offset] = b'X';
    assert_eq!(decode_udp_packet(&bad_crlf), Err(TrojanError::InvalidCrlf));

    let mut bad_atyp = Vec::new();
    encode_udp_packet(&destination, b"abc", &mut bad_atyp).unwrap();
    bad_atyp[0] = 5;
    assert_eq!(
        decode_udp_packet(&bad_atyp),
        Err(TrojanError::Address(AddressError::Type(5)))
    );

    let mut truncated = Vec::new();
    encode_udp_packet(&destination, b"abc", &mut truncated).unwrap();
    truncated.truncate(truncated.len() - 1);
    assert_eq!(decode_udp_packet(&truncated), Err(TrojanError::Truncated));
}

#[test]
fn decoders_never_panic_on_untrusted_input() {
    let expected_hash = hash_password("password");
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next_byte = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 32) as u8
    };

    for length in 0..=512 {
        let bytes: Vec<u8> = (0..length).map(|_| next_byte()).collect();
        let _ = decode_request_header(&bytes, &expected_hash);
        let _ = decode_udp_packet(&bytes);
    }

    let mut header = Vec::new();
    encode_request_header(
        &RequestHeader::new(
            "password",
            TrojanCommand::Udp,
            udp(Address::Domain("example.com".to_owned()), 5353),
        ),
        &mut header,
    )
    .unwrap();
    let mut packet = Vec::new();
    encode_udp_packet(
        &udp(Address::Domain("example.com".to_owned()), 5353),
        b"payload",
        &mut packet,
    )
    .unwrap();
    for original in [&header, &packet] {
        for index in 0..original.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut mutated = original.clone();
                mutated[index] ^= mask;
                let _ = decode_request_header(&mutated, &expected_hash);
                let _ = decode_udp_packet(&mutated);
            }
        }
    }
}
