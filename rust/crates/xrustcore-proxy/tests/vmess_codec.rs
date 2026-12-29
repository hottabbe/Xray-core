use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Deserialize;
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proxy::vless::Uuid;
use xrustcore_proxy::vmess::{
    AUTH_ID_LEN, AuthIdData, BODY_IV_LEN, BODY_KEY_LEN, CHUNK_SIZE_BYTES, CONNECTION_NONCE_LEN,
    ChunkSizeDecoder, ChunkSizeEncoder, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY, KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, MAX_PADDING_LEN, MUX_DOMAIN,
    PaddingLengthGenerator, PlainChunkSizeParser, RequestCommand, RequestHeader, RequestOption,
    ResponseHeader, ResponseOption, SecurityType, ShakeSizeParser, VMESS_VERSION, VmessError,
    authenticate, chacha20_poly1305_key, cmd_key, cmd_key_from_bytes, create_auth_id,
    decode_auth_id, decode_request_header, decode_request_header_plain, decode_response_header,
    decode_response_header_plain, encode_request_header, encode_request_header_plain,
    encode_response_header, encode_response_header_plain, kdf, kdf16, open_aead_request_header,
    response_body_iv, response_body_key, seal_aead_request_header, validate_auth_id_time,
};

const UUID_TEXT: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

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

fn array16(range: impl IntoIterator<Item = u8>) -> [u8; 16] {
    let mut output = [0u8; 16];
    for (slot, value) in output.iter_mut().zip(range) {
        *slot = value;
    }
    output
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

fn domain_header() -> RequestHeader {
    RequestHeader {
        version: VMESS_VERSION,
        body_iv: array16(0..16),
        body_key: array16(0x20..0x30),
        response_header: 0xab,
        option: RequestOption::from_bits(0x1c),
        security: SecurityType::Aes128Gcm,
        command: RequestCommand::Tcp,
        destination: tcp(Address::Domain("www.example.com".to_owned()), 443),
    }
}

#[derive(Deserialize, Default)]
struct GoldenInput {
    #[serde(default)]
    sizes: Vec<u16>,
    iv_hex: Option<String>,
}

#[derive(Deserialize)]
struct GoldenVector {
    name: String,
    #[serde(default)]
    input: GoldenInput,
    hex: String,
}

#[test]
fn golden_vmess_chunk_size_vectors_match_go_oracle() {
    let vectors: Vec<GoldenVector> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/golden/wire/vectors.json"
    )))
    .unwrap();
    let mut plain = 0;
    let mut shake = 0;

    for vector in vectors {
        if !vector.name.starts_with("vmess/chunk-size/") {
            continue;
        }
        let expected = hex_bytes(&vector.hex);
        let mut encoded = Vec::new();
        if vector.name == "vmess/chunk-size/plain" {
            plain += 1;
            let mut encoder = PlainChunkSizeParser::new();
            assert_eq!(ChunkSizeEncoder::size_bytes(&encoder), CHUNK_SIZE_BYTES);
            for &size in &vector.input.sizes {
                encoder.encode(size, &mut encoded);
            }
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut decoder = PlainChunkSizeParser::new();
            let mut offset = 0;
            for &size in &vector.input.sizes {
                let decoded = decoder.decode(&encoded[offset..]).unwrap();
                assert_eq!(decoded, size);
                offset += CHUNK_SIZE_BYTES;
            }
            assert_eq!(offset, encoded.len());
            assert_eq!(decoder.decode(&[]), Err(VmessError::Truncated));
            assert_eq!(decoder.decode(&[0]), Err(VmessError::Truncated));
        } else if vector.name == "vmess/chunk-size/shake-mask" {
            shake += 1;
            let iv = hex_bytes(vector.input.iv_hex.as_deref().unwrap());
            let mut encoder = ShakeSizeParser::new(&iv);
            assert_eq!(ChunkSizeEncoder::size_bytes(&encoder), CHUNK_SIZE_BYTES);
            for &size in &vector.input.sizes {
                encoder.encode(size, &mut encoded);
            }
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut decoder = ShakeSizeParser::new(&iv);
            let mut offset = 0;
            for &size in &vector.input.sizes {
                let decoded = decoder
                    .decode(&encoded[offset..offset + CHUNK_SIZE_BYTES])
                    .unwrap();
                assert_eq!(decoded, size);
                offset += CHUNK_SIZE_BYTES;
            }
            assert_eq!(offset, encoded.len());
            assert_eq!(decoder.decode(&[]), Err(VmessError::Truncated));
            assert_eq!(decoder.decode(&[0]), Err(VmessError::Truncated));
        } else {
            panic!("unexpected chunk-size vector {}", vector.name);
        }
    }

    assert_eq!(plain, 1);
    assert_eq!(shake, 1);
}

#[test]
fn shake_size_parser_padding_matches_go() {
    let iv = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut parser = ShakeSizeParser::new(&iv);
    let pads: Vec<u16> = (0..8).map(|_| parser.next_padding_len()).collect();
    assert_eq!(pads, vec![8, 6, 5, 48, 40, 50, 0, 40]);
    assert_eq!(parser.max_padding_len(), MAX_PADDING_LEN);
    assert_eq!(PaddingLengthGenerator::max_padding_len(&parser), 64);

    let mut parser = ShakeSizeParser::new(&iv);
    let mut encoded = Vec::new();
    let mut observed_pads = Vec::new();
    for size in [5u16, 100] {
        observed_pads.push(parser.next_padding_len());
        parser.encode(size, &mut encoded);
    }
    assert_eq!(observed_pads, vec![8, 5]);
    assert_eq!(encoded, hex_bytes("1943c614"));

    let mut decoder = ShakeSizeParser::new(&iv);
    assert_eq!(decoder.next_padding_len(), 8);
    assert_eq!(decoder.decode(&hex_bytes("1943")), Ok(5));
    assert_eq!(decoder.next_padding_len(), 5);
    assert_eq!(decoder.decode(&hex_bytes("c614")), Ok(100));
}

#[test]
fn cmd_key_kdf_and_cipher_keys_match_go() {
    let uuid = Uuid::parse(UUID_TEXT).unwrap();
    let cmd_key_bytes = cmd_key(&uuid);
    assert_eq!(
        cmd_key_bytes,
        hex_array::<16>("10ae74132536f63a490a99a9945b1a45")
    );
    assert_eq!(cmd_key_from_bytes(uuid.as_bytes()), cmd_key_bytes);

    let key = array16(0..16);
    let auth_id = array16(0x10..0x20);
    let nonce: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let auth_slice: &[u8] = &auth_id;
    let nonce_slice: &[u8] = &nonce;

    assert_eq!(
        kdf(&key, &[]),
        hex_array::<32>("ebdb909829820c287b7d7601fe00d5b093f4485a027311c2205e9007d5fc9c16")
    );
    assert_eq!(
        kdf(&key, &[KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY.as_bytes()]),
        hex_array::<32>("9fa4289c41650861a45b34aeab3879fe4785dce57ab3f68cfb0cc60fca69460a")
    );
    let header_len_key_path = [
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY.as_bytes(),
        auth_slice,
        nonce_slice,
    ];
    assert_eq!(
        kdf(&key, &header_len_key_path),
        hex_array::<32>("1629137cde32db744cc8bc4736e2804755e6f1a301ede143a9005997af7dd4aa")
    );
    assert_eq!(
        kdf16(&key, &header_len_key_path),
        hex_array::<16>("1629137cde32db744cc8bc4736e28047")
    );
    let header_len_iv_path = [
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV.as_bytes(),
        auth_slice,
        nonce_slice,
    ];
    assert_eq!(
        kdf(&key, &header_len_iv_path),
        hex_array::<32>("8b2865df262b84dd654527dbc8872d5d64f41459516e14097c38e675e0b570f5")
    );
    let header_payload_key_path = [
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY.as_bytes(),
        auth_slice,
        nonce_slice,
    ];
    assert_eq!(
        kdf(&key, &header_payload_key_path),
        hex_array::<32>("f027b1465bd2902cab3b0a240909f4fff20a2de9777eb1523d053fd3b8ca6303")
    );
    let header_payload_iv_path = [
        KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV.as_bytes(),
        auth_slice,
        nonce_slice,
    ];
    assert_eq!(
        kdf(&key, &header_payload_iv_path),
        hex_array::<32>("c5937f3cd3b07e847d81ef9a78c05e8bf7b1c9b997e34e03311001a46b3511ed")
    );
    assert_eq!(
        kdf(&key, &[b"auth_len"]),
        hex_array::<32>("1dccf11d87f6b6c6ffbaa5b90794383cc545c3407e3116bcc48f5891d4acb9eb")
    );
    assert_eq!(
        kdf(&key, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY.as_bytes()]),
        hex_array::<32>("1dbcdc6d886515862212014a20172f03aaf00a9aba6e984bff0fc99e435cf857")
    );
    assert_eq!(
        kdf(&key, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV.as_bytes()]),
        hex_array::<32>("c10dd09b55bbeca420a83f5800cd00bfe428065ce01a686e4e76094a254909f6")
    );
    assert_eq!(
        kdf(
            &key,
            &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY.as_bytes()]
        ),
        hex_array::<32>("e8c31fe70c8376b328379ee4bacfa47b556051faa19ca5c3da09b6a0e5703b75")
    );
    assert_eq!(
        kdf(
            &key,
            &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV.as_bytes()]
        ),
        hex_array::<32>("4c594d26e9cb8a2feeee9ccabdd8e35a324dbd4820cb292a067697e928eb82cb")
    );

    let long_key: [u8; 80] = {
        let mut value = [0u8; 80];
        for (index, slot) in value.iter_mut().enumerate() {
            *slot = index as u8;
        }
        value
    };
    let long_path = vec![b'a'; 70];
    let long_slice: &[u8] = &long_path;
    let x_slice: &[u8] = b"x";
    assert_eq!(
        kdf(&long_key, &[]),
        hex_array::<32>("dd31cc2b659432706a981dcd71e2df3bb6fe717d153bfe01d94470f1db3de179")
    );
    assert_eq!(
        kdf(&long_key, &[long_slice]),
        hex_array::<32>("62a9af89016497c4e5bf8a51557448be45eb50867367d0695ee22745542c23fc")
    );
    assert_eq!(
        kdf(&key, &[long_slice, x_slice]),
        hex_array::<32>("af32c28f4524b1482e0d52db95280b2f3227a857ff9ab66da1ff9c3a396c063d")
    );
    assert_eq!(
        kdf(&key, &[x_slice, long_slice]),
        hex_array::<32>("30366fe3e603598674d2b40b96975f175a4f12f18b8fed55b0366c741b9555b6")
    );

    let request_body_iv = array16(0..16);
    let request_body_key = array16(0x20..0x30);
    assert_eq!(
        response_body_key(&request_body_iv),
        hex_array::<16>("be45cb2605bf36bebde684841a28f0fd")
    );
    assert_eq!(
        response_body_iv(&request_body_key),
        hex_array::<16>("36db1adc807ac50e4c85bd86a174b4aa")
    );
    assert_eq!(
        chacha20_poly1305_key(&request_body_iv),
        hex_array::<32>("1ac1ef01e96caf1be0d329331a4fc2a8e0542db5418c43d256a6a643afa553fe")
    );
    assert_eq!(authenticate(&[]), 0x811c_9dc5);
}

#[test]
fn auth_id_vectors_and_time_window_match_go() {
    let key = array16(0..16);
    let auth_id = create_auth_id(&key, 1_700_000_000, [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(auth_id, hex_array::<16>("bb0ef5d89ccfba873319ba9d9ea980ff"));
    let decoded = decode_auth_id(&key, &auth_id).unwrap();
    assert_eq!(
        decoded,
        AuthIdData {
            time: 1_700_000_000,
            random: [0x11, 0x22, 0x33, 0x44],
            checksum: 0x799b_13eb,
        }
    );

    assert_eq!(validate_auth_id_time(1_700_000_000, 1_700_000_000), Ok(()));
    assert_eq!(validate_auth_id_time(1_700_000_120, 1_700_000_000), Ok(()));
    assert_eq!(validate_auth_id_time(1_699_999_880, 1_700_000_000), Ok(()));
    assert_eq!(
        validate_auth_id_time(1_700_000_121, 1_700_000_000),
        Err(VmessError::AuthIdInvalidTime)
    );
    assert_eq!(
        validate_auth_id_time(1_699_999_879, 1_700_000_000),
        Err(VmessError::AuthIdInvalidTime)
    );
    assert_eq!(
        validate_auth_id_time(-1, 1_700_000_000),
        Err(VmessError::AuthIdNegativeTime)
    );
    assert_eq!(
        validate_auth_id_time(i64::MIN, 1_700_000_000),
        Err(VmessError::AuthIdNegativeTime)
    );

    let mut corrupted = auth_id;
    corrupted[0] ^= 0x01;
    assert_eq!(
        decode_auth_id(&key, &corrupted),
        Err(VmessError::AuthIdChecksumMismatch)
    );
    let mut wrong_key = key;
    wrong_key[0] ^= 0x80;
    assert!(decode_auth_id(&wrong_key, &auth_id).is_err());
}

#[test]
fn aead_request_header_vectors_match_go() {
    let key = array16(0..16);
    let auth_id = array16(0x10..0x20);
    let nonce: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let expected = hex_bytes(
        "101112131415161718191a1b1c1d1e1ffabbf94cf3bee955af2fdaf86e87d0c2187101020304050607088894195807afdcb02c08ef42398514d4ef18b501df2b7ebcdfbe8d",
    );
    assert_eq!(AUTH_ID_LEN, 16);
    assert_eq!(CONNECTION_NONCE_LEN, 8);

    let mut sealed = Vec::new();
    seal_aead_request_header(&key, &auth_id, &nonce, b"Test Header", &mut sealed).unwrap();
    assert_eq!(sealed, expected);

    let body = &sealed[AUTH_ID_LEN..];
    let (opened, consumed) = open_aead_request_header(&key, &auth_id, body).unwrap();
    assert_eq!(opened, b"Test Header");
    assert_eq!(consumed, body.len());
    assert_eq!(consumed, 53);

    for prefix in 0..body.len() {
        assert!(
            open_aead_request_header(&key, &auth_id, &body[..prefix]).is_err(),
            "AEAD header prefix {prefix} must not decode"
        );
    }
    for index in 0..body.len() {
        let mut mutated = body.to_vec();
        mutated[index] ^= 0x01;
        assert!(
            open_aead_request_header(&key, &auth_id, &mutated).is_err(),
            "AEAD header byte {index} mutation must fail"
        );
    }

    let mut output = vec![0x55];
    let oversized = vec![0u8; usize::from(u16::MAX) + 1];
    assert_eq!(
        seal_aead_request_header(&key, &auth_id, &nonce, &oversized, &mut output),
        Err(VmessError::HeaderTooLarge(usize::from(u16::MAX) + 1))
    );
    assert_eq!(output, [0x55]);

    let go_sealed = hex_bytes(
        "129fef23d1bde668005fc7bc10827392ef59109cfc8a402479a87b1b8b6ba6ebed7cafbc07a09cd9c1f4925327a2d92b6ebcdc95cf2a8dd998ac311964c4e03a06353882ce",
    );
    let go_auth_id: [u8; AUTH_ID_LEN] = go_sealed[..AUTH_ID_LEN].try_into().unwrap();
    let go_auth_data = decode_auth_id(&key, &go_auth_id).unwrap();
    assert!(go_auth_data.time > 0);
    let (opened, consumed) =
        open_aead_request_header(&key, &go_auth_id, &go_sealed[AUTH_ID_LEN..]).unwrap();
    assert_eq!(opened, b"Test Header");
    assert_eq!(consumed, go_sealed.len() - AUTH_ID_LEN);
}

#[test]
fn request_plaintext_header_vectors_match_go() {
    let header = domain_header();
    let padding = [0xde, 0xad, 0xbe];
    let expected = hex_bytes(
        "01000102030405060708090a0b0c0d0e0f202122232425262728292a2b2c2d2e2fab1c33000101bb020f7777772e6578616d706c652e636f6ddeadbec679eef9",
    );
    let mut encoded = Vec::new();
    encode_request_header_plain(&header, &padding, &mut encoded).unwrap();
    assert_eq!(encoded, expected);

    let mut with_trailing = expected.clone();
    with_trailing.extend_from_slice(b"body");
    let (decoded, consumed) = decode_request_header_plain(&with_trailing).unwrap();
    assert_eq!(consumed, expected.len());
    assert_eq!(&with_trailing[consumed..], b"body");
    assert_eq!(decoded, header);

    let mut roundtrip = Vec::new();
    encode_request_header_plain(&decoded, &padding, &mut roundtrip).unwrap();
    assert_eq!(roundtrip, expected);

    for prefix in 0..expected.len() {
        assert!(
            decode_request_header_plain(&expected[..prefix]).is_err(),
            "plain request prefix {prefix} must not decode"
        );
    }

    let mux_header = RequestHeader {
        version: VMESS_VERSION,
        body_iv: array16(0..16),
        body_key: array16(0x20..0x30),
        response_header: 0xab,
        option: RequestOption::from_bits(0x1c),
        security: SecurityType::ChaCha20Poly1305,
        command: RequestCommand::Mux,
        destination: tcp(Address::Domain("ignored.example".to_owned()), 9),
    };
    let mut mux_encoded = Vec::new();
    encode_request_header_plain(&mux_header, &[], &mut mux_encoded).unwrap();
    assert_eq!(
        mux_encoded,
        hex_bytes(
            "01000102030405060708090a0b0c0d0e0f202122232425262728292a2b2c2d2e2fab1c04000385cbed7c"
        )
    );
    let (mux_decoded, mux_consumed) = decode_request_header_plain(&mux_encoded).unwrap();
    assert_eq!(mux_consumed, mux_encoded.len());
    assert_eq!(mux_decoded.command, RequestCommand::Mux);
    assert_eq!(
        mux_decoded.destination,
        tcp(Address::Domain(MUX_DOMAIN.to_owned()), 0)
    );
    assert_eq!(mux_decoded.security, SecurityType::ChaCha20Poly1305);
    let mut mux_roundtrip = Vec::new();
    encode_request_header_plain(&mux_decoded, &[], &mut mux_roundtrip).unwrap();
    assert_eq!(mux_roundtrip, mux_encoded);

    let udp_header = RequestHeader {
        version: VMESS_VERSION,
        body_iv: [0u8; BODY_IV_LEN],
        body_key: [0u8; BODY_KEY_LEN],
        response_header: 0x01,
        option: RequestOption::NONE,
        security: SecurityType::Aes128Gcm,
        command: RequestCommand::Udp,
        destination: udp(ipv4(192, 0, 2, 1), 53),
    };
    let mut udp_encoded = Vec::new();
    encode_request_header_plain(&udp_header, &[], &mut udp_encoded).unwrap();
    assert_eq!(
        udp_encoded,
        hex_bytes(
            "0100000000000000000000000000000000000000000000000000000000000000000100030002003501c0000201d0d5a587"
        )
    );
    let (udp_decoded, udp_consumed) = decode_request_header_plain(&udp_encoded).unwrap();
    assert_eq!(udp_consumed, udp_encoded.len());
    assert_eq!(udp_decoded, udp_header);

    for (command, destination, padding) in [
        (
            RequestCommand::Tcp,
            tcp(ipv6("2001:db8::1"), 8443),
            vec![0x11u8; 15],
        ),
        (
            RequestCommand::Udp,
            udp(Address::Domain("entry.example.test".to_owned()), 5300),
            vec![],
        ),
        (
            RequestCommand::Tcp,
            tcp(ipv4(198, 51, 100, 7), 80),
            vec![0x22, 0x33],
        ),
    ] {
        let header = RequestHeader {
            command,
            destination: destination.clone(),
            ..domain_header()
        };
        let mut wire = Vec::new();
        encode_request_header_plain(&header, &padding, &mut wire).unwrap();
        let (decoded, consumed) = decode_request_header_plain(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, header);
        assert_eq!(decoded.destination, destination);
    }
}

#[test]
fn request_header_errors_and_aead_wrapper() {
    let header = domain_header();
    let padding = [0xde, 0xad, 0xbe];
    let expected_plain = hex_bytes(
        "01000102030405060708090a0b0c0d0e0f202122232425262728292a2b2c2d2e2fab1c33000101bb020f7777772e6578616d706c652e636f6ddeadbec679eef9",
    );

    let mut output = vec![0x55];
    let bad_version = RequestHeader {
        version: 2,
        ..header.clone()
    };
    assert_eq!(
        encode_request_header_plain(&bad_version, &padding, &mut output),
        Err(VmessError::InvalidVersion(2))
    );
    assert_eq!(output, [0x55]);

    for security in [SecurityType::Unknown, SecurityType::Auto] {
        let bad_security = RequestHeader {
            security,
            ..header.clone()
        };
        assert_eq!(
            encode_request_header_plain(&bad_security, &padding, &mut output),
            Err(VmessError::UnsupportedSecurity(security.as_u8()))
        );
        assert_eq!(output, [0x55]);
    }

    let mut too_much_padding = vec![0u8; 16];
    assert_eq!(
        encode_request_header_plain(&header, &too_much_padding, &mut output),
        Err(VmessError::PaddingTooLarge(16))
    );
    assert_eq!(output, [0x55]);
    too_much_padding.clear();

    let mismatched = RequestHeader {
        destination: udp(ipv4(192, 0, 2, 1), 53),
        ..header.clone()
    };
    assert_eq!(
        encode_request_header_plain(&mismatched, &[], &mut output),
        Err(VmessError::NetworkMismatch(Network::Udp))
    );
    assert_eq!(output, [0x55]);

    let long_domain = RequestHeader {
        destination: tcp(Address::Domain("a".repeat(256)), 443),
        ..header.clone()
    };
    assert_eq!(
        encode_request_header_plain(&long_domain, &[], &mut output),
        Err(VmessError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [0x55]);

    let mut bad = expected_plain.clone();
    bad[0] = 0;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::InvalidVersion(0))
    );

    let mut bad = expected_plain.clone();
    bad[36] = 1;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::InvalidReserved(1))
    );

    let mut bad = expected_plain.clone();
    bad[35] = 0x32;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::UnsupportedSecurity(2))
    );
    let mut bad = expected_plain.clone();
    bad[35] = 0x35;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::UnknownSecurityType(5))
    );

    let mut bad = expected_plain.clone();
    bad[37] = 9;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::UnknownCommand(9))
    );

    let mut bad = expected_plain.clone();
    bad[40] = 9;
    assert_eq!(
        decode_request_header_plain(&bad),
        Err(VmessError::Address(AddressError::Type(9)))
    );

    let mut bad = expected_plain.clone();
    let checksum_index = bad.len() - 5;
    bad[checksum_index] ^= 0x01;
    assert!(matches!(
        decode_request_header_plain(&bad),
        Err(VmessError::ChecksumMismatch { .. })
    ));

    let mut bad = expected_plain.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(matches!(
        decode_request_header_plain(&bad),
        Err(VmessError::ChecksumMismatch { .. })
    ));

    let key = array16(0..16);
    let auth_id = create_auth_id(&key, 1_700_000_000, [0x11, 0x22, 0x33, 0x44]);
    let nonce: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut wire = Vec::new();
    encode_request_header(&header, &key, &auth_id, &nonce, &padding, &mut wire).unwrap();
    assert_eq!(&wire[..AUTH_ID_LEN], &auth_id);
    assert_eq!(
        open_aead_request_header(&key, &auth_id, &wire[AUTH_ID_LEN..]).unwrap(),
        (expected_plain.clone(), expected_plain.len() + 16 + 18 + 8)
    );

    let mut with_trailing = wire.clone();
    with_trailing.extend_from_slice(b"body");
    let (decoded, consumed) = decode_request_header(&with_trailing, &key).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(consumed, wire.len());
    assert_eq!(&with_trailing[consumed..], b"body");

    for prefix in 0..wire.len() {
        assert!(
            decode_request_header(&wire[..prefix], &key).is_err(),
            "AEAD request prefix {prefix} must not decode"
        );
    }
    let mut wrong_key = key;
    wrong_key[0] ^= 0xff;
    assert!(decode_request_header(&wire, &wrong_key).is_err());
    for index in 0..wire.len() {
        let mut mutated = wire.clone();
        mutated[index] ^= 0x01;
        assert!(
            decode_request_header(&mutated, &key).is_err(),
            "AEAD request byte {index} mutation must fail"
        );
    }

    let mut output = vec![0x55];
    assert_eq!(
        encode_request_header(&bad_version, &key, &auth_id, &nonce, &padding, &mut output),
        Err(VmessError::InvalidVersion(2))
    );
    assert_eq!(output, [0x55]);

    let go_wire = hex_bytes(
        "09b856f999e7e02cec40a1bb3defbb67e055e26917314e1e58c4e737ec15fd3de5720e134de4b6413f1792c64c35869c752b2580e090b69fe4779f6c773bac85b9bf29ffb02e20ce15a02eb2f6fbf9f02f4dcdaefa7c2bae1361a46b60337af1645aae4c642dfdd6b74e15d94c503720e9a856963196fd8a6fad",
    );
    let go_cmd_key = cmd_key(&Uuid::parse(UUID_TEXT).unwrap());
    let go_auth_id: [u8; AUTH_ID_LEN] = go_wire[..AUTH_ID_LEN].try_into().unwrap();
    decode_auth_id(&go_cmd_key, &go_auth_id).unwrap();
    let (go_header, go_consumed) = decode_request_header(&go_wire, &go_cmd_key).unwrap();
    assert_eq!(go_consumed, go_wire.len());
    assert_eq!(go_header, header);
}

#[test]
fn response_header_codecs_match_go() {
    let response_key = array16(0x30..0x40);
    let response_iv = array16(0x40..0x50);
    let header = ResponseHeader {
        response_header: 0xab,
        option: ResponseOption::CONNECTION_REUSE,
    };

    let mut plain = Vec::new();
    encode_response_header_plain(&header, &mut plain);
    assert_eq!(plain, hex_bytes("ab010000"));

    let mut with_trailing = plain.clone();
    with_trailing.extend_from_slice(b"tail");
    let (decoded_plain, consumed) = decode_response_header_plain(&with_trailing, 0xab).unwrap();
    assert_eq!(decoded_plain, header);
    assert_eq!(consumed, 4);
    assert_eq!(&with_trailing[consumed..], b"tail");

    let custom_command = hex_bytes("ab010502aabbcc");
    let (decoded, consumed) = decode_response_header_plain(&custom_command, 0xab).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(consumed, 6);
    assert_eq!(
        decode_response_header_plain(&custom_command[..5], 0xab),
        Err(VmessError::Truncated)
    );
    assert_eq!(
        decode_response_header_plain(&plain, 0x00),
        Err(VmessError::ResponseHeaderMismatch {
            expected: 0x00,
            actual: 0xab,
        })
    );

    let expected =
        hex_bytes("ce855320aaeaec81033f390ad81c61b7fd7e573a61d828755979cb88ef79285193600cbcdefa");
    let mut encoded = Vec::new();
    encode_response_header(&header, &response_key, &response_iv, &mut encoded).unwrap();
    assert_eq!(encoded, expected);

    let mut with_trailing = expected.clone();
    with_trailing.extend_from_slice(b"body");
    let (decoded, consumed) =
        decode_response_header(&with_trailing, &response_key, &response_iv, 0xab).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(consumed, expected.len());
    assert_eq!(&with_trailing[consumed..], b"body");

    for prefix in 0..expected.len() {
        assert!(
            decode_response_header(&expected[..prefix], &response_key, &response_iv, 0xab).is_err(),
            "response header prefix {prefix} must not decode"
        );
    }
    assert_eq!(
        decode_response_header(&expected, &response_key, &response_iv, 0x00),
        Err(VmessError::ResponseHeaderMismatch {
            expected: 0x00,
            actual: 0xab,
        })
    );
    let mut wrong_key = response_key;
    wrong_key[0] ^= 0x01;
    assert_eq!(
        decode_response_header(&expected, &wrong_key, &response_iv, 0xab),
        Err(VmessError::Aead("response header length"))
    );
    let mut wrong_iv = response_iv;
    wrong_iv[0] ^= 0x01;
    assert_eq!(
        decode_response_header(&expected, &response_key, &wrong_iv, 0xab),
        Err(VmessError::Aead("response header length"))
    );
    for index in 0..expected.len() {
        let mut mutated = expected.clone();
        mutated[index] ^= 0x01;
        assert!(
            decode_response_header(&mutated, &response_key, &response_iv, 0xab).is_err(),
            "response header byte {index} mutation must fail"
        );
    }
}

#[test]
fn enums_and_options_match_go_constants() {
    assert_eq!(SecurityType::Unknown.as_u8(), 0);
    assert_eq!(SecurityType::Auto.as_u8(), 2);
    assert_eq!(SecurityType::Aes128Gcm.as_u8(), 3);
    assert_eq!(SecurityType::ChaCha20Poly1305.as_u8(), 4);
    assert!(!SecurityType::Unknown.is_supported());
    assert!(!SecurityType::Auto.is_supported());
    assert!(SecurityType::Aes128Gcm.is_supported());
    assert!(SecurityType::ChaCha20Poly1305.is_supported());
    for (byte, security) in [
        (0, SecurityType::Unknown),
        (2, SecurityType::Auto),
        (3, SecurityType::Aes128Gcm),
        (4, SecurityType::ChaCha20Poly1305),
    ] {
        assert_eq!(SecurityType::try_from(byte), Ok(security));
    }
    for byte in [1, 5, 0xff] {
        assert_eq!(
            SecurityType::try_from(byte),
            Err(VmessError::UnknownSecurityType(byte))
        );
    }

    assert_eq!(RequestCommand::Tcp.as_u8(), 1);
    assert_eq!(RequestCommand::Udp.as_u8(), 2);
    assert_eq!(RequestCommand::Mux.as_u8(), 3);
    assert_eq!(RequestCommand::Tcp.network(), Network::Tcp);
    assert_eq!(RequestCommand::Udp.network(), Network::Udp);
    assert_eq!(RequestCommand::Mux.network(), Network::Tcp);
    assert!(RequestCommand::Mux.is_mux());
    assert!(!RequestCommand::Tcp.is_mux());
    assert_eq!(RequestCommand::try_from(1), Ok(RequestCommand::Tcp));
    assert_eq!(RequestCommand::try_from(2), Ok(RequestCommand::Udp));
    assert_eq!(RequestCommand::try_from(3), Ok(RequestCommand::Mux));
    for byte in [0, 4, 100] {
        assert_eq!(
            RequestCommand::try_from(byte),
            Err(VmessError::UnknownCommand(byte))
        );
    }

    assert!(RequestOption::NONE.is_empty());
    assert_eq!(RequestOption::CHUNK_STREAM.bits(), 0x01);
    assert_eq!(RequestOption::CHUNK_MASKING.bits(), 0x04);
    assert_eq!(RequestOption::GLOBAL_PADDING.bits(), 0x08);
    assert_eq!(RequestOption::AUTHENTICATED_LENGTH.bits(), 0x10);
    let mut option = RequestOption::CHUNK_MASKING | RequestOption::GLOBAL_PADDING;
    assert_eq!(option.bits(), 0x0c);
    assert!(option.contains(RequestOption::CHUNK_MASKING));
    assert!(!option.contains(RequestOption::AUTHENTICATED_LENGTH));
    option.insert(RequestOption::AUTHENTICATED_LENGTH);
    assert_eq!(option.bits(), 0x1c);
    option.remove(RequestOption::GLOBAL_PADDING);
    assert_eq!(option.bits(), 0x14);
    assert_eq!(RequestOption::from(0x1c).bits(), 0x1c);

    assert_eq!(ResponseOption::CONNECTION_REUSE.bits(), 0x01);
    assert!(ResponseOption::from_bits(0x01).contains(ResponseOption::CONNECTION_REUSE));
    assert_eq!(ResponseOption::from(0x03).bits(), 0x03);
}

#[test]
fn decoders_never_panic_on_untrusted_input() {
    let key = array16(0..16);
    let response_key = array16(0x30..0x40);
    let response_iv = array16(0x40..0x50);
    let mut state = 0x0fed_cba9_8765_4321u64;
    let mut next_byte = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 32) as u8
    };

    for length in 0..=512 {
        let bytes: Vec<u8> = (0..length).map(|_| next_byte()).collect();
        let _ = decode_request_header_plain(&bytes);
        let _ = decode_request_header(&bytes, &key);
        let _ = decode_response_header_plain(&bytes, bytes.first().copied().unwrap_or(0));
        let _ = decode_response_header(&bytes, &response_key, &response_iv, 0);
        let mut plain = PlainChunkSizeParser::new();
        let _ = plain.decode(&bytes);
        let mut shake = ShakeSizeParser::new(&bytes);
        let _ = shake.decode(&bytes);
        let _ = shake.next_padding_len();
    }

    let plain = hex_bytes(
        "01000102030405060708090a0b0c0d0e0f202122232425262728292a2b2c2d2e2fab1c33000101bb020f7777772e6578616d706c652e636f6ddeadbec679eef9",
    );
    let response =
        hex_bytes("ce855320aaeaec81033f390ad81c61b7fd7e573a61d828755979cb88ef79285193600cbcdefa");
    for original in [&plain, &response] {
        for index in 0..original.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut mutated = original.clone();
                mutated[index] ^= mask;
                let _ = decode_request_header_plain(&mutated);
                let _ = decode_request_header(&mutated, &key);
                let _ = decode_response_header(&mutated, &response_key, &response_iv, 0xab);
            }
        }
    }
}
