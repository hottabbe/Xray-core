use serde::Deserialize;
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proxy::vless::{
    Addons, MAX_UDP_PAYLOAD, RequestCommand, RequestHeader, ResponseHeader, Uuid, VLESS_VERSION,
    VlessError, XRV_FLOW, decode_request_header, decode_response_header, decode_udp_packet,
    encode_request_header, encode_response_header, encode_udp_packet,
};

#[derive(Deserialize)]
struct Vector {
    name: String,
    input: Input,
    hex: String,
}

#[derive(Deserialize)]
struct Input {
    version: Option<u8>,
    uuid: Option<String>,
    command: Option<u8>,
    flow: Option<String>,
    destination: Option<String>,
    payloads_hex: Option<Vec<String>>,
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

fn decode_udp_stream(input: &[u8]) -> Result<Vec<Vec<u8>>, VlessError> {
    let mut rest = input;
    let mut packets = Vec::new();
    while !rest.is_empty() {
        let (payload, consumed) = decode_udp_packet(rest)?;
        assert!(consumed > 0);
        packets.push(payload.to_vec());
        rest = &rest[consumed..];
    }
    Ok(packets)
}

#[test]
fn golden_vless_vectors_match_go_oracle() {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/golden/wire/vectors.json"
    )))
    .unwrap();
    let mut requests = 0;
    let mut responses = 0;
    let mut udp = 0;

    for vector in vectors {
        if !vector.name.starts_with("vless/") {
            continue;
        }
        let input = vector.input;
        let expected = hex_bytes(&vector.hex);
        if vector.name.starts_with("vless/request/") {
            requests += 1;
            let version = input.version.unwrap();
            let uuid = Uuid::parse(input.uuid.as_deref().unwrap()).unwrap();
            let command = RequestCommand::try_from(input.command.unwrap()).unwrap();
            let addons = Addons {
                flow: input.flow.unwrap_or_default(),
                seed: Vec::new(),
            };
            let destination = match input.destination.as_deref() {
                Some(text) => text.parse::<Destination>().unwrap(),
                None => match command {
                    RequestCommand::Mux => Destination::new(
                        Network::Tcp,
                        Address::Domain("v1.mux.cool".to_owned()),
                        Port::default(),
                    )
                    .unwrap(),
                    RequestCommand::Rvs => Destination::new(
                        Network::Tcp,
                        Address::Domain("v1.rvs.cool".to_owned()),
                        Port::default(),
                    )
                    .unwrap(),
                    _ => panic!("{} is missing a destination", vector.name),
                },
            };
            let header = RequestHeader {
                version,
                uuid,
                addons,
                command,
                destination,
            };
            let mut encoded = Vec::new();
            encode_request_header(&header, &mut encoded).unwrap();
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut with_trailing = expected.clone();
            with_trailing.extend_from_slice(b"body");
            let (decoded, consumed) = decode_request_header(&with_trailing).unwrap();
            assert_eq!(consumed, expected.len(), "consumed {}", vector.name);
            assert_eq!(&with_trailing[consumed..], b"body", "{}", vector.name);
            assert_eq!(decoded, header, "decode {}", vector.name);

            let mut roundtrip = Vec::new();
            encode_request_header(&decoded, &mut roundtrip).unwrap();
            assert_eq!(roundtrip, expected, "roundtrip {}", vector.name);

            for prefix in 0..expected.len() {
                assert!(
                    decode_request_header(&expected[..prefix]).is_err(),
                    "{} prefix {prefix} ({})",
                    vector.name,
                    hex_string(&expected[..prefix])
                );
            }
        } else if vector.name.starts_with("vless/response/") {
            responses += 1;
            let version = input.version.unwrap();
            let header = ResponseHeader {
                version,
                addons: Addons {
                    flow: input.flow.unwrap_or_default(),
                    seed: Vec::new(),
                },
            };
            let mut encoded = Vec::new();
            encode_response_header(&header, &mut encoded).unwrap();
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut with_trailing = expected.clone();
            with_trailing.extend_from_slice(b"body");
            let (decoded, consumed) = decode_response_header(&with_trailing, version).unwrap();
            assert_eq!(consumed, expected.len(), "consumed {}", vector.name);
            assert_eq!(&with_trailing[consumed..], b"body", "{}", vector.name);
            assert_eq!(decoded, header, "decode {}", vector.name);

            let mut roundtrip = Vec::new();
            encode_response_header(&decoded, &mut roundtrip).unwrap();
            assert_eq!(roundtrip, expected, "roundtrip {}", vector.name);

            for prefix in 0..expected.len() {
                assert!(
                    decode_response_header(&expected[..prefix], version).is_err(),
                    "{} prefix {prefix}",
                    vector.name
                );
            }
        } else if vector.name.starts_with("vless/udp/") {
            udp += 1;
            let payloads: Vec<Vec<u8>> = input
                .payloads_hex
                .unwrap()
                .into_iter()
                .map(|hex| hex_bytes(&hex))
                .collect();
            let mut encoded = Vec::new();
            for payload in &payloads {
                encode_udp_packet(payload, &mut encoded).unwrap();
            }
            assert_eq!(encoded, expected, "encode {}", vector.name);

            assert_eq!(decode_udp_stream(&expected).unwrap(), payloads);
            for prefix in 0..expected.len() {
                if let Ok(decoded) = decode_udp_stream(&expected[..prefix]) {
                    assert_ne!(
                        decoded, payloads,
                        "prefix {prefix} unexpectedly decoded the whole stream"
                    );
                }
            }
            let mut offset = 0usize;
            for payload in &payloads {
                let mut packet = Vec::new();
                encode_udp_packet(payload, &mut packet).unwrap();
                for prefix in 0..packet.len() {
                    assert!(
                        decode_udp_packet(&packet[..prefix]).is_err(),
                        "{} packet prefix {prefix}",
                        vector.name
                    );
                }
                offset += packet.len();
            }
            assert_eq!(offset, expected.len());

            let mut with_trailing = expected.clone();
            with_trailing.extend_from_slice(b"tail");
            let mut rest = &with_trailing[..];
            for payload in &payloads {
                let (decoded, consumed) = decode_udp_packet(rest).unwrap();
                assert_eq!(decoded, payload);
                rest = &rest[consumed..];
            }
            assert_eq!(rest, b"tail");
        } else {
            panic!("unexpected VLESS vector {}", vector.name);
        }
    }

    assert_eq!(requests, 4);
    assert_eq!(responses, 1);
    assert_eq!(udp, 1);
}

#[test]
fn rejects_invalid_headers_addons_and_udp_packets() {
    let uuid = Uuid::parse("7ac4c931-134f-4380-930d-e3b003600b29").unwrap();
    let destination: Destination = "tcp:entry.test:443".parse().unwrap();
    let base = RequestHeader {
        version: VLESS_VERSION,
        uuid,
        addons: Addons::default(),
        command: RequestCommand::Tcp,
        destination,
    };
    let mut valid = Vec::new();
    encode_request_header(&base, &mut valid).unwrap();

    let mut bad = valid.clone();
    bad[0] = 1;
    assert_eq!(
        decode_request_header(&bad),
        Err(VlessError::InvalidVersion(1))
    );

    let mut output = vec![0x55];
    let bad_version = RequestHeader {
        version: 1,
        ..base.clone()
    };
    assert_eq!(
        encode_request_header(&bad_version, &mut output),
        Err(VlessError::InvalidVersion(1))
    );
    assert_eq!(output, [0x55]);

    let mut bad = valid.clone();
    bad[18] = 5;
    assert_eq!(
        decode_request_header(&bad),
        Err(VlessError::UnknownCommand(5))
    );

    let mut output = vec![7];
    let oversized_addons = RequestHeader {
        addons: Addons {
            flow: XRV_FLOW.to_owned(),
            seed: vec![0; 300],
        },
        ..base.clone()
    };
    assert!(matches!(
        encode_request_header(&oversized_addons, &mut output),
        Err(VlessError::AddonsTooLarge(length)) if length > 255
    ));
    assert_eq!(output, [7]);

    let mut truncated_addons = vec![VLESS_VERSION];
    truncated_addons.extend_from_slice(uuid.as_bytes());
    truncated_addons.extend_from_slice(&[5, 0x0a]);
    assert_eq!(
        decode_request_header(&truncated_addons),
        Err(VlessError::Truncated)
    );

    let mut invalid_addons = vec![VLESS_VERSION];
    invalid_addons.extend_from_slice(uuid.as_bytes());
    invalid_addons.extend_from_slice(&[1, 0x0a]);
    assert!(matches!(
        decode_request_header(&invalid_addons),
        Err(VlessError::Addons(_))
    ));

    let long_domain = RequestHeader {
        destination: Destination::new(
            Network::Tcp,
            Address::Domain("a".repeat(256)),
            Port::new(443),
        )
        .unwrap(),
        ..base.clone()
    };
    let mut output = vec![9];
    assert_eq!(
        encode_request_header(&long_domain, &mut output),
        Err(VlessError::Address(AddressError::DomainLength))
    );
    assert_eq!(output, [9]);

    let mut bad_address = vec![VLESS_VERSION];
    bad_address.extend_from_slice(uuid.as_bytes());
    bad_address.extend_from_slice(&[0, 1, 0x01, 0xbb, 9]);
    assert_eq!(
        decode_request_header(&bad_address),
        Err(VlessError::Address(AddressError::Type(9)))
    );

    let mismatched = RequestHeader {
        destination: "udp:192.0.2.1:53".parse().unwrap(),
        ..base.clone()
    };
    assert!(matches!(
        encode_request_header(&mismatched, &mut Vec::new()),
        Err(VlessError::NetworkMismatch(Network::Udp))
    ));

    let response = ResponseHeader {
        version: VLESS_VERSION,
        addons: Addons::default(),
    };
    let mut encoded_response = Vec::new();
    encode_response_header(&response, &mut encoded_response).unwrap();
    assert_eq!(encoded_response, [0, 0]);
    assert_eq!(
        decode_response_header(&encoded_response, 1),
        Err(VlessError::VersionMismatch {
            expected: 1,
            actual: 0,
        })
    );
    assert_eq!(
        decode_response_header(&[1, 0], 1),
        Err(VlessError::InvalidVersion(1))
    );
    let mut output = vec![3];
    let bad_response = ResponseHeader {
        version: 1,
        addons: Addons::default(),
    };
    assert_eq!(
        encode_response_header(&bad_response, &mut output),
        Err(VlessError::InvalidVersion(1))
    );
    assert_eq!(output, [3]);

    let mut output = vec![4];
    assert_eq!(
        encode_udp_packet(&[], &mut output),
        Err(VlessError::EmptyUdpPacket)
    );
    assert_eq!(output, [4]);

    let max_payload = vec![0xab; MAX_UDP_PAYLOAD];
    let mut encoded = Vec::new();
    encode_udp_packet(&max_payload, &mut encoded).unwrap();
    assert_eq!(encoded.len(), MAX_UDP_PAYLOAD + 2);
    let (decoded, consumed) = decode_udp_packet(&encoded).unwrap();
    assert_eq!(decoded, max_payload);
    assert_eq!(consumed, encoded.len());

    let too_big = vec![0u8; MAX_UDP_PAYLOAD + 1];
    assert_eq!(
        encode_udp_packet(&too_big, &mut output),
        Err(VlessError::UdpPacketTooLarge(MAX_UDP_PAYLOAD + 1))
    );
    assert_eq!(output, [4]);

    assert_eq!(
        decode_udp_packet(&[0xff, 0xff, 1, 2, 3]),
        Err(VlessError::Truncated)
    );
    assert_eq!(decode_udp_packet(&[0]), Err(VlessError::Truncated));
    assert_eq!(decode_udp_packet(&[0, 0]), Ok((&[][..], 2)));

    let dropped_flow = RequestHeader {
        addons: Addons {
            flow: "other-flow".to_owned(),
            seed: vec![1, 2, 3],
        },
        ..base.clone()
    };
    let mut encoded = Vec::new();
    encode_request_header(&dropped_flow, &mut encoded).unwrap();
    let (decoded, consumed) = decode_request_header(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded.addons, Addons::default());

    let vision_with_seed = RequestHeader {
        addons: Addons {
            flow: XRV_FLOW.to_owned(),
            seed: vec![1, 2, 3],
        },
        ..base
    };
    let mut encoded = Vec::new();
    encode_request_header(&vision_with_seed, &mut encoded).unwrap();
    let (decoded, consumed) = decode_request_header(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded.addons, vision_with_seed.addons);
}

#[test]
fn uuid_parsing_and_formatting_match_xray_text_forms() {
    let canonical = "7AC4C931-134F-4380-930D-E3B003600B29";
    let compact = "7ac4c931134f4380930de3b003600b29";
    let parsed = Uuid::parse(canonical).unwrap();
    assert_eq!(parsed, Uuid::parse(compact).unwrap());
    assert_eq!(parsed.as_bytes(), &hex_bytes(compact)[..]);
    assert_eq!(parsed.to_string(), "7ac4c931-134f-4380-930d-e3b003600b29");
    assert_eq!(Uuid::parse(&parsed.to_string()).unwrap(), parsed);
    assert_eq!(Uuid::from_bytes(parsed.into_bytes()), parsed);
    for invalid in [
        "",
        "7ac4c931",
        "7ac4c931134f4380930de3b003600b2z",
        "7ac4c931-134f4380-930d-e3b003600b29aa",
        "7ac4c931-134f-4380-930d-e3b003600b2",
    ] {
        assert!(Uuid::parse(invalid).is_err(), "{invalid:?}");
    }
}
