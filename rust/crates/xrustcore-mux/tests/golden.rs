use serde::Deserialize;
use xrustcore_mux::xudp::{self, XudpPacketWriter};
use xrustcore_mux::{FrameMetadata, FrameOption, SessionStatus, decode_frame, encode_frame};
use xrustcore_net::Destination;

#[derive(Deserialize)]
struct Vector {
    name: String,
    input: Input,
    hex: String,
    output: Option<Output>,
}

#[derive(Deserialize)]
struct Input {
    session_id: Option<u16>,
    status: Option<u8>,
    option: Option<u8>,
    destination: Option<String>,
    global_id_hex: Option<String>,
    initial_destination: Option<String>,
    packet_destination: Option<String>,
    payload_hex: Option<String>,
}

#[derive(Deserialize)]
struct Output {
    session_id: Option<u16>,
    status: Option<u8>,
    option: Option<u8>,
    destination: Option<String>,
    global_id_hex: Option<String>,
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

#[test]
fn golden_mux_and_xudp_vectors_match_go_oracle() {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/golden/wire/vectors.json"
    )))
    .unwrap();
    let mut mux_vectors = 0;
    let mut xudp_vectors = 0;

    for vector in vectors {
        if vector.name.starts_with("mux.cool/") {
            mux_vectors += 1;
            let input = vector.input;
            let metadata = FrameMetadata {
                session_id: input.session_id.unwrap(),
                status: SessionStatus::try_from(input.status.unwrap()).unwrap(),
                option: FrameOption::from_bits(input.option.unwrap()).unwrap(),
                target: input.destination.map(|text| text.parse().unwrap()),
                global_id: None,
                endpoints: None,
            };
            let expected = hex_bytes(&vector.hex);
            let mut encoded = Vec::new();
            encode_frame(&metadata, None, &mut encoded).unwrap();
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut with_trailing = expected.clone();
            with_trailing.extend_from_slice(b"next");
            let decoded = decode_frame(&with_trailing, false).unwrap();
            assert_eq!(decoded.metadata, metadata, "decode {}", vector.name);
            assert_eq!(decoded.payload, None);
            assert_eq!(decoded.consumed, expected.len());
            assert_eq!(&with_trailing[decoded.consumed..], b"next");

            let mut roundtrip = Vec::new();
            encode_frame(&decoded.metadata, decoded.payload, &mut roundtrip).unwrap();
            assert_eq!(roundtrip, expected, "roundtrip {}", vector.name);

            for prefix in 0..expected.len() {
                assert!(
                    decode_frame(&expected[..prefix], false).is_err(),
                    "{} prefix {prefix}",
                    vector.name
                );
            }
        } else if vector.name.starts_with("xudp/") {
            xudp_vectors += 1;
            let input = vector.input;
            let payload = hex_bytes(input.payload_hex.as_deref().unwrap());
            let target = input
                .packet_destination
                .as_deref()
                .map(|text| text.parse::<Destination>().unwrap());
            let expected = hex_bytes(&vector.hex);
            let initial = input
                .initial_destination
                .as_deref()
                .unwrap_or("udp:dns.test:53")
                .parse::<Destination>()
                .unwrap();
            let global_id: [u8; 8] = match input.global_id_hex.as_deref() {
                Some(text) => hex_bytes(text).as_slice().try_into().unwrap(),
                None => [0u8; 8],
            };
            let mut writer = XudpPacketWriter::new(initial, global_id);
            if !vector.name.ends_with("/new") {
                let mut warmup = Vec::new();
                writer.write_packet(None, b"warmup", &mut warmup).unwrap();
            }
            let mut encoded = Vec::new();
            writer
                .write_packet(target.as_ref(), &payload, &mut encoded)
                .unwrap();
            assert_eq!(encoded, expected, "encode {}", vector.name);

            let mut with_trailing = expected.clone();
            with_trailing.extend_from_slice(b"tail");
            let decoded = decode_frame(&with_trailing, false).unwrap();
            assert_eq!(decoded.consumed, expected.len());
            assert_eq!(&with_trailing[decoded.consumed..], b"tail");
            assert_eq!(decoded.payload, Some(payload.as_slice()));

            let output = vector.output.unwrap();
            assert_eq!(Some(decoded.metadata.session_id), output.session_id);
            assert_eq!(Some(decoded.metadata.status.as_u8()), output.status);
            assert_eq!(Some(decoded.metadata.option.bits()), output.option);
            assert_eq!(
                decoded.metadata.target.as_ref().map(|d| d.to_string()),
                output.destination
            );
            assert_eq!(
                decoded.metadata.global_id.map(|id| hex_string(&id)),
                output.global_id_hex
            );

            let mut roundtrip = Vec::new();
            encode_frame(&decoded.metadata, decoded.payload, &mut roundtrip).unwrap();
            assert_eq!(roundtrip, expected, "roundtrip {}", vector.name);
            assert_eq!(xudp::decode_packet(&expected).unwrap(), decoded);

            for prefix in 0..expected.len() {
                assert!(
                    decode_frame(&expected[..prefix], false).is_err(),
                    "{} prefix {prefix}",
                    vector.name
                );
            }
        }
    }

    assert_eq!(mux_vectors, 5);
    assert_eq!(xudp_vectors, 3);
}
