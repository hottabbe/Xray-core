use serde_json::Value;
use xrustcore_util::{Uuid, base64};

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn uuid_and_base64_match_go_wire_vectors() {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../testdata/golden/wire/vectors.json"
    ))
    .unwrap();
    let mut matched = 0;
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let input = &vector["input"];
        let output = &vector["output"];
        let bytes = || hex_bytes(vector["hex"].as_str().unwrap());
        match name {
            name if name.starts_with("uuid/") => {
                let id = Uuid::parse_xray(input["text"].as_str().unwrap()).unwrap();
                assert_eq!(id.as_bytes().as_slice(), bytes(), "{name}");
                assert_eq!(id.to_string(), output["uuid"], "{name}");
            }
            "base64/encode" => {
                let data = hex_bytes(input["payload_hex"].as_str().unwrap());
                let encoded = base64::encode_xray(&data, false).unwrap();
                assert_eq!(encoded.as_bytes(), bytes());
                assert_eq!(encoded, output["text"]);
            }
            "base64/decode-prefixed" | "base64/decode-bare" => {
                let value = input["text"].as_str().unwrap();
                assert_eq!(
                    base64::decode_xray(value, false, 4).unwrap(),
                    bytes(),
                    "{name}"
                );
            }
            _ => continue,
        }
        matched += 1;
    }
    assert_eq!(matched, 7);
}
