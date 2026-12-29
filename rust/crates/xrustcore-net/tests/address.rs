use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Deserialize;
use xrustcore_net::{Address, AddressCodec, AddressError, Destination, Endpoints, Network, Port};

#[derive(Deserialize)]
struct Vector {
    name: String,
    input: VectorFields,
    hex: String,
    output: Option<VectorFields>,
}

#[derive(Deserialize)]
struct VectorFields {
    destination: Option<String>,
}

fn hex_bytes(s: &str) -> Vec<u8> {
    let (pairs, remainder) = s.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn address_vectors_match_go_oracle_in_both_directions() {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!(
        "../../../../testdata/golden/wire/vectors.json"
    ))
    .unwrap();
    let mut matched = 0;
    for vector in vectors {
        let codec = if vector.name.starts_with("address/socks/") {
            AddressCodec::Socks
        } else if vector.name.starts_with("address/vless-vmess/") {
            AddressCodec::Xray
        } else {
            assert!(
                !vector.name.starts_with("address/"),
                "unknown vector {}",
                vector.name
            );
            continue;
        };
        matched += 1;
        let destination: Destination = vector.input.destination.unwrap().parse().unwrap();
        let mut bytes = Vec::new();
        codec
            .encode(&destination.address, destination.port, &mut bytes)
            .unwrap();
        assert_eq!(bytes, hex_bytes(&vector.hex), "{}", vector.name);
        for prefix in 0..bytes.len() {
            assert_eq!(
                codec.decode(&bytes[..prefix]),
                Err(AddressError::Truncated),
                "{}",
                vector.name
            );
        }
        bytes.extend_from_slice(b"trailing");
        let (address, port, consumed) = codec.decode(&bytes).unwrap();
        assert_eq!(&bytes[consumed..], b"trailing");
        assert_eq!(
            Destination::new(destination.network, address, port)
                .unwrap()
                .to_string(),
            vector.output.unwrap().destination.unwrap()
        );
    }
    assert_eq!(matched, 8);
}

#[test]
fn destination_text_and_json() {
    let examples = [
        ("localhost:0", "tcp:localhost:0"),
        ("udp://[::1]:65535", "udp:[::1]:65535"),
        ("tcp://[::ffff:1.2.3.4]:443", "tcp:1.2.3.4:443"),
        ("tcp:[::192.0.2.1]:443", "tcp:[::c000:201]:443"),
        ("tcp::", "tcp:0.0.0.0:0"),
        ("unix:///run/xray.sock", "unix:/run/xray.sock"),
        ("unix:@xray", "unix:@xray"),
        ("unix:/run/a://b", "unix:/run/a://b"),
    ];
    let endpoints: Endpoints = examples
        .iter()
        .map(|(input, canonical)| {
            let endpoint: Destination = input.parse().unwrap();
            assert_eq!(endpoint.to_string(), *canonical);
            endpoint
        })
        .collect();
    let json = serde_json::to_string(&endpoints).unwrap();
    assert_eq!(serde_json::from_str::<Endpoints>(&json).unwrap(), endpoints);
    let mapped = r#"{"network":"udp","address":"::ffff:1.2.3.4","port":53}"#;
    assert_eq!(
        serde_json::from_str::<Destination>(mapped)
            .unwrap()
            .to_string(),
        "udp:1.2.3.4:53"
    );
    let invalid = r#"{"network":"unix","address":"1.2.3.4","port":42}"#;
    assert!(serde_json::from_str::<Destination>(invalid).is_err());
    assert!(serde_json::from_str::<Port>("65536").is_err());
    assert_eq!("udp".parse::<Network>(), Ok(Network::Udp));
}

#[test]
fn rejects_malformed_endpoint_strings() {
    for text in [
        "",
        "host",
        "host:-1",
        "host:65536",
        "host:+1",
        "::1:80",
        "[::1:80",
        "[]:80",
        "bad domain:80",
        "https://host:80",
        "unix:",
        "unix:/a\0b",
        "[::1%eth0]:80",
    ] {
        assert!(text.parse::<Destination>().is_err(), "{text:?}");
    }
}

#[test]
fn wire_domain_boundaries_and_errors() {
    for (codec, unknown, zero, invalid) in [
        (
            AddressCodec::Socks,
            &[2][..],
            &[3, 0, 0, 0][..],
            &[3, 1, 0xff, 0, 0][..],
        ),
        (
            AddressCodec::Xray,
            &[0, 0, 4][..],
            &[0, 0, 2, 0][..],
            &[0, 0, 2, 1, 0xff][..],
        ),
    ] {
        assert!(matches!(codec.decode(unknown), Err(AddressError::Type(_))));
        assert_eq!(codec.decode(zero), Err(AddressError::Address));
        assert_eq!(codec.decode(invalid), Err(AddressError::Address));
        let port = Port::new(u16::MAX);
        let mut output = vec![0x42];
        for (domain, error) in [
            ("x".repeat(256), AddressError::DomainLength),
            ("bad/name".to_owned(), AddressError::Address),
            (String::new(), AddressError::Address),
        ] {
            assert_eq!(
                codec.encode(&Address::Domain(domain), port, &mut output),
                Err(error)
            );
            assert_eq!(output, [0x42]);
        }
        assert_eq!(
            codec.encode(&Address::unix("/tmp/socket").unwrap(), port, &mut output),
            Err(AddressError::Family)
        );
        let domain = Address::Domain("x".repeat(255));
        codec.encode(&domain, port, &mut output).unwrap();
        assert_eq!(codec.decode(&output[1..]), Ok((domain, port, 259)));
    }
}

#[test]
fn normalizes_wire_ip_literals_even_in_other_address_families() {
    let port = Port::new(1);
    let mapped = "::ffff:192.0.2.3".parse::<Ipv6Addr>().unwrap();
    let ipv4 = Address::Ipv4(Ipv4Addr::new(192, 0, 2, 3));
    let mut wire = vec![4];
    wire.extend_from_slice(&mapped.octets());
    wire.extend_from_slice(&[0, 1]);
    assert_eq!(
        AddressCodec::Socks.decode(&wire),
        Ok((ipv4.clone(), port, 19))
    );
    wire.clear();
    AddressCodec::Socks
        .encode(&Address::Ipv6(mapped), port, &mut wire)
        .unwrap();
    assert_eq!(wire, [1, 192, 0, 2, 3, 0, 1]);
    assert_eq!(
        AddressCodec::Xray.decode(b"\0\x01\x02\x09192.0.2.3"),
        Ok((ipv4, port, 13))
    );
}
