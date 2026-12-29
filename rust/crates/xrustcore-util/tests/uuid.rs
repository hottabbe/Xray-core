use std::collections::HashSet;

use xrustcore_util::{Uuid, fill_random, random_bytes};

const CANONICAL: &str = "2418d087-648d-4990-86e8-19dca1d006d3";
const COMPACT: &str = "2418d087648d499086e819dca1d006d3";

#[test]
fn uuid_text_and_wire_bytes_round_trip() {
    let bytes = [
        0x24, 0x18, 0xd0, 0x87, 0x64, 0x8d, 0x49, 0x90, 0x86, 0xe8, 0x19, 0xdc, 0xa1, 0xd0, 0x06,
        0xd3,
    ];
    assert_eq!(size_of::<Uuid>(), 16);
    let uuid = Uuid::try_from(bytes.as_slice()).unwrap();
    assert_eq!(uuid, Uuid::from_bytes(bytes));
    assert_eq!(uuid.to_string(), CANONICAL);
    for text in [CANONICAL, COMPACT, &CANONICAL.to_uppercase()] {
        assert_eq!(text.parse::<Uuid>().unwrap(), uuid);
        assert_eq!(Uuid::parse_xray(text).unwrap(), uuid);
    }
    assert!(Uuid::try_from(&bytes[1..]).is_err());
    assert!(Uuid::try_from([1; 17].as_slice()).is_err());
}

#[test]
fn malformed_groups_and_lengths_are_rejected_without_utf8_slicing() {
    for text in [
        "",
        &"a".repeat(31),
        "2418d087-648k-4990-86e8-19dca1d006d3",
        "2418d087-648d-4990-86e8-19dca1d0",
        "2418d087--648d4990-86e8-19dca1d006d3",
        "2418d08я648d499086e819dca1d006d3",
        &format!("{{{CANONICAL}}}"),
        &format!("urn:uuid:{CANONICAL}"),
    ] {
        assert!(text.parse::<Uuid>().is_err(), "{text}");
        assert!(Uuid::parse_xray(text).is_err(), "{text}");
    }
}

#[test]
fn xray_compatibility_is_explicit() {
    let expected = CANONICAL.parse::<Uuid>().unwrap();
    for value in [
        "2418d087-648d4990-86e819dca1d006d3",
        &format!("-{COMPACT}"),
        &format!("{COMPACT}tail"),
    ] {
        assert_eq!(Uuid::parse_xray(value).unwrap(), expected);
        assert!(value.parse::<Uuid>().is_err());
    }
    assert!("example".parse::<Uuid>().is_err());
    assert_eq!(
        Uuid::parse_xray("example").unwrap().to_string(),
        "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
    );
    assert!(Uuid::parse_xray(&"я".repeat(15)).is_ok());
    assert!(Uuid::parse_xray(&"я".repeat(16)).is_err());
}

#[test]
fn uuid_v5_matches_dns_and_url_vectors() {
    for (namespace, name, expected) in [
        (
            Uuid::NAMESPACE_DNS,
            "www.widgets.com",
            "21f7f8de-8051-5b89-8680-0195ef798b6a",
        ),
        (
            Uuid::NAMESPACE_URL,
            "https://example.com/",
            "dd2c1780-811a-5296-81c5-178a0ef488bc",
        ),
    ] {
        let uuid = Uuid::new_v5(&namespace, name.as_bytes());
        assert_eq!(uuid.to_string(), expected);
        assert_eq!(uuid.as_bytes()[6] >> 4, 5);
        assert_eq!(uuid.as_bytes()[8] >> 6, 2);
    }
}

#[test]
fn uuid_v4_is_random_with_rfc_version_and_variant() {
    let mut ids = HashSet::new();
    for _ in 0..128 {
        let id = Uuid::new_v4().unwrap();
        assert_eq!(id.as_bytes()[6] >> 4, 4);
        assert_eq!(id.as_bytes()[8] >> 6, 2);
        assert_eq!(id.to_string().parse::<Uuid>().unwrap(), id);
        assert!(ids.insert(id));
    }
}

#[test]
fn random_bytes_handle_empty_buffers_and_impossible_allocations() {
    fill_random(&mut []).unwrap();
    assert!(random_bytes(0).unwrap().is_empty());
    assert!(random_bytes(usize::MAX).is_err());
    let mut first = [0; 32];
    fill_random(&mut first).unwrap();
    let second = random_bytes(32).unwrap();
    assert_eq!(second.len(), first.len());
    assert_ne!(first.as_slice(), second);
}
