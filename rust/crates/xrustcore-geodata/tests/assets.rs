use std::net::IpAddr;

use prost::Message;
use xrustcore_geodata::{
    Cidr, Domain, GeoData, GeoDataError, GeoIp, GeoIpDb, GeoIpList, GeoIpMatcher, GeoSite,
    GeoSiteDb, GeoSiteList, GeoSiteMatcher, MatcherError, domain::Type,
};

#[test]
fn oversized_assets_are_rejected_before_protobuf_decoding() {
    use xrustcore_util::input::GEODATA_LIMIT;

    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), ip_asset().encode_to_vec()).unwrap();
    assert!(GeoIpDb::from_file(file.path()).is_ok());
    file.as_file().set_len(GEODATA_LIMIT as u64 + 1).unwrap();
    let error = GeoIpDb::from_file(file.path()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&format!("input exceeds {GEODATA_LIMIT} bytes"))
    );
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

fn cidr(address: &str, prefix: u32) -> Cidr {
    let ip = match ip(address) {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Cidr { ip, prefix }
}

fn pattern(kind: Type, value: &str) -> Domain {
    Domain {
        r#type: kind.into(),
        value: value.into(),
        attribute: vec![],
    }
}

fn ip_asset() -> GeoIpList {
    GeoIpList {
        entry: vec![
            GeoIp {
                code: "PRIVATE".into(),
                cidr: vec![cidr("10.31.17.31", 8), cidr("fd12:3456::1", 32)],
                reverse_match: false,
            },
            GeoIp {
                code: "REVERSE".into(),
                cidr: vec![cidr("192.0.2.0", 24)],
                reverse_match: true,
            },
        ],
    }
}

fn site_asset() -> GeoSiteList {
    GeoSiteList {
        entry: vec![
            GeoSite {
                code: "Example".into(),
                domain: vec![
                    pattern(Type::Substr, "KeyWord"),
                    pattern(Type::Domain, "Example.COM"),
                    pattern(Type::Full, "Exact.NET"),
                    pattern(Type::Regex, r"^rx[0-9]+\.test$"),
                ],
            },
            GeoSite {
                code: "EMPTY".into(),
                domain: vec![],
            },
        ],
    }
}

#[test]
fn named_ip_matching_with_boundaries() {
    let db = GeoIpDb::from_bytes(&ip_asset().encode_to_vec()).unwrap();
    let matcher = db.get("pRiVaTe").unwrap();
    for inside in [
        "10.0.0.0",
        "10.255.255.255",
        "::ffff:10.0.0.1",
        "fd12:3456::",
        "fd12:3456:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(matcher.contains(ip(inside)), "{inside}");
    }
    for outside in [
        "9.255.255.255",
        "11.0.0.0",
        "::ffff:11.0.0.0",
        "::10.0.0.1",
        "fd12:3455:ffff:ffff:ffff:ffff:ffff:ffff",
        "fd12:3457::",
    ] {
        assert!(!matcher.contains(ip(outside)), "{outside}");
    }
    for unknown in ["", "UNKNOWN", "geoip:PRIVATE", "!PRIVATE"] {
        assert!(db.get(unknown).is_none());
    }
}

#[test]
fn ip_zero_and_host_prefixes_and_mapped_cidrs() {
    let v4 = GeoIpMatcher::new([cidr("128.255.255.255", 0)], false).unwrap();
    assert!(v4.contains(ip("0.0.0.0")));
    assert!(v4.contains(ip("255.255.255.255")));
    assert!(!v4.contains(ip("::")));

    let v6 = GeoIpMatcher::new([cidr("ffff::1", 0)], false).unwrap();
    assert!(v6.contains(ip("::")));
    assert!(v6.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
    assert!(!v6.contains(ip("::ffff:192.0.2.1")));

    let hosts = GeoIpMatcher::new(
        [
            cidr("255.255.255.255", 32),
            cidr("::1", 128),
            cidr("::ffff:192.0.2.9", 120),
        ],
        false,
    )
    .unwrap();
    for address in ["255.255.255.255", "::1", "192.0.2.0", "::ffff:192.0.2.255"] {
        assert!(hosts.contains(ip(address)), "{address}");
    }
    for address in ["255.255.255.254", "::2", "192.0.1.255", "192.0.3.0"] {
        assert!(!hosts.contains(ip(address)), "{address}");
    }
}

#[test]
fn overlapping_and_adjacent_ranges_preserve_membership() {
    let matcher = GeoIpMatcher::new(
        [
            cidr("192.0.2.128", 25),
            cidr("192.0.2.16", 28),
            cidr("192.0.2.0", 25),
            cidr("192.0.3.1", 32),
            cidr("192.0.3.1", 32),
        ],
        false,
    )
    .unwrap();
    assert!(matcher.contains(ip("192.0.2.127")));
    assert!(matcher.contains(ip("192.0.2.128")));
    assert!(matcher.contains(ip("192.0.2.255")));
    assert!(!matcher.contains(ip("192.0.3.0")));
    assert!(matcher.contains(ip("192.0.3.1")));
}

#[test]
fn reverse_ip_only_applies_to_present_families() {
    let db = GeoIpDb::from_bytes(&ip_asset().encode_to_vec()).unwrap();
    let matcher = db.get("reverse").unwrap();
    assert!(!matcher.contains(ip("192.0.2.255")));
    assert!(!matcher.contains(ip("::ffff:192.0.2.0")));
    assert!(matcher.contains(ip("::ffff:192.0.3.0")));
    assert!(!matcher.contains(ip("2001:db8::1")));

    let both = GeoIpMatcher::new([cidr("0.0.0.0", 0), cidr("::1", 128)], true).unwrap();
    assert!(!both.contains(ip("127.0.0.1")));
    assert!(!both.contains(ip("::1")));
    assert!(both.contains(ip("::2")));
    assert!(!GeoIpMatcher::new([], true).unwrap().contains(ip("::2")));
}

#[test]
fn all_site_types_and_label_boundaries() {
    let db = GeoSiteDb::from_bytes(&site_asset().encode_to_vec()).unwrap();
    let matcher = db.get("EXAMPLE").unwrap();
    for inside in [
        "lookKEYWORDhere.test",
        "EXAMPLE.COM",
        "www.Sub.Example.Com",
        "EXACT.net",
        "Rx42.Test",
    ] {
        assert!(matcher.contains(inside), "{inside}");
    }
    for outside in [
        "notexample.com",
        "www.example.com.net",
        "www.exact.net",
        "prefixrx42.test",
        "rx42.test.net",
        "rx.test",
    ] {
        assert!(!matcher.contains(outside), "{outside}");
    }
    assert!(!db.get("empty").unwrap().contains("example.com"));
    assert!(db.get("geosite:example").is_none());
}

#[test]
fn domain_normalization_and_regex_flags() {
    let matcher = GeoSiteMatcher::new([
        pattern(Type::Full, "XN--BCHER-KVA.example"),
        pattern(Type::Domain, "trailing.test."),
        pattern(Type::Regex, r"^UPPER\.test$"),
        pattern(Type::Regex, r"(?i)^FLAGGED\.test$"),
        pattern(Type::Regex, r"unanchored"),
    ])
    .unwrap();
    assert!(matcher.contains("XN--BCHER-KVA.EXAMPLE"));
    assert!(matcher.contains("child.trailing.TEST."));
    assert!(matcher.contains("prefix-unanchored.test"));
    assert!(matcher.contains("Flagged.Test"));
    for outside in [
        "bücher.example",
        "",
        ".",
        ".trailing.test.",
        "trailing.test",
        ".unanchored.test",
        "unanchored..test",
        "unanchored.test..",
        "invalid unanchored.test",
        "UPPER.test",
    ] {
        assert!(!matcher.contains(outside), "{outside}");
    }
    let label = "a".repeat(63);
    let long_name = format!("{label}.{label}.{label}.{}.unanchored", "a".repeat(50));
    assert_eq!(long_name.len(), 253);
    assert!(matcher.contains(&long_name));
    assert!(!matcher.contains(&format!("{long_name}a")));
    assert!(!matcher.contains(&format!("a{label}.unanchored")));
}

#[test]
fn combined_registry_loads_files_and_bytes() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<GeoData>();

    let dir = tempfile::tempdir().unwrap();
    let ip_path = dir.path().join("geoip.dat");
    let site_path = dir.path().join("geosite.dat");
    let ip_bytes = ip_asset().encode_to_vec();
    let site_bytes = site_asset().encode_to_vec();
    std::fs::write(&ip_path, &ip_bytes).unwrap();
    std::fs::write(&site_path, &site_bytes).unwrap();

    for registry in [
        GeoData::from_files(&ip_path, &site_path).unwrap(),
        GeoData::from_bytes(&ip_bytes, &site_bytes).unwrap(),
        GeoData::new(
            GeoIpDb::from_list(ip_asset()).unwrap(),
            GeoSiteDb::from_list(site_asset()).unwrap(),
        ),
    ] {
        assert!(registry.geoip("PRIVATE").is_some());
        assert!(registry.geosite("example").is_some());
        assert!(registry.contains_geoip("private", ip("10.0.0.1")));
        assert!(registry.contains_geosite("EXAMPLE", "example.com"));
        assert!(!registry.contains_geoip("unknown", ip("10.0.0.1")));
        assert!(!registry.contains_geosite("unknown", "example.com"));
    }

    std::fs::write(&ip_path, []).unwrap();
    assert!(
        GeoIpDb::from_file(&ip_path)
            .unwrap()
            .get("private")
            .is_none()
    );
    std::fs::write(&site_path, [0x0a, 0x80]).unwrap();
    assert!(matches!(
        GeoData::from_files(&ip_path, &site_path),
        Err(GeoDataError::Decode {
            dataset: "GeoSite",
            ..
        })
    ));
    let missing = dir.path().join("missing.dat");
    assert!(matches!(
        GeoIpDb::from_file(&missing),
        Err(GeoDataError::Read { path, .. }) if path == missing
    ));
}

#[test]
fn raw_entry_cidrs_are_case_insensitive_and_ignore_reverse_flag() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geoip.dat");
    std::fs::write(&path, ip_asset().encode_to_vec()).unwrap();
    let cidrs = GeoIpDb::cidrs_from_file(&path, "pRiVaTe").unwrap();
    assert_eq!(cidrs.len(), 2);
    assert_eq!(cidrs[0], cidr("10.31.17.31", 8));
    // GeoIP.REVERSE has reverse_match=true in the asset, but raw loaders such
    // as Go loadIP only take GeoIP.Cidr.
    assert_eq!(
        GeoIpDb::cidrs_from_file(&path, "reverse").unwrap(),
        [cidr("192.0.2.0", 24)]
    );
    assert!(matches!(
        GeoIpDb::cidrs_from_file(&path, "missing"),
        Err(GeoDataError::UnknownCode { dataset: "GeoIP", code }) if code == "missing"
    ));
    assert!(matches!(
        GeoIpDb::cidrs_from_bytes(&[], "missing"),
        Err(GeoDataError::UnknownCode { .. })
    ));
    assert!(matches!(
        GeoIpDb::cidrs_from_bytes(&[0x0a, 0x80], "private"),
        Err(GeoDataError::Decode {
            dataset: "GeoIP",
            ..
        })
    ));
}

#[test]
fn invalid_protobuf_codes_and_cidrs() {
    assert!(GeoData::from_bytes(&[], &[]).is_ok());
    assert!(GeoData::from_bytes(&[0x12, 0x01, 0x00], &[]).is_ok()); // Go Lua guard field.
    assert!(matches!(
        GeoIpDb::from_bytes(&[0x0a, 0x03, 0x0a, 0x01, 0xff]),
        Err(GeoDataError::Decode { .. })
    ));
    let mut list = ip_asset();
    list.entry.push(GeoIp {
        code: "Private".into(),
        ..GeoIp::default()
    });
    assert!(matches!(
        GeoIpDb::from_list(list),
        Err(GeoDataError::DuplicateCode { .. })
    ));
    assert!(matches!(
        GeoSiteDb::from_list(GeoSiteList {
            entry: vec![GeoSite::default()]
        }),
        Err(GeoDataError::EmptyCode { index: 0, .. })
    ));
    let mut list = ip_asset();
    list.entry[0].cidr.push(Cidr {
        ip: vec![1, 2, 3],
        prefix: 24,
    });
    assert!(matches!(
        GeoIpDb::from_bytes(&list.encode_to_vec()),
        Err(GeoDataError::InvalidEntry {
            source: MatcherError::IpLength {
                index: 2,
                length: 3
            },
            ..
        })
    ));
    for (address, prefix) in [("0.0.0.0", 33), ("::", 129), ("::ffff:1.2.3.4", u32::MAX)] {
        assert!(matches!(
            GeoIpMatcher::new([cidr(address, prefix)], false),
            Err(MatcherError::IpPrefix { index: 0, .. })
        ));
    }
}

#[test]
fn malformed_trailing_fields_take_priority_over_invalid_entries() {
    let mut ip = GeoIpList {
        entry: vec![GeoIp::default()],
    }
    .encode_to_vec();
    let mut site = GeoSiteList {
        entry: vec![GeoSite::default()],
    }
    .encode_to_vec();
    ip.extend_from_slice(&[0x0a, 0x80]);
    site.extend_from_slice(&[0x0a, 0x80]);
    assert!(matches!(
        GeoIpDb::from_bytes(&ip),
        Err(GeoDataError::Decode {
            dataset: "GeoIP",
            ..
        })
    ));
    assert!(matches!(
        GeoSiteDb::from_bytes(&site),
        Err(GeoDataError::Decode {
            dataset: "GeoSite",
            ..
        })
    ));
}

#[test]
fn invalid_domains_report_the_failing_pattern() {
    let mut list = site_asset();
    list.entry[0].domain.push(pattern(Type::Regex, "["));
    assert!(matches!(
        GeoSiteDb::from_bytes(&list.encode_to_vec()),
        Err(GeoDataError::InvalidEntry {
            code, source: MatcherError::Regex { index: 4, .. }, ..
        }) if code == "example"
    ));
    assert!(matches!(
        GeoSiteMatcher::new([Domain {
            r#type: 99,
            ..Domain::default()
        }]),
        Err(MatcherError::DomainType { index: 0, kind: 99 })
    ));
    for kind in [Type::Substr, Type::Regex, Type::Domain, Type::Full] {
        assert!(matches!(
            GeoSiteMatcher::new([pattern(kind, "")]),
            Err(MatcherError::DomainPattern { index: 0, .. })
        ));
    }
    assert!(matches!(
        GeoSiteMatcher::new([pattern(Type::Full, "bad..test")]),
        Err(MatcherError::DomainPattern { index: 0, .. })
    ));
}

#[test]
fn every_prefix_and_pseudorandom_bytes_are_safe() {
    let ip_bytes = ip_asset().encode_to_vec();
    let site_bytes = site_asset().encode_to_vec();
    for end in 0..=ip_bytes.len() {
        let _ = GeoIpDb::from_bytes(&ip_bytes[..end]);
    }
    for end in 0..=site_bytes.len() {
        let _ = GeoSiteDb::from_bytes(&site_bytes[..end]);
    }

    let mut state = 0x0792_d68e_u32;
    for length in (0..256).cycle().take(4096) {
        let bytes: Vec<_> = (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect();
        let _ = GeoData::from_bytes(&bytes, &bytes);
        let _ = GeoSiteDb::from_bytes(&bytes);
    }
}
