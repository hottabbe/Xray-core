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

fn wrap_entry(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0a];
    let mut len = body.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

fn wrap_field(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![(tag << 3) | 2];
    let mut len = body.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

#[test]
fn selective_loaders_match_whole_databases() {
    let site_bytes = site_asset().encode_to_vec();
    let whole = GeoSiteDb::from_bytes(&site_bytes).unwrap();
    for code in ["example", "EXAMPLE", "eXaMpLe", "empty"] {
        let selected = GeoSiteDb::matcher_from_bytes(&site_bytes, code).unwrap();
        let expected = whole.get(code).unwrap();
        for name in [
            "lookKEYWORDhere.test",
            "www.Sub.Example.Com",
            "EXACT.net",
            "Rx42.Test",
            "outside.test",
        ] {
            assert_eq!(
                selected.contains(name),
                expected.contains(name),
                "{code}: {name}"
            );
        }
    }
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&site_bytes, "missing"),
        Err(GeoDataError::UnknownCode { dataset: "GeoSite", code }) if code == "missing"
    ));
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&site_bytes, ""),
        Err(GeoDataError::UnknownCode {
            dataset: "GeoSite",
            ..
        })
    ));

    let ip_bytes = ip_asset().encode_to_vec();
    let whole_ip = GeoIpDb::from_bytes(&ip_bytes).unwrap();
    for code in ["private", "PRIVATE", "reverse"] {
        let selected = GeoIpDb::matcher_from_bytes(&ip_bytes, code).unwrap();
        let expected = whole_ip.get(code).unwrap();
        for address in [
            "10.1.2.3",
            "9.255.255.255",
            "192.0.2.128",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(
                selected.contains(ip(address)),
                expected.contains(ip(address)),
                "{code}: {address}"
            );
        }
    }
    assert_eq!(
        GeoIpDb::cidrs_from_bytes(&ip_bytes, "private").unwrap(),
        [cidr("10.31.17.31", 8), cidr("fd12:3456::1", 32)]
    );
    assert!(matches!(
        GeoIpDb::matcher_from_bytes(&ip_bytes, "missing"),
        Err(GeoDataError::UnknownCode { dataset: "GeoIP", code }) if code == "missing"
    ));
}

#[test]
fn selective_loader_skips_unselected_bodies_but_checks_framing() {
    let mut asset = wrap_entry(
        &GeoSite {
            code: "GOOD".into(),
            domain: vec![pattern(Type::Domain, "good.example")],
        }
        .encode_to_vec(),
    );
    asset.extend(wrap_entry(
        &GeoSite {
            code: "BAD".into(),
            domain: vec![pattern(Type::Regex, "[")],
        }
        .encode_to_vec(),
    ));
    // The whole database rejects the unrelated invalid regex; the selective
    // reader follows Go's streaming loader and only compiles GOOD.
    assert!(matches!(
        GeoSiteDb::from_bytes(&asset),
        Err(GeoDataError::InvalidEntry { code, .. }) if code == "bad"
    ));
    let good = GeoSiteDb::matcher_from_bytes(&asset, "good").unwrap();
    assert!(good.contains("www.good.example"));
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&asset, "bad"),
        Err(GeoDataError::InvalidEntry { code, source: MatcherError::Regex { index: 0, .. }, .. }) if code == "bad"
    ));

    // Unknown top-level fields remain accepted, and a malformed trailing
    // top-level field still takes decode precedence.
    let mut guarded = vec![0x12, 0x01, 0x00];
    guarded.extend_from_slice(&wrap_entry(
        &GeoSite {
            code: "GOOD".into(),
            domain: vec![pattern(Type::Full, "full.example")],
        }
        .encode_to_vec(),
    ));
    let guarded_matcher = GeoSiteDb::matcher_from_bytes(&guarded, "good").unwrap();
    assert!(guarded_matcher.contains("full.example"));
    let mut trailing = guarded.clone();
    trailing.extend_from_slice(&[0x0a, 0x80]);
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&trailing, "good"),
        Err(GeoDataError::Decode {
            dataset: "GeoSite",
            ..
        })
    ));
}

#[test]
fn selective_loader_validation_errors_and_precedence() {
    let valid = wrap_entry(
        &GeoSite {
            code: "DUP".into(),
            domain: vec![],
        }
        .encode_to_vec(),
    );
    let empty = wrap_entry(&GeoSite::default().encode_to_vec());
    let mut duplicate = valid.clone();
    duplicate.extend_from_slice(&wrap_entry(
        &GeoSite {
            code: "dup".into(),
            domain: vec![],
        }
        .encode_to_vec(),
    ));
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&duplicate, "dup"),
        Err(GeoDataError::DuplicateCode { dataset: "GeoSite", code }) if code == "dup"
    ));

    let mut empty_first = empty.clone();
    empty_first.extend_from_slice(&wrap_entry(
        &GeoSite {
            code: "BAD".into(),
            domain: vec![pattern(Type::Domain, "not valid domain")],
        }
        .encode_to_vec(),
    ));
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&empty_first, "bad"),
        Err(GeoDataError::EmptyCode { index: 0, .. })
    ));
    let mut empty_after = wrap_entry(
        &GeoSite {
            code: "BAD".into(),
            domain: vec![pattern(Type::Domain, "not valid domain")],
        }
        .encode_to_vec(),
    );
    empty_after.extend_from_slice(&empty);
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&empty_after, "bad"),
        Err(GeoDataError::InvalidEntry { .. })
    ));
    let mut invalid_then_duplicate = wrap_entry(
        &GeoSite {
            code: "BAD".into(),
            domain: vec![pattern(Type::Domain, "not valid domain")],
        }
        .encode_to_vec(),
    );
    invalid_then_duplicate.extend_from_slice(&wrap_entry(
        &GeoSite {
            code: "bad".into(),
            domain: vec![],
        }
        .encode_to_vec(),
    ));
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&invalid_then_duplicate, "bad"),
        Err(GeoDataError::InvalidEntry { .. })
    ));
}

#[test]
fn selective_loader_handles_reordered_fields_unknown_fields_and_fallback() {
    // Put the code field after a domain and an unknown field.
    let domain = wrap_field(2, &pattern(Type::Domain, "Late.COM").encode_to_vec());
    let code = wrap_b0("LATE");
    let mut body = domain.clone();
    body.extend_from_slice(&[0x50, 0x01]); // unknown field 10, varint
    body.extend_from_slice(&code);
    let asset = wrap_entry(&body);
    let matcher = GeoSiteDb::matcher_from_bytes(&asset, "late").unwrap();
    assert!(matcher.contains("www.late.com"));
    assert!(!matcher.contains("not late"));

    // Invalid UTF-8 in a selected domain value falls back to the generated
    // decoder and reports a decode error.
    let mut raw_domain = vec![0x12, 0x01, 0xff];
    let mut bad_body = wrap_b0("BADUTF");
    bad_body.extend(wrap_field(2, &raw_domain));
    raw_domain.clear();
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&wrap_b0("BADUTF"), "badutf"),
        Err(GeoDataError::UnknownCode { .. })
    ));
    let bad_asset = wrap_entry(&bad_body);
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&bad_asset, "badutf"),
        Err(GeoDataError::Decode {
            dataset: "GeoSite",
            ..
        })
    ));
    let mut truncated_body = wrap_b0("TRUNC");
    truncated_body.extend_from_slice(&[0x12, 0x05, 0x0a]);
    assert!(matches!(
        GeoSiteDb::matcher_from_bytes(&wrap_entry(&truncated_body), "trunc"),
        Err(GeoDataError::Decode {
            dataset: "GeoSite",
            ..
        })
    ));

    // Reordered GeoIP fields and raw CIDR behavior on duplicate/empty codes.
    let mut first = GeoIp {
        code: "DUP".into(),
        cidr: vec![cidr("192.0.2.0", 24)],
        reverse_match: true,
    };
    let mut entry_body = Vec::new();
    for c in first.cidr.clone() {
        entry_body.extend(wrap_field(2, &{
            let mut b = wrap_field(1, &c.ip);
            let mut prefix = vec![0x10];
            prefix.push(c.prefix as u8);
            b.extend_from_slice(&prefix);
            b
        }));
    }
    entry_body.extend(wrap_b0("DUP"));
    entry_body.extend_from_slice(&[0x18, 0x01]);
    first.code.clear();
    let mut reordered_asset = wrap_entry(&entry_body);
    let matcher = GeoIpDb::matcher_from_bytes(&reordered_asset, "dup").unwrap();
    assert!(!matcher.contains(ip("192.0.2.128")));
    assert!(!matcher.contains(ip("192.0.2.0")));
    assert!(matcher.contains(ip("203.0.113.1")));
    reordered_asset.clear();

    let mut duplicate = wrap_entry(
        &GeoIp {
            code: "DUP".into(),
            cidr: vec![cidr("192.0.2.0", 24)],
            reverse_match: false,
        }
        .encode_to_vec(),
    );
    duplicate.extend_from_slice(&wrap_entry(
        &GeoIp {
            code: "dup".into(),
            cidr: vec![cidr("198.51.100.0", 24)],
            reverse_match: false,
        }
        .encode_to_vec(),
    ));
    assert_eq!(
        GeoIpDb::cidrs_from_bytes(&duplicate, "dup").unwrap(),
        [cidr("192.0.2.0", 24)]
    );
    assert!(matches!(
        GeoIpDb::matcher_from_bytes(&duplicate, "dup"),
        Err(GeoDataError::DuplicateCode { dataset: "GeoIP", code }) if code == "dup"
    ));
    let mut empty_first = wrap_entry(&GeoIp::default().encode_to_vec());
    empty_first.extend_from_slice(&wrap_entry(
        &GeoIp {
            code: "PRIVATE".into(),
            cidr: vec![cidr("10.0.0.0", 8)],
            reverse_match: false,
        }
        .encode_to_vec(),
    ));
    assert_eq!(
        GeoIpDb::cidrs_from_bytes(&empty_first, "private").unwrap(),
        [cidr("10.0.0.0", 8)]
    );
}

fn wrap_b0(value: &str) -> Vec<u8> {
    wrap_field(1, value.as_bytes())
}

#[test]
fn large_skipped_bodies_preserve_guarded_offsets_and_underflow_checks() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut bytes = b"\x12\x01\x00".to_vec();
    let large = |code: &str| {
        wrap_entry(
            &GeoSite {
                code: code.into(),
                domain: vec![pattern(Type::Substr, &"a".repeat(256 * 1024))],
            }
            .encode_to_vec(),
        )
    };
    bytes.extend(large("BEFORE"));
    bytes.extend(site_asset().encode_to_vec());
    bytes.extend(large("AFTER"));
    std::fs::write(file.path(), &bytes).unwrap();
    let matcher = GeoData::default()
        .load_geosite_code("geosite.dat", file.path(), "example")
        .unwrap();
    assert!(matcher.contains("www.example.com"));
    file.as_file().set_len(bytes.len() as u64 - 1).unwrap();
    assert!(matches!(
        GeoData::default().load_geosite_code("geosite.dat", file.path(), "example"),
        Err(GeoDataError::Decode { .. })
    ));
}

#[test]
fn selective_file_loader_accepts_lua_guard_and_enforces_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geosite.dat");
    let mut bytes = b"\x12\x01\x00".to_vec();
    bytes.extend(site_asset().encode_to_vec());
    std::fs::write(&path, &bytes).unwrap();
    let matcher = GeoSiteDb::matcher_from_file(&path, "example").unwrap();
    assert!(matcher.contains("www.example.com"));
    let ip_path = dir.path().join("geoip.dat");
    let mut ip_bytes = b"\x12\x01\x00".to_vec();
    ip_bytes.extend(ip_asset().encode_to_vec());
    std::fs::write(&ip_path, &ip_bytes).unwrap();
    assert_eq!(
        GeoIpDb::cidrs_from_file(&ip_path, "private").unwrap().len(),
        2
    );
    let oversized = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(oversized.path(), &bytes).unwrap();
    oversized
        .as_file()
        .set_len(xrustcore_util::input::GEODATA_LIMIT as u64 + 4)
        .unwrap();
    assert!(matches!(
        GeoSiteDb::matcher_from_file(oversized.path(), "example"),
        Err(GeoDataError::Read { .. })
    ));
    let plain_oversized = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(plain_oversized.path(), site_asset().encode_to_vec()).unwrap();
    plain_oversized
        .as_file()
        .set_len(xrustcore_util::input::GEODATA_LIMIT as u64 + 1)
        .unwrap();
    assert!(matches!(
        GeoSiteDb::matcher_from_file(plain_oversized.path(), "example"),
        Err(GeoDataError::Read { .. })
    ));
}

#[test]
fn shared_query_observes_live_site_replacement() {
    use xrustcore_geodata::{DomainQuery, GeoRegistry};
    use xrustcore_util::PlatformEnv;

    let dir = tempfile::tempdir().unwrap();
    let registry = GeoRegistry::new(PlatformEnv::from_iter([(
        "XRAY_LOCATION_ASSET",
        dir.path(),
    )]));
    let write = |kind| {
        let data = GeoSiteList {
            entry: vec![GeoSite {
                code: "LIVE".into(),
                domain: vec![pattern(kind, "site.test")],
            }],
        };
        std::fs::write(dir.path().join("geosite.dat"), data.encode_to_vec()).unwrap();
    };
    write(Type::Full);
    let site = registry.site("geosite.dat", "LIVE").unwrap();
    let query = DomainQuery::new("Sub.SITE.test");
    assert!(!query.matches(&site, false));
    write(Type::Domain);
    registry.reload().unwrap();
    assert!(query.matches(&site, false));
    assert!(!query.matches(&site, true));
}

#[test]
fn geo_data_code_cache_reuses_asset_index_within_one_generation() {
    let dir = tempfile::tempdir().unwrap();
    let site_path = dir.path().join("geosite.dat");
    let site = GeoSiteList {
        entry: vec![
            GeoSite {
                code: "FIRST".into(),
                domain: vec![pattern(Type::Domain, "first.example")],
            },
            GeoSite {
                code: "SECOND".into(),
                domain: vec![pattern(Type::Full, "second.example")],
            },
        ],
    }
    .encode_to_vec();
    std::fs::write(&site_path, &site).unwrap();
    let mut data = GeoData::default();
    let first = data
        .load_geosite_code("geosite.dat", &site_path, "first")
        .unwrap();
    let second = data
        .load_geosite_code("geosite.dat", &site_path, "second")
        .unwrap();
    assert!(first.contains("www.first.example"));
    assert!(second.contains("second.example"));
    assert!(!second.contains("www.second.example"));
    assert!(data.shared_geosite_in("geosite.dat", "FIRST").is_some());

    let ip_path = dir.path().join("geoip.dat");
    std::fs::write(&ip_path, ip_asset().encode_to_vec()).unwrap();
    let private = data
        .load_geoip_code("geoip.dat", &ip_path, "private")
        .unwrap();
    let reverse = data
        .load_geoip_code("geoip.dat", &ip_path, "reverse")
        .unwrap();
    assert!(private.contains(ip("10.0.0.1")));
    assert!(!reverse.contains(ip("192.0.2.1")));

    // A fresh generation (for example after a registry reload) reads the
    // replacement file instead of the old offsets.
    std::fs::write(
        &site_path,
        GeoSiteList {
            entry: vec![GeoSite {
                code: "FIRST".into(),
                domain: vec![pattern(Type::Domain, "reloaded.example")],
            }],
        }
        .encode_to_vec(),
    )
    .unwrap();
    let mut next = GeoData::default();
    let reloaded = next
        .load_geosite_code("geosite.dat", &site_path, "first")
        .unwrap();
    assert!(reloaded.contains("www.reloaded.example"));
    assert!(!reloaded.contains("www.first.example"));
}

#[test]
fn geo_data_code_cache_preserves_selective_error_parity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geosite.dat");
    let duplicate = [
        wrap_entry(
            &GeoSite {
                code: "DUP".into(),
                domain: vec![],
            }
            .encode_to_vec(),
        ),
        wrap_entry(
            &GeoSite {
                code: "dup".into(),
                domain: vec![],
            }
            .encode_to_vec(),
        ),
    ]
    .concat();
    std::fs::write(&path, &duplicate).unwrap();
    let direct = GeoSiteDb::matcher_from_file(&path, "dup").unwrap_err();
    let mut data = GeoData::default();
    let cached = data
        .load_geosite_code("geosite.dat", &path, "dup")
        .unwrap_err();
    assert_eq!(format!("{direct:?}"), format!("{cached:?}"));

    let empty = wrap_entry(&GeoSite::default().encode_to_vec());
    std::fs::write(&path, &empty).unwrap();
    let direct = GeoSiteDb::matcher_from_file(&path, "other").unwrap_err();
    let mut data = GeoData::default();
    let cached = data
        .load_geosite_code("geosite.dat", &path, "other")
        .unwrap_err();
    assert_eq!(format!("{direct:?}"), format!("{cached:?}"));

    let mut trailing = wrap_entry(
        &GeoSite {
            code: "GOOD".into(),
            domain: vec![],
        }
        .encode_to_vec(),
    );
    trailing.extend_from_slice(&[0x0a, 0x80]);
    std::fs::write(&path, &trailing).unwrap();
    let direct = GeoSiteDb::matcher_from_file(&path, "good").unwrap_err();
    let mut data = GeoData::default();
    let cached = data
        .load_geosite_code("geosite.dat", &path, "good")
        .unwrap_err();
    assert_eq!(format!("{direct:?}"), format!("{cached:?}"));
}

#[test]
fn shared_schema_header_index_reuses_and_invalidates_by_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geosite.dat");
    std::fs::write(&path, site_asset().encode_to_vec()).unwrap();
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&path, "Example"),
        Some(true)
    );
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&path, "EXAMPLE"),
        Some(false)
    );
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&path, "missing"),
        Some(false)
    );
    // Replacing the file must invalidate the cached offsets/codes.
    std::fs::write(
        &path,
        GeoSiteList {
            entry: vec![GeoSite {
                code: "REPLACED".into(),
                domain: vec![pattern(Type::Domain, "replaced.example")],
            }],
        }
        .encode_to_vec(),
    )
    .unwrap();
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&path, "REPLACED"),
        Some(true)
    );
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&path, "EXAMPLE"),
        Some(false)
    );
    // Exotic/malformed assets defer to the schema scanner's own diagnostics.
    let malformed = dir.path().join("malformed.dat");
    std::fs::write(&malformed, [0x0a, 0x80]).unwrap();
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&malformed, "EXAMPLE"),
        None
    );
    let empty_entry = dir.path().join("empty-entry.dat");
    std::fs::write(&empty_entry, [0x0a, 0x00]).unwrap();
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&empty_entry, "EXAMPLE"),
        None
    );
    assert_eq!(
        xrustcore_geodata::schema_header_contains(&dir.path().join("missing.dat"), "EXAMPLE"),
        None
    );
}
