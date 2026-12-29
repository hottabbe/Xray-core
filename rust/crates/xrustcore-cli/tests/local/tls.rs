use std::fs;

use serde_json::Value;
use time::OffsetDateTime;
use x509_parser::{extensions::GeneralName, parse_x509_certificate, pem::Pem};

use super::{Cli, sha256};

fn pem(text: &str, key: &str) -> Vec<u8> {
    let json: Value = serde_json::from_str(text).unwrap();
    let lines: Vec<_> = json[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    format!("{}\n", lines.join("\n")).into_bytes()
}

fn der(pem: &[u8]) -> Vec<u8> {
    Pem::iter_from_buffer(pem).next().unwrap().unwrap().contents
}

#[test]
fn default_certificate_is_self_signed_p256_and_matches_its_pkcs8_key() {
    let cli = Cli::new();
    let before = OffsetDateTime::now_utc().unix_timestamp();
    let output = cli.ok(&["tls", "cert", "--file=server"]);
    let after = OffsetDateTime::now_utc().unix_timestamp();
    let cert = pem(&output, "certificate");
    let key = pem(&output, "key");
    assert!(cert.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert!(key.starts_with(b"-----BEGIN RSA PRIVATE KEY-----\n"));
    assert_eq!(fs::read(cli.dir().join("server.crt")).unwrap(), cert);
    assert_eq!(fs::read(cli.dir().join("server.key")).unwrap(), key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(cli.dir().join("server.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }

    let bytes = der(&cert);
    let (rest, cert) = parse_x509_certificate(&bytes).unwrap();
    assert!(rest.is_empty());
    cert.verify_signature(None).unwrap();
    let key = rcgen::KeyPair::try_from(der(&key)).unwrap();
    assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P256_SHA256);
    assert_eq!(
        key.public_key_raw(),
        cert.public_key().subject_public_key.data.as_ref()
    );
    assert_eq!(cert.issuer(), cert.subject());
    assert_eq!(
        cert.subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        "Xray Inc"
    );
    assert_eq!(
        cert.subject()
            .iter_organization()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        "Xray Inc"
    );
    assert!(!cert.basic_constraints().unwrap().unwrap().value.ca);
    assert!(cert.subject_alternative_name().unwrap().is_none());
    let usage = cert.key_usage().unwrap().unwrap().value;
    assert!(usage.digital_signature() && usage.key_encipherment() && !usage.key_cert_sign());
    assert!(
        cert.extended_key_usage()
            .unwrap()
            .unwrap()
            .value
            .server_auth
    );
    let validity = cert.validity();
    assert!((before..=after).contains(&(validity.not_before.timestamp() + 3600)));
    assert!((before..=after).contains(&(validity.not_after.timestamp() - 90 * 86400)));
}

#[test]
fn ca_domains_and_compound_expiry_are_encoded_in_the_certificate() {
    let cli = Cli::new();
    let result = cli.ok(&[
        "tls",
        "cert",
        "--ca",
        "-name",
        "Dev CA",
        "--org=Test",
        "--domain=*.example.org",
        "-domain",
        "127.0.0.1",
        "--expire=1h30.5m",
        "-file",
        "dev",
        "-json=false",
    ]);
    assert!(result.is_empty());
    let bytes = der(&fs::read(cli.dir().join("dev.crt")).unwrap());
    let (_, cert) = parse_x509_certificate(&bytes).unwrap();
    cert.verify_signature(None).unwrap();
    assert!(cert.is_ca());
    assert!(cert.key_usage().unwrap().unwrap().value.key_cert_sign());
    assert_eq!(
        cert.subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        "Dev CA"
    );
    assert_eq!(
        cert.subject()
            .iter_organization()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        "Test"
    );
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(
        san.value.general_names,
        [
            GeneralName::DNSName("*.example.org"),
            GeneralName::DNSName("127.0.0.1")
        ]
    );
    let validity = cert.validity();
    assert_eq!(
        validity.not_after.timestamp() - validity.not_before.timestamp(),
        3600 + 5430
    );
}

#[test]
fn hash_uses_full_der_and_go_column_alignment_for_pem_and_der_chains() {
    let cli = Cli::new();
    let leaf = pem(&cli.ok(&["tls", "cert"]), "certificate");
    let ca = pem(&cli.ok(&["tls", "cert", "-ca", "-name=Dev"]), "certificate");
    let leaf_pin = sha256(&der(&leaf));
    let ca_pin = sha256(&der(&ca));
    fs::write(cli.dir().join("leaf.pem"), &leaf).unwrap();
    assert_eq!(
        cli.ok(&["tls", "hash", "--cert", "leaf.pem"]),
        format!("Leaf SHA256:  {leaf_pin}\n")
    );
    fs::write(cli.dir().join("chain.der"), [der(&leaf), der(&ca)].concat()).unwrap();
    fs::write(cli.dir().join("fullchain.pem"), [leaf, ca].concat()).unwrap();
    let expected = format!("Leaf SHA256:      {leaf_pin}\nCA <Dev> SHA256:  {ca_pin}\n");
    assert_eq!(cli.ok(&["tls", "hash"]), expected);
    assert_eq!(cli.ok(&["tls", "hash", "-cert=chain.der"]), expected);
}

#[test]
fn hash_reports_io_and_format_errors_with_go_success_status() {
    let cli = Cli::new();
    let hash = || cli.ok(&["tls", "hash"]);
    assert_eq!(hash(), "open fullchain.pem: no such file or directory\n");
    let path = cli.dir().join("fullchain.pem");
    fs::write(&path, b"").unwrap();
    assert_eq!(hash(), "No certificates found\n");
    fs::write(&path, [1, 2, 3]).unwrap();
    assert_eq!(
        hash(),
        "Unable to parse certificates: x509: malformed certificate\n"
    );
    fs::write(
        &path,
        "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert_eq!(
        hash(),
        "Unable to decode certificate: x509: malformed certificate\n"
    );
}

#[test]
fn cert_usage_and_generation_errors_use_distinct_exit_codes() {
    let cli = Cli::new();
    cli.error(&["tls", "cert", "--domain="], 1, "empty value");
    cli.error(
        &["tls", "cert", "--domain=ä.test"],
        1,
        "failed to generate TLS certificate",
    );
    cli.error(
        &["tls", "cert", "-json=false", "--file=missing/x"],
        1,
        "failed to save file",
    );
    for bad in [
        "",
        "0.",
        "1d",
        "1.1.1s",
        "+s",
        "9223372036854775808ns",
        "999999999999999999999999999999h",
    ] {
        cli.error(&["tls", "cert", "-expire", bad], 2, "invalid value");
    }
    for valid in ["0", "-1h", "1h.5m1.25s4µs", "240h"] {
        assert!(
            cli.ok(&["tls", "cert", "-expire", valid, "--json=false"])
                .is_empty()
        );
    }
}
