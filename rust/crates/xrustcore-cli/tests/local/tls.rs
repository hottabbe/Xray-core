use std::{
    fs,
    net::TcpListener,
    sync::{Arc, mpsc},
    thread,
    time::Duration as StdDuration,
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    version::{TLS12, TLS13},
};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use x509_parser::{extensions::GeneralName, parse_x509_certificate, pem::Pem};
use x25519_dalek::{PublicKey, StaticSecret};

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

fn decode_base64(text: &str) -> Vec<u8> {
    xrustcore_util::base64::STANDARD.decode(text).unwrap()
}

fn ech_values(cli: &Cli, args: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let output = cli.ok(args);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 4, "{output:?}");
    assert_eq!(lines[0], "ECH config list: ");
    assert_eq!(lines[2], "ECH server keys: ");
    (decode_base64(lines[1]), decode_base64(lines[3]))
}

fn parse_config_list(mut list: &[u8]) -> Vec<&[u8]> {
    let mut configs = Vec::new();
    while !list.is_empty() {
        assert!(list.len() >= 2);
        let length = usize::from(u16::from_be_bytes([list[0], list[1]]));
        assert!(list.len() >= length + 2);
        configs.push(&list[2..2 + length]);
        list = &list[2 + length..];
    }
    configs
}

fn parse_pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut blocks = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(kind) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|line| line.strip_suffix("-----"))
        {
            let mut body = String::new();
            loop {
                let line = lines.next().unwrap();
                if let Some(end) = line
                    .strip_prefix("-----END ")
                    .and_then(|line| line.strip_suffix("-----"))
                {
                    assert_eq!(end, kind);
                    break;
                }
                assert!(line.len() <= 64, "{line:?}");
                body.push_str(line);
            }
            blocks.push((kind.to_owned(), decode_base64(&body)));
        } else {
            panic!("unexpected PEM line: {line:?}");
        }
    }
    blocks
}

#[test]
fn ech_generates_go_compatible_config_and_keyset() {
    let cli = Cli::new();
    let output = cli.ok(&["tls", "ech"]);
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "ECH config list: ");
    assert_eq!(lines[2], "ECH server keys: ");
    let config_list = decode_base64(lines[1]);
    let key_sets = decode_base64(lines[3]);

    let configs = parse_config_list(&config_list);
    assert_eq!(configs.len(), 1);
    let config = configs[0];
    assert_eq!(&config[..2], &[0xfe, 0x0d]);
    assert_eq!(
        usize::from(u16::from_be_bytes([config[2], config[3]])),
        config.len() - 4
    );
    assert_eq!(config[4], 0);
    assert_eq!(u16::from_be_bytes([config[5], config[6]]), 0x20);
    assert_eq!(u16::from_be_bytes([config[7], config[8]]), 32);
    let public = &config[9..41];
    assert_eq!(u16::from_be_bytes([config[41], config[42]]), 36);
    let expected_suites = [1u16, 1, 1, 2, 1, 3, 2, 1, 2, 2, 2, 3, 3, 1, 3, 2, 3, 3];
    let suites: Vec<u16> = config[43..79]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    assert_eq!(suites, expected_suites);
    assert_eq!(config[79], 0);
    assert_eq!(config[80] as usize, "cloudflare-ech.com".len());
    assert_eq!(&config[81..99], b"cloudflare-ech.com");
    assert_eq!(&config[99..101], &[0, 0]);

    assert_eq!(&key_sets[..2], &[0, 32]);
    let private: [u8; 32] = key_sets[2..34].try_into().unwrap();
    assert_eq!(
        usize::from(u16::from_be_bytes([key_sets[34], key_sets[35]])),
        config.len()
    );
    assert_eq!(&key_sets[36..], config);
    assert_eq!(key_sets.len(), 36 + config.len());
    let derived = PublicKey::from(&StaticSecret::from(private)).to_bytes();
    assert_eq!(public, derived);

    xrustcore_tls::ech::client_config(&config_list).unwrap();
    xrustcore_tls::ech::ServerKeys::parse(&key_sets).unwrap();

    let second = cli.ok(&["tls", "ech"]);
    assert_ne!(second, output);
}

#[test]
fn ech_flags_pem_restore_and_errors_match_go() {
    let cli = Cli::new();
    let (_default_config, default_keys) = ech_values(&cli, &["tls", "ech"]);
    let (custom_config, custom_keys) =
        ech_values(&cli, &["tls", "ech", "--serverName=custom.test"]);
    assert_ne!(custom_keys, default_keys);
    let custom_inner = parse_config_list(&custom_config)[0];
    assert!(custom_inner.ends_with(b"custom.test\0\0"));

    let (overwritten_config, _) = ech_values(
        &cli,
        &[
            "tls",
            "ech",
            "-serverName",
            "first.test",
            "--serverName=custom.test",
        ],
    );
    let overwritten_inner = parse_config_list(&overwritten_config)[0];
    assert_eq!(&overwritten_inner[..9], &custom_inner[..9]);
    assert_eq!(&overwritten_inner[41..], &custom_inner[41..]);

    let (empty_config, _) = ech_values(&cli, &["tls", "ech", "--serverName="]);
    let empty_inner = parse_config_list(&empty_config)[0];
    assert_eq!(empty_inner[empty_inner.len() - 3..], [0, 0, 0]);

    let pem = cli.ok(&["tls", "ech", "-pem", "--serverName=custom.test"]);
    assert!(pem.starts_with("-----BEGIN ECH CONFIGS-----\n"));
    assert!(pem.contains("-----END ECH CONFIGS-----\n-----BEGIN ECH KEYS-----\n"));
    assert!(pem.ends_with("-----END ECH KEYS-----\n"));
    let blocks = parse_pem_blocks(&pem);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].0, "ECH CONFIGS");
    assert_eq!(blocks[1].0, "ECH KEYS");
    let pem_keys = &blocks[1].1;
    let key_len = usize::from(u16::from_be_bytes([pem_keys[0], pem_keys[1]]));
    let config_len = usize::from(u16::from_be_bytes([
        pem_keys[key_len + 2],
        pem_keys[key_len + 3],
    ]));
    let pem_config = &pem_keys[key_len + 4..key_len + 4 + config_len];
    let mut expected_pem_config = Vec::new();
    expected_pem_config.extend_from_slice(&(config_len as u16).to_be_bytes());
    expected_pem_config.extend_from_slice(pem_config);
    assert_eq!(blocks[0].1, expected_pem_config);
    assert!(pem_config.ends_with(b"custom.test\0\0"));

    let keys_b64 = xrustcore_util::base64::STANDARD.encode(&custom_keys);
    let restored = cli.ok(&["tls", "ech", "-i", &keys_b64]);
    let restored_lines: Vec<_> = restored.lines().collect();
    assert_eq!(
        restored_lines[1],
        xrustcore_util::base64::STANDARD.encode(&custom_config)
    );
    assert_eq!(restored_lines[3], keys_b64);
    assert_eq!(
        cli.ok(&["tls", "ech", "--serverName=ignored", "-i", &keys_b64]),
        restored
    );
    let restored_pem = parse_pem_blocks(&cli.ok(&["tls", "ech", "--pem", "-i", &keys_b64]));
    assert_eq!(restored_pem[0].1, custom_config);
    assert_eq!(restored_pem[1].1, custom_keys);

    let (a_config, a_keys) = ech_values(&cli, &["tls", "ech", "--serverName=a.test"]);
    let (b_config, b_keys) = ech_values(&cli, &["tls", "ech", "-serverName=b.test"]);
    let combined_keys = [a_keys.clone(), b_keys].concat();
    let combined_b64 = xrustcore_util::base64::STANDARD.encode(&combined_keys);
    let combined = cli.ok(&["tls", "ech", "-i", &combined_b64]);
    let combined_lines: Vec<_> = combined.lines().collect();
    let expected_list = [a_config, b_config].concat();
    assert_eq!(
        combined_lines[1],
        xrustcore_util::base64::STANDARD.encode(&expected_list)
    );
    assert_eq!(combined_lines[3], combined_b64);

    for (input, expected) in [
        (
            "!",
            "Failed to decode ECHServerKeys: illegal base64 data at input byte 0\n",
        ),
        (
            "AA=A",
            "Failed to decode ECHServerKeys: illegal base64 data at input byte 2\n",
        ),
        (
            "AA==AA==",
            "Failed to decode ECHServerKeys: illegal base64 data at input byte 4\n",
        ),
        (
            "AAAA",
            "Failed to decode ECHServerKeys: transport/internet/tls: goech: invalid length\n",
        ),
    ] {
        let output = cli.run(&["tls", "ech", "-i", input], b"");
        assert_eq!(output.status.code(), Some(0), "{input:?}: {output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        assert!(output.stderr.is_empty());
    }

    cli.error(
        &["tls", "ech", "--bad"],
        2,
        "flag provided but not defined: -bad",
    );
    cli.error(&["tls", "ech", "-i"], 2, "flag needs an argument: -i");
    cli.error(
        &["tls", "ech", "--pem=bad"],
        2,
        "invalid boolean value \"bad\" for -pem: parse error",
    );
}

struct Observed {
    sni: Option<String>,
    alpn: Option<String>,
}

struct TestServer {
    port: u16,
    observed: mpsc::Receiver<Observed>,
    handle: thread::JoinHandle<()>,
    leaf: Vec<u8>,
    ca: Vec<u8>,
    ca_pem: String,
}

fn start_server(
    domains: &[&str],
    versions: &[&'static rustls::SupportedProtocolVersion],
    connections: usize,
) -> TestServer {
    let now = OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Probe CA");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = now - Duration::hours(1);
    ca_params.not_after = now + Duration::days(1);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_der = ca_cert.der().clone();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(
        domains
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    leaf_params.distinguished_name = DistinguishedName::new();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, domains[0]);
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = now - Duration::hours(1);
    leaf_params.not_after = now + Duration::days(1);
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_der = leaf_cert.der().clone();
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into();

    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let provider = Arc::new(provider);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der.clone(), ca_der.clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, observed) = mpsc::channel();
    let handle = thread::spawn(move || {
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(StdDuration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(StdDuration::from_secs(5)))
                .unwrap();
            let mut connection = ServerConnection::new(config.clone()).unwrap();
            let _ = connection.complete_io(&mut stream);
            let _ = sender.send(Observed {
                sni: connection.server_name().map(str::to_owned),
                alpn: connection
                    .alpn_protocol()
                    .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
            });
        }
    });
    TestServer {
        port,
        observed,
        handle,
        leaf: leaf_der.as_ref().to_vec(),
        ca: ca_der.as_ref().to_vec(),
        ca_pem,
    }
}

fn table_row(label: &str, value: &str) -> String {
    format!("{label:33}  {value}\n")
}

fn successful_block(server: &TestServer, domains: &str) -> String {
    let total = server.leaf.len() + server.ca.len();
    format!(
        "Handshake succeeded\n{}{}{}{}{}{}{}{}",
        table_row("TLS Version:", "TLS 1.3"),
        table_row("TLS Post-Quantum key exchange:", "false (X25519)"),
        table_row(
            "Certificate chain's total length:",
            &format!("{total} (certs count: 2)")
        ),
        table_row("Cert's signature algorithm:", "ECDSA-SHA256"),
        table_row("Cert's publicKey algorithm:", "ECDSA"),
        table_row("Cert's leaf SHA256:", &sha256(&server.leaf)),
        table_row("Cert's CA <Probe CA> SHA256:", &sha256(&server.ca)),
        table_row("Cert's allowed domains:", domains),
    )
}

#[test]
fn ping_checks_handshake_without_sni_and_verifies_sni_with_system_roots() {
    let cli = Cli::new();

    let server = start_server(&["localhost", "alt.test"], &[&TLS13], 2);
    let address = format!("localhost:{}", server.port);
    let output = cli.run(&["tls", "ping", "-ip", "127.0.0.1", &address], b"");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let expected = format!(
        "TLS ping:  localhost:{port}\n\
         Using IP:  127.0.0.1:{port}\n\
         -------------------\n\
         Pinging without SNI\n\
         {ok}\
         -------------------\n\
         Pinging with SNI\n\
         Handshake failure:  tls: failed to verify certificate: x509: certificate signed by unknown authority\n\
         -------------------\n\
         TLS ping finished\n",
        port = server.port,
        ok = successful_block(&server, "[localhost alt.test]"),
    );
    assert_eq!(text, expected);
    let first = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(first.sni, None);
    assert_eq!(first.alpn.as_deref(), Some("h2"));
    let second = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(second.sni.as_deref(), Some("localhost"));
    assert_eq!(second.alpn.as_deref(), Some("h2"));
    server.handle.join().unwrap();

    let server = start_server(&["localhost", "alt.test"], &[&TLS13], 2);
    let ca_path = cli.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let ca_path = ca_path.to_str().unwrap();
    let address = format!("localhost:{}", server.port);
    let output = cli.run_env(
        &["tls", "ping", "-ip", "127.0.0.1", &address],
        b"",
        &[("SSL_CERT_FILE", ca_path)],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let block = successful_block(&server, "[localhost alt.test]");
    let expected = format!(
        "TLS ping:  localhost:{port}\n\
         Using IP:  127.0.0.1:{port}\n\
         -------------------\n\
         Pinging without SNI\n\
         {block}\
         -------------------\n\
         Pinging with SNI\n\
         {block}\
         -------------------\n\
         TLS ping finished\n",
        port = server.port,
    );
    assert_eq!(text, expected);
    let first = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(first.sni, None);
    let second = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(second.sni.as_deref(), Some("localhost"));
    server.handle.join().unwrap();
}

#[test]
fn ping_reports_sni_name_mismatch_and_tls12_version() {
    let cli = Cli::new();
    let server = start_server(&["localhost"], &[&TLS13], 2);
    let ca_path = cli.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let address = format!("wrong.test:{}", server.port);
    let output = cli.run_env(
        &["tls", "ping", "-ip", "127.0.0.1", &address],
        b"",
        &[("SSL_CERT_FILE", ca_path.to_str().unwrap())],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Handshake succeeded"));
    assert!(
        text.contains(
            "Handshake failure:  tls: failed to verify certificate: x509: certificate is valid for localhost, not wrong.test"
        ),
        "{text}"
    );
    let first = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(first.sni, None);
    let second = server
        .observed
        .recv_timeout(StdDuration::from_secs(5))
        .unwrap();
    assert_eq!(second.sni.as_deref(), Some("wrong.test"));
    server.handle.join().unwrap();

    let server = start_server(&["localhost"], &[&TLS12], 2);
    let address = format!("localhost:{}", server.port);
    let output = cli.run(&["tls", "ping", "-ip", "127.0.0.1", &address], b"");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(&table_row("TLS Version:", "TLS 1.2")));
    assert!(text.contains(&table_row(
        "TLS Post-Quantum key exchange:",
        "false (X25519)"
    )));
    server.handle.join().unwrap();
}

#[test]
fn ping_usage_input_and_dial_errors_match_go() {
    let cli = Cli::new();
    let output = cli.run(&["tls", "ping"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "domain not specified\n"
    );

    let output = cli.run(&["tls", "ping", "-ip", "nope", "example.org"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "TLS ping:  example.org\n"
    );
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "invalid IP: nope\n"
    );

    cli.error(&["tls", "ping", "-ip"], 2, "flag needs an argument: -ip");
    cli.error(
        &["tls", "ping", "--bad", "example.org"],
        2,
        "flag provided but not defined: -bad",
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let address = format!("localhost:{port}");
    let output = cli.run(&["tls", "ping", "-ip", "127.0.0.1", &address], b"");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Pinging without SNI"));
    assert!(!stdout.contains("Pinging with SNI"));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("Failed to dial tcp: dial tcp 127.0.0.1:{port}: connect: connection refused\n")
    );

    let output = cli.run(&["tls", "ping", "-ip", "127.0.0.1", "localhost:99999"], b"");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Using IP:  127.0.0.1:99999"));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "Failed to dial tcp: dial tcp 127.0.0.1:99999: connect: invalid argument\n"
    );
}

#[test]
fn ping_prints_handshake_failures_and_still_exits_zero() {
    let cli = Cli::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        }
    });
    let address = format!("localhost:{port}");
    let output = cli.run(&["tls", "ping", "-ip", "127.0.0.1", &address], b"");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.matches("Handshake failure:  ").count(), 2);
    assert!(text.contains("Pinging with SNI"));
    assert!(text.ends_with("TLS ping finished\n"));
    handle.join().unwrap();
}
