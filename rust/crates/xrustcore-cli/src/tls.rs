//! Local Xray TLS utilities: self-signed P-256 certificates, full-DER pins,
//! TLS handshake probes and ECH key/config generation.

use std::{
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File},
    io::{self, Write as _},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration as StdDuration,
};

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::{TLS12, TLS13},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certificate::X509Certificate, extensions::GeneralName, parse_x509_certificate, pem::Pem,
};
use x25519_dalek::{PublicKey, StaticSecret};
use xrustcore_util::{
    base64::{DecodeError, STANDARD},
    fill_random,
};
use zeroize::Zeroizing;

use super::{CliError, CliResult, Flag, file_error, read_error, write_line};

const USAGE: &str = "Usage: xrustcore tls <cert|hash|ping|ech> [arguments]\n\
                     Generate certificates, calculate hashes, ping TLS servers or generate ECH keys.";
const CERT: &str = "Usage: xrustcore tls cert [--ca] [--domain=example.com] [--expire=240h]\n\
                    -domain  DNS subject alternative name (repeatable)\n\
                    -name    Common name (default: Xray Inc)\n\
                    -org     Organization (default: Xray Inc)\n\
                    -ca      Enable certificate signing\n\
                    -expire  Validity from now (default: 2160h)\n\
                    -json    Print PEM lines as JSON (default: true)\n\
                    -file    Write <prefix>.crt and <prefix>.key";
const HASH: &str = "Usage: xrustcore tls hash [--cert fullchain.pem]\n\
                    Calculate the SHA-256 pin for each certificate in a PEM or DER chain.";
const PING: &str = "Usage: xrustcore tls ping [-ip <ip>] <domain>\n\
                    Ping the domain with TLS handshake.\n\
                    \n\
                    Arguments:\n\
                    \t-ip\n\
                    \t\tThe IP address of the domain.";
const ECH: &str = "Usage: xrustcore tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]\n\
                   Generate TLS-ECH certificates.\n\
                   \n\
                   Set serverName to your custom string: xrustcore tls ech --serverName (string)\n\
                   Generate into pem format: xrustcore tls ech --pem\n\
                   Restore ECHConfigs from ECHServerKeys: xrustcore tls ech -i \"ECHServerKeys (base64.StdEncoding)\"";

pub(super) fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] if cmd == "cert" => write_line(CERT),
        [cmd] if cmd == "hash" => write_line(HASH),
        [cmd] if cmd == "ping" => write_line(PING),
        [cmd] if cmd == "ech" => write_line(ECH),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

pub(super) fn run(args: &[OsString]) -> CliResult {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(CliError::Usage(USAGE.into()));
    };
    match cmd.to_str() {
        Some("help") => help(rest),
        Some("cert") => cert(rest),
        Some("hash") => hash(rest),
        Some("ping") => ping(rest),
        Some("ech") => ech(rest),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

const HANDSHAKE_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const ECH_VERSION: u16 = 0xfe0d;
const ECH_X25519_KEM: u16 = 0x0020;

fn ping(mut args: &[OsString]) -> CliResult {
    let mut ip_flag = None;
    while let Some(flag) = Flag::next(&mut args, PING)? {
        match flag.name {
            "ip" => ip_flag = Some(flag.string(&mut args)?.to_owned()),
            _ => return Err(flag.unknown()),
        }
    }
    let Some(raw_domain) = args.first() else {
        return Err(CliError::Failure("domain not specified".into()));
    };
    let domain_with_port = raw_domain.to_string_lossy().into_owned();
    write_line(format_args!("TLS ping:  {domain_with_port}"))?;

    let (domain, port) = split_host_port(&domain_with_port).unwrap_or((&domain_with_port, "443"));
    let target_port = go_atoi(port);
    let ip = match ip_flag {
        Some(value) => value
            .parse::<IpAddr>()
            .map_err(|_| CliError::Failure(format!("invalid IP: {value}")))?,
        None => resolve_ip(domain)?,
    };
    write_line(format_args!("Using IP:  {ip}:{target_port}"))?;
    write_line("-------------------")?;
    write_line("Pinging without SNI")?;
    ping_block(ip, target_port, None, false)?;
    write_line("-------------------")?;
    write_line("Pinging with SNI")?;
    ping_block(ip, target_port, Some(domain), true)?;
    write_line("-------------------")?;
    write_line("TLS ping finished")
}

fn ping_block(ip: IpAddr, port: i64, domain: Option<&str>, verify: bool) -> CliResult {
    let mut stream = match dial(ip, port) {
        Ok(stream) => stream,
        Err(error) => return Err(CliError::Failure(format!("Failed to dial tcp: {error}"))),
    };
    match handshake(&mut stream, ip, domain, verify) {
        Ok(info) => {
            write_line("Handshake succeeded")?;
            print_handshake(&info)
        }
        Err(message) => write_line(format_args!("Handshake failure:  {message}")),
    }
}

fn dial(ip: IpAddr, port: i64) -> Result<TcpStream, String> {
    let address = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    if !(0..=65535).contains(&port) {
        return Err(format!("dial tcp {address}: connect: invalid argument"));
    }
    let socket = SocketAddr::new(ip, port as u16);
    TcpStream::connect_timeout(&socket, HANDSHAKE_TIMEOUT).map_err(|error| {
        let reason = match error.kind() {
            io::ErrorKind::ConnectionRefused => "connect: connection refused".into(),
            io::ErrorKind::TimedOut => "i/o timeout".into(),
            _ => match error.raw_os_error() {
                Some(101) => "connect: network is unreachable".into(),
                Some(113) => "connect: no route to host".into(),
                Some(13) => "connect: permission denied".into(),
                Some(99) => "connect: cannot assign requested address".into(),
                _ => format!("connect: {error}"),
            },
        };
        format!("dial tcp {address}: {reason}")
    })
}

fn resolve_ip(host: &str) -> Result<IpAddr, CliError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let failure = |reason: String| CliError::Failure(format!("Failed to resolve IP: {reason}"));
    if host.is_empty() || host.contains(['[', ']']) {
        return Err(failure(format!("lookup {host}: no such host")));
    }
    let addresses = (host, 0u16).to_socket_addrs().map_err(|error| {
        let message = error.to_string();
        if message.contains("Name or service not known")
            || message.contains("nodename nor servname")
            || message.contains("No address associated")
        {
            failure(format!("lookup {host}: no such host"))
        } else {
            failure(format!("lookup {host}: {message}"))
        }
    })?;
    addresses
        .map(|address| address.ip())
        .next()
        .ok_or_else(|| failure(format!("lookup {host}: no such host")))
}

fn split_host_port(input: &str) -> Option<(&str, &str)> {
    let colon = input.rfind(':')?;
    if let Some(inner) = input.strip_prefix('[') {
        let end = inner.find(']')?;
        let bracket = end + 1;
        if bracket + 1 == input.len() || bracket + 1 != colon {
            return None;
        }
        if inner.contains('[') || input[bracket + 1..].contains(']') {
            return None;
        }
        Some((&inner[..end], &input[colon + 1..]))
    } else {
        let host = &input[..colon];
        if host.contains([':', '[', ']']) || input.contains(']') {
            return None;
        }
        Some((host, &input[colon + 1..]))
    }
}

fn go_atoi(text: &str) -> i64 {
    match text.parse::<i64>() {
        Ok(value) => value,
        Err(error) => match error.kind() {
            std::num::IntErrorKind::PosOverflow => i64::MAX,
            std::num::IntErrorKind::NegOverflow => i64::MIN,
            _ => 0,
        },
    }
}

struct HandshakeInfo {
    version: Option<ProtocolVersion>,
    group: Option<NamedGroup>,
    certificates: Vec<Vec<u8>>,
}

fn handshake(
    stream: &mut TcpStream,
    ip: IpAddr,
    domain: Option<&str>,
    verify: bool,
) -> Result<HandshakeInfo, String> {
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|error| error.to_string())?;
    let server_name = match domain {
        None => ServerName::from(ip),
        Some(domain) => {
            if domain.is_empty() {
                return Err(
                    "tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config"
                        .into(),
                );
            }
            if let Ok(ip) = domain.parse::<IpAddr>() {
                ServerName::from(ip)
            } else {
                ServerName::try_from(domain.to_owned())
                    .map_err(|_| format!("tls: invalid server name: {domain}"))?
            }
        }
    };

    let provider = ping_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13, &TLS12])
        .map_err(|error| error.to_string())?;
    let mut config = if verify {
        builder
            .with_root_certificates(native_roots())
            .with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let mut connection =
        ClientConnection::new(Arc::new(config), server_name).map_err(|error| error.to_string())?;
    connection.complete_io(stream).map_err(handshake_error)?;
    let certificates = connection
        .peer_certificates()
        .map(|certificates| {
            certificates
                .iter()
                .map(|certificate| certificate.as_ref().to_vec())
                .collect()
        })
        .unwrap_or_default();
    Ok(HandshakeInfo {
        version: connection.protocol_version(),
        group: connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        certificates,
    })
}

fn native_roots() -> RootCertStore {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let _ = roots.add_parsable_certificates(loaded.certs);
    roots
}

fn ping_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(
        deprecated,
        reason = "uses the workspace ring provider; PQ profiles are out of scope"
    )]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    provider
        .cipher_suites
        .sort_by_key(|suite| match u16::from(suite.suite()) {
            0x1301 => 0,
            0x1302 => 1,
            0x1303 => 2,
            0xc02b => 3,
            0xc02f => 4,
            0xc02c => 5,
            0xc030 => 6,
            0xcca9 => 7,
            0xcca8 => 8,
            0xc013 => 9,
            0xc014 => 10,
            0x009c => 11,
            0x009d => 12,
            0x002f => 13,
            0x0035 => 14,
            _ => u8::MAX,
        });
    Arc::new(provider)
}

#[derive(Debug)]
struct InsecureVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if parse_x509_certificate(end_entity.as_ref()).is_err()
            || intermediates
                .iter()
                .any(|certificate| parse_x509_certificate(certificate.as_ref()).is_err())
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn handshake_error(error: io::Error) -> String {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        return "EOF".into();
    }
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) {
        return "i/o timeout".into();
    }
    if let Some(error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return rustls_error_message(error);
    }
    error.to_string()
}

fn rustls_error_message(error: &rustls::Error) -> String {
    match error {
        rustls::Error::InvalidCertificate(code) => {
            let prefix = "tls: failed to verify certificate: ";
            match code {
                rustls::CertificateError::UnknownIssuer => {
                    format!("{prefix}x509: certificate signed by unknown authority")
                }
                rustls::CertificateError::Expired
                | rustls::CertificateError::ExpiredContext { .. }
                | rustls::CertificateError::NotValidYet
                | rustls::CertificateError::NotValidYetContext { .. } => {
                    format!("{prefix}x509: certificate has expired or is not yet valid")
                }
                rustls::CertificateError::NotValidForName => {
                    format!("{prefix}x509: certificate is not valid for the requested name")
                }
                rustls::CertificateError::NotValidForNameContext {
                    expected,
                    presented,
                } => {
                    let is_ip = matches!(expected, ServerName::IpAddress(_));
                    let expected = expected.to_str();
                    let names: Vec<String> = presented
                        .iter()
                        .filter_map(|name| {
                            if let Some(name) = name
                                .strip_prefix("DnsName(\"")
                                .and_then(|name| name.strip_suffix("\")"))
                            {
                                return Some((false, name.to_owned()));
                            }
                            name.strip_prefix("IpAddress(")
                                .and_then(|name| name.strip_suffix(')'))
                                .map(|name| (true, name.to_owned()))
                        })
                        .filter(|(ip, _)| *ip == is_ip)
                        .map(|(_, name)| name)
                        .collect();
                    if is_ip && names.is_empty() {
                        format!(
                            "{prefix}x509: cannot validate certificate for {expected} because it doesn't contain any IP SANs"
                        )
                    } else if names.is_empty() {
                        format!(
                            "{prefix}x509: certificate is not valid for any names, but wanted to match {expected}"
                        )
                    } else {
                        format!(
                            "{prefix}x509: certificate is valid for {}, not {expected}",
                            names.join(", ")
                        )
                    }
                }
                rustls::CertificateError::BadEncoding => {
                    format!("{prefix}x509: malformed certificate")
                }
                rustls::CertificateError::BadSignature => {
                    format!("{prefix}x509: certificate signature failure")
                }
                rustls::CertificateError::InvalidPurpose
                | rustls::CertificateError::InvalidPurposeContext { .. } => {
                    format!("{prefix}x509: certificate is not valid for server auth")
                }
                _ => format!("{prefix}{code:?}"),
            }
        }
        rustls::Error::AlertReceived(alert) => format!("remote error: tls: {alert:?}"),
        _ => error.to_string(),
    }
}

fn group_name(group: NamedGroup) -> String {
    match group {
        NamedGroup::X25519 => "X25519".into(),
        NamedGroup::secp256r1 => "CurveP256".into(),
        NamedGroup::secp384r1 => "CurveP384".into(),
        NamedGroup::secp521r1 => "CurveP521".into(),
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768".into(),
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768".into(),
        NamedGroup::secp384r1MLKEM1024 => "SecP384r1MLKEM1024".into(),
        NamedGroup::MLKEM1024 => "MLKEM1024".into(),
        other => format!("CurveID({})", u16::from(other)),
    }
}

enum TableRow {
    Tab(String, String),
    Raw(String),
}

fn print_handshake(info: &HandshakeInfo) -> CliResult {
    let version = match info.version {
        Some(ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "",
    };
    let mut rows = vec![TableRow::Tab("TLS Version:".into(), version.into())];
    match info.group {
        Some(group) => {
            let name = group_name(group);
            let post_quantum = name.to_ascii_uppercase().contains("KEM");
            rows.push(TableRow::Tab(
                "TLS Post-Quantum key exchange:".into(),
                format!("{post_quantum} ({name})"),
            ));
        }
        None => rows.push(TableRow::Raw(
            "TLS Post-Quantum key exchange:  false (RSA Exchange)".into(),
        )),
    }
    let total: usize = info.certificates.iter().map(Vec::len).sum();
    rows.push(TableRow::Tab(
        "Certificate chain's total length:".into(),
        format!("{total} (certs count: {})", info.certificates.len()),
    ));

    struct CertificateInfo {
        domains: Vec<String>,
        signature_algorithm: String,
        public_key_algorithm: String,
        common_name: String,
        sha256: String,
    }
    let parsed: Vec<CertificateInfo> = info
        .certificates
        .iter()
        .map(|raw| {
            parse_x509_certificate(raw)
                .ok()
                .map(|(_, cert)| CertificateInfo {
                    domains: dns_names(&cert),
                    signature_algorithm: signature_algorithm_name(&cert),
                    public_key_algorithm: public_key_algorithm_name(&cert),
                    common_name: common_name(&cert),
                    sha256: sha256_hex(raw),
                })
                .unwrap_or_else(|| CertificateInfo {
                    domains: Vec::new(),
                    signature_algorithm: "0".into(),
                    public_key_algorithm: "0".into(),
                    common_name: String::new(),
                    sha256: sha256_hex(raw),
                })
        })
        .collect();
    if let Some(leaf) = parsed.iter().rfind(|info| !info.domains.is_empty()) {
        rows.push(TableRow::Tab(
            "Cert's signature algorithm:".into(),
            leaf.signature_algorithm.clone(),
        ));
        rows.push(TableRow::Tab(
            "Cert's publicKey algorithm:".into(),
            leaf.public_key_algorithm.clone(),
        ));
        rows.push(TableRow::Tab(
            "Cert's leaf SHA256:".into(),
            leaf.sha256.clone(),
        ));
        for ca in parsed.iter().filter(|info| info.domains.is_empty()) {
            rows.push(TableRow::Tab(
                format!("Cert's CA <{}> SHA256:", ca.common_name),
                ca.sha256.clone(),
            ));
        }
        rows.push(TableRow::Tab(
            "Cert's allowed domains:".into(),
            format!("[{}]", leaf.domains.join(" ")),
        ));
    }

    let width = rows
        .iter()
        .filter_map(|row| match row {
            TableRow::Tab(label, _) => Some(label.chars().count()),
            TableRow::Raw(_) => None,
        })
        .max()
        .unwrap_or_default();
    for row in rows {
        match row {
            TableRow::Tab(label, value) => write_line(format_args!("{label:width$}  {value}"))?,
            TableRow::Raw(line) => write_line(line)?,
        }
    }
    Ok(())
}

fn dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    cert.subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn common_name(cert: &X509Certificate<'_>) -> String {
    cert.subject()
        .iter_common_name()
        .last()
        .and_then(|name| name.as_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}").ok();
    }
    digest
}

fn signature_algorithm_name(cert: &X509Certificate<'_>) -> String {
    let oid = cert.signature_algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => "SHA1-RSA",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.113549.1.1.10" => return rsa_pss_name(cert),
        "1.2.840.10040.4.3" => "DSA-SHA1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA256",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "Ed25519",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => "0",
    }
    .into()
}

fn rsa_pss_name(cert: &X509Certificate<'_>) -> String {
    let Some(parameters) = cert.signature_algorithm.parameters.as_ref() else {
        return "0".into();
    };
    const SHA2_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
    for (last, name) in [
        (1, "SHA256-RSAPSS"),
        (2, "SHA384-RSAPSS"),
        (3, "SHA512-RSAPSS"),
    ] {
        let mut oid = SHA2_OID.to_vec();
        oid.push(last);
        if parameters
            .data
            .windows(oid.len())
            .any(|window| window == oid)
        {
            return name.into();
        }
    }
    "0".into()
}

fn public_key_algorithm_name(cert: &X509Certificate<'_>) -> String {
    let oid = cert.public_key().algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.3.101.112" => "Ed25519",
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => {
            "ML-DSA"
        }
        _ => "0",
    }
    .into()
}

fn ech(mut args: &[OsString]) -> CliResult {
    let mut server_name = "cloudflare-ech.com";
    let mut pem = false;
    let mut encoded_keys = "";
    while let Some(flag) = Flag::next(&mut args, ECH)? {
        match flag.name {
            "i" => encoded_keys = flag.string(&mut args)?,
            "serverName" => server_name = flag.string(&mut args)?,
            "pem" => pem = flag.boolean()?,
            _ => return Err(flag.unknown()),
        }
    }

    let (config_list, key_sets) = if encoded_keys.is_empty() {
        generate_ech(server_name)?
    } else {
        let bytes = match decode_ech_base64(encoded_keys) {
            Ok(bytes) => bytes,
            Err(error) => {
                return write_line(format_args!("Failed to decode ECHServerKeys: {error}"));
            }
        };
        let configs = match ech_restore_configs(&bytes) {
            Ok(configs) => configs,
            Err(()) => {
                return write_line(
                    "Failed to decode ECHServerKeys: transport/internet/tls: goech: invalid length",
                );
            }
        };
        let mut config_list = Vec::new();
        for config in configs {
            put_u16(&mut config_list, config.len())?;
            config_list.extend_from_slice(config);
        }
        (config_list, bytes)
    };

    if pem {
        let mut output = pem_encode("ECH CONFIGS", &config_list);
        output.push_str(&pem_encode("ECH KEYS", &key_sets));
        write_line(output.strip_suffix('\n').unwrap_or(&output))
    } else {
        write_line(format_args!(
            "ECH config list: \n{}",
            STANDARD.encode(&config_list)
        ))?;
        write_line(format_args!(
            "ECH server keys: \n{}",
            STANDARD.encode(&key_sets)
        ))
    }
}

fn generate_ech(server_name: &str) -> Result<(Vec<u8>, Vec<u8>), CliError> {
    let mut private = Zeroizing::new([0u8; 32]);
    fill_random(&mut *private)
        .map_err(|error| CliError::Failure(format!("failed to generate ECH key: {error}")))?;
    let secret = StaticSecret::from(*private);
    let public = PublicKey::from(&secret).to_bytes();
    let config = ech_config(server_name, &public)?;
    let mut config_list = Vec::with_capacity(config.len() + 2);
    put_u16(&mut config_list, config.len())?;
    config_list.extend_from_slice(&config);
    let mut key_sets = Vec::with_capacity(2 + 32 + 2 + config.len());
    put_u16(&mut key_sets, 32)?;
    key_sets.extend_from_slice(&*private);
    put_u16(&mut key_sets, config.len())?;
    key_sets.extend_from_slice(&config);
    Ok((config_list, key_sets))
}

fn ech_config(server_name: &str, public: &[u8; 32]) -> Result<Vec<u8>, CliError> {
    const SUITES: [(u16, u16); 9] = [
        (1, 1),
        (1, 2),
        (1, 3),
        (2, 1),
        (2, 2),
        (2, 3),
        (3, 1),
        (3, 2),
        (3, 3),
    ];
    let mut body = Vec::new();
    body.push(0);
    body.extend_from_slice(&ECH_X25519_KEM.to_be_bytes());
    put_u16(&mut body, public.len())?;
    body.extend_from_slice(public);
    put_u16(&mut body, SUITES.len() * 4)?;
    for (kdf, aead) in SUITES {
        body.extend_from_slice(&kdf.to_be_bytes());
        body.extend_from_slice(&aead.to_be_bytes());
    }
    body.push(0);
    body.push(server_name.len() as u8);
    body.extend_from_slice(server_name.as_bytes());
    put_u16(&mut body, 0)?;
    let mut config = Vec::with_capacity(body.len() + 4);
    config.extend_from_slice(&ECH_VERSION.to_be_bytes());
    put_u16(&mut config, body.len())?;
    config.extend_from_slice(&body);
    Ok(config)
}

fn ech_restore_configs(data: &[u8]) -> Result<Vec<&[u8]>, ()> {
    let mut rest = data;
    let mut configs = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 2 {
            return Err(());
        }
        let key_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        if rest.len() < key_len + 4 {
            return Err(());
        }
        let config_len = usize::from(u16::from_be_bytes([rest[key_len + 2], rest[key_len + 3]]));
        let total = 2 + key_len + 2 + config_len;
        if rest.len() < total {
            return Err(());
        }
        configs.push(&rest[2 + key_len + 2..total]);
        rest = &rest[total..];
    }
    Ok(configs)
}

fn put_u16(out: &mut Vec<u8>, length: usize) -> Result<(), CliError> {
    let length = u16::try_from(length)
        .map_err(|_| CliError::Failure("ECH value exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&length.to_be_bytes());
    Ok(())
}

fn pem_encode(kind: &str, bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + kind.len() * 2 + 40);
    out.push_str("-----BEGIN ");
    out.push_str(kind);
    out.push_str("-----\n");
    for line in encoded.as_bytes().chunks(64) {
        for &byte in line {
            out.push(char::from(byte));
        }
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(kind);
    out.push_str("-----\n");
    out
}

fn decode_ech_base64(input: &str) -> Result<Vec<u8>, String> {
    if let Some(offset) = go_base64_error(input.as_bytes()) {
        return Err(format!("illegal base64 data at input byte {offset}"));
    }
    STANDARD
        .decode(input)
        .map_err(|error| ech_base64_error(input, error))
}

// Go's standard padded decoder reports raw byte offsets, including CR/LF.
fn go_base64_error(src: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while offset < src.len() {
        let mut quantum = 0;
        while quantum < 4 {
            if offset == src.len() {
                if quantum == 0 {
                    return None;
                }
                return Some(offset - quantum);
            }
            let byte = src[offset];
            offset += 1;
            if go_base64_value(byte) != 0xff {
                quantum += 1;
                continue;
            }
            if matches!(byte, b'\r' | b'\n') {
                continue;
            }
            if byte != b'=' || quantum < 2 {
                return Some(offset - 1);
            }
            if quantum == 2 {
                while matches!(src.get(offset), Some(b'\r' | b'\n')) {
                    offset += 1;
                }
                if offset == src.len() {
                    return Some(src.len());
                }
                if src[offset] != b'=' {
                    return Some(offset - 1);
                }
                offset += 1;
            }
            while matches!(src.get(offset), Some(b'\r' | b'\n')) {
                offset += 1;
            }
            if offset < src.len() {
                return Some(offset);
            }
            return None;
        }
    }
    None
}

fn go_base64_value(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0xff,
    }
}

fn ech_base64_error(input: &str, error: DecodeError) -> String {
    let mut symbols = input
        .bytes()
        .enumerate()
        .filter(|(_, byte)| !matches!(byte, b'\r' | b'\n'));
    let index = match error {
        DecodeError::InvalidByte(index, _)
        | DecodeError::InvalidLastSymbol { offset: index, .. } => index,
        DecodeError::InvalidLength(length) => length / 4 * 4,
        DecodeError::InvalidPadding => symbols.clone().count() / 4 * 4,
    };
    let offset = symbols.nth(index).map_or(input.len(), |(index, _)| index);
    format!("illegal base64 data at input byte {offset}")
}

fn cert(mut args: &[OsString]) -> CliResult {
    let mut domains = vec![];
    let (mut name, mut org) = ("Xray Inc", "Xray Inc");
    let (mut ca, mut json, mut file) = (false, true, "");
    let mut expire = Duration::days(90);
    while let Some(flag) = Flag::next(&mut args, CERT)? {
        match flag.name {
            "domain" => {
                let domain = flag.string(&mut args)?;
                if domain.is_empty() {
                    return Err(CliError::Failure("empty value".into()));
                }
                domains.push(domain);
            }
            "name" => name = flag.string(&mut args)?,
            "org" => org = flag.string(&mut args)?,
            "ca" => ca = flag.boolean()?,
            "json" => json = flag.boolean()?,
            "file" => file = flag.string(&mut args)?,
            "expire" => {
                let value = flag.string(&mut args)?;
                expire = duration(value).ok_or_else(|| {
                    CliError::Usage(format!(
                        "invalid value {value:?} for flag -expire: parse error\n{CERT}"
                    ))
                })?;
            }
            _ => return Err(flag.unknown()),
        }
    }

    let (cert, key) = generate(&domains, name, org, ca, expire)
        .map_err(|e| CliError::Failure(format!("failed to generate TLS certificate: {e}")))?;
    if json {
        let value = json!({
            "certificate": cert.lines().collect::<Vec<_>>(),
            "key": key.lines().collect::<Vec<_>>(),
        });
        write_line(format_args!("{value:#}"))?;
    }
    if !file.is_empty() {
        save(file, &cert, &key)?;
    }
    Ok(())
}

fn generate(
    domains: &[&str],
    name: &str,
    org: &str,
    ca: bool,
    expire: Duration,
) -> Result<(String, Zeroizing<String>), Box<dyn std::error::Error>> {
    let now = OffsetDateTime::now_utc();
    let mut serial = [0; 16];
    fill_random(&mut serial)?;
    let mut params = CertificateParams::default();
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = now - Duration::HOUR;
    params.not_after = now + expire;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::OrganizationName, org);
    if !name.is_empty() {
        params.distinguished_name.push(DnType::CommonName, name);
    }
    for &domain in domains {
        // Go appends to DNSNames even when the flag looks like an IP.
        params
            .subject_alt_names
            .push(SanType::DnsName(domain.try_into()?));
    }
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    if ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        // Go hashes the subjectPublicKey bit string rather than the whole SPKI.
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(Sha256::digest(key.public_key_raw())[..20].to_vec());
    } else {
        // CA:FALSE as an empty DER sequence. ExplicitNoCa would also add
        // a subject key identifier, which Go emits for CAs only.
        let mut constraints = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x30, 0]);
        constraints.set_criticality(true);
        params.custom_extensions.push(constraints);
    }
    let cert = params.self_signed(&key)?.pem().replace("\r\n", "\n");
    // Xray's cert.ToPEM uses this historical label for EC PKCS#8 too.
    let pem = key
        .serialize_pem()
        .replace("\r\n", "\n")
        .replace("PRIVATE KEY", "RSA PRIVATE KEY");
    Ok((cert, Zeroizing::new(pem)))
}

fn save(prefix: &str, cert: &str, key: &str) -> CliResult {
    let error =
        |path: &str, e| CliError::Failure(format!("failed to save file: {}", file_error(path, &e)));
    let cert_path = format!("{prefix}.crt");
    let key_path = format!("{prefix}.key");
    fs::write(&cert_path, cert).map_err(|e| error(&cert_path, e))?;
    let mut options = File::options();
    options.write(true).truncate(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&key_path)
        .map_err(|e| error(&key_path, e))?
        .write_all(key.as_bytes())
        .map_err(|e| error(&key_path, e))
}

// Go flag.Duration accepts a signed sequence of decimal amounts, in total
// fitting an int64 count of nanoseconds. A bare zero is the sole unitless form.
fn duration(input: &str) -> Option<Duration> {
    let mut text = input.strip_prefix(['+', '-']).unwrap_or(input);
    if text == "0" {
        return Some(Duration::ZERO);
    }
    if text.is_empty() {
        return None;
    }
    let mut ns = 0i128;
    while !text.is_empty() {
        let start = text.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (amount, suffix) = text.split_at(start);
        let end = suffix
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(suffix.len());
        let (unit, rest) = suffix.split_at(end);
        let scale = match unit {
            "h" => Duration::HOUR,
            "m" => Duration::MINUTE,
            "s" => Duration::SECOND,
            "ms" => Duration::MILLISECOND,
            "us" | "µs" | "μs" => Duration::MICROSECOND,
            "ns" => Duration::NANOSECOND,
            _ => return None,
        }
        .whole_nanoseconds();
        let (whole, part) = amount.split_once('.').unwrap_or((amount, ""));
        if (whole.is_empty() && part.is_empty()) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !whole.is_empty() {
            ns += i128::from(whole.parse::<u64>().ok()?) * scale;
        }
        if !part.is_empty() {
            let digits = &part[..part.len().min(18)];
            ns += digits.parse::<i128>().ok()? * scale / 10i128.pow(digits.len() as u32);
        }
        if ns > 1i128 << 63 {
            return None;
        }
        text = rest;
    }
    if input.starts_with('-') {
        ns = -ns;
    }
    Some(Duration::nanoseconds(ns.try_into().ok()?))
}

fn hash(mut args: &[OsString]) -> CliResult {
    let mut path = "fullchain.pem";
    while let Some(flag) = Flag::next(&mut args, HASH)? {
        if flag.name != "cert" {
            return Err(flag.unknown());
        }
        path = flag.string(&mut args)?;
    }
    // Unlike cert, executeHash reports file and parsing errors on stdout.
    let bytes = match xrustcore_util::input::read_limited_file(path, 64 * 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(e) => return write_line(read_error(path, &e)),
    };
    let rows = match pins(&bytes) {
        Ok(rows) if rows.is_empty() => return write_line("No certificates found"),
        Ok(rows) => rows,
        Err(message) => return write_line(message),
    };
    let width = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or_default();
    for (label, digest) in rows {
        write_line(format_args!("{label:width$}  {digest}"))?;
    }
    Ok(())
}

fn pins(input: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    const PEM_ERROR: &str = "Unable to decode certificate: x509: malformed certificate";
    const DER_ERROR: &str = "Unable to parse certificates: x509: malformed certificate";
    let mut rows = Vec::new();
    let mut parse = |bytes: &[u8]| {
        let (_, cert) = parse_x509_certificate(bytes).ok()?;
        let label = if rows.is_empty() {
            "Leaf SHA256:".into()
        } else {
            let cn = cert
                .subject()
                .iter_common_name()
                .last()
                .and_then(|name| name.as_str().ok())
                .unwrap_or_default();
            format!("CA <{cn}> SHA256:")
        };
        let raw = cert.as_raw();
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(raw) {
            write!(&mut digest, "{byte:02x}").ok()?;
        }
        rows.push((label, digest));
        Some(raw.len())
    };
    if input.windows(5).any(|s| s == b"BEGIN") {
        for pem in Pem::iter_from_buffer(input).flatten() {
            if parse(&pem.contents) != Some(pem.contents.len()) {
                return Err(PEM_ERROR);
            }
        }
    } else {
        let mut rest = input;
        while !rest.is_empty() {
            let size = parse(rest).ok_or(DER_ERROR)?;
            rest = &rest[size..];
        }
    }
    Ok(rows)
}
