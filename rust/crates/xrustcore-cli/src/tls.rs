//! Local Xray TLS utilities: self-signed P-256 certificates and full-DER pins.

use std::{
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File},
    io::Write,
};

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::{parse_x509_certificate, pem::Pem};
use xrustcore_util::fill_random;
use zeroize::Zeroizing;

use super::{CliError, CliResult, Flag, file_error, read_error, read_limited, write_line};

const USAGE: &str = "Usage: xrustcore tls <cert|hash|ping|ech> [arguments]\n\
                     Generate certificates or calculate hashes. ping and ech are unsupported.";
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
const PING: &str = "tls ping is unsupported: Chrome TLS handshake probes are not implemented yet.";
const ECH: &str = "tls ech is unsupported: ECH key and config generation is not implemented yet.";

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
        Some("ping") => Err(CliError::Failure(PING.into())),
        Some("ech") => Err(CliError::Failure(ECH.into())),
        _ => Err(CliError::Usage(USAGE.into())),
    }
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
    let bytes = match File::open(path).and_then(|f| read_limited(f, 64 * 1024 * 1024)) {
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
