//! Server-side OCSP stapling helpers.
//!
//! Mirrors the initial fetch performed by Go's `ocsp.GetOCSPForCert`:
//! read the leaf's Authority Information Access extension, use the bundled
//! issuer or fetch it from the AIA caIssuers URL, build a SHA-1 CertID
//! request, and POST it to the first OCSP responder. Rust keeps the
//! configured certificate snapshot for the listener lifetime, so refresh
//! and certificate hot reload on the Go ticker are intentionally out of
//! scope here.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

use ring::digest;
use rustls_pki_types::CertificateDer;
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS, OID_PKIX_ACCESS_DESCRIPTOR_OCSP},
    parse_x509_certificate,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const LIMIT: usize = 4 * 1024 * 1024;
const HEADER_LIMIT: usize = 64 * 1024;
const SHA1_OID: [u8; 5] = [0x2b, 0x0e, 0x03, 0x02, 0x1a];

#[derive(Default)]
struct Aia {
    ocsp: Vec<String>,
    issuers: Vec<String>,
}

fn authority_info(cert: &X509Certificate<'_>) -> Aia {
    let mut result = Aia::default();
    for extension in cert.extensions() {
        let ParsedExtension::AuthorityInfoAccess(info) = extension.parsed_extension() else {
            continue;
        };
        for description in info.iter() {
            let GeneralName::URI(uri) = &description.access_location else {
                continue;
            };
            if description.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP {
                result.ocsp.push((*uri).to_owned());
            } else if description.access_method == OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS {
                result.issuers.push((*uri).to_owned());
            }
        }
    }
    result
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        Ok(_) => Err("trailing data after certificate".into()),
        Err(error) => Err(error.to_string()),
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = bytes.get(first..).unwrap_or(&[]);
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

fn positive_integer(raw: &[u8]) -> Vec<u8> {
    let first = raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len());
    let mut value = raw.get(first..).unwrap_or(&[]).to_vec();
    if value.is_empty() {
        value.push(0);
    } else if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        value.insert(0, 0);
    }
    tlv(0x02, &value)
}

fn create_request(
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<Vec<u8>, String> {
    let public_key = &issuer.public_key().subject_public_key;
    if public_key.unused_bits != 0 {
        return Err("unsupported non-byte-aligned issuer public key".into());
    }
    let name_hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, issuer.subject().as_raw());
    let key_hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, public_key.data.as_ref());
    let algorithm = sequence(&[tlv(0x06, &SHA1_OID), tlv(0x05, &[])]);
    let cert_id = sequence(&[
        algorithm,
        tlv(0x04, name_hash.as_ref()),
        tlv(0x04, key_hash.as_ref()),
        positive_integer(leaf.raw_serial()),
    ]);
    let request = sequence(&[cert_id]);
    let request_list = sequence(&[request]);
    let tbs_request = sequence(&[request_list]);
    Ok(sequence(&[tbs_request]))
}

/// Fetch the DER OCSP response for a configured server certificate chain.
/// Any error leaves the certificate unstapled and is logged by the caller.
pub(super) fn fetch(chain: &[CertificateDer<'static>]) -> Result<Vec<u8>, String> {
    let leaf_der = chain
        .first()
        .ok_or_else(|| "no certificate in OCSP chain".to_owned())?;
    let leaf = parse_cert(leaf_der)?;
    let info = authority_info(&leaf);
    let ocsp_url = info
        .ocsp
        .first()
        .ok_or_else(|| "no OCSP server specified in cert".to_owned())?
        .clone();
    let issuer_der = if let Some(issuer) = chain.get(1) {
        issuer.as_ref().to_vec()
    } else {
        let issuer_url = info
            .issuers
            .first()
            .ok_or_else(|| "no issuing certificate URL".to_owned())?;
        request(issuer_url, "GET", None, None)?
    };
    let issuer = parse_cert(&issuer_der)?;
    let body = create_request(&leaf, &issuer)?;
    request(
        &ocsp_url,
        "POST",
        Some("application/ocsp-request"),
        Some(&body),
    )
}

struct Url {
    https: bool,
    host: String,
    authority: String,
    path: String,
    port: u16,
}

impl Url {
    fn parse(url: &str) -> Result<Self, String> {
        let uri: http::Uri = url
            .parse()
            .map_err(|error| format!("invalid OCSP URL {url:?}: {error}"))?;
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(format!("unsupported OCSP URL scheme in {url:?}")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| format!("missing OCSP URL authority in {url:?}"))?;
        if authority.as_str().contains('@') {
            return Err("OCSP URL userinfo is not supported".into());
        }
        let host = uri
            .host()
            .ok_or_else(|| format!("missing OCSP URL host in {url:?}"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let path = uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        Ok(Self {
            https,
            host,
            authority: authority.as_str().to_owned(),
            path,
            port,
        })
    }
}

fn connect(url: &Url) -> Result<TcpStream, String> {
    let addresses = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|error| format!("failed to resolve OCSP host {}: {error}", url.host))?;
    let mut last_error = None;
    let mut stream = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let stream = stream.ok_or_else(|| match last_error {
        Some(error) => format!("failed to connect to OCSP host {}: {error}", url.host),
        None => format!("no addresses resolved for OCSP host {}", url.host),
    })?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|error| error.to_string())?;
    Ok(stream)
}

fn tls_connect(
    stream: TcpStream,
    host: &str,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let _ = roots.add_parsable_certificates(native.certs);
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(super::config::provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("invalid OCSP TLS versions: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls_pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid OCSP TLS host {host:?}"))?;
    let connection = rustls::ClientConnection::new(Arc::new(config), name)
        .map_err(|error| format!("failed to start OCSP TLS client: {error}"))?;
    Ok(rustls::StreamOwned::new(connection, stream))
}

fn request(
    url: &str,
    method: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let target = Url::parse(url)?;
    let mut wire = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n",
        target.path, target.authority
    );
    if let Some(content_type) = content_type {
        wire.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    let mut wire = wire.into_bytes();
    if let Some(body) = body {
        wire.extend_from_slice(body);
    }

    let mut stream = connect(&target)?;
    if target.https {
        let mut stream = tls_connect(stream, &target.host)?;
        stream
            .write_all(&wire)
            .map_err(|error| format!("failed to send OCSP HTTPS request: {error}"))?;
        stream
            .flush()
            .map_err(|error| format!("failed to flush OCSP HTTPS request: {error}"))?;
        read_response(&mut stream)
    } else {
        stream
            .write_all(&wire)
            .map_err(|error| format!("failed to send OCSP HTTP request: {error}"))?;
        stream
            .flush()
            .map_err(|error| format!("failed to flush OCSP HTTP request: {error}"))?;
        read_response(&mut stream)
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn read_response<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    let header_end = loop {
        if let Some(end) = find_header_end(&buffer) {
            break end;
        }
        if buffer.len() > HEADER_LIMIT {
            return Err("OCSP HTTP response header too large".into());
        }
        let mut chunk = [0u8; 4096];
        let read = reader
            .read(&mut chunk)
            .map_err(|error| format!("failed to read OCSP HTTP response: {error}"))?;
        if read == 0 {
            return Err("unexpected EOF in OCSP HTTP response headers".into());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let (chunked, content_length) = {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        match response
            .parse(&buffer[..header_end])
            .map_err(|error| format!("invalid OCSP HTTP response: {error}"))?
        {
            httparse::Status::Complete(_) => {}
            httparse::Status::Partial => {
                return Err("incomplete OCSP HTTP response headers".into());
            }
        }
        if response.code.is_none() {
            return Err("missing OCSP HTTP response status".into());
        }
        let mut chunked = false;
        let mut content_length = None;
        for header in response.headers.iter() {
            if header.name.eq_ignore_ascii_case("content-length") {
                let value = std::str::from_utf8(header.value)
                    .map_err(|_| "invalid OCSP Content-Length header".to_owned())?;
                content_length = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| "invalid OCSP Content-Length value".to_owned())?,
                );
            } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
                let value = std::str::from_utf8(header.value)
                    .map_err(|_| "invalid OCSP Transfer-Encoding header".to_owned())?;
                if value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            }
        }
        (chunked, content_length)
    };

    let initial = buffer.get(header_end..).unwrap_or(&[]);
    if chunked {
        decode_chunked(reader, initial)
    } else if let Some(length) = content_length {
        read_exact_length(reader, initial, length)
    } else {
        read_to_end_limit(reader, initial)
    }
}

fn append<R: Read>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    needed: usize,
    limit: usize,
) -> Result<(), String> {
    while buffer.len() < needed {
        let mut chunk = [0u8; 4096];
        let read = reader
            .read(&mut chunk)
            .map_err(|error| format!("failed to read OCSP HTTP body: {error}"))?;
        if read == 0 {
            return Err("unexpected EOF in OCSP HTTP body".into());
        }
        if buffer.len().saturating_add(read) > limit {
            return Err("OCSP HTTP response body too large".into());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Ok(())
}

fn read_exact_length<R: Read>(
    reader: &mut R,
    initial: &[u8],
    length: usize,
) -> Result<Vec<u8>, String> {
    if length > LIMIT {
        return Err("OCSP HTTP response body too large".into());
    }
    let mut body = initial.to_vec();
    append(reader, &mut body, length, LIMIT)?;
    body.truncate(length);
    Ok(body)
}

fn read_to_end_limit<R: Read>(reader: &mut R, initial: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = initial.to_vec();
    if body.len() > LIMIT {
        return Err("OCSP HTTP response body too large".into());
    }
    loop {
        let mut chunk = [0u8; 4096];
        let read = reader
            .read(&mut chunk)
            .map_err(|error| format!("failed to read OCSP HTTP body: {error}"))?;
        if read == 0 {
            break;
        }
        if body.len().saturating_add(read) > LIMIT {
            return Err("OCSP HTTP response body too large".into());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(body)
}

fn decode_chunked<R: Read>(reader: &mut R, initial: &[u8]) -> Result<Vec<u8>, String> {
    let mut raw = initial.to_vec();
    let mut position = 0;
    let mut body = Vec::new();
    let raw_limit = LIMIT.saturating_add(HEADER_LIMIT);
    loop {
        let line_end = loop {
            if let Some(relative) = raw
                .get(position..)
                .and_then(|rest| rest.windows(2).position(|window| window == b"\r\n"))
            {
                break position + relative;
            }
            let needed = raw.len() + 1;
            append(reader, &mut raw, needed, raw_limit)?;
        };
        let line = raw
            .get(position..line_end)
            .ok_or_else(|| "invalid OCSP chunk header".to_owned())?;
        let size_field = line.split(|byte| *byte == b';').next().unwrap_or(line);
        let size_text = std::str::from_utf8(size_field)
            .map_err(|_| "invalid OCSP chunk size".to_owned())?
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "invalid OCSP chunk size".to_owned())?;
        position = line_end + 2;
        if size == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(size) > LIMIT {
            return Err("OCSP HTTP response body too large".into());
        }
        let end = position
            .checked_add(size)
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| "OCSP chunk size overflow".to_owned())?;
        append(reader, &mut raw, end, raw_limit)?;
        let data = raw
            .get(position..position + size)
            .ok_or_else(|| "truncated OCSP chunk".to_owned())?;
        body.extend_from_slice(data);
        if raw.get(position + size..end) != Some(b"\r\n") {
            return Err("invalid OCSP chunk terminator".into());
        }
        position = end;
    }
}
