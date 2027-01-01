//! Go common/ocsp.GetOCSPForCert. The responder's bytes are opaque to the
//! stapling server; authentication and freshness checks belong to the peer.

use std::{io, time::Duration};

use http::{HeaderMap, HeaderValue, Method, header};
use ring::digest;
use rustls_pki_types::CertificateDer;
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS, OID_PKIX_ACCESS_DESCRIPTOR_OCSP},
    parse_x509_certificate,
};
use xrustcore_util::http::{BodyLimit, HttpClient, parse_url};

const TIMEOUT: Duration = Duration::from_secs(10);
const ISSUER_LIMIT: usize = 4 * 1024 * 1024;
// TLS 1.3 CertificateEntry has a u16 extension vector, including the
// extension header (4), status type (1) and response length (3).
const STAPLE_LIMIT: usize = u16::MAX as usize - 8;
const SHA1_OID: [u8; 5] = [0x2b, 0x0e, 0x03, 0x02, 0x1a];

#[derive(Default)]
struct Aia<'a> {
    ocsp: Option<&'a str>,
    issuer: Option<&'a str>,
}

fn authority_info<'a>(cert: &X509Certificate<'a>) -> Aia<'a> {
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
                result.ocsp.get_or_insert(uri);
            } else if description.access_method == OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS {
                result.issuer.get_or_insert(uri);
            }
        }
    }
    result
}

fn parse_cert(der: &[u8]) -> io::Result<X509Certificate<'_>> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        Ok(_) => Err(io::Error::other("trailing data after certificate")),
        Err(error) => Err(io::Error::other(error.to_string())),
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
        let significant = &bytes[first..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn positive_integer(raw: &[u8]) -> Vec<u8> {
    let first = raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len());
    let mut value = raw[first..].to_vec();
    if value.is_empty() || value[0] & 0x80 != 0 {
        value.insert(0, 0);
    }
    tlv(0x02, &value)
}

fn create_request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> io::Result<Vec<u8>> {
    let public_key = &issuer.public_key().subject_public_key;
    if public_key.unused_bits != 0 {
        return Err(io::Error::other(
            "unsupported non-byte-aligned issuer public key",
        ));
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

pub(super) async fn fetch(chain: &[CertificateDer<'static>]) -> io::Result<Vec<u8>> {
    // Go parses the entire PEM bundle before it attempts any HTTP I/O.
    // Only the second entry is used as the issuer, even for longer chains.
    let mut bundle = chain.iter().map(|der| parse_cert(der));
    let leaf = bundle
        .next()
        .ok_or_else(|| io::Error::other("no certificate"))??;
    let issuer = bundle.next().transpose()?;
    for certificate in bundle {
        certificate?;
    }
    let info = authority_info(&leaf);
    let responder = info
        .ocsp
        .ok_or_else(|| io::Error::other("no OCSP server specified in cert"))?;
    // Per fetch, so cancellation also drops the pool and its idle connections.
    let client = HttpClient::new(TIMEOUT, None);
    let downloaded;
    let issuer = if let Some(issuer) = issuer {
        issuer
    } else {
        let issuer_url = parse_url(
            info.issuer
                .ok_or_else(|| io::Error::other("no issuing certificate URL"))?,
        )?;
        downloaded = client
            .send(issuer_url, Method::GET, HeaderMap::new(), None, false)
            .await?
            .read(BodyLimit::Reject(ISSUER_LIMIT))
            .await?;
        parse_cert(&downloaded)?
    };
    let body = create_request(&leaf, &issuer)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/ocsp-request"),
    );
    // Like net/http.Post, preserve the complete response, including OCSP
    // error responses. Don't convert transport failures into empty staples.
    client
        .send(
            parse_url(responder)?,
            Method::POST,
            headers,
            Some(body.into()),
            false,
        )
        .await?
        .read(BodyLimit::Reject(STAPLE_LIMIT))
        .await
}
