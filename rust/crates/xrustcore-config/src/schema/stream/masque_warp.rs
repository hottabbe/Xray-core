//! Parsing and validation of Cloudflare WARP keys and addresses.
//!
//! Mirrors Go `infra/conf/transport_method.go` (`parseWarpPrivateKey`,
//! `parseWarpPublicKey`, `parseWarpAddress`) and emits the same canonical
//! PKCS#8 DER private key encoding as Go's `x509.MarshalPKCS8PrivateKey`.

use std::{fmt, net::IpAddr};

use xrustcore_util::base64;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum WarpKeyError {
    Empty,
    NotPemOrBase64,
    InvalidDer(&'static str),
    WrongKeyType,
    MissingPublicKey,
    InvalidKey,
}

impl fmt::Display for WarpKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty key"),
            Self::NotPemOrBase64 => f.write_str("neither PEM nor base64"),
            Self::InvalidDer(reason) => write!(f, "{reason}"),
            Self::WrongKeyType => f.write_str("not an ECDSA P-256 key"),
            Self::MissingPublicKey => f.write_str("EC private key has no public key"),
            Self::InvalidKey => f.write_str("invalid EC P-256 key"),
        }
    }
}

impl std::error::Error for WarpKeyError {}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), WarpKeyError> {
    let invalid = || WarpKeyError::InvalidDer("invalid DER");
    let tag = *input.first().ok_or_else(invalid)?;
    if tag & 0x1f == 0x1f {
        return Err(invalid());
    }
    let first_len = *input.get(1).ok_or_else(invalid)?;
    let (header, len) = if first_len < 0x80 {
        (2usize, usize::from(first_len))
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(invalid());
        }
        let mut len = 0usize;
        for &byte in &input[2..2 + count] {
            len = (len << 8) | usize::from(byte);
        }
        (2 + count, len)
    };
    let end = header.checked_add(len).ok_or_else(invalid)?;
    if input.len() < end {
        return Err(invalid());
    }
    Ok((tag, &input[header..end], &input[end..]))
}

fn expect_tlv(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), WarpKeyError> {
    let (actual, value, rest) = read_tlv(input)?;
    if actual != tag {
        return Err(WarpKeyError::InvalidDer("unexpected DER tag"));
    }
    Ok((value, rest))
}

fn parse_small_uint(value: &[u8]) -> Result<u32, WarpKeyError> {
    if value.is_empty() || value.len() > 4 {
        return Err(WarpKeyError::InvalidDer("invalid integer"));
    }
    let mut out = 0u32;
    for &byte in value {
        out = (out << 8) | u32::from(byte);
    }
    Ok(out)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Decode a PEM block or standard base64 string, as Go's `decodeWarpKey`.
fn decode_key(text: &str) -> Result<Vec<u8>, WarpKeyError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(WarpKeyError::Empty);
    }
    if let Some(begin) = text.find("-----BEGIN ") {
        let after_begin = &text[begin + "-----BEGIN ".len()..];
        let header_end = after_begin
            .find("-----")
            .ok_or(WarpKeyError::NotPemOrBase64)?;
        let body = &after_begin[header_end + 5..];
        let body = body
            .strip_prefix("\r\n")
            .or_else(|| body.strip_prefix('\n'))
            .unwrap_or(body);
        let end = body.find("-----END ").ok_or(WarpKeyError::NotPemOrBase64)?;
        let mut encoded = String::new();
        for line in body[..end].lines() {
            encoded.push_str(line.trim());
        }
        return base64::STANDARD
            .decode(&encoded)
            .map_err(|_| WarpKeyError::NotPemOrBase64);
    }
    base64::STANDARD
        .decode(text)
        .map_err(|_| WarpKeyError::NotPemOrBase64)
}

struct ParsedEcPrivate {
    scalar: [u8; 32],
    public_key: [u8; 65],
}

fn parse_sec1(der: &[u8], outer_curve_p256: bool) -> Result<ParsedEcPrivate, WarpKeyError> {
    let (sequence, _) = expect_tlv(der, 0x30)?;
    let (version, rest) = expect_tlv(sequence, 0x02)?;
    if parse_small_uint(version)? != 1 {
        return Err(WarpKeyError::InvalidDer("unknown EC private key version"));
    }
    let (private_key, mut rest) = expect_tlv(rest, 0x04)?;
    let mut sec1_curve_p256 = false;
    let mut public: Option<&[u8]> = None;
    while !rest.is_empty() {
        let (tag, value, next) = read_tlv(rest)?;
        rest = next;
        match tag {
            0xa0 => {
                let (oid, leftover) = expect_tlv(value, 0x06)?;
                if !leftover.is_empty() {
                    return Err(WarpKeyError::InvalidDer("trailing curve data"));
                }
                if oid == OID_PRIME256V1 {
                    sec1_curve_p256 = true;
                } else if !outer_curve_p256 {
                    return Err(WarpKeyError::WrongKeyType);
                }
            }
            0xa1 => {
                let (bits, leftover) = expect_tlv(value, 0x03)?;
                if !leftover.is_empty() || bits.len() != 66 || bits[0] != 0 || bits[1] != 4 {
                    return Err(WarpKeyError::InvalidDer("invalid EC public key"));
                }
                public = Some(&bits[1..]);
            }
            _ => return Err(WarpKeyError::InvalidDer("unexpected EC key field")),
        }
    }
    if !outer_curve_p256 && !sec1_curve_p256 {
        return Err(WarpKeyError::WrongKeyType);
    }
    let trimmed = {
        let mut value = private_key;
        while value.len() > 32 {
            if value.first() != Some(&0) {
                return Err(WarpKeyError::InvalidDer("invalid private key length"));
            }
            value = &value[1..];
        }
        if value.is_empty() || value.len() > 32 {
            return Err(WarpKeyError::InvalidDer("invalid private key length"));
        }
        value
    };
    let mut scalar = [0u8; 32];
    scalar[32 - trimmed.len()..].copy_from_slice(trimmed);
    let public = public.ok_or(WarpKeyError::MissingPublicKey)?;
    let public_key: [u8; 65] = public
        .try_into()
        .map_err(|_| WarpKeyError::InvalidDer("invalid EC public key"))?;
    // Ring verifies the scalar range and that the embedded point matches it.
    let rng = ring::rand::SystemRandom::new();
    ring::signature::EcdsaKeyPair::from_private_key_and_public_key(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &scalar,
        &public_key,
        &rng,
    )
    .map_err(|_| WarpKeyError::InvalidKey)?;
    Ok(ParsedEcPrivate { scalar, public_key })
}

fn canonical_pkcs8(key: &ParsedEcPrivate) -> Vec<u8> {
    let bit_string_content = {
        let mut content = Vec::with_capacity(66);
        content.push(0);
        content.extend_from_slice(&key.public_key);
        content
    };
    let inner_content = {
        let mut content = Vec::new();
        content.extend_from_slice(&der_tlv(0x02, &[1]));
        content.extend_from_slice(&der_tlv(0x04, &key.scalar));
        content.extend_from_slice(&der_tlv(0xa1, &der_tlv(0x03, &bit_string_content)));
        content
    };
    let inner = der_tlv(0x30, &inner_content);
    let algorithm_content = {
        let mut content = Vec::new();
        content.extend_from_slice(&der_tlv(0x06, OID_EC_PUBLIC_KEY));
        content.extend_from_slice(&der_tlv(0x06, OID_PRIME256V1));
        content
    };
    let mut outer_content = Vec::new();
    outer_content.extend_from_slice(&der_tlv(0x02, &[0]));
    outer_content.extend_from_slice(&der_tlv(0x30, &algorithm_content));
    outer_content.extend_from_slice(&der_tlv(0x04, &inner));
    der_tlv(0x30, &outer_content)
}

pub(super) fn parse_warp_private_key(text: &str) -> Result<Vec<u8>, WarpKeyError> {
    let der = decode_key(text)?;
    let (sequence, _) = expect_tlv(&der, 0x30)?;
    // First try PKCS#8 (AlgorithmIdentifier).
    let parsed = (|| -> Result<Option<ParsedEcPrivate>, WarpKeyError> {
        let (version, rest) = expect_tlv(sequence, 0x02)?;
        let _ = parse_small_uint(version)?;
        let (algorithm, rest) = expect_tlv(rest, 0x30)?;
        let (oid, mut algorithm_rest) = expect_tlv(algorithm, 0x06)?;
        if oid != OID_EC_PUBLIC_KEY {
            return Ok(None);
        }
        let mut outer_p256 = false;
        while !algorithm_rest.is_empty() {
            let (tag, value, next) = read_tlv(algorithm_rest)?;
            algorithm_rest = next;
            if tag == 0x06 {
                if value == OID_PRIME256V1 {
                    outer_p256 = true;
                } else {
                    return Err(WarpKeyError::WrongKeyType);
                }
            }
        }
        let (private_key, rest) = expect_tlv(rest, 0x04)?;
        if !rest.is_empty() {
            return Err(WarpKeyError::InvalidDer("trailing PKCS#8 data"));
        }
        parse_sec1(private_key, outer_p256).map(Some)
    })();
    match parsed {
        Ok(Some(key)) => return Ok(canonical_pkcs8(&key)),
        Ok(None) => {}
        Err(error) => {
            // Fall back to SEC1 only if the PKCS#8 shape failed at the very
            // first fields, matching Go's ParsePKCS8 -> ParseECPrivateKey.
            if let Ok(key) = parse_sec1(&der, false) {
                return Ok(canonical_pkcs8(&key));
            }
            return Err(error);
        }
    }
    let key = parse_sec1(&der, false)?;
    Ok(canonical_pkcs8(&key))
}

pub(super) fn parse_warp_public_key(text: &str) -> Result<Vec<u8>, WarpKeyError> {
    let der = decode_key(text)?;
    let invalid = || WarpKeyError::InvalidDer("not a PKIX public key");
    let (sequence, _) = expect_tlv(&der, 0x30).map_err(|_| invalid())?;
    let (algorithm, rest) = expect_tlv(sequence, 0x30).map_err(|_| invalid())?;
    let (oid, rest_alg) = expect_tlv(algorithm, 0x06).map_err(|_| invalid())?;
    if oid != OID_EC_PUBLIC_KEY {
        return Err(invalid());
    }
    let (curve, rest_alg) = expect_tlv(rest_alg, 0x06).map_err(|_| invalid())?;
    if curve != OID_PRIME256V1 || !rest_alg.is_empty() {
        return Err(invalid());
    }
    let (bits, rest) = expect_tlv(rest, 0x03).map_err(|_| invalid())?;
    if !rest.is_empty() || bits.len() != 66 || bits[0] != 0 || bits[1] != 4 {
        return Err(invalid());
    }
    if bits[2..].iter().all(|&b| b == 0) {
        return Err(invalid());
    }
    Ok(der)
}

pub(super) fn parse_warp_addresses(list: &[String]) -> Result<Vec<String>, &'static str> {
    if list.is_empty() {
        return Err("\"address\" in \"warp\" is not set");
    }
    let mut has4 = false;
    let mut has6 = false;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let (addr, bits) = if let Some((addr, bits)) = item.split_once('/') {
            let addr = addr
                .parse::<IpAddr>()
                .map_err(|_| "invalid \"address\" in \"warp\"")?;
            let bits = bits
                .parse::<u8>()
                .map_err(|_| "invalid \"address\" in \"warp\"")?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if bits > max {
                return Err("invalid \"address\" in \"warp\"");
            }
            (addr, bits)
        } else {
            let addr = item
                .parse::<IpAddr>()
                .map_err(|_| "invalid \"address\" in \"warp\"")?;
            (addr, if addr.is_ipv4() { 32 } else { 128 })
        };
        if addr.is_ipv4() {
            if has4 {
                return Err("\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address");
            }
            has4 = true;
        } else {
            if has6 {
                return Err("\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address");
            }
            has6 = true;
        }
        out.push(format!("{addr}/{bits}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Golden values generated with Go x509.MarshalECPrivateKey /
    // MarshalPKCS8PrivateKey / MarshalPKIXPublicKey for scalar 0123...cdef.
    const GO_SEC1_B64: &str = "MHcCAQEEIAEjRWeJq83vASNFZ4mrze8BI0VniavN7wEjRWeJq83voAoGCCqGSM49AwEHoUQDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";
    const GO_PKCS8_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze+hRANCAATYzRLqXGfy+KAMESSJPtz6Z1TE1s7ea+E73yKVyBCpf6WonS0qNgwMqaTWx8ntSyjT4ZnWYn8uaW1onDEKWw9I";
    const GO_PUB_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";

    #[test]
    fn private_key_accepts_pkcs8_and_sec1_pem_and_base64() {
        let pkcs8 = base64::STANDARD.decode(GO_PKCS8_B64).unwrap();
        let _ = base64::STANDARD.decode(GO_SEC1_B64).unwrap();
        let pkcs8_pem =
            format!("-----BEGIN PRIVATE KEY-----\n{GO_PKCS8_B64}\n-----END PRIVATE KEY-----\n");
        let sec1_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{GO_SEC1_B64}\n-----END EC PRIVATE KEY-----\n"
        );
        for input in [GO_PKCS8_B64, GO_SEC1_B64, &pkcs8_pem, &sec1_pem] {
            let parsed = parse_warp_private_key(input).unwrap();
            assert_eq!(parsed, pkcs8, "input {input}");
            assert_eq!(&parsed[..4], &[0x30, 0x81, 0x87, 0x02]);
        }
        assert_eq!(parse_warp_private_key("").unwrap_err(), WarpKeyError::Empty);
        assert!(matches!(
            parse_warp_private_key("not a key"),
            Err(WarpKeyError::NotPemOrBase64)
        ));
        assert!(parse_warp_private_key(&base64::STANDARD.encode(&[0u8; 8])).is_err());
        // Public key DER is not a private key.
        assert!(parse_warp_private_key(GO_PUB_B64).is_err());
    }

    #[test]
    fn public_key_accepts_only_pkix_spki() {
        let pub_der = base64::STANDARD.decode(GO_PUB_B64).unwrap();
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{GO_PUB_B64}\n-----END PUBLIC KEY-----\n");
        for input in [GO_PUB_B64, &pem] {
            assert_eq!(parse_warp_public_key(input).unwrap(), pub_der);
        }
        for input in [
            String::new(),
            "not a key".into(),
            GO_PKCS8_B64.into(),
            base64::STANDARD.encode(&b"not a key"[..]),
            GO_PUB_B64.replace("MFkw", "MFkx"),
        ] {
            assert!(parse_warp_public_key(&input).is_err(), "{input}");
        }
        let _ = OID_EC_PUBLIC_KEY;
    }

    #[test]
    fn warp_addresses_normalize_and_limit_families() {
        assert_eq!(
            parse_warp_addresses(&["172.16.0.2".into(), "2606:4700::2/128".into()]).unwrap(),
            ["172.16.0.2/32", "2606:4700::2/128"]
        );
        assert_eq!(
            parse_warp_addresses(&["172.16.0.2/32".into(), "2606:4700::2".into()]).unwrap(),
            ["172.16.0.2/32", "2606:4700::2/128"]
        );
        for bad in [
            vec![],
            vec!["172.16.0".into()],
            vec!["172.16.0.2".into(), "172.16.0.3".into()],
            vec!["2606:4700::1".into(), "2606:4700::2/128".into()],
            vec!["172.16.0.2/33".into()],
        ] {
            assert!(parse_warp_addresses(&bad).is_err(), "{bad:?}");
        }
    }
}
