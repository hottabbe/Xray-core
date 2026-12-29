use std::{collections::HashMap, net::Ipv6Addr};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Version, header, uri::Authority};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use subtle::ConstantTimeEq;

use super::{ChimeraConfig, ClientPlan, Mode, companion::HEADER};
use crate::{TransportError, TransportError::InvalidConfig};

const UA: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.118 YaBrowser/26.12.1.118.00 Mobile Safari/537.36";
const CH_UA: &str = r#""Chromium";v="156", "Not)A;Brand";v="24", "YaBrowser";v="26""#;
const PATH: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

pub(super) fn valid_escapes(s: &str) -> bool {
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' && !(0..2).all(|_| bytes.next().is_some_and(|c| c.is_ascii_hexdigit())) {
            return false;
        }
    }
    true
}

pub(super) fn dns_name(s: &str) -> bool {
    s.len() <= 253
        && !s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(super) fn host_name(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| host.strip_suffix('.'))
        .unwrap_or(host)
}

pub(super) fn authority(s: &str) -> Option<Authority> {
    let a = crate::http_common::authority(s)?;
    if s.contains(['*', '%'])
        || s.ends_with(':')
        || (a.host().len() != s.len() && a.port_u16().is_none_or(|p| p == 0))
        || (s.starts_with('[') && host_name(a.host()).parse::<Ipv6Addr>().is_err())
    {
        return None;
    }
    Some(a)
}

fn parse_host(s: &str) -> Option<Authority> {
    if s.parse::<Ipv6Addr>().is_ok() {
        authority(&format!("[{s}]"))
    } else {
        authority(s)
    }
}

/// A configured port constrains a port actually present on the request.
/// Missing ports and a single trailing DNS dot are tolerated by the relay.
pub fn valid_http_host(request: &str, configured: &str) -> bool {
    if configured.is_empty() {
        return true;
    }
    let (Some(a), Some(b)) = (parse_host(request), parse_host(configured)) else {
        return false;
    };
    host_name(a.host()).eq_ignore_ascii_case(host_name(b.host()))
        && !matches!((a.port(), b.port()), (Some(x), Some(y)) if x.as_str() != y.as_str())
}

pub(super) fn request_authority(
    host: &str,
    name: &str,
    port: u16,
) -> Result<Authority, TransportError> {
    let invalid = || InvalidConfig("chimera: invalid request authority");
    let mut value = parse_host(if host.is_empty() { name } else { host }).ok_or_else(invalid)?;
    if host_name(name).is_empty() || !host_name(value.host()).eq_ignore_ascii_case(host_name(name))
    {
        return Err(InvalidConfig(
            "chimera: request authority must match the verified TLS name",
        ));
    }
    if value.port().is_none() && port != 443 {
        value = authority(&format!("{value}:{port}")).ok_or_else(invalid)?;
    }
    Ok(value)
}

pub(super) fn parse(
    custom: HashMap<String, String>,
    token: &str,
) -> Result<HeaderMap, TransportError> {
    let mut headers = HeaderMap::new();
    // Leave room for defaults and request-specific fields. HeaderMap::insert
    // panics at capacity; never let a protobuf fill it up.
    if custom.len() > 8192 {
        return Err(InvalidConfig("chimera: too many headers"));
    }
    let invalid = || InvalidConfig("chimera: invalid header");
    for (name, value) in custom {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        if headers.contains_key(&name) || value.trim_matches([' ', '\t']) != value {
            return Err(InvalidConfig("chimera: duplicate or untrimmed header"));
        }
        let mut value = HeaderValue::from_str(&value).map_err(|_| invalid())?;
        match name.as_str() {
            "host" | "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding"
            | "upgrade" | "content-length" => return Err(InvalidConfig("chimera: managed header")),
            "te" if !value.as_bytes().eq_ignore_ascii_case(b"trailers") => {
                return Err(InvalidConfig("chimera: TE must be trailers"));
            }
            "authorization" if !token.is_empty() => {
                return Err(InvalidConfig("chimera: token conflicts with Authorization"));
            }
            "authorization" | "proxy-authorization" | "cookie" => value.set_sensitive(true),
            _ => {}
        }
        headers.try_insert(name, value).map_err(|_| invalid())?;
    }
    if !headers.contains_key(header::USER_AGENT) {
        for (key, value) in [
            ("user-agent", UA),
            ("sec-ch-ua", CH_UA),
            ("sec-ch-ua-mobile", "?1"),
            ("sec-ch-ua-platform", "\"Android\""),
        ] {
            headers
                .entry(key)
                .or_insert(HeaderValue::from_static(value));
        }
    }
    for (key, value) in [
        ("accept", "*/*"),
        ("accept-language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"),
        ("accept-encoding", "gzip, deflate, br, zstd, sdch"),
        ("content-type", "application/octet-stream"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=1, i"),
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
    ] {
        if headers.get(key).is_none_or(HeaderValue::is_empty) {
            headers.insert(key, HeaderValue::from_static(value));
        }
    }
    if !token.is_empty() {
        let mut auth = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid())?;
        auth.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, auth);
    }
    Ok(headers)
}

impl ChimeraConfig {
    pub fn authorized(&self, headers: &HeaderMap) -> bool {
        if self.token.is_empty() {
            return true;
        }
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(token) = values
            .next()
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        else {
            return false;
        };
        values.next().is_none() && bool::from(token.ct_eq(self.token.as_bytes()))
    }
}

impl ClientPlan {
    pub fn offers_companion(&self) -> bool {
        self.config.mode == Mode::StreamOne
            && self.config.traffic.companion()
            && self.config.tls13_full()
    }

    pub fn stream_request(&self) -> Result<Request<()>, TransportError> {
        if self.config.mode != Mode::StreamOne {
            return Err(InvalidConfig("chimera: stream request in breaker mode"));
        }
        let mut req = self.request(Method::POST, &self.config.path, &self.config.query)?;
        if self.offers_companion() {
            req.headers_mut()
                .insert(HEADER, HeaderValue::from_static("1"));
        }
        Ok(req)
    }

    pub(super) fn request(
        &self,
        method: Method,
        path: &str,
        query: &str,
    ) -> Result<Request<()>, TransportError> {
        let mut target = utf8_percent_encode(path, PATH).to_string();
        if !query.is_empty() {
            target.push('?');
            target.push_str(query);
        }
        let mut request = Request::builder()
            .method(method)
            .version(Version::HTTP_2)
            .uri(format!("https://{}{target}", self.authority))
            .body(())
            .map_err(|_| InvalidConfig("chimera: invalid request URI"))?;
        let h = request.headers_mut();
        *h = self.config.headers.clone();
        for (header, suffix) in [(header::ORIGIN, ""), (header::REFERER, "/")] {
            if h.get(&header).is_none_or(HeaderValue::is_empty) {
                let value = HeaderValue::from_str(&format!("https://{}{suffix}", self.authority))
                    .map_err(|_| InvalidConfig("chimera: invalid origin"))?;
                h.insert(header, value);
            }
        }
        Ok(request)
    }
}
