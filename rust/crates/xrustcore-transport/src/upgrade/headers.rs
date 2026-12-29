use std::collections::{HashMap, HashSet};

use http::{HeaderName, HeaderValue};
use percent_encoding::utf8_percent_encode;
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use xrustcore_util::{base64, fill_random};

use super::{Settings, TransportError, Upgrade};
pub(super) use crate::http_common::authority;
use crate::http_common::headers::{ESCAPE, GO_PATH, Profile, defaults, insert};

pub(super) const KEY: &str = "Sec-WebSocket-Key";
pub(super) const VERSION: &str = "Sec-WebSocket-Version";
pub(super) const PROTOCOL: &str = "Sec-WebSocket-Protocol";

pub(super) fn validate(
    protocol: Upgrade,
    host: &str,
    path: &str,
    headers: &HashMap<String, String>,
) -> Result<(), TransportError> {
    if !host.is_empty() && authority(host).is_none() {
        return Err(TransportError::InvalidConfig("invalid HTTP Host"));
    }
    if path.bytes().any(|b| b.is_ascii_control()) {
        return Err(TransportError::InvalidConfig("invalid HTTP path"));
    }
    let mut size = host.len() + path.len();
    let mut names = HashSet::new();
    for (name, value) in headers {
        size += name.len() + value.len() + 4;
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| TransportError::InvalidConfig("invalid HTTP header name"))?;
        if HeaderValue::from_bytes(value.as_bytes()).is_err() || !names.insert(name.clone()) {
            return Err(TransportError::InvalidConfig(
                "invalid or duplicate HTTP header",
            ));
        }
        match name.as_str() {
            "host" | "transfer-encoding" | "content-length" | "sec-websocket-accept" => {
                return Err(TransportError::InvalidConfig(
                    "reserved HTTP upgrade header",
                ));
            }
            "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-extensions"
                if protocol == Upgrade::WebSocket =>
            {
                return Err(TransportError::InvalidConfig("reserved WebSocket header"));
            }
            _ => {}
        }
    }
    if size > protocol.header_limit() || headers.len() > 96 {
        return Err(TransportError::InvalidConfig(
            "HTTP upgrade headers too large",
        ));
    }
    Ok(())
}

/// RFC 6455 §4.2.2, also used by HTTPUpgrade when the client supplies a key.
pub(super) fn accept_key(key: &[u8]) -> String {
    let mut hash = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    hash.update(key);
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::STANDARD.encode(hash.finish().as_ref())
}

pub(super) struct Request {
    pub bytes: String,
    pub key: String,
    pub protocol: Option<String>,
}

// HTTPUpgrade puts the entire normalized string in url.URL.Path, whereas
// gorilla/websocket parses a URI containing a separate query string.
pub(super) fn request(
    settings: &Settings,
    host: &str,
    early: Option<&[u8]>,
) -> Result<Request, TransportError> {
    if authority(host).is_none() {
        return Err(TransportError::InvalidConfig("invalid HTTP Host"));
    }
    let path = match settings.protocol {
        Upgrade::WebSocket => utf8_percent_encode(&settings.path, ESCAPE),
        Upgrade::HttpUpgrade => utf8_percent_encode(&settings.path, GO_PATH),
    };
    let mut bytes = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    let mut values = settings.headers.clone();
    defaults(
        &mut values,
        match settings.protocol {
            Upgrade::WebSocket => Profile::WebSocket,
            Upgrade::HttpUpgrade => Profile::HttpUpgrade,
        },
    );
    let get = |name: &str| values.iter().find(|(k, _)| k.eq_ignore_ascii_case(name));
    let key = if let Some((_, key)) = get(KEY) {
        key.clone()
    } else {
        let mut nonce = [0; 16];
        fill_random(&mut nonce)?;
        base64::STANDARD.encode(&nonce)
    };
    let protocol = early
        .map(|b| base64::URL_SAFE_NO_PAD.encode(b))
        .or_else(|| get(PROTOCOL).map(|(_, v)| v.clone()));

    // Keep spelling of custom headers (including Sec-WebSocket-* on HTTPUpgrade).
    values.retain(|name, _| {
        !name.eq_ignore_ascii_case("Connection")
            && !name.eq_ignore_ascii_case("Upgrade")
            && !(early.is_some() && name.eq_ignore_ascii_case(PROTOCOL))
    });
    insert(&mut values, "Connection", "Upgrade");
    insert(&mut values, "Upgrade", "websocket");
    insert(&mut values, KEY, &key);
    insert(&mut values, VERSION, "13");
    if let Some(p) = &protocol {
        insert(&mut values, PROTOCOL, p);
    }
    let mut entries: Vec<_> = values.into_iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in entries {
        bytes.push_str(&name);
        bytes.push_str(": ");
        bytes.push_str(value.trim_matches([' ', '\t']));
        bytes.push_str("\r\n");
    }
    bytes.push_str("\r\n");
    if bytes.len() > settings.protocol.header_limit() {
        return Err(TransportError::InvalidConfig(
            "HTTP upgrade headers too large",
        ));
    }
    Ok(Request {
        bytes,
        key,
        protocol,
    })
}
