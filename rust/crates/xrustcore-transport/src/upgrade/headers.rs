use std::{
    collections::{HashMap, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};

use http::{HeaderName, HeaderValue, uri::Authority};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use xrustcore_util::{base64, fill_random};

use super::{Settings, TransportError, Upgrade};

pub(super) const KEY: &str = "Sec-WebSocket-Key";
pub(super) const VERSION: &str = "Sec-WebSocket-Version";
pub(super) const PROTOCOL: &str = "Sec-WebSocket-Protocol";

pub(super) fn authority(host: &str) -> Option<Authority> {
    let value = host.parse::<Authority>().ok()?;
    (!value.host().is_empty() && !host.contains('@')).then_some(value)
}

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
const ESCAPE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');
const GO_PATH: &AsciiSet = &ESCAPE
    .add(b'%')
    .add(b'?')
    .add(b'!')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'[')
    .add(b']');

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
    defaults(&mut values, settings.protocol);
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

fn insert(values: &mut HashMap<String, String>, name: &str, value: &str) {
    if !values.keys().any(|k| k.eq_ignore_ascii_case(name)) {
        values.insert(name.to_owned(), value.to_owned());
    }
}

// common/utils/browser.go, TryDefaultHeadersWith(..., "ws"). As in the M1
// HTTP header builder use the start of the rollout, without CPU-specific lag.
fn defaults(values: &mut HashMap<String, String>, protocol: Upgrade) {
    let ua = values
        .keys()
        .find(|k| k.eq_ignore_ascii_case("user-agent"))
        .cloned()
        .unwrap_or_else(|| "User-Agent".to_owned());
    let browser = values.get(&ua).map(String::as_str).unwrap_or("chrome");
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86400;
    let safari = browser == "safari";
    let agent = match browser {
        "chrome" | "edge" => {
            let edge = browser == "edge";
            let major = 153 + (days.saturating_sub(20704 + 7) / 16) as usize;
            let suffix = if edge { format!(" Edg/{major}.0.0.0") } else { String::new() };
            insert(values, "Sec-CH-UA", &hints(major, edge));
            insert(values, "Sec-CH-UA-Mobile", "?0");
            insert(values, "Sec-CH-UA-Platform", "\"Windows\"");
            insert(values, "DNT", "1");
            format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36{suffix}")
        }
        "firefox" => {
            let major = 155 + days.saturating_sub(20704) / 16;
            format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0")
        }
        "safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15".to_owned(),
        "golang" => {
            values.remove(&ua);
            if protocol == Upgrade::HttpUpgrade {
                insert(values, "User-Agent", "Go-http-client/1.1");
            }
            return;
        }
        "curl" => {
            values.insert(ua, format!("curl/8.{}.0", days.saturating_sub(19436 + 60) / 57));
            return;
        }
        _ => return,
    };
    values.insert(ua, agent);
    for (name, value) in [
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Sec-Fetch-Mode", "websocket"),
        ("Sec-Fetch-Dest", if safari { "websocket" } else { "empty" }),
        ("Sec-Fetch-Site", "same-origin"),
        ("Cache-Control", "no-cache"),
        ("Pragma", "no-cache"),
        ("Accept", "*/*"),
    ] {
        insert(values, name, value);
    }
}

fn hints(major: usize, edge: bool) -> String {
    const SEP: &[u8] = b" (:-./);=?_";
    let a = SEP[major % SEP.len()] as char;
    let b = SEP[(major + 1) % SEP.len()] as char;
    let version = [8, 99, 24][major % 3];
    let brand = if edge {
        "Microsoft Edge"
    } else {
        "Google Chrome"
    };
    let order = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let [grease, chromium, product] = order[major % order.len()];
    let mut hints = [const { String::new() }; 3];
    hints[grease] = format!(r#""Not{a}A{b}Brand";v="{version}""#);
    hints[chromium] = format!(r#""Chromium";v="{major}""#);
    hints[product] = format!(r#""{brand}";v="{major}""#);
    hints.join(", ")
}
