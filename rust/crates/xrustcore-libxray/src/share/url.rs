//! Small Go `net/url`-compatible helpers for share links.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserInfo {
    pub(crate) username: String,
    pub(crate) password: Option<String>,
}

impl UserInfo {
    pub(crate) fn string(&self) -> String {
        let mut out = userinfo_escape(&self.username);
        if let Some(password) = &self.password {
            out.push(':');
            out.push_str(&userinfo_escape(password));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ShareUrl {
    pub(crate) scheme: String,
    pub(crate) user: Option<UserInfo>,
    pub(crate) hostname: String,
    pub(crate) port: String,
    pub(crate) path: String,
    pub(crate) raw_query: String,
    pub(crate) fragment: String,
}

impl ShareUrl {
    pub(crate) fn parse(input: &str) -> Result<Self, ()> {
        let colon = input.find(':').ok_or(())?;
        let scheme = &input[..colon];
        if !valid_scheme(scheme) {
            return Err(());
        }
        let after_colon = &input[colon + 1..];
        let rest = after_colon.strip_prefix("//").ok_or(())?;

        let (before_fragment, fragment_raw) = match rest.find('#') {
            Some(index) => (&rest[..index], Some(&rest[index + 1..])),
            None => (rest, None),
        };
        let fragment = match fragment_raw {
            Some(raw) => percent_decode(raw, false)?,
            None => String::new(),
        };
        let (before_query, raw_query) = match before_fragment.find('?') {
            Some(index) => (&before_fragment[..index], &before_fragment[index + 1..]),
            None => (before_fragment, ""),
        };
        let (authority, path) = match before_query.find('/') {
            Some(index) => (&before_query[..index], &before_query[index..]),
            None => (before_query, ""),
        };
        validate_percent_escapes(path)?;

        let (user_raw, host_port) = match authority.rfind('@') {
            Some(index) => (Some(&authority[..index]), &authority[index + 1..]),
            None => (None, authority),
        };
        let user = match user_raw {
            Some(raw) => {
                let (username_raw, password_raw) = match raw.find(':') {
                    Some(index) => (&raw[..index], Some(&raw[index + 1..])),
                    None => (raw, None),
                };
                let username = percent_decode(username_raw, false)?;
                let password = match password_raw {
                    Some(raw) => Some(percent_decode(raw, false)?),
                    None => None,
                };
                Some(UserInfo { username, password })
            }
            None => None,
        };

        let (hostname, port) = parse_host_port(host_port)?;
        Ok(Self {
            scheme: scheme.to_owned(),
            user,
            hostname,
            port,
            path: path.to_owned(),
            raw_query: raw_query.to_owned(),
            fragment,
        })
    }

    pub(crate) fn query_lenient(&self) -> QueryMap {
        QueryMap::from_raw_lenient(&self.raw_query)
    }

    pub(crate) fn query_strict(&self) -> Result<QueryMap, ()> {
        QueryMap::from_raw_strict(&self.raw_query)
    }

    pub(crate) fn user_string(&self) -> String {
        self.user.as_ref().map(UserInfo::string).unwrap_or_default()
    }

    pub(crate) fn query_unescape_user(&self) -> Result<String, ()> {
        percent_decode(&self.user_string(), true)
    }
}

fn valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn parse_host_port(input: &str) -> Result<(String, String), ()> {
    if let Some(rest) = input.strip_prefix('[') {
        let close = rest.find(']').ok_or(())?;
        let host = &rest[..close];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            // Accept IPv6 literals with zone identifiers after decoding? Go keeps
            // zone in Hostname; parse the address part.
            let address = host.split_once('%').map_or(host, |(address, _)| address);
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(());
            }
        }
        let tail = &rest[close + 1..];
        if tail.is_empty() {
            return Ok((host.to_owned(), String::new()));
        }
        let port = tail.strip_prefix(':').ok_or(())?;
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(());
        }
        return Ok((host.to_owned(), port.to_owned()));
    }
    match input.rfind(':') {
        Some(index) => {
            let host = &input[..index];
            if host.contains(':') {
                return Err(());
            }
            let port = &input[index + 1..];
            if !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
            Ok((host.to_owned(), port.to_owned()))
        }
        None => Ok((input.to_owned(), String::new())),
    }
}

fn validate_percent_escapes(input: &str) -> Result<(), ()> {
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

pub(crate) fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(());
                }
                let high = hex_value(bytes[index + 1]).ok_or(())?;
                let low = hex_value(bytes[index + 2]).ok_or(())?;
                out.push((high << 4) | low);
                index += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_byte(byte: u8, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0xf) as usize] as char);
}

pub(crate) fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            percent_encode_byte(byte, &mut out);
        }
    }
    out
}

pub(crate) fn query_escape_spaces(value: &str) -> String {
    query_escape(value).replace('+', "%20")
}

pub(crate) fn userinfo_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b',' | b';' | b'='
            )
        {
            out.push(byte as char);
        } else {
            percent_encode_byte(byte, &mut out);
        }
    }
    out
}

pub(crate) fn fragment_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'?'
                    | b'@'
            )
        {
            out.push(byte as char);
        } else {
            percent_encode_byte(byte, &mut out);
        }
    }
    out
}

pub(crate) fn decode_base64_text(text: &str) -> Result<Vec<u8>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Err(());
    }
    let cleaned: String = text
        .chars()
        .filter(|ch| *ch != '\r' && *ch != '\n')
        .collect();
    if let Ok(bytes) = STANDARD.decode(&cleaned) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(&cleaned) {
        return Ok(bytes);
    }
    let mut normalized = cleaned.replace('-', "+").replace('_', "/");
    let padding = normalized.len() % 4;
    if padding != 0 {
        normalized.push_str(&"=".repeat(4 - padding));
    }
    STANDARD.decode(normalized).map_err(|_| ())
}

#[derive(Debug, Clone, Default)]
pub(crate) struct QueryMap {
    values: BTreeMap<String, Vec<String>>,
}

impl QueryMap {
    pub(crate) fn from_raw_strict(raw: &str) -> Result<Self, ()> {
        let mut map = Self::default();
        if raw.is_empty() {
            return Ok(map);
        }
        for pair in raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            if pair.contains(';') {
                return Err(());
            }
            let (key_raw, value_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(key_raw, true)?;
            let value = percent_decode(value_raw, true)?;
            map.values.entry(key).or_default().push(value);
        }
        Ok(map)
    }

    pub(crate) fn from_raw_lenient(raw: &str) -> Self {
        let mut map = Self::default();
        if raw.is_empty() {
            return map;
        }
        for pair in raw.split('&') {
            if pair.is_empty() || pair.contains(';') {
                continue;
            }
            let (key_raw, value_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let Ok(key) = percent_decode(key_raw, true) else {
                continue;
            };
            let Ok(value) = percent_decode(value_raw, true) else {
                continue;
            };
            map.values.entry(key).or_default().push(value);
        }
        map
    }

    pub(crate) fn len(&self) -> usize {
        self.values.len()
    }

    pub(crate) fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    pub(crate) fn has_duplicate_values(&self) -> bool {
        self.values.values().any(|values| values.len() != 1)
    }

    pub(crate) fn get(&self, key: &str) -> String {
        self.values
            .get(key)
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn add(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.values
            .entry(key.into())
            .or_default()
            .push(value.into());
    }

    pub(crate) fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.values.insert(key.into(), vec![value.into()]);
    }

    pub(crate) fn del(&mut self, key: &str) {
        self.values.remove(key);
    }

    pub(crate) fn encode(&self) -> String {
        let mut parts = Vec::new();
        for (key, values) in &self.values {
            for value in values {
                parts.push(format!(
                    "{}={}",
                    query_escape_spaces(key),
                    query_escape_spaces(value)
                ));
            }
        }
        parts.join("&")
    }
}

pub(crate) fn add_query(raw_query: &str, key: &str, value: &str) -> String {
    match QueryMap::from_raw_strict(raw_query) {
        Ok(mut query) => {
            query.add(key, value);
            query.encode()
        }
        Err(_) => {
            let new_part = format!("{}={}", key, query_escape_spaces(value));
            if raw_query.is_empty() {
                new_part
            } else {
                format!("{raw_query}&{new_part}")
            }
        }
    }
}

pub(crate) fn canonical_address_for_json(host: &str) -> String {
    let mut address = host;
    if address.len() >= 2 && address.starts_with('[') && address.ends_with(']') {
        address = &address[1..address.len() - 1];
    }
    if !address.is_empty() {
        let bytes = address.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            address = address.trim();
        }
    }
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.to_string(),
        Ok(std::net::IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(ip) => ip.to_string(),
            None => format!("[{ip}]"),
        },
        Err(_) => address.to_owned(),
    }
}

pub(crate) fn hysteria_host(address: &str) -> String {
    let canonical = canonical_address_for_json(address);
    canonical
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(&canonical)
        .to_owned()
}

pub(crate) fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_match_go_net_url() {
        let value = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ю";
        let fragment = "x://example.com";
        let mut u = ShareUrl::parse(fragment).unwrap();
        u.fragment = value.to_owned();
        assert_eq!(
            fragment_escape(&u.fragment),
            "%20!%22%23$%25&%27()*+,-./:;%3C=%3E?@%5B%5C%5D%5E_%60%7B%7C%7D~%D1%8E"
        );
        assert_eq!(
            userinfo_escape(value),
            "%20%21%22%23$%25&%27%28%29%2A+,-.%2F%3A;%3C=%3E%3F%40%5B%5C%5D%5E_%60%7B%7C%7D~%D1%8E"
        );
        assert_eq!(
            query_escape(value),
            "+%21%22%23%24%25%26%27%28%29%2A%2B%2C-.%2F%3A%3B%3C%3D%3E%3F%40%5B%5C%5D%5E_%60%7B%7C%7D~%D1%8E"
        );
    }

    #[test]
    fn parses_share_urls_and_queries() {
        let url = ShareUrl::parse(
            "vless://uuid@example.com:443?type=ws&path=%2Fp&host=cdn&sni=example.com#Tag%20name",
        )
        .unwrap();
        assert_eq!(url.scheme, "vless");
        assert_eq!(url.user.as_ref().unwrap().username, "uuid");
        assert_eq!(url.hostname, "example.com");
        assert_eq!(url.port, "443");
        assert_eq!(url.fragment, "Tag name");
        let query = url.query_strict().unwrap();
        assert_eq!(query.get("type"), "ws");
        assert_eq!(query.get("path"), "/p");
        assert_eq!(
            add_query("type=ws&path=%2Fp", "host", "cdn example"),
            "host=cdn%20example&path=%2Fp&type=ws"
        );
    }

    #[test]
    fn parses_ipv6_and_rejects_bad_ports() {
        let url = ShareUrl::parse("hy2://auth@[2001:db8::1]:8443/?sni=x#V6").unwrap();
        assert_eq!(url.hostname, "2001:db8::1");
        assert_eq!(url.port, "8443");
        assert_eq!(url.path, "/");
        assert!(ShareUrl::parse("vmess://id@bad.example:notaport").is_err());
        assert_eq!(
            ShareUrl::parse("vmess://id@bad.example:65536")
                .unwrap()
                .port,
            "65536"
        );
    }

    #[test]
    fn base64_helper_accepts_all_formats() {
        assert_eq!(decode_base64_text("dXNlcjpwYXNz").unwrap(), b"user:pass");
        assert_eq!(decode_base64_text("dXNlcjpwYXNz\n").unwrap(), b"user:pass");
        assert!(decode_base64_text("").is_err());
    }

    #[test]
    fn strict_query_rejects_duplicates_and_bad_escapes() {
        let query = QueryMap::from_raw_strict("insecure=0&insecure=1").unwrap();
        assert!(query.has_duplicate_values());
        assert!(QueryMap::from_raw_strict("x=%zz").is_err());
        assert!(QueryMap::from_raw_strict("x=1;y=2").is_err());
    }
}
