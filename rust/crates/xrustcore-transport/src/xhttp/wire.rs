//! Both HTTP versions carry the same metadata. Only packet uploads in
//! cookies/headers are encoded. SSE and gRPC here are MIME types, not codecs.

use std::{collections::HashMap, io};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use xrustcore_util::{base64::URL_SAFE_NO_PAD, fill_random};

use super::{Data, InvalidConfig, Location, Mode, Padding, Settings, TransportError, unreserved};
use crate::http_common::{authority, headers::GO_PATH};

const BASE62: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub(super) fn session_table(name: &str) -> &str {
    match name {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => BASE62,
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        other => other,
    }
}

fn random_text(table: &str, len: usize) -> io::Result<String> {
    let mut result = String::with_capacity(len);
    let mut buf = [0; 256];
    let limit = 256 - 256 % table.len();
    while result.len() < len {
        let n = buf.len().min(len - result.len() + 8);
        fill_random(&mut buf[..n])?;
        for &b in &buf[..n] {
            if usize::from(b) < limit {
                result.push(table.as_bytes()[usize::from(b) % table.len()] as char);
                if result.len() == len {
                    break;
                }
            }
        }
    }
    Ok(result)
}

// RFC 7541, Appendix B. tokenish measures *encoded* bytes even on HTTP/1.
fn huffman_bits(b: u8) -> usize {
    match b {
        b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9' | b'A' | b'b' | b'd' | b'f'..=b'h' | b'l'..=b'n' | b'p' | b'r' | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    }
}

fn tokenish(len: usize) -> io::Result<String> {
    let mut text = random_text(BASE62, (len * 5).div_ceil(4))?;
    let mut bits = text.bytes().map(huffman_bits).sum::<usize>();
    while bits.div_ceil(8) > len + 2 {
        if let Some(last) = text.pop() {
            bits -= huffman_bits(last as u8);
        }
    }
    while bits.div_ceil(8) + 2 < len {
        text.push(if text.ends_with('X') { 'Z' } else { 'X' });
        bits += 8;
    }
    Ok(text)
}

fn field<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .map(|(name, value)| (name, value.trim_matches('"')))
}

fn cookie<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    cookies(headers).find_map(|(name, value)| (name == key).then_some(value))
}

fn value(text: impl AsRef<str>) -> Result<HeaderValue, TransportError> {
    HeaderValue::from_str(text.as_ref()).map_err(|_| InvalidConfig("invalid XHTTP header value"))
}

fn add_cookie(headers: &mut HeaderMap, key: &str, data: &str) -> Result<(), TransportError> {
    let previous = field(headers, "cookie");
    let sep = if previous.is_empty() { "" } else { "; " };
    headers.insert(
        header::COOKIE,
        value(format!("{previous}{sep}{key}={data}"))?,
    );
    Ok(())
}

fn param(query: &str, name: &str) -> String {
    query
        .split('&')
        .filter_map(|s| s.split_once('='))
        .find_map(|(k, v)| {
            (percent_decode_str(k).decode_utf8_lossy() == name).then(|| {
                percent_decode_str(&v.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned()
            })
        })
        .unwrap_or_default()
}

// Keys, padding and generated metadata are URL-unreserved.
fn set_param(query: &mut String, name: &str, data: &str) {
    let pair = format!("{name}={data}");
    let mut pairs: Vec<_> = query
        .split('&')
        .filter(|s| {
            !s.is_empty()
                && percent_decode_str(s.split_once('=').map_or(*s, |p| p.0)).decode_utf8_lossy()
                    != name
        })
        .collect();
    pairs.push(&pair);
    pairs.sort_by_key(|s| s.split_once('=').map_or(*s, |p| p.0));
    *query = pairs.join("&");
}

impl Location {
    fn set(
        &self,
        path: &mut String,
        query: &mut String,
        headers: &mut HeaderMap,
        data: &str,
    ) -> Result<(), TransportError> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Path => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(data);
            }
            Self::Header(name) => {
                headers.insert(name, value(data)?);
            }
            Self::Query(key) => set_param(query, key, data),
            Self::Cookie(key) => add_cookie(headers, key, data)?,
        }
        Ok(())
    }

    fn get(
        &self,
        parts: &mut std::str::Split<'_, char>,
        query: &str,
        headers: &HeaderMap,
    ) -> String {
        match self {
            Self::Path => parts.next().unwrap_or_default().into(),
            Self::Header(name) => field(headers, name.as_str()).into(),
            Self::Query(key) => param(query, key),
            Self::Cookie(key) => cookie(headers, key).unwrap_or_default().into(),
        }
    }
}

pub(super) enum RequestKind<'a> {
    Download(&'a str),
    Stream(&'a str),
    Packet(&'a str, u64, Bytes),
}

pub(super) enum Route {
    Preflight,
    One,
    Download(String),
    Stream(String),
    Packet(String, u64),
}

impl Settings {
    pub(super) fn session_id(&self) -> io::Result<String> {
        if !self.table.is_empty() {
            return random_text(&self.table, self.id_length.pick());
        }
        let mut bytes = [0; 16];
        fill_random(&mut bytes)?;
        bytes[6] = (bytes[6] & 15) | 0x40;
        bytes[8] = (bytes[8] & 63) | 0x80;
        let hex = format!("{:032x}", u128::from_be_bytes(bytes));
        Ok(format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        ))
    }

    fn new_padding(&self) -> io::Result<String> {
        let n = self.padding.pick();
        if self.pad != Padding::Legacy && self.tokenish {
            tokenish(n)
        } else {
            Ok("X".repeat(n))
        }
    }

    fn valid_padding(&self, headers: &HeaderMap, query: &str) -> bool {
        let pad = if self.pad == Padding::Legacy {
            let referer = field(headers, "referer");
            let query = if referer.is_empty() {
                query
            } else {
                referer.split_once('?').map_or("", |p| p.1)
            };
            param(query, "x_padding")
        } else if let Some(v) = cookie(headers, &self.pad_key).filter(|v| !v.is_empty()) {
            v.to_owned()
        } else {
            let text = field(headers, self.pad_header.as_str());
            if text.is_empty() {
                param(query, &self.pad_key)
            } else if self.pad == Padding::Header {
                text.to_owned()
            } else {
                param(text.split_once('?').map_or("", |p| p.1), &self.pad_key)
            }
        };
        if pad.is_empty() {
            return false;
        }
        if self.tokenish {
            let n = pad.bytes().map(huffman_bits).sum::<usize>().div_ceil(8);
            pad.bytes().all(|b| b.is_ascii_alphanumeric())
                && n + 2 >= self.padding.0
                && n <= self.padding.1 + 2
        } else {
            (self.padding.0..=self.padding.1).contains(&pad.len())
        }
    }

    pub(super) fn request(
        &self,
        origin: &str,
        kind: RequestKind<'_>,
    ) -> Result<Request<Bytes>, TransportError> {
        let mut path = utf8_percent_encode(&self.path, GO_PATH).to_string();
        let mut query = self.query.clone();
        let mut headers = self.headers.clone();
        let mut body = Bytes::new();
        let (id, seq, method) = match kind {
            RequestKind::Download(id) => (id, None, Method::GET),
            RequestKind::Stream(id) => {
                if !self.no_grpc {
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/grpc"),
                    );
                }
                (id, None, self.method.clone())
            }
            RequestKind::Packet(id, seq, bytes) => {
                if matches!(self.data, Data::Header | Data::Cookie) {
                    let encoded = URL_SAFE_NO_PAD.encode(&bytes);
                    let mut rest = encoded.as_str();
                    let mut i = 0;
                    while !rest.is_empty() {
                        let (chunk, tail) = rest.split_at(self.chunk.pick().min(rest.len()));
                        if self.data == Data::Cookie {
                            add_cookie(&mut headers, &format!("{}_{i}", self.data_key), chunk)?;
                        } else {
                            headers.insert(
                                super::header_name(&format!("{}-{i}", self.data_key))?,
                                value(chunk)?,
                            );
                        }
                        rest = tail;
                        i += 1;
                    }
                } else {
                    body = bytes;
                }
                (id, Some(seq), self.method.clone())
            }
        };
        // FillStreamRequest/FillPacketRequest apply padding *before* metadata,
        // replacing the entire query in the Referer, not the request URL.
        let pad = self.new_padding()?;
        match self.pad {
            Padding::Legacy => {
                headers.insert(
                    header::REFERER,
                    value(format!("{origin}{path}?x_padding={pad}"))?,
                );
            }
            Padding::QueryInHeader => {
                headers.insert(
                    &self.pad_header,
                    value(format!("{origin}{path}?{}={pad}", self.pad_key))?,
                );
            }
            Padding::Header => {
                headers.insert(&self.pad_header, value(pad)?);
            }
            Padding::Cookie => add_cookie(&mut headers, &self.pad_key, &pad)?,
            Padding::Query => set_param(&mut query, &self.pad_key, &pad),
        }
        self.session.set(&mut path, &mut query, &mut headers, id)?;
        if let Some(seq) = seq {
            self.seq
                .set(&mut path, &mut query, &mut headers, &seq.to_string())?;
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{origin}{path}"))
            .body(body)
            .map_err(|_| InvalidConfig("invalid XHTTP request URL"))?;
        *req.headers_mut() = headers;
        Ok(req)
    }

    pub(super) fn response_headers<T>(
        &self,
        req: &Request<T>,
    ) -> Result<HeaderMap, TransportError> {
        let mut headers = HeaderMap::new();
        let from = |name| {
            req.headers()
                .get(name)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or(HeaderValue::from_static("*"))
        };
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, from(header::ORIGIN));
        if matches!(self.session, Location::Cookie(_))
            || matches!(self.seq, Location::Cookie(_))
            || self.pad == Padding::Cookie
            || self.data == Data::Cookie
        {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if req.method() == Method::OPTIONS {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                from(header::ACCESS_CONTROL_REQUEST_METHOD),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                from(header::ACCESS_CONTROL_REQUEST_HEADERS),
            );
        }
        let pad = self.new_padding()?;
        match self.pad {
            Padding::Legacy => {
                headers.insert("x-padding", value(pad)?);
            }
            Padding::Header => {
                headers.insert(&self.pad_header, value(pad)?);
            }
            Padding::QueryInHeader => {
                headers.insert(&self.pad_header, value(format!("?{}={pad}", self.pad_key))?);
            }
            Padding::Cookie => {
                headers.insert(
                    header::SET_COOKIE,
                    value(format!("{}={pad}; Path=/", self.pad_key))?,
                );
            }
            Padding::Query => {}
        }
        Ok(headers)
    }

    pub(super) fn route<T>(&self, req: &Request<T>) -> Result<Route, StatusCode> {
        let headers = req.headers();
        let host = req
            .uri()
            .authority()
            .map_or_else(|| field(headers, "host"), |a| a.as_str());
        let size = headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 4)
            .sum::<usize>()
            + req.uri().path_and_query().map_or(0, |p| p.as_str().len());
        if size > self.max_headers {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let host = authority(host).ok_or(StatusCode::BAD_REQUEST)?;
        if authority(&self.host).is_some_and(|h| !host.host().eq_ignore_ascii_case(h.host())) {
            return Err(StatusCode::NOT_FOUND);
        }
        let path = percent_decode_str(req.uri().path())
            .decode_utf8()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut parts = path
            .strip_prefix(&self.path)
            .ok_or(StatusCode::NOT_FOUND)?
            .split('/');
        if req.method() == Method::OPTIONS
            && !field(headers, "access-control-request-method").is_empty()
        {
            return Ok(Route::Preflight);
        }
        let query = req.uri().query().unwrap_or_default();
        if !self.valid_padding(headers, query) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let id = self.session.get(&mut parts, query, headers);
        let seq = self.seq.get(&mut parts, query, headers);
        if id.len() > 1024 || !id.bytes().all(unreserved) || parts.any(|p| !p.is_empty()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let get = req.method() == Method::GET;
        if !get
            && !matches!(
                *req.method(),
                Method::POST | Method::PUT | Method::PATCH | Method::OPTIONS
            )
            && req.method() != self.method
        {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if id.is_empty() {
            return if self.mode == Mode::Packet || !seq.is_empty() || get {
                Err(StatusCode::BAD_REQUEST)
            } else {
                Ok(Route::One)
            };
        }
        if self.mode == Mode::One {
            return Err(StatusCode::BAD_REQUEST);
        }
        if seq.is_empty() {
            return if get {
                Ok(Route::Download(id))
            } else if self.mode == Mode::Packet {
                Err(StatusCode::BAD_REQUEST)
            } else {
                Ok(Route::Stream(id))
            };
        }
        if self.mode == Mode::Stream || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let n = seq
            .parse::<u64>()
            .ok()
            .filter(|n| *n < u64::MAX)
            .ok_or(StatusCode::BAD_REQUEST)?;
        Ok(Route::Packet(id, n))
    }

    pub(super) fn packet_prefix(&self, headers: &HeaderMap) -> Result<Vec<u8>, StatusCode> {
        let mut payload = Vec::new();
        for place in [Data::Header, Data::Cookie] {
            if self.data != place && self.data != Data::Auto {
                continue;
            }
            let mut encoded = String::new();
            let mut chunks = HashMap::new();
            if place == Data::Cookie {
                for (key, value) in cookies(headers) {
                    if key.starts_with(&self.data_key) {
                        chunks.entry(key).or_insert(value);
                    }
                }
            }
            for i in 0..=1024 {
                let part = if place == Data::Header {
                    field(headers, &format!("{}-{i}", self.data_key))
                } else {
                    chunks
                        .get(format!("{}_{i}", self.data_key).as_str())
                        .copied()
                        .unwrap_or_default()
                };
                if part.is_empty() {
                    break;
                }
                if i == 1024 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                encoded.push_str(part);
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(&encoded)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            payload.extend_from_slice(&bytes);
        }
        Ok(payload)
    }
}
