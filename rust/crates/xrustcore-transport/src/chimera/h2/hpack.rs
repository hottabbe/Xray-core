//! x/net/http2/hpack's encoding policy. The h2 decoder still owns the
//! untrusted peer table. Our send table is private to one direction of
//! one socket, even for requests which share a TLS session.
use std::{collections::VecDeque, io};

use http::{Request, Response, header};

use super::{END_HEADERS, END_STREAM, HEADERS, frame};

mod inspect;
pub(super) use inspect::{Inspector, Summary};

// RFC 7541 Appendix A. All static values after index 16 are empty.
const NAMES: &[&str] = &[
    "",
    ":authority",
    ":method",
    ":method",
    ":path",
    ":path",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "accept",
    "access-control-allow-origin",
    "age",
    "allow",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expect",
    "expires",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "proxy-authenticate",
    "proxy-authorization",
    "range",
    "referer",
    "refresh",
    "retry-after",
    "server",
    "set-cookie",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
    "via",
    "www-authenticate",
];
const VALUES: &[&str] = &[
    "",
    "",
    "GET",
    "POST",
    "/",
    "/index.html",
    "http",
    "https",
    "200",
    "204",
    "206",
    "304",
    "400",
    "404",
    "500",
    "",
    "gzip, deflate",
];

fn integer(out: &mut Vec<u8>, bits: u8, prefix: u8, mut n: usize) {
    let mask = (1 << bits) - 1;
    out.push(prefix | n.min(mask) as u8);
    if n >= mask {
        n -= mask;
        while n >= 128 {
            out.push(n as u8 | 128);
            n >>= 7;
        }
        out.push(n as u8);
    }
}

fn string(out: &mut Vec<u8>, value: &[u8]) {
    let mut encoded = Vec::with_capacity(value.len());
    if httlib_huffman::encode(value, &mut encoded).is_ok() && encoded.len() < value.len() {
        integer(out, 7, 128, encoded.len());
        out.extend(encoded);
    } else {
        integer(out, 7, 0, value.len());
        out.extend_from_slice(value);
    }
}

struct Field(String, Vec<u8>);

impl Field {
    fn size(&self) -> usize {
        32 + self.0.len() + self.1.len()
    }
}

#[derive(Default)]
pub(super) struct Block {
    fields: Vec<Field>,
    priority: bool,
    pub(super) head: bool,
}

impl Block {
    fn push(&mut self, name: &str, value: &[u8]) {
        self.fields.push(Field(name.into(), value.to_vec()));
    }

    pub(super) fn request(req: &Request<()>) -> io::Result<Self> {
        let mut block = Self {
            head: req.method() == http::Method::HEAD,
            ..Self::default()
        };
        let uri = req.uri();
        let authority = uri.authority().ok_or(io::ErrorKind::InvalidInput)?;
        block.push(":method", req.method().as_str().as_bytes());
        block.push(":authority", authority.as_str().as_bytes());
        block.push(":scheme", b"https");
        block.push(
            ":path",
            uri.path_and_query().map_or("/", |p| p.as_str()).as_bytes(),
        );
        // Go iterates a map: only the pseudo-header sequence and generated
        // Content-Length have a fixed position. Keep each Cookie contiguous.
        let mut fields: Vec<_> = req.headers().iter().collect();
        fastrand::shuffle(&mut fields);
        for (name, value) in fields {
            if name == header::COOKIE {
                let mut rest = value.as_bytes();
                while let Some(i) = rest.iter().position(|&b| b == b';') {
                    block.push("cookie", &rest[..i]);
                    rest = &rest[i + 1..];
                    while let Some(tail) = rest.strip_prefix(b" ") {
                        rest = tail;
                    }
                }
                if !rest.is_empty() {
                    block.push("cookie", rest);
                }
            } else if name != header::CONTENT_LENGTH
                && !(name == header::USER_AGENT && value.is_empty())
            {
                block.push(name.as_str(), value.as_bytes());
            }
        }
        if let Some(value) = req.headers().get(header::CONTENT_LENGTH) {
            block.push("content-length", value.as_bytes());
        }
        block.priority = req.headers().get("priority").is_some_and(|p| p == "u=1, i");
        Ok(block)
    }

    pub(super) fn response<B>(
        res: &Response<B>,
        length: Option<u64>,
        inferred: Option<&str>,
    ) -> Self {
        let mut block = Self::default();
        block.push(":status", res.status().as_str().as_bytes());
        let mut fields: Vec<_> = res
            .headers()
            .iter()
            .filter(|(k, _)| **k != header::CONTENT_LENGTH)
            .collect();
        fields.sort_by_key(|(name, _)| name.as_str());
        for (name, value) in fields {
            block.push(name.as_str(), value.as_bytes());
        }
        // net/http's writeChunk takes Content-Length out of the sorted
        // map, then writes inferred type, length and the generated Date.
        if let Some(value) = inferred {
            block.push("content-type", value.as_bytes());
        }
        if let Some(value) = res.headers().get(header::CONTENT_LENGTH) {
            block.push("content-length", value.as_bytes());
        } else if let Some(n) = length
            && !matches!(res.status().as_u16(), 204 | 304)
        {
            block.push("content-length", n.to_string().as_bytes());
        }
        if !res.headers().contains_key(header::DATE) {
            block.push(
                "date",
                httpdate::fmt_http_date(std::time::SystemTime::now()).as_bytes(),
            );
        }
        block
    }

    pub(super) fn size(&self) -> usize {
        self.fields.iter().map(Field::size).sum()
    }
}

pub(super) struct Encoder {
    table: VecDeque<Field>,
    used: usize,
    capacity: usize,
    minimum: Option<usize>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            used: 0,
            capacity: 4096,
            minimum: None,
        }
    }
}

impl Encoder {
    pub(super) fn resize(&mut self, n: u32) {
        self.capacity = n.min(4096) as usize;
        self.minimum = Some(self.minimum.unwrap_or(4096).min(self.capacity));
        self.evict();
    }

    fn evict(&mut self) {
        while self.used > self.capacity {
            if let Some(old) = self.table.pop_back() {
                self.used -= old.size();
            } else {
                break;
            }
        }
    }

    fn field(&mut self, out: &mut Vec<u8>, field: Field) {
        let sensitive = matches!(
            field.0.as_str(),
            "authorization" | "proxy-authorization" | "cookie"
        );
        let mut name = 0;
        for (i, &key) in NAMES.iter().enumerate().skip(1) {
            if key == field.0 {
                // Go's static byName map keeps the last entry for a
                // name (e.g. :path = 5), not the first.
                name = i;
                if !sensitive && VALUES.get(i).copied().unwrap_or("").as_bytes() == field.1 {
                    return integer(out, 7, 128, i);
                }
            }
        }
        for (j, entry) in self.table.iter().enumerate() {
            if entry.0 == field.0 {
                let i = NAMES.len() + j;
                if !sensitive && entry.1 == field.1 {
                    return integer(out, 7, 128, i);
                }
                if name == 0 {
                    name = i;
                }
            }
        }
        let index = !sensitive && field.size() <= self.capacity;
        if index {
            integer(out, 6, 64, name);
        } else {
            integer(out, 4, if sensitive { 16 } else { 0 }, name);
        }
        if name == 0 {
            string(out, field.0.as_bytes());
        }
        string(out, &field.1);
        if index {
            self.used += field.size();
            self.table.push_front(field);
            self.evict();
        }
    }

    pub(super) fn write(
        &mut self,
        out: &mut Vec<u8>,
        id: u32,
        end: bool,
        block: Block,
        allow_priority: bool,
        max: usize,
    ) {
        let mut bytes = Vec::new();
        let mut flags = if end { END_STREAM } else { 0 };
        if block.priority && allow_priority {
            flags |= 0x20;
            bytes.extend([128, 0, 0, 0, 219]); // exclusive root, effective weight 220
        }
        if let Some(min) = self.minimum.take() {
            if min < self.capacity {
                integer(&mut bytes, 5, 32, min);
            }
            integer(&mut bytes, 5, 32, self.capacity);
        }
        for field in block.fields {
            self.field(&mut bytes, field);
        }
        for (i, chunk) in bytes.chunks(max).enumerate() {
            if (i + 1) * max >= bytes.len() {
                flags |= END_HEADERS;
            }
            frame(out, if i == 0 { HEADERS } else { 9 }, flags, id, chunk);
            flags = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_net_http_flushed_post_reply() {
        // net/http.Server, Set("Date", ...) to make both blocks reproducible.
        let response = Response::builder()
            .header("content-type", "application/octet-stream")
            .header("cache-control", "no-store")
            .header("date", "Mon, 02 Jan 2006 15:04:05 GMT")
            .body(())
            .unwrap();
        let mut encoder = Encoder::default();
        encoder.resize(65536);
        for (id, golden) in [
            (
                1,
                "0000360104000000013fe11f885886a8eb2127b0bf5f901d75d0620d263d4c1c892a56426c28e96196d07abe940094ca3a941000e2816ee01ab806d4c5a37f",
            ),
            (3, "00000401040000000388c0bfbe"),
        ] {
            let mut out = vec![];
            encoder.write(
                &mut out,
                id,
                false,
                Block::response(&response, None, None),
                false,
                16384,
            );
            assert_eq!(data_encoding::HEXLOWER.encode(&out), golden);
        }
    }

    #[test]
    fn table_shrink_evicts_entries_even_if_peer_immediately_grows_it() {
        let mut encoder = Encoder::default();
        let mut block = Block::default();
        block.push("x-id", b"1234");
        let mut out = vec![];
        encoder.write(&mut out, 1, true, block, false, 16384);
        let first = out.split_off(9);
        encoder.resize(0);
        encoder.resize(65536);
        let mut block = Block::default();
        block.push("x-id", b"1234");
        block.push("proxy-authorization", b"pw");
        out.clear();
        encoder.write(&mut out, 3, true, block, false, 16384);
        assert_eq!(&out[9..13], &[0x20, 0x3f, 0xe1, 0x1f]);
        assert_eq!(&out[13..13 + first.len()], first);
        assert_eq!(&out[13 + first.len()..], &[0x1f, 34, 2, b'p', b'w']);
    }

    #[test]
    fn go_first_and_reused_blocks() {
        // Captured from chimerah2.Transport.NewClientConn over net.Pipe;
        // Go map iteration in this capture: priority, authorization, cookie.
        let mut encoder = Encoder::default();
        for (id, golden) in [
            (
                1,
                "00004b01250000000180000000db8341872d49b3d2e92a1387458b6075998426c28e9ff3b4014086aec31ec327d785b600fd286f1f088aba51d85b1494de536d851f118594e783d1511f11858c76407ebf5c0130",
            ),
            (
                3,
                "0000260105000000033fe11f83c187c0bf1f088aba51d85b1494de536d851f118594e783d1511f11858c76407ebfbe",
            ),
        ] {
            let req = Request::post("https://entry.test/api/stream?q=1")
                .header("priority", "u=1, i")
                .header("authorization", "Bearer fixture")
                .header("cookie", "foo=yes; bar=ok")
                .header("user-agent", "")
                .header("content-length", 0)
                .body(())
                .unwrap();
            let mut block = Block::request(&req).unwrap();
            block.fields[4..].sort_by_key(|f| match f.0.as_str() {
                "priority" => 0,
                "authorization" => 1,
                "cookie" => 2,
                _ => 3,
            });
            let mut out = vec![];
            encoder.write(&mut out, id, true, block, id == 1, 16384);
            assert_eq!(data_encoding::HEXLOWER.encode(&out), golden);
            encoder.resize(4096);
        }
    }
}
