//! S3 REST adapter. A WAL segment is a single atomic object: neither ETags
//! (not necessarily MD5) nor separate commit objects are part of the wire.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashSet},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use data_encoding::HEXLOWER;
use http::{
    HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use percent_encoding::{percent_decode_str, percent_encode, utf8_percent_encode};
use ring::{digest, hmac};
use roxmltree::{Document, Node, ParsingOptions};
use time::OffsetDateTime;
use tokio::time::sleep;
use xrustcore_core::async_trait;
use xrustcore_proto::xray::transport::internet::xdrive::{Config, S3Config};

use super::{
    InvalidConfig, MAX_ENTRIES, Result, Storage, invalid_data,
    service::{self, ATTEMPTS, ESCAPE, LIST, MAX_HEADER, MAX_PAGES, META},
};
use crate::{MemoryStreamConfig, TransportError};

pub(super) struct Settings {
    base: Uri,
    prefix: String,
    region: String,
    access: String,
    secret: hmac::Key,
    token: String,
    pool: service::Pool,
}

pub(super) struct S3Storage {
    settings: Arc<Settings>,
    client: service::Client,
}

fn valid_name(name: &str) -> bool {
    !name.bytes().any(|b| b.is_ascii_control() || b == b'\\')
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn base(s: &S3Config) -> Result<Uri> {
    let bad = || InvalidConfig("invalid XDrive S3 endpoint");
    let (scheme, rest) = s.endpoint.split_once("://").ok_or_else(bad)?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if s.endpoint.len() > MAX_HEADER
        || rest.contains(['?', '#', '\\'])
        || rest.bytes().any(|b| b.is_ascii_control())
        || authority.contains('@')
        || !valid_name(&s.bucket)
        || s.bucket.contains('/')
        || s.bucket.len() > 1024
    {
        return Err(bad());
    }
    let mut host = authority.to_owned();
    if !authority.is_ascii() {
        let (name, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        host = idna::domain_to_ascii(name).map_err(|_| bad())? + port;
    }
    let auth: http::uri::Authority = host.parse().map_err(|_| bad())?;
    if auth.host().is_empty() {
        return Err(bad());
    }
    if !s.path_style {
        if auth
            .host()
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok()
            || s.bucket.split('.').any(str::is_empty)
            || !s
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        {
            return Err(InvalidConfig(
                "S3 virtual hosting needs a DNS endpoint and bucket",
            ));
        }
        host = format!("{}.{host}", s.bucket);
    }
    // Re-escape each component separately: an endpoint's %2F must never
    // become a key separator or be double escaped by the signer.
    let mut url = format!("{scheme}://{host}/");
    for (i, part) in path.split('/').enumerate() {
        if i != 0 {
            url.push('/');
        }
        if part.split('%').skip(1).any(|s| {
            !s.as_bytes()
                .get(..2)
                .is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit))
        }) {
            return Err(bad());
        }
        let bytes: Vec<_> = percent_decode_str(part).collect();
        url.extend(percent_encode(&bytes, ESCAPE));
    }
    if !url.ends_with('/') {
        url.push('/');
    }
    if s.path_style {
        url.extend(utf8_percent_encode(&s.bucket, ESCAPE));
        url.push('/');
    }
    let uri = url.parse().map_err(|_| bad())?;
    service::endpoint(&uri).map_err(|_| bad())?;
    Ok(uri)
}

fn hash(data: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, data).as_ref())
}

impl Settings {
    pub(super) fn parse(c: Config) -> Result<Self> {
        let s = c.s3.ok_or(InvalidConfig("missing XDrive S3 settings"))?;
        let prefix = c
            .remote_folder
            .strip_suffix('/')
            .unwrap_or(&c.remote_folder);
        if !valid_name(prefix) || prefix.len() >= 1024 {
            return Err(InvalidConfig("invalid XDrive S3 remoteFolder"));
        }
        if !(2..=3).contains(&c.secrets.len())
            || c.secrets[0].is_empty()
            || c.secrets[1].is_empty()
            || c.secrets
                .iter()
                .chain([&s.region])
                .any(|v| v.len() > MAX_HEADER || HeaderValue::from_str(v).is_err())
            || [&c.secrets[0], &s.region]
                .iter()
                .any(|v| v.contains(['/', ',', ' ', '\t']))
        {
            return Err(InvalidConfig("invalid XDrive S3 credentials or region"));
        }
        Ok(Self {
            base: base(&s)?,
            prefix: format!("{prefix}/"),
            region: if s.region.is_empty() {
                "us-east-1".into()
            } else {
                s.region
            },
            access: c.secrets[0].clone(),
            secret: hmac::Key::new(
                hmac::HMAC_SHA256,
                format!("AWS4{}", c.secrets[1]).as_bytes(),
            ),
            token: c.secrets.get(2).cloned().unwrap_or_default(),
            pool: service::Pool::parse(c.xmux)?,
        })
    }

    pub(super) async fn open(
        self,
        memory: Arc<MemoryStreamConfig>,
        route: service::Route,
    ) -> Result<S3Storage> {
        let client = service::Client::new(
            memory,
            route,
            64,
            &self.pool,
            service::Role::Wal,
            std::slice::from_ref(&self.base),
        )
        .await?;
        Ok(S3Storage {
            settings: Arc::new(self),
            client,
        })
    }

    fn key(&self, name: &str) -> Result<String> {
        if !valid_name(name) || self.prefix.len() + name.len() > 1024 {
            return Err(InvalidConfig("invalid relative XDrive S3 object key"));
        }
        Ok(format!("{}{name}", self.prefix))
    }

    fn target(&self, key: &str, query: &str) -> Result<Uri> {
        const PATH: &percent_encoding::AsciiSet = &ESCAPE.remove(b'/');
        let mut target = self.base.to_string();
        target.extend(utf8_percent_encode(key, PATH));
        if !query.is_empty() {
            target.push('?');
            target.push_str(query);
        }
        target
            .parse()
            .map_err(|_| InvalidConfig("invalid XDrive S3 target"))
    }

    fn sign(&self, req: &mut Request<Bytes>, payload: &str, now: OffsetDateTime) -> Result<()> {
        let date = format!(
            "{:04}{:02}{:02}",
            now.year(),
            u8::from(now.month()),
            now.day()
        );
        let stamp = format!(
            "{date}T{:02}{:02}{:02}Z",
            now.hour(),
            now.minute(),
            now.second()
        );
        let host = req
            .uri()
            .authority()
            .ok_or(InvalidConfig("missing S3 authority"))?;
        let mut headers =
            format!("host:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{stamp}\n");
        let mut signed = String::from("host;x-amz-content-sha256;x-amz-date");
        let header =
            |s: &str| HeaderValue::from_str(s).map_err(|_| InvalidConfig("invalid S3 header"));
        if req.method() == Method::PUT {
            req.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert_str(0, "content-type:application/octet-stream\n");
            signed.insert_str(0, "content-type;");
        }
        if !self.token.is_empty() {
            let mut token = header(&self.token)?;
            token.set_sensitive(true);
            req.headers_mut().insert("x-amz-security-token", token);
            headers.push_str("x-amz-security-token:");
            headers.push_str(&self.token.split_whitespace().collect::<Vec<_>>().join(" "));
            headers.push('\n');
            signed.push_str(";x-amz-security-token");
        }
        req.headers_mut().insert("x-amz-date", header(&stamp)?);
        req.headers_mut()
            .insert("x-amz-content-sha256", header(payload)?);
        let canonical = format!(
            "{}\n{}\n{}\n{headers}\n{signed}\n{payload}",
            req.method(),
            req.uri().path(),
            req.uri().query().unwrap_or_default()
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hash(canonical.as_bytes())
        );
        let mut key = self.secret.clone();
        for component in [&date, self.region.as_str(), "s3", "aws4_request"] {
            key = hmac::Key::new(
                hmac::HMAC_SHA256,
                hmac::sign(&key, component.as_bytes()).as_ref(),
            );
        }
        let signature = HEXLOWER.encode(hmac::sign(&key, string.as_bytes()).as_ref());
        let mut auth = header(&format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            self.access
        ))?;
        auth.set_sensitive(true);
        req.headers_mut().insert(AUTHORIZATION, auth);
        Ok(())
    }
}

fn xml(data: &[u8]) -> Result<Document<'_>> {
    let bad = || invalid_data("invalid XDrive S3 XML");
    let text = std::str::from_utf8(data).map_err(|_| bad())?;
    Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| bad())
}

fn field<'a>(node: Node<'a, '_>, tag: &str) -> Result<Cow<'a, str>> {
    let mut elements = node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == tag);
    let Some(value) = elements.next() else {
        return Ok(Cow::Borrowed(""));
    };
    if elements.next().is_some() || value.children().any(|n| n.is_element()) {
        return Err(invalid_data("ambiguous S3 XML field"));
    }
    let mut text = value
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text());
    let mut result = Cow::Borrowed(text.next().unwrap_or_default());
    for segment in text {
        result.to_mut().push_str(segment);
    }
    Ok(result)
}

fn error_is(reply: &Response<Bytes>, codes: &[&str]) -> bool {
    xml(reply.body()).is_ok_and(|doc| {
        let root = doc.root_element();
        root.tag_name().name() == "Error"
            && field(root, "Code").is_ok_and(|v| codes.contains(&v.as_ref()))
    })
}

fn missing(reply: &Response<Bytes>) -> bool {
    reply.status() == StatusCode::NOT_FOUND && error_is(reply, &["NoSuchKey", "NotFound"])
}

fn list_query(prefix: &str, children: bool, token: &str) -> String {
    // Fixed ASCII names, sorted before signing. Query values escape even '/'.
    let mut q = String::new();
    if !token.is_empty() {
        q.push_str("continuation-token=");
        q.extend(utf8_percent_encode(token, ESCAPE));
        q.push('&');
    }
    if children {
        q.push_str("delimiter=%2F&");
    }
    q.push_str("list-type=2&max-keys=1000&prefix=");
    q.extend(utf8_percent_encode(prefix, ESCAPE));
    q
}

impl S3Storage {
    async fn request(
        &self,
        method: Method,
        key: &str,
        query: &str,
        body: Bytes,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        let uri = self.settings.target(key, query)?;
        let payload = hash(&body);
        for attempt in 0..ATTEMPTS {
            let mut req = Request::new(body.clone());
            *req.method_mut() = method.clone();
            *req.uri_mut() = uri.clone();
            self.settings
                .sign(&mut req, &payload, OffsetDateTime::now_utc())?;
            let result = self.client.request_once(req, limit).await;
            let retry = match &result {
                Ok(r) if service::retryable(r.status()) => service::retry_after(r.headers(), false),
                Err(e) if service::transient(e) => Duration::ZERO,
                _ => return result,
            };
            if attempt + 1 == ATTEMPTS {
                return result;
            }
            sleep(
                service::backoff(attempt)
                    .max(retry)
                    .min(Duration::from_secs(8)),
            )
            .await;
        }
        Err(invalid_data("S3 retries exhausted"))
    }

    async fn keys(&self, prefix: &str, children: bool) -> Result<BTreeSet<String>> {
        let mut result = BTreeSet::new();
        let mut seen = HashSet::new();
        let mut token = String::new();
        loop {
            let query = list_query(prefix, children, &token);
            let reply = self
                .request(Method::GET, "", &query, Bytes::new(), LIST)
                .await?;
            if reply.status() != StatusCode::OK {
                return Err(TransportError::HttpStatus(reply.status().as_u16()));
            }
            let doc = xml(reply.body())?;
            let root = doc.root_element();
            if root.tag_name().name() != "ListBucketResult" {
                return Err(invalid_data("invalid S3 list response"));
            }
            for item in root.children().filter(Node::is_element) {
                let directory = match item.tag_name().name() {
                    "Contents" => false,
                    "CommonPrefixes" => true,
                    _ => continue,
                };
                let key = field(item, if directory { "Prefix" } else { "Key" })?;
                let rest = key
                    .strip_prefix(prefix)
                    .ok_or_else(|| invalid_data("S3 key outside requested prefix"))?;
                if key.len() > 1024 || !valid_name(key.strip_suffix('/').unwrap_or(&key)) {
                    return Err(invalid_data("invalid listed S3 key"));
                }
                if children {
                    if let Some(name) = rest.split('/').next().filter(|s| !s.is_empty()) {
                        result.insert(name.to_owned());
                    }
                } else if !directory {
                    result.insert(key.into_owned());
                }
                if result.len() > MAX_ENTRIES {
                    return Err(invalid_data("too many S3 keys"));
                }
            }
            match field(root, "IsTruncated")?.trim() {
                "false" | "False" | "FALSE" | "f" | "F" | "0" | "" => return Ok(result),
                "true" | "True" | "TRUE" | "t" | "T" | "1" => (),
                _ => return Err(invalid_data("invalid S3 truncation flag")),
            }
            let next = field(root, "NextContinuationToken")?;
            if next.is_empty()
                || next.len() > 4096
                || seen.len() >= MAX_PAGES
                || !seen.insert(next.to_string())
            {
                return Err(invalid_data("S3 pagination did not advance"));
            }
            token = next.into_owned();
        }
    }

    async fn remove(&self, key: &str, allow_directory: bool) -> Result<bool> {
        let r = self
            .request(Method::DELETE, key, "", Bytes::new(), META)
            .await?;
        match r.status() {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(true),
            _ if missing(&r) => Ok(true),
            StatusCode::PRECONDITION_FAILED if allow_directory => Ok(false),
            StatusCode::CONFLICT if allow_directory && error_is(&r, &["DirectoryNotEmpty"]) => {
                Ok(false)
            }
            s => Err(TransportError::HttpStatus(s.as_u16())),
        }
    }
}

#[async_trait]
impl Storage for S3Storage {
    fn session(&self) -> Option<super::Store> {
        Some(Arc::new(Self {
            settings: self.settings.clone(),
            client: self.client.session(),
        }))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let key = self.settings.key(prefix)? + "/";
        Ok(self.keys(&key, true).await?.into_iter().collect())
    }

    async fn put(&self, name: &str, data: Bytes) -> Result<()> {
        let key = self.settings.key(name)?;
        let r = self.request(Method::PUT, &key, "", data, META).await?;
        match r.status() {
            StatusCode::OK => Ok(()),
            s => Err(TransportError::HttpStatus(s.as_u16())),
        }
    }

    async fn get(&self, name: &str, limit: usize) -> Result<Option<Bytes>> {
        let key = self.settings.key(name)?;
        let r = self
            .request(Method::GET, &key, "", Bytes::new(), limit)
            .await?;
        match r.status() {
            StatusCode::OK => Ok(Some(r.into_body())),
            _ if missing(&r) => Ok(None),
            s => Err(TransportError::HttpStatus(s.as_u16())),
        }
    }

    async fn delete(&self, name: &str) -> Result<()> {
        let key = self.settings.key(name)?;
        if !name
            .strip_prefix("streams/")
            .is_some_and(|id| !id.contains('/'))
        {
            return self.remove(&key, false).await.map(|_| ());
        }
        // Validate ALL pages first. Reverse order visits children before their
        // directory markers; the slash isolates "streams/abc" from "abcd".
        let prefix = format!("{key}/");
        let mut keys = self.keys(&prefix, false).await?;
        keys.insert(key.clone());
        for target in keys.iter().rev() {
            if !self
                .remove(target, target == &key || target == &prefix)
                .await?
            {
                for dir in ["c2s", "s2c"] {
                    let implicit = format!("{prefix}{dir}/");
                    if !keys.contains(&implicit) {
                        self.remove(&implicit, false).await?;
                    }
                }
                self.remove(target, false).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::format_description::well_known::Rfc3339;

    #[test]
    fn sigv4_against_go_s3_storage() {
        // s3Storage.target + sign from transport/internet/xdrive/s3.go.
        let now = OffsetDateTime::parse("2026-01-02T03:04:05Z", &Rfc3339).unwrap();
        for path_style in [false, true] {
            let mut c = Config {
                remote_folder: "prefix +/雪/".into(),
                secrets: vec!["test-id".into(), "example-key".into()],
                s3: Some(S3Config {
                    endpoint: "https://s3.example.test:8443/a%2fb/c+/".into(),
                    bucket: "my-bucket".into(),
                    path_style,
                    region: if path_style {
                        "eu-west-1".into()
                    } else {
                        String::new()
                    },
                }),
                ..Default::default()
            };
            if path_style {
                c.secrets.push("session  token".into());
            }
            let settings = Settings::parse(c).unwrap();
            let (mut req, url, expected) = if path_style {
                let uri = settings
                    .target(&settings.key("test +/#x").unwrap(), "")
                    .unwrap();
                (
                    Request::put(uri)
                        .body(Bytes::from_static(b"test payload"))
                        .unwrap(),
                    "https://s3.example.test:8443/a%2Fb/c%2B/my-bucket/prefix%20%2B/%E9%9B%AA/test%20%2B/%23x",
                    "AWS4-HMAC-SHA256 Credential=test-id/20260102/eu-west-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=4e72fba12e472bc08f3fa745d4e7de35338f52d4bddec0af62afd62fe1a54980",
                )
            } else {
                let q = list_query("prefix +/雪/sessions/", true, "a=& +/");
                (
                    Request::get(settings.target("", &q).unwrap())
                        .body(Bytes::new())
                        .unwrap(),
                    "https://my-bucket.s3.example.test:8443/a%2Fb/c%2B/?continuation-token=a%3D%26%20%2B%2F&delimiter=%2F&list-type=2&max-keys=1000&prefix=prefix%20%2B%2F%E9%9B%AA%2Fsessions%2F",
                    "AWS4-HMAC-SHA256 Credential=test-id/20260102/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=232d793850f1d913189dbe15069e9db63d95d1a1fb8659ece5ec500438f61cc8",
                )
            };
            assert_eq!(req.uri().to_string(), url);
            let payload = hash(req.body());
            settings.sign(&mut req, &payload, now).unwrap();
            assert_eq!(req.headers()[AUTHORIZATION], expected);
            assert_eq!(req.headers()["x-amz-date"], "20260102T030405Z");
        }
    }
}
