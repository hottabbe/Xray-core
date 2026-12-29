//! RAW/TCP option `header.type = http` in infra/conf/transport_method.go.
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::headers::http;

use super::{
    Result, TypedMessage,
    common::{Strings, decode, with_default},
    invalid,
};

type Headers = BTreeMap<String, Option<Strings>>;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    version: String,
    method: String,
    path: Strings,
    headers: Headers,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Response {
    version: String,
    status: String,
    reason: String,
    headers: Headers,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Authenticator {
    request: Request,
    response: Response,
}

fn header(name: &str, values: &[&str]) -> http::Header {
    http::Header {
        name: name.into(),
        value: values.iter().map(|s| (*s).into()).collect(),
    }
}

fn request_defaults() -> Vec<http::Header> {
    // common/utils/browser.go: Chrome 153 on 2026-09-08 UTC, one week
    // rollout and 16 days per version. Use the start of the rollout window
    // instead of the Go CPU-dependent update lag.
    const RELEASE: u64 = 1_788_825_600;
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = seconds.saturating_sub(RELEASE) / 86400;
    let major = 153 + (days.saturating_sub(7) / 16) as usize;
    let ua = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    );
    const SEP: [char; 11] = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'];
    const ORDER: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let a = SEP[major % SEP.len()];
    let b = SEP[(major + 1) % SEP.len()];
    let version = [8, 99, 24][major % 3];
    let [grease, chromium, chrome] = ORDER[major % ORDER.len()];
    let mut hints = [const { String::new() }; 3];
    hints[grease] = format!(r#""Not{a}A{b}Brand";v="{version}""#);
    hints[chromium] = format!(r#""Chromium";v="{major}""#);
    hints[chrome] = format!(r#""Google Chrome";v="{major}""#);
    vec![
        header("Host", &["www.baidu.com", "www.bing.com"]),
        header("User-Agent", &[&ua]),
        header("Sec-CH-UA", &[&hints.join(", ")]),
        header("Sec-CH-UA-Mobile", &["?0"]),
        header("Sec-CH-UA-Platform", &["Windows"]),
        header("Sec-Fetch-Mode", &["no-cors", "cors", "same-origin"]),
        header("Sec-Fetch-Dest", &["empty"]),
        header("Sec-Fetch-Site", &["none"]),
        header("Sec-Fetch-User", &["?1"]),
        header("Accept-Encoding", &["gzip, deflate"]),
        header("Connection", &["keep-alive"]),
        header("Pragma", &["no-cache"]),
    ]
}

fn response_defaults() -> Vec<http::Header> {
    vec![
        header("Content-Type", &["application/octet-stream", "video/mpeg"]),
        header("Transfer-Encoding", &["chunked"]),
        header("Connection", &["keep-alive"]),
        header("Pragma", &["no-cache"]),
        header("Cache-Control", &["private", "no-cache"]),
    ]
}

fn headers(input: Headers, defaults: fn() -> Vec<http::Header>) -> Result<Vec<http::Header>> {
    if input.is_empty() {
        return Ok(defaults());
    }
    input
        .into_iter()
        .map(|(name, values)| {
            let value = values
                .ok_or_else(|| invalid(format!("empty HTTP header value: {name}")))?
                .0;
            Ok(http::Header { name, value })
        })
        .collect()
}

pub(super) fn build(raw: &Value) -> Result<TypedMessage> {
    let Authenticator { request, response } = decode(raw)?;
    let version = |value: String| (!value.is_empty()).then_some(http::Version { value });
    let mut uri = request.path.0;
    if uri.is_empty() {
        uri.push("/".into());
    }
    let status =
        (!response.status.is_empty() || !response.reason.is_empty()).then(|| http::Status {
            code: with_default(&response.status, "200"),
            reason: with_default(&response.reason, "OK"),
        });
    Ok(TypedMessage::pack(&http::Config {
        request: Some(http::RequestConfig {
            version: version(request.version),
            method: (!request.method.is_empty()).then_some(http::Method {
                value: request.method,
            }),
            uri,
            header: headers(request.headers, request_defaults)?,
        }),
        response: Some(http::ResponseConfig {
            version: version(response.version),
            status,
            header: headers(response.headers, response_defaults)?,
        }),
    }))
}
