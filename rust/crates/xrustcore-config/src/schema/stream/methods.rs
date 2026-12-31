use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::{
    grpc, headers::noop, httpupgrade, hysteria, kcp, masque, raw, websocket, xdrive,
};
use xrustcore_util::base64;

use super::{
    Context, Result, TypedMessage, chimera::valid_header, common::with_default, http_header,
    invalid, xhttp::Xmux,
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Raw {
    header: Option<Value>,
    accept_proxy_protocol: bool,
}

impl Raw {
    pub(super) fn build(self) -> Result<raw::Config> {
        let header_settings = if let Some(header) = self.header {
            let kind = header.get("type").and_then(Value::as_str).ok_or_else(|| {
                invalid("invalid TCP header config > infra/conf: type not found in JSON context")
            })?;
            Some(match kind.to_ascii_lowercase().as_str() {
                "none" => TypedMessage::pack(&noop::ConnectionConfig {}),
                "http" => http_header::build(&header).context("invalid TCP header config")?,
                other => {
                    return Err(invalid(format!(
                        "invalid TCP header config > infra/conf: unknown config id: {other}"
                    )));
                }
            })
        } else {
            None
        };
        Ok(raw::Config {
            header_settings,
            accept_proxy_protocol: self.accept_proxy_protocol,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Kcp {
    mtu: Option<u32>,
    tti: Option<u32>,
    uplink_capacity: Option<u32>,
    downlink_capacity: Option<u32>,
    cwnd_multiplier: Option<u32>,
    max_sending_window: Option<u32>,
    header: Option<Value>,
    seed: Option<String>,
}

impl Kcp {
    pub(super) fn build(self) -> Result<kcp::Config> {
        let cfg = kcp::Config {
            mtu: self.mtu.unwrap_or(1350),
            tti: self.tti.unwrap_or(50),
            uplink_capacity: self.uplink_capacity.unwrap_or(5),
            downlink_capacity: self.downlink_capacity.unwrap_or(20),
            cwnd_multiplier: self.cwnd_multiplier.unwrap_or(1),
            max_sending_window: self.max_sending_window.unwrap_or(2 * 1024 * 1024),
        };
        if cfg.mtu < 21 {
            return Err(invalid("MTU must be at least 21"));
        }
        if !(10..=1000).contains(&cfg.tti) {
            return Err(invalid("TTI must be between 10 and 1000"));
        }
        if cfg.cwnd_multiplier == 0 {
            return Err(invalid("CwndMultiplier must be at least 1"));
        }
        if cfg.max_sending_window < cfg.mtu {
            return Err(invalid(format!(
                "MaxSendingWindow must be at least {}",
                cfg.mtu
            )));
        }
        Ok(cfg)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Grpc {
    authority: String,
    #[serde(rename = "serviceName")]
    service_name: String,
    #[serde(rename = "multiMode")]
    multi_mode: bool,
    idle_timeout: i32,
    health_check_timeout: i32,
    permit_without_stream: bool,
    initial_windows_size: i32,
    user_agent: String,
}

impl Grpc {
    pub(super) fn build(self) -> grpc::encoding::Config {
        grpc::encoding::Config {
            authority: self.authority,
            service_name: self.service_name,
            multi_mode: self.multi_mode,
            idle_timeout: self.idle_timeout.max(0),
            health_check_timeout: self.health_check_timeout.max(0),
            permit_without_stream: self.permit_without_stream,
            initial_windows_size: self.initial_windows_size.max(0),
            user_agent: self.user_agent,
        }
    }
}

// WS, HTTPUpgrade and REALITY carry options in the path. Read the first
// occurrence and remove all occurrences of each consumed query parameter.
pub(super) fn take_query<const N: usize>(path: String, names: [&str; N]) -> (String, [String; N]) {
    let mut values = [const { String::new() }; N];
    let (url, fragment) = path
        .split_once('#')
        .map_or((path.as_str(), None), |(p, f)| (p, Some(f)));
    let Some((base, query)) = url.split_once('?') else {
        return (path, values);
    };
    let mut rest = Vec::new();
    let mut seen = [false; N];
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if let Some(index) = names.iter().position(|&n| n == key) {
            if !seen[index] {
                values[index] = value.into();
            }
            seen[index] = true;
        } else {
            rest.push((key, value));
        }
    }
    if names == ["ed"].as_slice() && values.iter().all(String::is_empty) {
        return (path, values);
    }
    rest.sort_by_key(|(key, _)| *key);
    let mut result = base.to_owned();
    for (i, (k, v)) in rest.into_iter().enumerate() {
        result.push(if i == 0 { '?' } else { '&' });
        result.push_str(k);
        result.push('=');
        result.push_str(v);
    }
    if let Some(fragment) = fragment {
        result.push('#');
        result.push_str(fragment);
    }
    (result, values)
}

fn early_data(path: String) -> (String, u32) {
    let (path, [ed]) = take_query(path, ["ed"]);
    (path, ed.parse::<i64>().unwrap_or_default() as u32)
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct WebSocket {
    host: String,
    path: String,
    headers: Option<HashMap<String, String>>,
    accept_proxy_protocol: bool,
    heartbeat_period: u32,
}

impl WebSocket {
    pub(super) fn build(mut self) -> websocket::Config {
        let (path, ed) = early_data(self.path);
        let mut header = self.headers.unwrap_or_default();
        header.retain(|name, value| {
            if name.eq_ignore_ascii_case("host") {
                if self.host.is_empty() {
                    self.host.clone_from(value);
                }
                false
            } else {
                true
            }
        });
        websocket::Config {
            host: self.host,
            path,
            header,
            ed,
            accept_proxy_protocol: self.accept_proxy_protocol,
            heartbeat_period: self.heartbeat_period,
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct HttpUpgrade {
    host: String,
    path: String,
    headers: Option<HashMap<String, String>>,
    accept_proxy_protocol: bool,
}

impl HttpUpgrade {
    pub(super) fn build(self) -> Result<httpupgrade::Config> {
        let (path, ed) = early_data(self.path);
        let header = self.headers.unwrap_or_default();
        if header.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(invalid("\"headers\" can't contain \"host\""));
        }
        Ok(httpupgrade::Config {
            host: self.host,
            path,
            header,
            ed,
            accept_proxy_protocol: self.accept_proxy_protocol,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Hysteria {
    version: i32,
    auth: String,
    udp_idle_timeout: i64,
    masquerade: Masquerade,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Masquerade {
    r#type: String,
    dir: String,
    url: String,
    rewrite_host: bool,
    x_forwarded: bool,
    insecure: bool,
    content: String,
    headers: Option<HashMap<String, String>>,
    status_code: i32,
}

impl Hysteria {
    pub(super) fn build(self) -> Result<hysteria::Config> {
        if self.version != 2 {
            return Err(invalid("version != 2"));
        }
        let udp_idle_timeout = match self.udp_idle_timeout {
            0 => 60,
            n @ 2..=600 => n,
            _ => return Err(invalid("UdpIdleTimeout must be between 2 and 600")),
        };
        let m = self.masquerade;
        Ok(hysteria::Config {
            auth: self.auth,
            udp_idle_timeout,
            masq_type: m.r#type,
            masq_file: m.dir,
            masq_url: m.url,
            masq_url_rewrite_host: m.rewrite_host,
            masq_url_x_forwarded: m.x_forwarded,
            masq_url_insecure: m.insecure,
            masq_string: m.content,
            masq_string_headers: m.headers.unwrap_or_default(),
            masq_string_status_code: m.status_code,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Masque {
    host: String,
    path: String,
    user: String,
    pass: String,
    headers: Option<HashMap<String, String>>,
    warp: Option<MasqueWarp>,
    xmux: Xmux,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct MasqueWarp {
    private_key: String,
    public_key: String,
    address: Option<Vec<String>>,
}

impl Masque {
    pub(super) fn build(self) -> Result<masque::Config> {
        let mut host = self.host;
        let mut path = self.path;
        let auth = !self.user.is_empty() || !self.pass.is_empty();
        let warp = if let Some(warp) = self.warp {
            if auth {
                return Err(invalid("\"user\" and \"pass\" can't be used with \"warp\""));
            }
            let private_key = super::masque_warp::parse_warp_private_key(&warp.private_key)
                .map_err(|e| invalid(format!("invalid \"privateKey\" in \"warp\": {e}")))?;
            let public_key = super::masque_warp::parse_warp_public_key(&warp.public_key)
                .map_err(|e| invalid(format!("invalid \"publicKey\" in \"warp\": {e}")))?;
            let address = super::masque_warp::parse_warp_addresses(
                warp.address.as_deref().unwrap_or_default(),
            )
            .map_err(invalid)?;
            if host.is_empty() {
                host = "cloudflareaccess.com".into();
            }
            if path.is_empty() {
                path = "/".into();
            }
            Some(masque::Warp {
                private_key,
                public_key,
                address,
            })
        } else {
            None
        };
        let path = with_default(&path, "/.well-known/masque/ip/*/*/")
            .replace("{target}", "*")
            .replace("{ipproto}", "*");
        let mut path = path;
        for prefix in ["?", "&"] {
            for pair in ["target,ipproto", "ipproto,target"] {
                path = path.replace(
                    &format!("{{{prefix}{pair}}}"),
                    &format!("{prefix}{}=*", pair.replace(',', "=*&")),
                );
            }
        }
        if !path.starts_with('/') || path.contains(['{', '}']) {
            return Err(invalid("invalid MASQUE path"));
        }
        if !valid_masque_host(&host) {
            return Err(invalid("invalid MASQUE host"));
        }
        let mut headers = self.headers.unwrap_or_default();
        for (k, v) in &headers {
            if !valid_header(k, v)
                || matches!(k.to_ascii_lowercase().as_str(), "host" | "capsule-protocol")
                || (auth && k.eq_ignore_ascii_case("authorization"))
            {
                return Err(invalid(format!("invalid header in \"headers\": {k}")));
            }
        }
        if auth {
            if self.user.contains(':') {
                return Err(invalid("invalid MASQUE user"));
            }
            let token = base64::STANDARD.encode(format!("{}:{}", self.user, self.pass).as_bytes());
            headers.insert("Authorization".into(), format!("Basic {token}"));
        }
        Ok(masque::Config {
            host,
            path,
            headers,
            warp,
            xmux: Some(self.xmux.build(1, false)?),
        })
    }
}

// Go builds `url.Parse("https://" + host)` and requires u.Host == host.
fn valid_masque_host(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    if host.contains(['/', ' ', '\t', '\r', '\n', '#', '?', '@', '\\']) {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        return after
            .strip_prefix(':')
            .is_some_and(|port| port.parse::<u16>().is_ok());
    }
    let colon_count = host.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return false;
    }
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if name.is_empty() {
        return false;
    }
    if let Some(port) = port
        && (port.is_empty() || port.parse::<u16>().is_err())
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'%'))
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Xdrive {
    remote_folder: String,
    service: String,
    secrets: Option<Vec<String>>,
    segment_bytes: u32,
    flush_interval_ms: u32,
    poll_interval_ms: u32,
    max_poll_interval_ms: u32,
    session_ttl_seconds: u32,
    concurrency: u32,
    eager_window_ms: u32,
    hole_timeout_ms: u32,
    template: Option<Value>,
    s3: Option<S3>,
    xmux: Xmux,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct S3 {
    endpoint: String,
    region: String,
    bucket: String,
    path_style: Option<bool>,
}

impl Xdrive {
    pub(super) fn build(mut self, h3: bool) -> Result<xdrive::Config> {
        let secrets = self.secrets.unwrap_or_default();
        let mut s3 = None;
        match self.service.as_str() {
            "local" => (),
            "Google Drive" | "google-drive" => {
                if secrets.len() != 3 {
                    return Err(invalid(
                        "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken",
                    ));
                }
                self.service = "google-drive".into();
            }
            "template" => {
                if self.template.is_none() {
                    return Err(invalid("service \"template\" needs a \"template\" object"));
                }
            }
            "s3" => {
                let c = self
                    .s3
                    .ok_or_else(|| invalid("service \"s3\" needs an \"s3\" object"))?;
                s3 = Some(c.build(&self.remote_folder, &secrets)?);
            }
            _ => {
                return Err(invalid(format!(
                    "unknown \"service\": \"{}\"",
                    self.service
                )));
            }
        }
        let connections = if self.service == "google-drive" && !h3 {
            4
        } else {
            1
        };
        Ok(xdrive::Config {
            remote_folder: self.remote_folder,
            service: self.service,
            secrets,
            segment_bytes: self.segment_bytes,
            flush_interval_ms: self.flush_interval_ms,
            poll_interval_ms: self.poll_interval_ms,
            max_poll_interval_ms: self.max_poll_interval_ms,
            session_ttl_seconds: self.session_ttl_seconds,
            concurrency: self.concurrency,
            eager_window_ms: self.eager_window_ms,
            hole_timeout_ms: self.hole_timeout_ms,
            template: self.template.map(|v| v.to_string()).unwrap_or_default(),
            s3,
            xmux: Some(self.xmux.build(connections, false)?),
        })
    }
}

impl S3 {
    fn build(self, folder: &str, secrets: &[String]) -> Result<xdrive::S3Config> {
        fn valid_name(s: &str) -> bool {
            !s.bytes().any(|b| b.is_ascii_control() || b == b'\\')
                && s.split('/').all(|part| !matches!(part, "" | "." | ".."))
        }
        let endpoint = self.endpoint;
        let (scheme, address) = endpoint.split_once("://").unwrap_or_default();
        let host = address.split('/').next().unwrap_or_default();
        if !matches!(scheme.to_ascii_lowercase().as_str(), "https" | "http")
            || host.is_empty()
            || host.contains(['@', '\\'])
            || host.contains(char::is_whitespace)
            || address.contains(['?', '#'])
        {
            return Err(invalid(
                "S3 endpoint must be an http(s) URL without credentials, query or fragment",
            ));
        }
        let hostname = if let Some(ip) = host.strip_prefix('[') {
            let (ip, suffix) = ip
                .split_once(']')
                .ok_or_else(|| invalid("invalid S3 endpoint authority"))?;
            if ip.parse::<std::net::Ipv6Addr>().is_err()
                || !suffix.is_empty()
                    && !suffix
                        .strip_prefix(':')
                        .is_some_and(|p| p.parse::<u16>().is_ok())
            {
                return Err(invalid("invalid S3 endpoint authority"));
            }
            ip
        } else if let Some((name, port)) = host.split_once(':') {
            if name.is_empty() || port.parse::<u16>().is_err() {
                return Err(invalid("invalid S3 endpoint authority"));
            }
            name
        } else {
            host
        };
        if !valid_header("Region", &self.region) || self.region.contains(['/', ',', ' ', '\t']) {
            return Err(invalid("invalid S3 signing region"));
        }
        let bucket = self.bucket;
        if !valid_name(&bucket) || bucket.contains('/') {
            return Err(invalid("S3 needs a bucket name without path separators"));
        }
        let path_style = self.path_style.unwrap_or(true);
        if !path_style {
            if hostname.parse::<std::net::IpAddr>().is_ok() {
                return Err(invalid(
                    "S3 virtual-hosted addressing requires a DNS endpoint",
                ));
            }
            if bucket.split('.').any(str::is_empty)
                || !bucket.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.')
                })
            {
                return Err(invalid(
                    "S3 virtual-hosted addressing requires a DNS-compatible bucket name",
                ));
            }
        }
        if !valid_name(folder.strip_suffix('/').unwrap_or(folder)) {
            return Err(invalid(
                "S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components",
            ));
        }
        if !(2..=3).contains(&secrets.len()) || secrets.iter().take(2).any(String::is_empty) {
            return Err(invalid(
                "S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secrets",
            ));
        }
        if secrets.iter().any(|s| !valid_header("Secret", s))
            || secrets[0].contains(['/', ',', ' ', '\t'])
        {
            return Err(invalid("invalid S3 secret"));
        }
        Ok(xdrive::S3Config {
            endpoint,
            region: self.region,
            bucket,
            path_style,
        })
    }
}
