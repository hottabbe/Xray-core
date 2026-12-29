use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use xrustcore_proto::xray::transport::internet::chimera;
use xrustcore_util::base64;

use super::{Result, invalid, security::Tls};
use crate::ConfigError;

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Chimera {
    host: String,
    path: String,
    headers: Option<HashMap<String, String>>,
    token: String,
    max_header_bytes: i32,
    mode: String,
    web_root: String,
    index_file: String,
    not_found_file: String,
    server_header: String,
    redirect_url: String,
    route12: Option<Route>,
    open_timeout_ms: u32,
    reuse_timeout_ms: u32,
    tcp_not_sent_lowat: u32,
    breaker_pipeline: bool,
    traffic_profile: String,
    tls13_tunnel: bool,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Route {
    version: i32,
    sni: String,
    key: String,
    spki_sha256: Option<Vec<String>>,
    direct: String,
    offer: String,
    bootstrap_port: u32,
    ticket_max_uses: u32,
    ticket_max_age_seconds: u32,
    require_same_name: bool,
}

fn error(message: &str) -> ConfigError {
    ConfigError::Schema(format!("transport/internet/chimera: chimera: {message}"))
}

fn dns_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && !text.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn bytes32(text: &str) -> bool {
    (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        || [
            &base64::URL_SAFE_NO_PAD,
            &base64::URL_SAFE,
            &base64::STANDARD_NO_PAD,
            &base64::STANDARD,
        ]
        .iter()
        .any(|e| e.decode(text).is_ok_and(|bytes| bytes.len() == 32))
}

impl Route {
    fn identity(&self, host: &str, tls: &Tls) -> Result<()> {
        if self.direct == "resume-only" && !tls.enable_session_resumption {
            return Err(error("resume-only requires enableSessionResumption"));
        }
        if !self.sni.eq_ignore_ascii_case(&tls.server_name) {
            return Err(error("route12.sni must match tlsSettings.serverName"));
        }
        if !host.is_empty()
            && !host.eq_ignore_ascii_case(&self.sni)
            && !host.rsplit_once(':').is_some_and(|(name, port)| {
                name.eq_ignore_ascii_case(&self.sni) && port.parse::<u16>().is_ok_and(|n| n != 0)
            })
        {
            return Err(error("route12.sni must match HTTP host"));
        }
        Ok(())
    }

    fn build(self) -> Result<chimera::Route12> {
        if self.version != 1 {
            return Err(error("unsupported route12 version"));
        }
        if !dns_name(&self.sni) {
            return Err(error("invalid route12.sni"));
        }
        if !bytes32(&self.key) {
            return Err(error("invalid route12.key"));
        }
        let pins = self.spki_sha256.unwrap_or_default();
        if pins.iter().any(|v| !bytes32(v)) {
            return Err(error("invalid route12 SPKI pin"));
        }
        match self.direct.as_str() {
            "" | "full-or-resume" | "tls13-full" => {
                if self.bootstrap_port != 0
                    || self.ticket_max_uses != 0
                    || self.ticket_max_age_seconds != 0
                {
                    return Err(error("bootstrap and ticket limits require resume-only"));
                }
            }
            "resume-only" => {
                if !(1..=65535).contains(&self.bootstrap_port) {
                    return Err(error("resume-only requires bootstrapPort in 1..65535"));
                }
                if self.ticket_max_uses > 1_000_000 || self.ticket_max_age_seconds > 604800 {
                    return Err(error("invalid route12 ticket limits"));
                }
            }
            _ => return Err(error("unsupported route12.direct")),
        }
        if self.direct == "tls13-full" && !self.offer.is_empty() {
            return Err(error("tls13-full does not take a TLS 1.2 offer"));
        }
        if !matches!(self.offer.as_str(), "" | "browser" | "no-1.3-offer") {
            return Err(error("unsupported route12.offer"));
        }
        Ok(chimera::Route12 {
            version: self.version,
            sni: self.sni,
            key: self.key,
            spki_sha256: pins,
            direct: self.direct,
            offer: self.offer,
            bootstrap_port: self.bootstrap_port,
            ticket_max_uses: self.ticket_max_uses,
            ticket_max_age_seconds: self.ticket_max_age_seconds,
            require_same_name: self.require_same_name,
        })
    }
}

impl Chimera {
    fn tls13_full(&self) -> bool {
        self.route12
            .as_ref()
            .is_some_and(|r| r.direct == "tls13-full")
    }

    pub(super) fn validate_tls(&self, security: &str, tls: &Tls) -> Result<()> {
        let custom = !tls.verify_peer_cert_by_name.is_empty()
            || !tls.pinned_peer_cert_sha256.is_empty()
            || !matches!(tls.master_key_log.as_str(), "" | "none");
        if self.tls13_tunnel || self.tls13_full() {
            if security != "tls"
                || tls.allow_insecure
                || !tls.only("1.3")
                || tls.enable_session_resumption
                || !tls.fingerprint.is_empty()
                || !tls.alpn().is_empty()
                || custom
                || !tls.ech_config_list.is_empty()
                || !tls.ech_server_keys.is_empty()
            {
                return Err(invalid(
                    "chimera: dedicated TLS 1.3 tunnel requires verified, full TLS 1.3 without ALPN or fingerprint",
                ));
            }
        } else {
            if self
                .route12
                .as_ref()
                .is_none_or(|r| !r.require_same_name && r.direct != "resume-only")
            {
                return Ok(());
            }
            if security != "tls" || tls.allow_insecure || !tls.only("1.2") {
                return Err(invalid(
                    "chimera: single-name route12 requires verified TLS 1.2",
                ));
            }
            if !tls.fingerprint.eq_ignore_ascii_case("yandex") || tls.alpn() != ["h2"] {
                return Err(invalid(
                    "chimera: single-name route12 requires fingerprint yandex and ALPN h2",
                ));
            }
            if custom {
                return Err(invalid(
                    "chimera: single-name route12 requires standard verification without key logging",
                ));
            }
        }
        if let Some(route) = &self.route12 {
            route.identity(&self.host, tls)?;
        }
        Ok(())
    }

    pub(super) fn build(self) -> Result<chimera::Config> {
        for (s, max, name) in [
            (&self.path, 2048, "path"),
            (&self.web_root, 4096, "webRoot"),
            (&self.server_header, 128, "serverHeader"),
        ] {
            if s.len() > max || s.contains(['\r', '\n', '\0']) {
                return Err(error(&format!("invalid {name}")));
            }
        }
        if !matches!(self.mode.as_str(), "" | "stream-one" | "chimera-16kb") {
            return Err(error("unsupported mode"));
        }
        if !matches!(
            self.traffic_profile.as_str(),
            "" | "standard" | "max-chat" | "max-feed"
        ) {
            return Err(error("unsupported trafficProfile"));
        }
        if self.tls13_tunnel
            && (self.route12.is_some() || self.token.is_empty() || !dns_name(&self.host))
        {
            return Err(error(
                "tls13Tunnel listener requires a DNS host, token and no client route12",
            ));
        }
        if self.tls13_full() && self.token.is_empty() {
            return Err(error("tls13-full requires a token"));
        }
        for filename in [&self.index_file, &self.not_found_file] {
            if filename.len() > 255
                || filename.contains(['/', '\\', '\0', '\r', '\n'])
                || matches!(filename.as_str(), "." | "..")
            {
                return Err(error("invalid static file name"));
            }
        }
        if !self.redirect_url.is_empty() {
            let url = &self.redirect_url;
            if url.len() > 2048
                || url.contains(['\0', '\r', '\n', '\t'])
                || !url.split_once("://").is_some_and(|(scheme, rest)| {
                    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
                    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
                        && !host.is_empty()
                        && !host.contains(['@', ' '])
                })
            {
                return Err(error("invalid redirectUrl"));
            }
        }
        if !(0..=1_048_576).contains(&self.max_header_bytes) {
            return Err(error("maxHeaderBytes must be between 0 and 1048576"));
        }
        if !matches!(self.open_timeout_ms, 0 | 1000..=120000) {
            return Err(error("openTimeoutMs must be 0 or 1000..120000"));
        }
        if !matches!(self.reuse_timeout_ms, 0 | 500..=60000)
            || (self.open_timeout_ms != 0 && self.reuse_timeout_ms >= self.open_timeout_ms)
        {
            return Err(error(
                "reuseTimeoutMs must be 0 or 500..60000 and less than a configured openTimeoutMs",
            ));
        }
        if !matches!(self.tcp_not_sent_lowat, 0 | 4096..=262144) {
            return Err(error("tcpNotSentLowat must be 0 or 4096..262144"));
        }
        let token = self.token.trim_end_matches('=');
        if self.token.len() > 512
            || self.token.len() - token.len() > 2
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._~+/-".contains(&c))
        {
            return Err(error("invalid bearer token"));
        }
        let headers = self.headers.unwrap_or_default();
        let mut seen = HashSet::new();
        for (k, v) in &headers {
            if !valid_header(k, v) || v.trim_matches([' ', '\t']) != v {
                return Err(error("invalid header"));
            }
            let name = k.to_ascii_lowercase();
            if !seen.insert(name.clone()) {
                return Err(error(&format!("duplicate header {name}")));
            }
            match name.as_str() {
                "host" | "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding"
                | "upgrade" | "content-length" => {
                    return Err(error(&format!("header {k} is managed by the transport")));
                }
                "te" if !v.eq_ignore_ascii_case("trailers") => {
                    return Err(error("HTTP/2 only permits TE: trailers"));
                }
                "authorization" if !self.token.is_empty() => {
                    return Err(error(
                        "configure either token or an Authorization header, not both",
                    ));
                }
                _ => (),
            }
        }
        Ok(chimera::Config {
            host: self.host,
            path: self.path,
            headers,
            token: self.token,
            mode: self.mode,
            max_header_bytes: self.max_header_bytes,
            web_root: self.web_root,
            index_file: self.index_file,
            not_found_file: self.not_found_file,
            server_header: self.server_header,
            redirect_url: self.redirect_url,
            route12: self.route12.map(Route::build).transpose()?,
            open_timeout_ms: self.open_timeout_ms,
            reuse_timeout_ms: self.reuse_timeout_ms,
            tcp_not_sent_lowat: self.tcp_not_sent_lowat,
            breaker_pipeline: self.breaker_pipeline,
            traffic_profile: self.traffic_profile,
            tls13_tunnel: self.tls13_tunnel,
        })
    }
}

pub(super) fn valid_header(key: &str, value: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
        && value.bytes().all(|c| c == b'\t' || (c >= 32 && c != 127))
}
