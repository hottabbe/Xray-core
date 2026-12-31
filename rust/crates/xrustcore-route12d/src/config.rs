//! JSON configuration compatible with Hray `tools/route12d/config.go`.
//!
//! Defaults, limits, validation, key decoding and fallback selection follow
//! the Go dispatcher. Unknown JSON fields are rejected like Go's
//! `DisallowUnknownFields`.

use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned},
};
use xrustcore_util::base64;
use zeroize::Zeroizing;

use crate::hello::valid_route_sni;
use crate::replay::check_replay_dir;

/// JSON configuration exactly as accepted by Go `route12d`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Config {
    pub listen: String,
    #[serde(rename = "fallbackSni")]
    pub fallback_sni: String,
    #[serde(rename = "fallback_cert")]
    pub fallback_cert: Option<i32>,
    #[serde(rename = "fallbackMalformed")]
    pub fallback_malformed: bool,
    #[serde(rename = "replayDir")]
    pub replay_dir: String,
    #[serde(rename = "handshakeTimeout")]
    pub handshake_timeout: String,
    #[serde(rename = "dialTimeout")]
    pub dial_timeout: String,
    #[serde(rename = "serverHelloTimeout")]
    pub server_hello_timeout: String,
    #[serde(rename = "maxRecords")]
    pub max_records: i64,
    #[serde(rename = "maxClientHelloBytes")]
    pub max_client_hello_bytes: i64,
    #[serde(rename = "maxMessageBytes")]
    pub max_message_bytes: i64,
    #[serde(rename = "maxPending")]
    pub max_pending: i64,
    pub routes: Vec<RouteConfig>,
}

/// One `routes` entry.
#[derive(Clone, Default, Serialize)]
pub struct RouteConfig {
    pub sni: String,
    pub target: String,
    pub local: String,
    pub key: String,
    pub direct: String,
}

impl fmt::Debug for RouteConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteConfig")
            .field("sni", &self.sni)
            .field("target", &self.target)
            .field("local", &self.local)
            .field("key", &"<redacted>")
            .field("direct", &self.direct)
            .finish()
    }
}

fn field<T: DeserializeOwned, E: de::Error>(name: &str, value: serde_json::Value) -> Result<T, E> {
    serde_json::from_value(value).map_err(|e| E::custom(format!("{name}: {e}")))
}

fn object(value: serde_json::Value) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    match value {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err("expected a JSON object".into()),
    }
}

impl<'de> Deserialize<'de> for RouteConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map =
            object(serde_json::Value::deserialize(deserializer)?).map_err(de::Error::custom)?;
        let mut out = RouteConfig::default();
        for (key, value) in map {
            match key.to_ascii_lowercase().as_str() {
                "sni" => out.sni = field("sni", value)?,
                "target" => out.target = field("target", value)?,
                "local" => out.local = field("local", value)?,
                "key" => out.key = field("key", value)?,
                "direct" => out.direct = field("direct", value)?,
                _ => {
                    return Err(de::Error::custom(format!("json: unknown field {key:?}")));
                }
            }
        }
        Ok(out)
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map =
            object(serde_json::Value::deserialize(deserializer)?).map_err(de::Error::custom)?;
        let mut out = Config::default();
        for (key, value) in map {
            match key.to_ascii_lowercase().as_str() {
                "listen" => out.listen = field("listen", value)?,
                "fallbacksni" => out.fallback_sni = field("fallbackSni", value)?,
                "fallback_cert" => out.fallback_cert = field("fallback_cert", value)?,
                "fallbackmalformed" => out.fallback_malformed = field("fallbackMalformed", value)?,
                "replaydir" => out.replay_dir = field("replayDir", value)?,
                "handshaketimeout" => {
                    out.handshake_timeout = field("handshakeTimeout", value)?;
                }
                "dialtimeout" => out.dial_timeout = field("dialTimeout", value)?,
                "serverhellotimeout" => {
                    out.server_hello_timeout = field("serverHelloTimeout", value)?;
                }
                "maxrecords" => out.max_records = field("maxRecords", value)?,
                "maxclienthellobytes" => {
                    out.max_client_hello_bytes = field("maxClientHelloBytes", value)?;
                }
                "maxmessagebytes" => out.max_message_bytes = field("maxMessageBytes", value)?,
                "maxpending" => out.max_pending = field("maxPending", value)?,
                "routes" => out.routes = field("routes", value)?,
                _ => {
                    return Err(de::Error::custom(format!("json: unknown field {key:?}")));
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

/// Validated route entry.
pub struct Route {
    sni: String,
    key: Zeroizing<[u8; 32]>,
    target: String,
    local: String,
    resume_only: bool,
    tls13_full: bool,
}

impl Route {
    pub fn sni(&self) -> &str {
        &self.sni
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn resume_only(&self) -> bool {
        self.resume_only
    }

    pub fn tls13_full(&self) -> bool {
        self.tls13_full
    }
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route")
            .field("sni", &self.sni)
            .field("target", &self.target)
            .field("local", &self.local)
            .field("resume_only", &self.resume_only)
            .field("tls13_full", &self.tls13_full)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Validated runtime configuration.
pub struct RuntimeConfig {
    listen: String,
    fallback_target: Option<String>,
    fallback_malformed: bool,
    replay_dir: Option<PathBuf>,
    handshake_timeout: Duration,
    dial_timeout: Duration,
    server_hello_timeout: Duration,
    max_records: usize,
    max_client_hello_bytes: usize,
    max_message_bytes: usize,
    max_pending: usize,
    routes: HashMap<String, Route>,
}

impl RuntimeConfig {
    pub fn listen(&self) -> &str {
        &self.listen
    }

    pub fn fallback_target(&self) -> Option<&str> {
        self.fallback_target.as_deref()
    }

    pub fn fallback_malformed(&self) -> bool {
        self.fallback_malformed
    }

    pub fn replay_dir(&self) -> Option<&Path> {
        self.replay_dir.as_deref()
    }

    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    pub fn dial_timeout(&self) -> Duration {
        self.dial_timeout
    }

    pub fn server_hello_timeout(&self) -> Duration {
        self.server_hello_timeout
    }

    pub fn max_records(&self) -> usize {
        self.max_records
    }

    pub fn max_client_hello_bytes(&self) -> usize {
        self.max_client_hello_bytes
    }

    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    pub fn routes(&self) -> &HashMap<String, Route> {
        &self.routes
    }

    pub fn route(&self, sni: &str) -> Option<&Route> {
        self.routes.get(&normalize_sni(sni))
    }
}

impl fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("listen", &self.listen)
            .field("fallback_target", &self.fallback_target)
            .field("fallback_malformed", &self.fallback_malformed)
            .field("replay_dir", &self.replay_dir)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("dial_timeout", &self.dial_timeout)
            .field("server_hello_timeout", &self.server_hello_timeout)
            .field("max_records", &self.max_records)
            .field("max_client_hello_bytes", &self.max_client_hello_bytes)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("max_pending", &self.max_pending)
            .field("routes", &self.routes)
            .finish()
    }
}

pub fn normalize_sni(sni: &str) -> String {
    sni.to_ascii_lowercase()
}

/// Load and validate a JSON config. Error text mirrors Go where practical.
pub fn load_config(path: impl AsRef<Path>) -> Result<RuntimeConfig, ConfigError> {
    let data = xrustcore_util::input::read_limited_file(path, xrustcore_util::input::CONFIG_LIMIT)?;
    let mut de = serde_json::Deserializer::from_slice(&data);
    let c = Config::deserialize(&mut de)?;
    build_runtime_config(c)
}

/// Parse JSON text directly (used by tests and embedding).
pub fn parse_config(text: &str) -> Result<RuntimeConfig, ConfigError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let c = Config::deserialize(&mut de)?;
    build_runtime_config(c)
}

pub fn build_runtime_config(c: Config) -> Result<RuntimeConfig, ConfigError> {
    let mut rc = RuntimeConfig {
        listen: c.listen.clone(),
        fallback_target: None,
        fallback_malformed: false,
        replay_dir: None,
        handshake_timeout: Duration::from_secs(2),
        dial_timeout: Duration::from_secs(2),
        server_hello_timeout: Duration::from_secs(5),
        max_records: 16,
        max_client_hello_bytes: 84 << 10,
        max_message_bytes: 65536,
        max_pending: 256,
        routes: HashMap::new(),
    };
    validate_address("listen", &c.listen, false).map_err(ConfigError::Invalid)?;
    if !c.replay_dir.is_empty() {
        check_replay_dir(&c.replay_dir)
            .map_err(|e| ConfigError::Invalid(format!("replayDir: {e}")))?;
        rc.replay_dir = Some(PathBuf::from(&c.replay_dir));
    }
    rc.handshake_timeout = parse_duration_field(
        "handshakeTimeout",
        &c.handshake_timeout,
        rc.handshake_timeout,
    )?;
    rc.dial_timeout = parse_duration_field("dialTimeout", &c.dial_timeout, rc.dial_timeout)?;
    rc.server_hello_timeout = parse_duration_field(
        "serverHelloTimeout",
        &c.server_hello_timeout,
        rc.server_hello_timeout,
    )?;
    if c.max_records != 0 {
        if !(1..=64).contains(&c.max_records) {
            return Err(ConfigError::Invalid(
                "maxRecords must be between 1 and 64".into(),
            ));
        }
        rc.max_records = c.max_records as usize;
    }
    if c.max_client_hello_bytes != 0 {
        if !(1024..=1_048_576).contains(&c.max_client_hello_bytes) {
            return Err(ConfigError::Invalid(
                "maxClientHelloBytes must be between 1024 and 1048576".into(),
            ));
        }
        rc.max_client_hello_bytes = c.max_client_hello_bytes as usize;
    }
    if c.max_message_bytes != 0 {
        if !(1024..=1_048_576).contains(&c.max_message_bytes) {
            return Err(ConfigError::Invalid(
                "maxMessageBytes must be between 1024 and 1048576".into(),
            ));
        }
        rc.max_message_bytes = c.max_message_bytes as usize;
    }
    if c.max_pending != 0 {
        if !(1..=65536).contains(&c.max_pending) {
            return Err(ConfigError::Invalid(
                "maxPending must be between 1 and 65536".into(),
            ));
        }
        rc.max_pending = c.max_pending as usize;
    }
    if c.routes.is_empty() {
        return Err(ConfigError::Invalid("routes must not be empty".into()));
    }
    for (i, entry) in c.routes.iter().enumerate() {
        if !valid_route_sni(&entry.sni) {
            return Err(ConfigError::Invalid(format!("routes[{i}]: invalid sni")));
        }
        let lower = normalize_sni(&entry.sni);
        if rc.routes.contains_key(&lower) {
            return Err(ConfigError::Invalid(format!(
                "routes[{i}]: duplicate sni {:?}",
                entry.sni
            )));
        }
        validate_address(&format!("routes[{i}].target"), &entry.target, false)
            .map_err(ConfigError::Invalid)?;
        validate_address(&format!("routes[{i}].local"), &entry.local, true)
            .map_err(ConfigError::Invalid)?;
        let key = decode_key32(&entry.key).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "routes[{i}].key: key must encode 32 bytes (base64url or hex)"
            ))
        })?;
        let (resume_only, tls13_full) = match entry.direct.as_str() {
            "" | "full-or-resume" => (false, false),
            "resume-only" => (true, false),
            "tls13-full" => (false, true),
            other => {
                return Err(ConfigError::Invalid(format!(
                    "routes[{i}].direct: unsupported value {other:?}"
                )));
            }
        };
        rc.routes.insert(
            lower,
            Route {
                sni: entry.sni.clone(),
                key: Zeroizing::new(key),
                target: entry.target.clone(),
                local: entry.local.clone(),
                resume_only,
                tls13_full,
            },
        );
    }
    let mut fallback_via_nginx = false;
    if let Some(cert) = c.fallback_cert {
        match cert {
            0 => fallback_via_nginx = true,
            1 => {}
            other => {
                return Err(ConfigError::Invalid(format!(
                    "fallback_cert: unsupported value {other} (want 0 or 1)"
                )));
            }
        }
    }
    if fallback_via_nginx && c.fallback_sni.is_empty() {
        return Err(ConfigError::Invalid(
            "fallback_cert=0 requires fallbackSni".into(),
        ));
    }
    if !c.fallback_sni.is_empty() {
        let fallback = rc
            .routes
            .get(&normalize_sni(&c.fallback_sni))
            .ok_or_else(|| {
                ConfigError::Invalid("fallbackSni must name a configured route".into())
            })?;
        if fallback_via_nginx {
            if fallback.tls13_full {
                return Err(ConfigError::Invalid(
                    "fallback_cert=0 requires a separate public TLS listener".into(),
                ));
            }
            rc.fallback_target = Some(fallback.local.clone());
        } else {
            rc.fallback_target = Some(fallback.target.clone());
        }
    }
    if c.fallback_malformed {
        if rc.fallback_target.is_none() {
            return Err(ConfigError::Invalid(
                "fallbackMalformed requires fallbackSni".into(),
            ));
        }
        rc.fallback_malformed = true;
    }
    Ok(rc)
}

fn parse_duration_field(
    name: &str,
    value: &str,
    fallback: Duration,
) -> Result<Duration, ConfigError> {
    if value.is_empty() {
        return Ok(fallback);
    }
    match parse_duration(value) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => Err(ConfigError::Invalid(format!(
            "{name}: invalid duration {value:?}"
        ))),
    }
}

/// Parse the subset of Go `time.ParseDuration` used by route12d configs.
/// Accepts positive sequences like `2s`, `300ms`, `1.5s`, `1m30s`, `2h`.
/// Zero, negative and malformed values return `None`.
pub fn parse_duration(value: &str) -> Option<Duration> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0;
    let neg = match bytes[0] {
        b'+' => {
            i = 1;
            false
        }
        b'-' => {
            i = 1;
            true
        }
        _ => false,
    };
    if i >= bytes.len() {
        return None;
    }
    let mut total: u128 = 0;
    let mut any = false;
    while i < bytes.len() {
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == int_start {
            return None;
        }
        let int_part = &value[int_start..i];
        let mut frac_part = "";
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == frac_start {
                return None;
            }
            frac_part = &value[frac_start..i];
        }
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &value[unit_start..i];
        let factor: u128 = match unit {
            "ns" => 1,
            "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let int_val: u128 = int_part.parse().ok()?;
        let mut ns = int_val.checked_mul(factor)?;
        if !frac_part.is_empty() {
            if frac_part.len() > 18 {
                return None;
            }
            let frac_val: u128 = frac_part.parse().ok()?;
            let denom = 10u128.checked_pow(frac_part.len() as u32)?;
            let frac_ns = frac_val.checked_mul(factor)?.checked_div(denom)?;
            ns = ns.checked_add(frac_ns)?;
        }
        total = total.checked_add(ns)?;
        any = true;
    }
    if !any || neg || total == 0 || total > i64::MAX as u128 {
        return None;
    }
    Some(Duration::from_nanos(total as u64))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode a 32-byte route key: 64 hex characters, or base64url/base64
/// (padded and unpadded) in Go's order.
pub fn decode_key32(value: &str) -> Option<[u8; 32]> {
    if value.len() == 64 {
        let bytes = value.as_bytes();
        let mut out = [0u8; 32];
        let mut ok = true;
        for (i, dst) in out.iter_mut().enumerate() {
            match (hex_nibble(bytes[i * 2]), hex_nibble(bytes[i * 2 + 1])) {
                (Some(hi), Some(lo)) => *dst = (hi << 4) | lo,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return Some(out);
        }
    }
    for enc in [
        &base64::URL_SAFE_NO_PAD,
        &base64::URL_SAFE,
        &base64::STANDARD_NO_PAD,
        &base64::STANDARD,
    ] {
        if let Ok(decoded) = enc.decode(value)
            && decoded.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Some(out);
        }
    }
    None
}

fn split_host_port(value: &str) -> Option<(&str, &str)> {
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?;
        if host.is_empty() || port.is_empty() {
            return None;
        }
        Some((host, port))
    } else {
        let mut parts = value.split(':');
        let host = parts.next()?;
        let port = parts.next()?;
        if parts.next().is_some() || host.is_empty() || port.is_empty() {
            return None;
        }
        Some((host, port))
    }
}

fn validate_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Validate `host:port` or, when `allow_unix` is set, `unix:/path`.
pub fn validate_address(name: &str, value: &str, allow_unix: bool) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{name} is required"));
    }
    if allow_unix && let Some(path) = value.strip_prefix("unix:") {
        if path.is_empty() {
            return Err(format!("{name}: empty unix socket path"));
        }
        return Ok(());
    }
    let Some((host, port)) = split_host_port(value) else {
        return Err(format!("{name}: expected host:port"));
    };
    if host.is_empty() || port.is_empty() {
        return Err(format!("{name}: expected host:port"));
    }
    if !validate_port(port) {
        return Err(format!("{name}: invalid port {port:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn base_config() -> Config {
        Config {
            listen: "127.0.0.1:443".into(),
            fallback_sni: "site.test".into(),
            routes: vec![RouteConfig {
                sni: "site.test".into(),
                target: "192.0.2.10:443".into(),
                local: "127.0.0.1:18443".into(),
                key: KEY.into(),
                direct: String::new(),
            }],
            ..Config::default()
        }
    }

    #[test]
    fn route_key_is_redacted_only_in_diagnostics() {
        let config = base_config();
        for output in [format!("{config:?}"), format!("{:?}", config.routes[0])] {
            assert!(!output.contains(KEY));
            assert!(output.contains("<redacted>"));
            assert!(output.contains("site.test"));
        }
        let json = serde_json::to_string(&config).unwrap();
        let decoded: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.routes[0].key, KEY);
    }

    #[test]
    fn file_loader_rejects_an_oversized_config_before_parsing() {
        use xrustcore_util::input::CONFIG_LIMIT;

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_vec(&base_config()).unwrap()).unwrap();
        load_config(file.path()).unwrap();
        file.as_file().set_len(CONFIG_LIMIT as u64 + 1).unwrap();
        let Err(error) = load_config(file.path()) else {
            panic!("accepted oversized config");
        };
        assert!(
            error
                .to_string()
                .contains(&format!("input exceeds {CONFIG_LIMIT} bytes"))
        );
    }

    #[test]
    fn fallback_cert_selection() {
        for (value, malformed, want) in [
            (None, false, "192.0.2.10:443"),
            (Some(1), false, "192.0.2.10:443"),
            (Some(0), false, "127.0.0.1:18443"),
            (Some(0), true, "127.0.0.1:18443"),
            (Some(1), true, "192.0.2.10:443"),
        ] {
            let mut c = base_config();
            c.fallback_cert = value;
            c.fallback_malformed = malformed;
            let rc = build_runtime_config(c).unwrap();
            assert_eq!(rc.fallback_target(), Some(want));
            assert_eq!(rc.fallback_malformed(), malformed);
        }
    }

    #[test]
    fn fallback_cert_validation() {
        for bad in [-1, 2, 42] {
            let mut c = base_config();
            c.fallback_cert = Some(bad);
            assert!(build_runtime_config(c).is_err());
        }
        let mut c = base_config();
        c.fallback_sni.clear();
        c.fallback_cert = Some(0);
        assert!(build_runtime_config(c).is_err());
        for value in [None, Some(1)] {
            let mut c = base_config();
            c.fallback_sni.clear();
            c.fallback_cert = value;
            assert!(build_runtime_config(c).is_ok());
        }
    }

    #[test]
    fn load_config_json_fallback_cert() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, extra: Option<(&str, serde_json::Value)>| {
            let mut cfg = serde_json::json!({
                "listen": "127.0.0.1:443",
                "fallbackSni": "site.test",
                "routes": [{"sni": "site.test", "target": "192.0.2.10:443",
                    "local": "127.0.0.1:18443", "key": KEY}]
            });
            if let Some((k, v)) = extra {
                cfg[k] = v;
            }
            let path = dir.path().join(format!("{name}.json"));
            std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            path
        };
        for (name, extra, want) in [
            ("omitted", None, "192.0.2.10:443"),
            (
                "one",
                Some(("fallback_cert", serde_json::json!(1))),
                "192.0.2.10:443",
            ),
            (
                "zero",
                Some(("fallback_cert", serde_json::json!(0))),
                "127.0.0.1:18443",
            ),
            (
                "null",
                Some(("fallback_cert", serde_json::Value::Null)),
                "192.0.2.10:443",
            ),
        ] {
            let p = write(name, extra);
            let rc = load_config(&p).unwrap();
            assert_eq!(rc.fallback_target(), Some(want));
        }
        for (name, extra) in [
            ("two", serde_json::json!(2)),
            ("negative", serde_json::json!(-1)),
            ("string", serde_json::json!("0")),
            ("bool", serde_json::json!(false)),
        ] {
            let p = write(&format!("invalid-{name}"), Some(("fallback_cert", extra)));
            assert!(load_config(&p).is_err(), "accepted invalid {name}");
        }
    }

    #[test]
    fn json_names_are_case_insensitive_like_go() {
        let text = format!(
            r#"{{"LISTEN":"127.0.0.1:443","FallBackSni":"SITE.test","Routes":[{{"SNI":"site.test","Target":"192.0.2.10:443","LOCAL":"127.0.0.1:18443","Key":"{KEY}","Direct":""}}]}} trailing"#
        );
        let rc = parse_config(&text).unwrap();
        assert_eq!(rc.listen(), "127.0.0.1:443");
        assert_eq!(rc.fallback_target(), Some("192.0.2.10:443"));
        let nested_unknown = format!(
            r#"{{"listen":"127.0.0.1:443","routes":[{{"sni":"site.test","target":"192.0.2.10:443","local":"127.0.0.1:1","key":"{KEY}","bogus":1}}]}}"#
        );
        assert!(parse_config(&nested_unknown).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_uses_defaults() {
        let err = parse_config(r#"{"listen":"127.0.0.1:443","bogus":1}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
        let rc = build_runtime_config(Config {
            listen: "127.0.0.1:443".into(),
            routes: vec![RouteConfig {
                sni: "Site.Test".into(),
                target: "192.0.2.10:443".into(),
                local: "unix:/tmp/route12-local.sock".into(),
                key: KEY.into(),
                direct: String::new(),
            }],
            ..Config::default()
        })
        .unwrap();
        assert_eq!(rc.handshake_timeout(), Duration::from_secs(2));
        assert_eq!(rc.dial_timeout(), Duration::from_secs(2));
        assert_eq!(rc.server_hello_timeout(), Duration::from_secs(5));
        assert_eq!(rc.max_records(), 16);
        assert_eq!(rc.max_client_hello_bytes(), 84 << 10);
        assert_eq!(rc.max_message_bytes(), 65536);
        assert_eq!(rc.max_pending(), 256);
        assert!(rc.route("site.test").is_some());
        assert!(rc.route("SITE.TEST").is_some());
    }

    #[test]
    fn route_validation_and_dedup() {
        let mut c = base_config();
        c.routes[0].sni = "-bad.test".into();
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.routes.push(RouteConfig {
            sni: "SITE.test".into(),
            target: "192.0.2.11:443".into(),
            local: "127.0.0.1:18444".into(),
            key: KEY.into(),
            direct: String::new(),
        });
        assert!(
            build_runtime_config(c)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );

        let mut c = base_config();
        c.routes[0].direct = "resume".into();
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.routes[0].target = "unix:/tmp/foo".into();
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.routes[0].local = "unix:".into();
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.routes[0].local = "unix:/tmp/local.sock".into();
        assert!(build_runtime_config(c).is_ok());

        let mut c = base_config();
        c.routes.clear();
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.routes[0].key = "short".into();
        assert!(build_runtime_config(c).is_err());
    }

    #[test]
    fn limits_and_durations() {
        let mut c = base_config();
        c.max_records = 65;
        assert!(build_runtime_config(c).is_err());
        let mut c = base_config();
        c.max_records = 64;
        assert!(build_runtime_config(c).is_ok());
        let mut c = base_config();
        c.max_client_hello_bytes = 1023;
        assert!(build_runtime_config(c).is_err());
        let mut c = base_config();
        c.max_client_hello_bytes = 1_048_577;
        assert!(build_runtime_config(c).is_err());
        let mut c = base_config();
        c.max_message_bytes = 1023;
        assert!(build_runtime_config(c).is_err());
        let mut c = base_config();
        c.max_pending = 65537;
        assert!(build_runtime_config(c).is_err());
        let mut c = base_config();
        c.max_pending = -1;
        assert!(build_runtime_config(c).is_err());

        let mut c = base_config();
        c.handshake_timeout = "300ms".into();
        c.dial_timeout = "1.5s".into();
        c.server_hello_timeout = "1m30s".into();
        let rc = build_runtime_config(c).unwrap();
        assert_eq!(rc.handshake_timeout(), Duration::from_millis(300));
        assert_eq!(rc.dial_timeout(), Duration::from_millis(1500));
        assert_eq!(rc.server_hello_timeout(), Duration::from_secs(90));
        for bad in ["", "0", "-1s", "abc", "1", "1x", "1.s"] {
            if bad.is_empty() {
                continue;
            }
            let mut c = base_config();
            c.dial_timeout = bad.into();
            assert!(
                build_runtime_config(c).is_err(),
                "accepted duration {bad:?}"
            );
        }
    }

    #[test]
    fn key_decoding_matches_go_order() {
        let raw: Vec<u8> = (0u8..32).collect();
        let hex = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(decode_key32(&hex).unwrap(), raw.as_slice());
        let hex_upper = hex.to_uppercase();
        assert_eq!(decode_key32(&hex_upper).unwrap(), raw.as_slice());
        let url_nopad = base64::URL_SAFE_NO_PAD.encode(&raw);
        assert_eq!(decode_key32(&url_nopad).unwrap(), raw.as_slice());
        let url_pad = base64::URL_SAFE.encode(&raw);
        assert_eq!(decode_key32(&url_pad).unwrap(), raw.as_slice());
        let std_nopad = base64::STANDARD_NO_PAD.encode(&raw);
        assert_eq!(decode_key32(&std_nopad).unwrap(), raw.as_slice());
        let std_pad = base64::STANDARD.encode(&raw);
        assert_eq!(decode_key32(&std_pad).unwrap(), raw.as_slice());
        assert!(decode_key32("").is_none());
        assert!(decode_key32(&"z".repeat(64)).is_none());
        assert!(decode_key32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_none());
    }

    #[test]
    fn address_validation() {
        for ok in [
            "127.0.0.1:443",
            "localhost:18443",
            "0.0.0.0:0",
            "[::1]:8443",
            "[fe80::1%lo]:443",
        ] {
            assert!(validate_address("x", ok, false).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ":443",
            "127.0.0.1:",
            "127.0.0.1",
            "::1:443",
            "host:99999",
            "host:abc",
        ] {
            assert!(validate_address("x", bad, false).is_err(), "{bad}");
        }
        assert!(validate_address("x", "unix:/tmp/a", true).is_ok());
        assert!(validate_address("x", "unix:/tmp/a", false).is_err());
        assert!(validate_address("x", "unix:", true).is_err());
    }

    #[test]
    fn sni_validation() {
        for ok in [
            "site.test",
            "a.b-c.example",
            "xn--bcher-kva.example",
            "MAX.RU",
        ] {
            assert!(valid_route_sni(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "-a.test",
            "a-.test",
            "127.0.0.1",
            "1.2.3.4",
            "bad name.test",
            "a/b.test",
            "a:b",
            "a*b",
            "a".repeat(64).as_str(),
            &"a".repeat(254),
        ] {
            assert!(!valid_route_sni(bad), "{bad}");
        }
    }
}
