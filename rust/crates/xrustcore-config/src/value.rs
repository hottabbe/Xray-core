//! Internal configuration representation returned by loaders.

use std::fmt;

use serde_json::Value;
use xrustcore_util::is_sensitive_header;

use crate::error::ConfigError;
use crate::merge;

/// Raw protobuf payload for `xray.core.Config`.
///
/// The loader preserves bytes until [`crate::build_config`] or an explicit
/// [`ProtobufDecoder`] is invoked.
#[derive(Clone, Eq, PartialEq)]
pub struct RawProtobuf {
    bytes: Vec<u8>,
}

impl fmt::Debug for RawProtobuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawProtobuf")
            .field("bytes", &"<redacted>")
            .field("len", &self.len())
            .finish()
    }
}

impl RawProtobuf {
    /// Wraps raw protobuf bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    /// Borrows the raw payload.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper and returns the raw payload.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Length of the raw payload in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` for an empty payload.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Decodes the payload with a caller-provided decoder.
    pub fn decode_with<D: ProtobufDecoder>(&self, decoder: &D) -> Result<D::Output, ConfigError> {
        decoder.decode(self)
    }
}

impl AsRef<[u8]> for RawProtobuf {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Adapter for a protobuf decoder such as [`crate::CoreDecoder`].
pub trait ProtobufDecoder {
    /// Output produced by the decoder.
    type Output;

    /// Decodes a raw protobuf configuration payload.
    fn decode(&self, raw: &RawProtobuf) -> Result<Self::Output, ConfigError>;
}

/// Loaded configuration tree or raw protobuf payload.
#[derive(Clone, PartialEq)]
pub enum ConfigValue {
    /// JSON-compatible tree normalized from JSON/JSONC, YAML, or TOML.
    Json(Value),
    /// Undecoded protobuf bytes.
    Protobuf(RawProtobuf),
}

impl fmt::Debug for ConfigValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(value) => f
                .debug_tuple("Json")
                .field(&DiagnosticValue(value))
                .finish(),
            Self::Protobuf(bytes) => f.debug_tuple("Protobuf").field(bytes).finish(),
        }
    }
}

struct DiagnosticValue<'a>(&'a Value);

impl fmt::Debug for DiagnosticValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Value::Object(object) => {
                let mut debug = f.debug_map();
                let sensitive_header = object.iter().any(|(key, value)| {
                    (key.eq_ignore_ascii_case("key") || key.eq_ignore_ascii_case("name"))
                        && value.as_str().is_some_and(is_sensitive_header)
                });
                for (key, value) in object {
                    if secret_field(key) || (sensitive_header && key.eq_ignore_ascii_case("value"))
                    {
                        debug.entry(key, &"<redacted>");
                    } else {
                        debug.entry(key, &DiagnosticValue(value));
                    }
                }
                debug.finish()
            }
            Value::Array(values) => f.debug_list().entries(values.iter().map(Self)).finish(),
            value => fmt::Debug::fmt(value, f),
        }
    }
}

fn secret_field(key: &str) -> bool {
    // Text config keys are case insensitive. Treat ambiguous keys as
    // sensitive: their meaning is unavailable until schema validation.
    matches!(
        key.to_ascii_lowercase().as_str(),
        "account"
            | "accounts"
            | "auth"
            | "password"
            | "pass"
            | "passwd"
            | "token"
            | "key"
            | "id"
            | "psk"
            | "privatekey"
            | "secretkey"
            | "presharedkey"
            | "secrets"
            | "secret"
            | "shortid"
            | "shortids"
            | "mldsa65seed"
            | "echserverkeys"
            | "encryption"
            | "decryption"
            | "template"
            | "rsaprivatekey"
            | "accesskey"
            | "accesskeyid"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
    ) || is_sensitive_header(key)
}

/// Alias used in reports and higher-level APIs for a loaded configuration.
pub type LoadedConfig = ConfigValue;

impl ConfigValue {
    /// Returns the JSON tree if this value is structured.
    pub fn as_json(&self) -> Option<&Value> {
        match self {
            Self::Json(value) => Some(value),
            Self::Protobuf(_) => None,
        }
    }

    /// Returns a mutable JSON tree if this value is structured.
    pub fn as_json_mut(&mut self) -> Option<&mut Value> {
        match self {
            Self::Json(value) => Some(value),
            Self::Protobuf(_) => None,
        }
    }

    /// Consumes the value and returns the JSON tree when structured.
    pub fn into_json(self) -> Option<Value> {
        match self {
            Self::Json(value) => Some(value),
            Self::Protobuf(_) => None,
        }
    }

    /// Returns the raw protobuf payload if this value is protobuf.
    pub fn as_protobuf(&self) -> Option<&RawProtobuf> {
        match self {
            Self::Protobuf(raw) => Some(raw),
            Self::Json(_) => None,
        }
    }

    /// Consumes the value and returns the raw protobuf payload if present.
    pub fn into_protobuf(self) -> Option<RawProtobuf> {
        match self {
            Self::Protobuf(raw) => Some(raw),
            Self::Json(_) => None,
        }
    }

    /// Returns `true` when this value holds raw protobuf bytes.
    pub fn is_protobuf(&self) -> bool {
        matches!(self, Self::Protobuf(_))
    }

    /// Applies Go `Config.Override` semantics to this value.
    pub fn merge(&mut self, other: ConfigValue, filename: &str) -> Result<(), ConfigError> {
        merge::merge_config_values(self, other, filename)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_diagnostics_hide_credentials_and_keep_context() {
        let value = ConfigValue::Json(json!({
            "outbounds": [{"tag": "visible", "settings": {
                "users": [{"ID": "private-user", "password": "private-password"}],
                "header": [{"key": "Proxy-Authorization", "value": "private-proxy"}],
                "headers": {"aUtHoRiZaTiOn": "private-auth", "Accept": "application/json"},
                "secrets": ["private-s3", "private-drive"],
            }}]
        }));
        let output = format!("{value:#?}");
        assert!(output.contains("<redacted>"));
        assert!(output.contains("visible"));
        assert!(output.contains("application/json"));
        assert!(!output.contains("private-"));

        let bytes = RawProtobuf::new(vec![173, 174]);
        for output in [
            format!("{bytes:?}"),
            format!("{:?}", ConfigValue::Protobuf(bytes.clone())),
        ] {
            assert!(output.contains("<redacted>"));
            assert!(!output.contains("173"));
        }
    }

    #[test]
    fn malformed_vless_key_is_redacted_in_config_errors() {
        let secret = "unrecognized-mode.test-secret-key";
        let config = ConfigValue::Json(json!({
            "outbounds": [{"protocol": "vless", "settings": {
                "address": "destination.test", "port": 443, "id": "test-client",
                "encryption": secret,
            }}]
        }));
        let error = crate::build_config(&config).unwrap_err();
        for output in [format!("{error}"), format!("{error:?}")] {
            assert!(output.contains("encryption"));
            assert!(output.contains("<redacted>"));
            assert!(!output.contains(secret));
        }
    }
}
