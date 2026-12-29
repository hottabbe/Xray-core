//! Internal configuration representation returned by loaders.

use serde_json::Value;

use crate::error::ConfigError;
use crate::merge;

/// Raw protobuf payload for `xray.core.Config`.
///
/// Decoding into prost messages is intentionally deferred to the proto/config
/// build track. The bytes are preserved untouched so a future decoder can be
/// plugged in through [`ProtobufDecoder`] or by consuming the payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawProtobuf {
    bytes: Vec<u8>,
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
    ///
    /// This keeps protobuf support decoupled from prost code generation: the
    /// proto track can implement [`ProtobufDecoder`] without changing this
    /// crate's public API.
    pub fn decode_with<D: ProtobufDecoder>(&self, decoder: &D) -> Result<D::Output, ConfigError> {
        decoder.decode(self)
    }
}

impl AsRef<[u8]> for RawProtobuf {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Adapter for a future protobuf decoder (for example prost-generated
/// `xray.core.Config`).
pub trait ProtobufDecoder {
    /// Output produced by the decoder.
    type Output;

    /// Decodes a raw protobuf configuration payload.
    fn decode(&self, raw: &RawProtobuf) -> Result<Self::Output, ConfigError>;
}

/// Loaded configuration tree or raw protobuf payload.
#[derive(Clone, Debug, PartialEq)]
pub enum ConfigValue {
    /// JSON-compatible tree normalized from JSON/JSONC, YAML, or TOML.
    Json(Value),
    /// Undecoded protobuf bytes.
    Protobuf(RawProtobuf),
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
