//! Raw configuration tree merge implementing Go `conf.Config.Override`.
//!
//! Go's `Config.Override(other, filename)` does not deep-merge sub-objects:
//! - pointer-like top-level sections (`log`, `routing`, `dns`, `transport`,
//!   `policy`, `api`, `metrics`, `stats`, `reverse`, `fakeDns`, `observatory`,
//!   `burstObservatory`, `version`, `geodata`) are replaced wholesale when
//!   present and non-null in the override;
//! - `env` is merged key-by-key (override wins);
//! - `inbounds` replaces an entry with the same tag in place, otherwise appends;
//! - `outbounds` replaces an entry with the same tag in place; new entries are
//!   prepended unless the override filename contains `tail` (case-insensitive),
//!   in which case they are appended.
//!
//! Unknown top-level fields in the override are ignored, matching Go decoding
//! into `conf.Config`. Unknown fields already present in the base tree are
//! preserved for the schema layer to ignore or diagnose.

use serde_json::{Map, Value};

use crate::error::ConfigError;
use crate::parse::json_type_name;
use crate::value::ConfigValue;

/// Top-level sections replaced wholesale by `Config.Override`.
const REPLACED_FIELDS: &[&str] = &[
    "transport",
    "log",
    "routing",
    "dns",
    "policy",
    "api",
    "metrics",
    "stats",
    "reverse",
    "fakeDns",
    "observatory",
    "burstObservatory",
    "version",
    "geodata",
];

// Config.Override sees the field names after encoding/json's case folding.
// Only fold schema keys used for merging; env names and RawMessages are data.
fn canonical_field(key: &str) -> Option<&'static str> {
    ["env", "inbounds", "outbounds"]
        .into_iter()
        .chain(REPLACED_FIELDS.iter().copied())
        .find(|name| name.eq_ignore_ascii_case(key))
}

/// Merges `override_value` into `base` using Go `Override` semantics.
///
/// Protobuf payloads cannot be merged as raw trees and return
/// [`ConfigError::ProtobufNotMergeable`].
pub fn merge_config_values(
    base: &mut ConfigValue,
    override_value: ConfigValue,
    filename: &str,
) -> Result<(), ConfigError> {
    match (base, override_value) {
        (ConfigValue::Json(base), ConfigValue::Json(over)) => {
            merge_json_roots(base, over, filename)
        }
        (ConfigValue::Protobuf(_), _) | (_, ConfigValue::Protobuf(_)) => {
            Err(ConfigError::ProtobufNotMergeable {
                origin: filename.to_string(),
            })
        }
    }
}

fn merge_error(origin: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::Merge {
        origin: origin.to_string(),
        message: message.into(),
    }
}

fn merge_json_roots(base: &mut Value, over_value: Value, origin: &str) -> Result<(), ConfigError> {
    let over = match over_value {
        Value::Null => return Ok(()),
        Value::Object(map) => map,
        other => {
            return Err(merge_error(
                origin,
                format!(
                    "override config root must be an object, found {}",
                    json_type_name(&other)
                ),
            ));
        }
    };

    if base.is_null() {
        *base = Value::Object(Map::new());
    }
    let base_obj = match base {
        Value::Object(map) => map,
        other => {
            return Err(merge_error(
                origin,
                format!(
                    "base config root must be an object, found {}",
                    json_type_name(other)
                ),
            ));
        }
    };

    let aliases: Vec<_> = base_obj
        .keys()
        .filter_map(|key| {
            let canonical = canonical_field(key)?;
            (canonical != key).then(|| (key.clone(), canonical))
        })
        .collect();
    for (alias, key) in aliases {
        if let Some(value) = base_obj.shift_remove(&alias) {
            base_obj.insert(key.to_owned(), value);
        }
    }

    let mut outbounds_override = None;
    for (key, value) in over {
        let Some(key) = canonical_field(&key) else {
            continue;
        };
        match key {
            "env" => merge_env(base_obj, value, origin)?,
            "inbounds" => merge_entries(base_obj, value, origin, EntryKind::Inbound)?,
            "outbounds" => outbounds_override = Some(value),
            _ if !value.is_null() => {
                base_obj.insert(key.to_owned(), value);
            }
            _ => (),
        }
    }
    if let Some(value) = outbounds_override {
        merge_entries(base_obj, value, origin, EntryKind::Outbound)?;
    }
    Ok(())
}

fn merge_env(
    base_obj: &mut Map<String, Value>,
    value: Value,
    origin: &str,
) -> Result<(), ConfigError> {
    let over_env = match value {
        Value::Null => return Ok(()),
        Value::Object(map) => map,
        other => {
            return Err(merge_error(
                origin,
                format!("env must be an object, found {}", json_type_name(&other)),
            ));
        }
    };

    let needs_init = match base_obj.get("env") {
        Some(Value::Object(_)) => false,
        Some(Value::Null) | None => true,
        Some(other) => {
            return Err(merge_error(
                origin,
                format!(
                    "base env must be an object, found {}",
                    json_type_name(other)
                ),
            ));
        }
    };
    if needs_init {
        base_obj.insert("env".to_string(), Value::Object(Map::new()));
    }
    let base_env = match base_obj.get_mut("env") {
        Some(Value::Object(map)) => map,
        _ => return Err(merge_error(origin, "base env must be an object")),
    };
    for (key, value) in over_env {
        base_env.insert(key, value);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryKind {
    Inbound,
    Outbound,
}

impl EntryKind {
    const fn field(self) -> &'static str {
        match self {
            Self::Inbound => "inbounds",
            Self::Outbound => "outbounds",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

fn merge_entries(
    base_obj: &mut Map<String, Value>,
    value: Value,
    origin: &str,
    kind: EntryKind,
) -> Result<(), ConfigError> {
    let over_entries = match value {
        Value::Null => return Ok(()),
        Value::Array(entries) => entries,
        other => {
            return Err(merge_error(
                origin,
                format!(
                    "{} must be an array, found {}",
                    kind.field(),
                    json_type_name(&other)
                ),
            ));
        }
    };
    if over_entries.is_empty() {
        return Ok(());
    }

    let field = kind.field();
    let needs_init = match base_obj.get(field) {
        Some(Value::Array(_)) => false,
        Some(Value::Null) | None => true,
        Some(other) => {
            return Err(merge_error(
                origin,
                format!(
                    "base {field} must be an array, found {}",
                    json_type_name(other)
                ),
            ));
        }
    };
    if needs_init {
        base_obj.insert(field.to_string(), Value::Array(Vec::new()));
    }
    let base_entries = match base_obj.get_mut(field) {
        Some(Value::Array(entries)) => entries,
        _ => {
            return Err(merge_error(
                origin,
                format!("base {field} must be an array"),
            ));
        }
    };

    let tail = match kind {
        EntryKind::Outbound => origin.to_lowercase().contains("tail"),
        EntryKind::Inbound => false,
    };
    let mut prepend = Vec::new();
    for entry in over_entries {
        let tag = entry_tag(&entry, kind, origin)?;
        if let Some(index) = find_tag(base_entries, &tag, kind, origin)? {
            base_entries[index] = entry;
        } else if kind == EntryKind::Inbound || tail {
            base_entries.push(entry);
        } else {
            prepend.push(entry);
        }
    }
    if !prepend.is_empty() {
        let mut combined = Vec::with_capacity(prepend.len() + base_entries.len());
        combined.extend(prepend);
        combined.append(base_entries);
        *base_entries = combined;
    }
    Ok(())
}

fn find_tag(
    entries: &[Value],
    tag: &str,
    kind: EntryKind,
    origin: &str,
) -> Result<Option<usize>, ConfigError> {
    for (index, entry) in entries.iter().enumerate() {
        if entry_tag(entry, kind, origin)? == tag {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn entry_tag(value: &Value, kind: EntryKind, origin: &str) -> Result<String, ConfigError> {
    let object = match value {
        Value::Object(map) => map,
        other => {
            return Err(merge_error(
                origin,
                format!(
                    "{} entry must be an object, found {}",
                    kind.label(),
                    json_type_name(other)
                ),
            ));
        }
    };
    match object.get("tag").or_else(|| {
        object
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("tag"))
            .map(|(_, v)| v)
    }) {
        None => Ok(String::new()),
        Some(Value::String(tag)) => Ok(tag.clone()),
        Some(Value::Null) => Ok(String::new()),
        Some(other) => Err(merge_error(
            origin,
            format!(
                "{} tag must be a string, found {}",
                kind.label(),
                json_type_name(other)
            ),
        )),
    }
}
