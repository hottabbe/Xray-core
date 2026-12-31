//! Format decoders producing a JSON-compatible value tree.

mod yaml;

use serde::de::DeserializeSeed;
use serde_json::{Map, Number, Value};

use crate::error::{ConfigError, TextLocation};
use crate::format::ConfigFormat;
use crate::jsonc::strip_comments;

const MAX_NESTING: usize = 256;

/// Parses JSON or JSONC bytes into a raw `serde_json::Value`.
///
/// When `strict` is false (the Xray default), `//`, `/* ... */` and `#`
/// comments are stripped first. When `strict` is true, input must be strict
/// RFC 8259 JSON. Unknown fields are always preserved.
pub fn parse_json(input: &[u8], strict: bool) -> Result<Value, ConfigError> {
    decode_json(input, strict, "<bytes>")
}

/// Parses a single-document YAML input into a JSON-compatible value.
pub fn parse_yaml(input: &[u8]) -> Result<Value, ConfigError> {
    decode_yaml(input, "<bytes>")
}

/// Parses a single-document TOML input into a JSON-compatible value.
pub fn parse_toml(input: &[u8]) -> Result<Value, ConfigError> {
    decode_toml(input, "<bytes>")
}

pub(crate) fn decode_json(input: &[u8], strict: bool, origin: &str) -> Result<Value, ConfigError> {
    let stripped;
    let data: &[u8] = if strict {
        input
    } else {
        stripped = strip_comments(input).map_err(|error| ConfigError::JsonComments {
            origin: origin.to_string(),
            error,
        })?;
        &stripped
    };

    serde_json::from_slice(data).map_err(|error| {
        let line = error.line();
        let column = error.column();
        let mut message = strip_json_location_suffix(&error.to_string(), line, column);
        // serde_json uses one error for both trailing comma cases. Use the
        // decoder's actual byte position in the comment-stripped input.
        if message == "trailing comma" {
            let byte = data
                .split(|&b| b == b'\n')
                .nth(line.saturating_sub(1))
                .and_then(|row| row.get(column.saturating_sub(1)));
            message = match byte {
                Some(b'}') => {
                    "invalid character '}' looking for beginning of object key string".into()
                }
                Some(b']') => "invalid character ']' looking for beginning of value".into(),
                _ => message,
            };
        }
        ConfigError::Parse {
            format: ConfigFormat::Json,
            origin: origin.to_string(),
            location: TextLocation::new(line, column),
            go_location: None,
            message,
        }
    })
}

fn strip_json_location_suffix(message: &str, line: usize, column: usize) -> String {
    let suffix = format!(" at line {line} column {column}");
    match message.strip_suffix(&suffix) {
        Some(prefix) => prefix.to_string(),
        None => message.to_string(),
    }
}

pub(crate) fn decode_yaml(input: &[u8], origin: &str) -> Result<Value, ConfigError> {
    let mut documents = serde_yaml_ng::Deserializer::from_slice(input);
    let Some(document) = documents.next() else {
        return Ok(Value::Null);
    };
    let yaml = yaml::Decoder(input)
        .deserialize(document)
        .map_err(|error| yaml_parse_error(origin, &error))?;
    if documents.next().is_some() {
        return Err(ConfigError::MultipleYamlDocuments {
            origin: origin.to_string(),
        });
    }
    yaml_value_to_json(yaml.value(), origin, 0)
}

fn yaml_parse_error(origin: &str, error: &serde_yaml_ng::Error) -> ConfigError {
    let location = error
        .location()
        .map(|location| TextLocation::new(location.line(), location.column()))
        .unwrap_or_default();
    let message = error.to_string();
    // Both YAML libraries use libyaml's messages. go-yaml prints the problem
    // alone, using the zero-based problem mark for parser errors and the
    // one-based mark for scanner errors.
    let message = message.split_once(" at line ").map_or_else(
        || format!("yaml: {message}"),
        |(problem, _)| {
            let line = location.line.unwrap_or_default();
            let line = if message.contains(", while parsing ") {
                line.saturating_sub(1)
            } else {
                line
            };
            if line == 0 {
                format!("yaml: {problem}")
            } else {
                format!("yaml: line {line}: {problem}")
            }
        },
    );
    ConfigError::Parse {
        format: ConfigFormat::Yaml,
        origin: origin.to_string(),
        location,
        go_location: None,
        message,
    }
}

fn yaml_conversion_error(origin: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::Parse {
        format: ConfigFormat::Yaml,
        origin: origin.to_string(),
        location: TextLocation::NONE,
        go_location: None,
        message: message.into(),
    }
}

fn yaml_value_to_json(
    value: serde_yaml_ng::Value,
    origin: &str,
    depth: usize,
) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING {
        return Err(yaml_conversion_error(
            origin,
            format!("YAML nesting exceeds maximum depth of {MAX_NESTING}"),
        ));
    }
    match value {
        serde_yaml_ng::Value::Null => Ok(Value::Null),
        serde_yaml_ng::Value::Bool(value) => Ok(Value::Bool(value)),
        serde_yaml_ng::Value::Number(number) => yaml_number_to_json(number, origin),
        serde_yaml_ng::Value::String(value) => Ok(Value::String(value)),
        serde_yaml_ng::Value::Sequence(sequence) => {
            let mut out = Vec::with_capacity(sequence.len());
            for item in sequence {
                out.push(yaml_value_to_json(item, origin, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        serde_yaml_ng::Value::Mapping(mapping) => {
            let mut out = Map::new();
            for (key, value) in mapping {
                let key = yaml_key_to_string(key, origin)?;
                let value = yaml_value_to_json(value, origin, depth + 1)?;
                out.insert(key, value);
            }
            Ok(Value::Object(out))
        }
        serde_yaml_ng::Value::Tagged(tagged) => Err(yaml_conversion_error(
            origin,
            format!("unsupported YAML tag {}", tagged.tag),
        )),
    }
}

fn yaml_number_to_json(number: serde_yaml_ng::Number, origin: &str) -> Result<Value, ConfigError> {
    if let Some(value) = number.as_i64() {
        return Ok(Value::Number(Number::from(value)));
    }
    if let Some(value) = number.as_u64() {
        return Ok(Value::Number(Number::from(value)));
    }
    if let Some(value) = number.as_f64() {
        return Number::from_f64(value).map(Value::Number).ok_or_else(|| {
            yaml_conversion_error(
                origin,
                format!("YAML number {number} is not representable in JSON"),
            )
        });
    }
    Err(yaml_conversion_error(
        origin,
        format!("YAML number {number} is out of range"),
    ))
}

fn yaml_key_to_string(key: serde_yaml_ng::Value, origin: &str) -> Result<String, ConfigError> {
    match key {
        serde_yaml_ng::Value::String(value) => Ok(value),
        serde_yaml_ng::Value::Bool(value) => Ok(if value { "true" } else { "false" }.to_string()),
        serde_yaml_ng::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(value.to_string())
            } else if let Some(value) = number.as_u64() {
                Ok(value.to_string())
            } else if let Some(value) = number.as_f64() {
                if value.is_nan() {
                    Ok(".nan".to_string())
                } else if value == f64::INFINITY {
                    Ok(".inf".to_string())
                } else if value == f64::NEG_INFINITY {
                    Ok("-.inf".to_string())
                } else {
                    Ok(value.to_string())
                }
            } else {
                Err(yaml_conversion_error(
                    origin,
                    format!("unsupported YAML map key {number}"),
                ))
            }
        }
        serde_yaml_ng::Value::Null => Err(yaml_conversion_error(
            origin,
            "unsupported YAML map key of type null",
        )),
        serde_yaml_ng::Value::Tagged(tagged) => Err(yaml_conversion_error(
            origin,
            format!("unsupported YAML tag {} in map key", tagged.tag),
        )),
        serde_yaml_ng::Value::Sequence(_) | serde_yaml_ng::Value::Mapping(_) => {
            Err(yaml_conversion_error(
                origin,
                "unsupported YAML map key: only scalar keys can become JSON object keys",
            ))
        }
    }
}

pub(crate) fn decode_toml(input: &[u8], origin: &str) -> Result<Value, ConfigError> {
    let text = std::str::from_utf8(input).map_err(|error| {
        let offset = error.valid_up_to();
        ConfigError::Parse {
            format: ConfigFormat::Toml,
            origin: origin.to_string(),
            location: location_from_byte_offset(input, offset),
            go_location: None,
            message: format!("invalid UTF-8 at byte offset {offset}"),
        }
    })?;
    let value: toml::Value = toml::from_str(text).map_err(|error| {
        let location = error
            .span()
            .map(|span| location_from_byte_offset(input, span.start))
            .unwrap_or_default();
        // The Go TOML parser reports EOF, while toml points to the end of
        // the last item. Keep both positions for library and CLI consumers.
        let at_eof = error.message().starts_with("unclosed array")
            && error
                .span()
                .and_then(|span| text.get(span.start..))
                .is_some_and(|s| s.trim().is_empty());
        ConfigError::Parse {
            format: ConfigFormat::Toml,
            origin: origin.to_string(),
            location,
            go_location: at_eof.then(|| location_from_byte_offset(input, input.len())),
            message: if at_eof {
                "unterminated array"
            } else {
                error.message()
            }
            .into(),
        }
    })?;
    toml_value_to_json(value, origin, 0)
}

fn toml_conversion_error(origin: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::Parse {
        format: ConfigFormat::Toml,
        origin: origin.to_string(),
        location: TextLocation::NONE,
        go_location: None,
        message: message.into(),
    }
}

fn toml_value_to_json(
    value: toml::Value,
    origin: &str,
    depth: usize,
) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING {
        return Err(toml_conversion_error(
            origin,
            format!("TOML nesting exceeds maximum depth of {MAX_NESTING}"),
        ));
    }
    match value {
        toml::Value::String(value) => Ok(Value::String(value)),
        toml::Value::Integer(value) => Ok(Value::Number(Number::from(value))),
        toml::Value::Float(value) => Number::from_f64(value).map(Value::Number).ok_or_else(|| {
            toml_conversion_error(
                origin,
                format!("TOML float {value} is not representable in JSON"),
            )
        }),
        toml::Value::Boolean(value) => Ok(Value::Bool(value)),
        // Go marshals TOML timestamps as JSON strings (RFC 3339 for offset
        // datetimes). Keep that normalization so the tree stays JSON-compatible.
        toml::Value::Datetime(value) => Ok(Value::String(value.to_string())),
        toml::Value::Array(values) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(toml_value_to_json(value, origin, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(table) => {
            let mut out = Map::new();
            for (key, value) in table {
                out.insert(key, toml_value_to_json(value, origin, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

pub(crate) fn location_from_byte_offset(input: &[u8], offset: usize) -> TextLocation {
    let end = offset.min(input.len());
    let mut line = 1usize;
    let mut column = 1usize;
    for &byte in &input[..end] {
        if byte == b'\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    TextLocation::new(line, column)
}

pub(crate) fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
