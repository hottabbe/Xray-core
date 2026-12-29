//! Configuration loading entry points.

use std::fs;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Value};

use crate::error::ConfigError;
use crate::format::{ConfigFormat, FormatArg, STDIN_SOURCE};
use crate::jsonc::strip_comments;
use crate::parse::{decode_json, decode_toml, decode_yaml, json_type_name};
use crate::platform::strict_json_from_env;
use crate::schema::validate_source_schema;
use crate::source::ConfigSource;
use crate::value::{ConfigValue, RawProtobuf};

/// Options controlling format decoders.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadOptions {
    /// Parse JSON without comment stripping and without JSONC extensions.
    ///
    /// Mirrors Go `serial.UseStrictJSON` / `xray.json.strict`.
    pub strict_json: bool,
}

impl LoadOptions {
    /// Reads `xray.json.strict` (`XRAY_JSON_STRICT`) from the environment.
    pub fn from_env() -> Self {
        Self {
            strict_json: strict_json_from_env(),
        }
    }

    /// Returns options with the strict JSON flag set.
    pub const fn with_strict_json(mut self, strict_json: bool) -> Self {
        self.strict_json = strict_json;
        self
    }
}

/// Loads configuration from raw bytes for a known format.
pub fn load_bytes(
    bytes: &[u8],
    format: ConfigFormat,
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    decode_bytes(bytes, format, "<bytes>", options)
}

/// Reads a stream and loads configuration for a known format.
pub fn load_reader<R: Read + ?Sized>(
    reader: &mut R,
    format: ConfigFormat,
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    let bytes = read_all(reader, "<reader>")?;
    decode_bytes(&bytes, format, "<reader>", options)
}

/// Loads configuration from a file, detecting the format when `selection` is auto.
pub fn load_file(
    path: impl AsRef<Path>,
    selection: FormatArg,
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    let path = path.as_ref();
    let origin = path.display().to_string();
    let format = selection.resolve_path(path)?;
    let bytes = fs::read(path).map_err(|error| ConfigError::Read {
        path: origin.clone(),
        error,
    })?;
    decode_bytes(&bytes, format, &origin, options)
}

/// Loads configuration from a stdin-like reader.
///
/// With `FormatArg::Auto`, stdin defaults to JSON, matching Go `configSources`.
pub fn load_stdin<R: Read + ?Sized>(
    reader: &mut R,
    selection: FormatArg,
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    let format = selection.resolve(STDIN_SOURCE)?;
    let bytes = read_all(reader, STDIN_SOURCE)?;
    decode_bytes(&bytes, format, STDIN_SOURCE, options)
}

/// Loads a named source: `stdin:` reads `stdin`, other names are file paths.
///
/// Remote HTTP(S)/Unix-socket sources are recognized and rejected with
/// [`ConfigError::UnsupportedSource`] for now.
pub fn load_source(
    source: &str,
    selection: FormatArg,
    options: &LoadOptions,
    stdin: &mut dyn Read,
) -> Result<ConfigValue, ConfigError> {
    if source == STDIN_SOURCE {
        let format = selection.resolve(source)?;
        let bytes = read_all(stdin, STDIN_SOURCE)?;
        return decode_bytes(&bytes, format, source, options);
    }
    if is_remote_source(source) {
        return Err(remote_source_error(source));
    }
    let format = selection.resolve(source)?;
    let bytes = fs::read(source).map_err(|error| ConfigError::Read {
        path: source.to_string(),
        error,
    })?;
    decode_bytes(&bytes, format, source, options)
}

/// Loads and merges resolved sources like Go `core.LoadConfig`/`BuildConfig`.
///
/// A single protobuf source is returned as [`ConfigValue::Protobuf`] without
/// decoding. Multiple sources that include protobuf are rejected, matching Go's
/// "Only one protobuf config file is allowed". Text sources are decoded against
/// the text schema individually before merging with `Override` semantics.
pub fn load_sources(
    sources: &[ConfigSource],
    options: &LoadOptions,
    stdin: &mut dyn Read,
) -> Result<ConfigValue, ConfigError> {
    if sources.is_empty() {
        return Ok(ConfigValue::Json(Value::Object(Map::new())));
    }
    if sources
        .iter()
        .any(|source| source.format == ConfigFormat::Protobuf)
    {
        if sources.len() != 1 {
            return Err(ConfigError::MultipleProtobufFiles {
                count: sources.len(),
            });
        }
        let source = &sources[0];
        let bytes = read_source_bytes(&source.name, stdin)?;
        return Ok(ConfigValue::Protobuf(RawProtobuf::new(bytes)));
    }

    let mut iter = sources.iter();
    let Some(first_source) = iter.next() else {
        return Ok(ConfigValue::Json(Value::Object(Map::new())));
    };
    let first_bytes = read_source_bytes(&first_source.name, stdin)?;
    let mut base = decode_text_source(first_source, &first_bytes, options)?;
    for source in iter {
        let bytes = read_source_bytes(&source.name, stdin)?;
        let value = decode_text_source(source, &bytes, options)?;
        base.merge(value, &source.name)?;
    }
    Ok(base)
}

fn decode_text_source(
    source: &ConfigSource,
    bytes: &[u8],
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    let value = decode_bytes(bytes, source.format, &source.name, options)?;
    if let Some(json) = value.as_json() {
        validate_source_schema(json, &source.name, || match source.format {
            ConfigFormat::Json if options.strict_json => bytes.to_vec(),
            // These bytes already passed decode_json with the same options.
            ConfigFormat::Json => strip_comments(bytes).unwrap_or_default(),
            ConfigFormat::Yaml | ConfigFormat::Toml => {
                // Go decodes the JSON conversion; its offsets include sorted
                // keys and encoding/json's HTML string escaping.
                let mut json = json.clone();
                json.sort_all_objects();
                json.to_string()
                    .replace('&', "\\u0026")
                    .replace('<', "\\u003c")
                    .replace('>', "\\u003e")
                    .replace('\u{2028}', "\\u2028")
                    .replace('\u{2029}', "\\u2029")
                    .into_bytes()
            }
            ConfigFormat::Protobuf => Vec::new(),
        })?;
    }
    Ok(value)
}

/// Loads and merges sources for `xray run -dump`, rejecting protobuf sources.
///
/// Go `GetMergedConfigWithFormat` only supports formats with a text decoder in
/// `serial.ReaderDecoderByFormat`, so protobuf is an error even for a single
/// file.
pub fn merge_sources(
    sources: &[ConfigSource],
    options: &LoadOptions,
    stdin: &mut dyn Read,
) -> Result<ConfigValue, ConfigError> {
    if let Some(source) = sources
        .iter()
        .find(|source| source.format == ConfigFormat::Protobuf)
    {
        return Err(ConfigError::UnsupportedFormatForMerging {
            format: ConfigFormat::Protobuf,
            origin: source.name.clone(),
        });
    }
    load_sources(sources, options, stdin)
}

fn decode_bytes(
    bytes: &[u8],
    format: ConfigFormat,
    origin: &str,
    options: &LoadOptions,
) -> Result<ConfigValue, ConfigError> {
    match format {
        ConfigFormat::Protobuf => Ok(ConfigValue::Protobuf(RawProtobuf::new(bytes.to_vec()))),
        ConfigFormat::Json => {
            let value = decode_json(bytes, options.strict_json, origin)?;
            Ok(ConfigValue::Json(validate_root(value, format, origin)?))
        }
        ConfigFormat::Yaml => {
            let value = decode_yaml(bytes, origin)?;
            Ok(ConfigValue::Json(validate_root(value, format, origin)?))
        }
        ConfigFormat::Toml => {
            let value = decode_toml(bytes, origin)?;
            Ok(ConfigValue::Json(validate_root(value, format, origin)?))
        }
    }
}

fn validate_root(value: Value, format: ConfigFormat, origin: &str) -> Result<Value, ConfigError> {
    match value {
        // Go decodes JSON/YAML `null` (including an empty YAML document) into
        // the zero `conf.Config` without error; normalize it to an empty object.
        Value::Null => Ok(Value::Object(Map::new())),
        Value::Object(map) => Ok(Value::Object(map)),
        other => Err(ConfigError::InvalidRoot {
            format,
            origin: origin.to_string(),
            found: json_type_name(&other),
        }),
    }
}

fn read_all<R: Read + ?Sized>(reader: &mut R, origin: &str) -> Result<Vec<u8>, ConfigError> {
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|error| ConfigError::Read {
            path: origin.to_string(),
            error,
        })?;
    Ok(bytes)
}

fn is_remote_source(source: &str) -> bool {
    source.starts_with("http://")
        || source.starts_with("https://")
        || source.starts_with("http+unix://")
        || source.starts_with('@')
}

fn remote_source_error(source: &str) -> ConfigError {
    ConfigError::UnsupportedSource {
        origin: source.to_string(),
        reason: "remote HTTP(S) and Unix-socket config sources are not implemented yet".to_string(),
    }
}

fn read_source_bytes(source: &str, stdin: &mut dyn Read) -> Result<Vec<u8>, ConfigError> {
    if source == STDIN_SOURCE {
        return read_all(stdin, STDIN_SOURCE);
    }
    if is_remote_source(source) {
        return Err(remote_source_error(source));
    }
    fs::read(source).map_err(|error| ConfigError::Read {
        path: source.to_string(),
        error,
    })
}
