//! XRustCore configuration format loading, detection, and raw-tree merging.
//!
//! This crate implements the M1 `config-loading` layer:
//! - Go-compatible JSONC comment stripping (`//`, `/* ... */`, `#`) with
//!   string/escape awareness and errors on unterminated comments/strings;
//! - JSON/JSONC, single-document YAML, single-document TOML, and raw protobuf
//!   loading into [`ConfigValue`];
//! - extension detection, `-format` selection, `-confdir` scanning, default
//!   config discovery, and stdin/reader/file sources;
//! - Go `Config.Override` semantics for merging multiple raw configuration
//!   trees.
//!
//! Full schema conversion to protobuf (`conf.Config.Build`) and protobuf
//! decoding belong to the next config/schema track. The [`RawProtobuf`] type
//! and [`ProtobufDecoder`] trait keep that extension point decoupled.

mod error;
mod format;
mod jsonc;
mod load;
mod merge;
mod parse;
mod platform;
mod source;
mod value;

pub use error::{ConfigError, JsoncError, JsoncErrorKind, TextLocation};
pub use format::{ConfigFormat, FormatArg, STDIN_SOURCE};
pub use jsonc::strip_comments;
pub use load::{
    LoadOptions, load_bytes, load_file, load_reader, load_source, load_sources, load_stdin,
    merge_sources,
};
pub use merge::merge_config_values;
pub use parse::{parse_json, parse_toml, parse_yaml};
pub use platform::{
    CONFDIR_LOCATION, CONFIG_LOCATION, USE_STRICT_JSON, configuration_path, env_conf_dir_path,
    env_flag_value, executable_dir, normalize_env_name, strict_json_from_env,
};
pub use source::{
    ConfigSource, DEFAULT_CONFIG_FILENAMES, Discovery, confdir_sources, config_sources,
    discover_sources, validate_run_file_extension,
};
pub use value::{ConfigValue, LoadedConfig, ProtobufDecoder, RawProtobuf};
