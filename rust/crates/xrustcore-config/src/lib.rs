//! XRustCore configuration loading, merging and protobuf schema conversion.
//!
//! This crate implements the M1 `config-loading` layer:
//! - Go-compatible JSONC comment stripping (`//`, `/* ... */`, `#`) with
//!   string/escape awareness and errors on unterminated comments/strings;
//! - JSON/JSONC, single-document YAML, single-document TOML, and raw protobuf
//!   loading into [`ConfigValue`];
//! - extension detection, `-format` selection, `-confdir` scanning, default
//!   config discovery, and stdin/reader/file/HTTP(S)/Unix-socket sources;
//! - Go `Config.Override` semantics for merging multiple raw configuration
//!   trees.
//!
//! Use [`build_config`] to construct an Xray protobuf, [`build_config_with_env`]
//! to retain runtime environment overrides, or [`dump_config`] to inspect the
//! merged text schema before defaults, migrations and validation at Build time.

mod error;
mod format;
mod jsonc;
mod load;
mod merge;
mod parse;
mod platform;
mod remote;
mod schema;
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
pub use remote::fetch_remote_config;
pub use schema::{
    BuiltConfig, CoreDecoder, build_config, build_config_with_env, dump_config, geodata,
};
pub use source::{
    ConfigSource, DEFAULT_CONFIG_FILENAMES, Discovery, confdir_sources, config_sources,
    discover_sources, validate_run_file_extension,
};
pub use value::{ConfigValue, LoadedConfig, ProtobufDecoder, RawProtobuf};
