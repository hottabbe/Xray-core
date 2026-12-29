//! Configuration format names, extension detection, and `-format` selection.

use std::fmt;
use std::path::Path;

use crate::error::ConfigError;

/// Canonical name used for stdin configuration sources.
pub const STDIN_SOURCE: &str = "stdin:";

/// Configuration loader families registered in `core/config.go`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ConfigFormat {
    /// JSON and JSON with comments use the same loader.
    Json,
    /// TOML document.
    Toml,
    /// YAML document.
    Yaml,
    /// Binary `xray.core.Config`.
    Protobuf,
}

impl ConfigFormat {
    /// Looks up an extension without its leading dot, like `GetFormatByExtension`.
    pub fn from_extension(extension: &str) -> Option<Self> {
        match extension.to_ascii_lowercase().as_str() {
            "json" | "jsonc" => Some(Self::Json),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            "pb" | "protobuf" => Some(Self::Protobuf),
            _ => None,
        }
    }

    /// Looks up a format from a filename or path string, like Go `GetFormat`.
    ///
    /// Go takes the substring after the last `.` in the whole string; this
    /// deliberately mirrors that behavior for compatibility.
    pub fn from_filename(filename: &str) -> Option<Self> {
        let (_, extension) = filename.rsplit_once('.')?;
        Self::from_extension(extension)
    }

    /// Looks up a format from a filesystem path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        path.to_str().and_then(Self::from_filename).or_else(|| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .and_then(Self::from_extension)
        })
    }

    /// Lowercase canonical name used by Go's loader registry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Protobuf => "protobuf",
        }
    }

    /// Extensions (without leading dots) accepted for this format.
    pub const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Json => &["json", "jsonc"],
            Self::Toml => &["toml"],
            Self::Yaml => &["yaml", "yml"],
            Self::Protobuf => &["pb", "protobuf"],
        }
    }
}

impl fmt::Display for ConfigFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Value of the `-format` CLI flag (`auto` or a concrete format).
///
/// Go's `getConfigFormat` resolves the flag with `GetFormatByExtension` and
/// falls back to `auto` for unknown values, including empty strings.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum FormatArg {
    /// Detect per source; `stdin:` defaults to JSON.
    #[default]
    Auto,
    /// Force the JSON/JSONC loader.
    Json,
    /// Force the TOML loader.
    Toml,
    /// Force the YAML loader.
    Yaml,
    /// Force the protobuf loader.
    Protobuf,
}

impl FormatArg {
    /// Parses a `-format` flag value with Go's fallback-to-auto semantics.
    pub fn parse_flag(value: &str) -> Self {
        match ConfigFormat::from_extension(value) {
            Some(format) => Self::from(format),
            None => Self::Auto,
        }
    }

    /// Concrete format for an explicit selection, or `None` for `auto`.
    pub const fn format(self) -> Option<ConfigFormat> {
        match self {
            Self::Auto => None,
            Self::Json => Some(ConfigFormat::Json),
            Self::Toml => Some(ConfigFormat::Toml),
            Self::Yaml => Some(ConfigFormat::Yaml),
            Self::Protobuf => Some(ConfigFormat::Protobuf),
        }
    }

    /// Resolves the format for a named source (`stdin:` or path string).
    pub fn resolve(self, origin: &str) -> Result<ConfigFormat, ConfigError> {
        match self.format() {
            Some(format) => Ok(format),
            None if origin == STDIN_SOURCE => Ok(ConfigFormat::Json),
            None => ConfigFormat::from_filename(origin).ok_or_else(|| ConfigError::UnknownFormat {
                origin: origin.to_string(),
            }),
        }
    }

    /// Resolves the format for a filesystem path.
    pub fn resolve_path(self, path: &Path) -> Result<ConfigFormat, ConfigError> {
        match self.format() {
            Some(format) => Ok(format),
            None => ConfigFormat::from_path(path).ok_or_else(|| ConfigError::UnknownFormat {
                origin: path.display().to_string(),
            }),
        }
    }

    /// Whether `confdir` scanning should include files of `format`.
    ///
    /// Go `readConfDir` always excludes protobuf and keeps files matching an
    /// explicit format (or every recognized text format in `auto` mode).
    pub const fn includes_in_confdir(self, format: ConfigFormat) -> bool {
        match (self.format(), format) {
            (_, ConfigFormat::Protobuf) => false,
            (Some(selected), file) => matches!(
                (selected, file),
                (ConfigFormat::Json, ConfigFormat::Json)
                    | (ConfigFormat::Toml, ConfigFormat::Toml)
                    | (ConfigFormat::Yaml, ConfigFormat::Yaml)
            ),
            (None, _) => true,
        }
    }
}

impl From<ConfigFormat> for FormatArg {
    fn from(format: ConfigFormat) -> Self {
        match format {
            ConfigFormat::Json => Self::Json,
            ConfigFormat::Toml => Self::Toml,
            ConfigFormat::Yaml => Self::Yaml,
            ConfigFormat::Protobuf => Self::Protobuf,
        }
    }
}

impl fmt::Display for FormatArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Json => f.write_str("json"),
            Self::Toml => f.write_str("toml"),
            Self::Yaml => f.write_str("yaml"),
            Self::Protobuf => f.write_str("protobuf"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ConfigFormat, FormatArg, STDIN_SOURCE};

    #[test]
    fn recognizes_aliases_case_insensitively() {
        for (extension, format) in [
            ("json", ConfigFormat::Json),
            ("JsOnC", ConfigFormat::Json),
            ("TOML", ConfigFormat::Toml),
            ("yaml", ConfigFormat::Yaml),
            ("YML", ConfigFormat::Yaml),
            ("pb", ConfigFormat::Protobuf),
            ("Protobuf", ConfigFormat::Protobuf),
        ] {
            assert_eq!(
                ConfigFormat::from_extension(extension),
                Some(format),
                "{extension}"
            );
        }
    }

    #[test]
    fn unknown_extensions_do_not_fall_back_to_json() {
        assert_eq!(ConfigFormat::from_extension(""), None);
        assert_eq!(ConfigFormat::from_extension("txt"), None);
    }

    #[test]
    fn filename_detection_matches_go_last_dot_rule() {
        assert_eq!(
            ConfigFormat::from_filename("config.json"),
            Some(ConfigFormat::Json)
        );
        assert_eq!(
            ConfigFormat::from_filename("/etc/xray/config.JSONC"),
            Some(ConfigFormat::Json)
        );
        assert_eq!(
            ConfigFormat::from_filename("config.tar.toml"),
            Some(ConfigFormat::Toml)
        );
        assert_eq!(ConfigFormat::from_filename("config"), None);
        assert_eq!(ConfigFormat::from_filename("config."), None);
        assert_eq!(ConfigFormat::from_filename("stdin:"), None);
        assert_eq!(ConfigFormat::from_filename("dir.json/config"), None);
        assert_eq!(
            ConfigFormat::from_filename(".json"),
            Some(ConfigFormat::Json)
        );
        assert_eq!(
            ConfigFormat::from_path(Path::new("/tmp/dir/stream.yml")),
            Some(ConfigFormat::Yaml)
        );
        assert_eq!(ConfigFormat::from_path(Path::new("/tmp/dir/stream")), None);
    }

    #[test]
    fn flag_parsing_accepts_aliases_and_falls_back_to_auto() {
        assert_eq!(FormatArg::parse_flag("json"), FormatArg::Json);
        assert_eq!(FormatArg::parse_flag("jsonc"), FormatArg::Json);
        assert_eq!(FormatArg::parse_flag("YAML"), FormatArg::Yaml);
        assert_eq!(FormatArg::parse_flag("yml"), FormatArg::Yaml);
        assert_eq!(FormatArg::parse_flag("toml"), FormatArg::Toml);
        assert_eq!(FormatArg::parse_flag("pb"), FormatArg::Protobuf);
        assert_eq!(FormatArg::parse_flag("protobuf"), FormatArg::Protobuf);
        assert_eq!(FormatArg::parse_flag("auto"), FormatArg::Auto);
        assert_eq!(FormatArg::parse_flag(""), FormatArg::Auto);
        assert_eq!(FormatArg::parse_flag("unknown"), FormatArg::Auto);
    }

    #[test]
    fn flags_resolve_sources_like_go_config_sources() {
        assert_eq!(
            FormatArg::Auto.resolve(STDIN_SOURCE).ok(),
            Some(ConfigFormat::Json)
        );
        assert_eq!(
            FormatArg::Auto.resolve("config.yaml").ok(),
            Some(ConfigFormat::Yaml)
        );
        assert!(matches!(
            FormatArg::Auto.resolve("config.txt"),
            Err(crate::ConfigError::UnknownFormat { origin }) if origin == "config.txt"
        ));
        assert_eq!(
            FormatArg::Toml.resolve("config.yaml").ok(),
            Some(ConfigFormat::Toml)
        );
        assert_eq!(
            FormatArg::Protobuf
                .resolve_path(Path::new("config.bin"))
                .ok(),
            Some(ConfigFormat::Protobuf)
        );
    }

    #[test]
    fn confdir_filter_excludes_protobuf_and_respects_explicit_format() {
        assert!(FormatArg::Auto.includes_in_confdir(ConfigFormat::Json));
        assert!(FormatArg::Auto.includes_in_confdir(ConfigFormat::Toml));
        assert!(FormatArg::Auto.includes_in_confdir(ConfigFormat::Yaml));
        assert!(!FormatArg::Auto.includes_in_confdir(ConfigFormat::Protobuf));
        assert!(FormatArg::Json.includes_in_confdir(ConfigFormat::Json));
        assert!(!FormatArg::Json.includes_in_confdir(ConfigFormat::Toml));
        assert!(!FormatArg::Protobuf.includes_in_confdir(ConfigFormat::Protobuf));
        assert!(!FormatArg::Toml.includes_in_confdir(ConfigFormat::Yaml));
    }
}
