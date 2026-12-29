//! Configuration format selection. Loading, merging and validation belong here.

/// Configuration loader families registered in `core/config.go`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
}

#[cfg(test)]
mod tests {
    use super::ConfigFormat;

    #[test]
    fn recognizes_aliases_case_insensitively() {
        for (ext, format) in [
            ("json", ConfigFormat::Json),
            ("JsOnC", ConfigFormat::Json),
            ("TOML", ConfigFormat::Toml),
            ("yaml", ConfigFormat::Yaml),
            ("YML", ConfigFormat::Yaml),
            ("pb", ConfigFormat::Protobuf),
            ("Protobuf", ConfigFormat::Protobuf),
        ] {
            assert_eq!(ConfigFormat::from_extension(ext), Some(format), "{ext}");
        }
    }

    #[test]
    fn unknown_extensions_do_not_fall_back_to_json() {
        assert_eq!(ConfigFormat::from_extension(""), None);
        assert_eq!(ConfigFormat::from_extension("txt"), None);
    }
}
