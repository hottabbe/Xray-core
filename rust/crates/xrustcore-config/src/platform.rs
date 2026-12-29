//! Environment and path helpers mirrored from Go `common/platform`.

use std::path::{Path, PathBuf};

/// Environment variable for the default config directory.
pub const CONFIG_LOCATION: &str = "xray.location.config";
/// Environment variable for the configuration directory scan.
pub const CONFDIR_LOCATION: &str = "xray.location.confdir";
/// Environment flag that disables JSON comment stripping.
pub const USE_STRICT_JSON: &str = "xray.json.strict";

/// Normalizes an Xray environment name like Go `NormalizeEnvName`.
///
/// Trims whitespace, uppercases, and replaces dots with underscores.
pub fn normalize_env_name(name: &str) -> String {
    name.trim().to_uppercase().replace('.', "_")
}

fn env_flag_from(name: &str, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
    if let Some(value) = lookup(name) {
        return Some(value);
    }
    let alternate = normalize_env_name(name);
    if !alternate.is_empty() && alternate != name {
        return lookup(&alternate);
    }
    None
}

/// Looks up an Xray env flag by exact name, then by normalized alias.
pub fn env_flag_value(name: &str) -> Option<String> {
    env_flag_from(name, |key| {
        std::env::var_os(key).map(|value| value.to_string_lossy().into_owned())
    })
}

/// Reads the `xray.json.strict` flag (`XRAY_JSON_STRICT` accepted too).
///
/// Only the exact value `"true"` enables strict mode, matching Go.
pub fn strict_json_from_env() -> bool {
    env_flag_value(USE_STRICT_JSON).as_deref() == Some("true")
}

/// Reads `xray.location.confdir`, returning `None` when unset or empty.
pub fn env_conf_dir_path() -> Option<PathBuf> {
    env_flag_value(CONFDIR_LOCATION)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Returns the directory containing the current executable, if available.
pub fn executable_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
}

/// Computes `platform.GetConfigurationPath()` for the given executable dir.
///
/// `xray.location.config` (or `XRAY_LOCATION_CONFIG`) selects the base
/// directory; when absent, `executable_dir` is used. `config.json` is appended.
pub fn configuration_path(executable_dir: &Path) -> PathBuf {
    configuration_path_with(executable_dir, env_flag_value)
}

fn configuration_path_with(
    executable_dir: &Path,
    lookup: impl Fn(&str) -> Option<String>,
) -> PathBuf {
    let base = match env_flag_from(CONFIG_LOCATION, lookup) {
        Some(value) => PathBuf::from(value),
        None => executable_dir.to_path_buf(),
    };
    base.join("config.json")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use super::{
        CONFDIR_LOCATION, CONFIG_LOCATION, configuration_path_with, env_flag_from,
        normalize_env_name,
    };

    #[test]
    fn normalizes_env_names_like_go() {
        for (input, expected) in [
            ("a", "A"),
            ("a.a", "A_A"),
            ("A.A.B", "A_A_B"),
            ("  xray.json.strict  ", "XRAY_JSON_STRICT"),
        ] {
            assert_eq!(normalize_env_name(input), expected, "{input}");
        }
    }

    #[test]
    fn env_flag_prefers_exact_name_and_falls_back_to_normalized_alias() {
        let values = HashMap::from([
            ("xray.json.strict".to_string(), "false".to_string()),
            ("XRAY_JSON_STRICT".to_string(), "true".to_string()),
        ]);
        assert_eq!(
            env_flag_from("xray.json.strict", |key| values.get(key).cloned()),
            Some("false".to_string())
        );

        let alias_only = HashMap::from([("XRAY_JSON_STRICT".to_string(), "true".to_string())]);
        assert_eq!(
            env_flag_from("xray.json.strict", |key| alias_only.get(key).cloned()),
            Some("true".to_string())
        );
        assert_eq!(env_flag_from("xray.json.strict", |_| None), None);
    }

    #[test]
    fn configuration_path_uses_env_location_or_executable_dir() {
        let empty: HashMap<String, String> = HashMap::new();
        assert_eq!(
            configuration_path_with(Path::new("/opt/xray"), |key| empty.get(key).cloned()),
            Path::new("/opt/xray/config.json")
        );

        let with_env = HashMap::from([(CONFIG_LOCATION.to_string(), "/etc/xray".to_string())]);
        assert_eq!(
            configuration_path_with(Path::new("/opt/xray"), |key| with_env.get(key).cloned()),
            Path::new("/etc/xray/config.json")
        );
    }

    #[test]
    fn confdir_env_constant_matches_go_name() {
        assert_eq!(CONFDIR_LOCATION, "xray.location.confdir");
    }
}
