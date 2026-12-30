//! Xray environment flags and default paths. Callers supply directories so
//! lookup does not depend on changing the process environment or working directory.

use std::{
    collections::HashMap,
    env,
    ffi::{OsStr, OsString},
    io,
    path::{Component, Path, PathBuf},
};

const CONFIG_FILES: [&str; 5] = [
    "config.json",
    "config.jsonc",
    "config.toml",
    "config.yaml",
    "config.yml",
];
const ASSET_FALLBACKS: &[&str] = if cfg!(windows) {
    &[]
} else {
    &[
        "/usr/local/share/xray",
        "/usr/share/xray",
        "/opt/share/xray",
    ]
};

/// Converts a dotted flag name to its alternative environment spelling.
pub fn normalize_env_name(name: &str) -> String {
    name.trim().to_uppercase().replace('.', "_")
}

/// Returns the executable's directory or an empty path if unavailable, as in Go.
pub fn executable_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_default()
}

/// An owned snapshot of `xray.*`, `XRAY_*` and the supported Go Hray
/// spellings. Construct from key/value pairs with `PlatformEnv::from_iter`
/// or snapshot the process.
#[derive(Clone, Default)]
pub struct PlatformEnv {
    vars: HashMap<String, OsString>,
}

impl<K: Into<OsString>, V: Into<OsString>> FromIterator<(K, V)> for PlatformEnv {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let vars = iter
            .into_iter()
            .filter_map(|(key, value)| {
                let key = key.into().into_string().ok()?;
                let keep = key.starts_with("xray.")
                    || key.starts_with("XRAY_")
                    || matches!(
                        key.as_str(),
                        "hray.dial.fast"
                            | "HRAY_DIAL_FAST"
                            | "hray.warm.refill"
                            | "HRAY_WARM_REFILL"
                    );
                keep.then(|| (key, value.into()))
            })
            .collect();
        Self { vars }
    }
}

impl PlatformEnv {
    /// Captures the current Xray settings, retaining non-UTF-8 paths.
    pub fn from_process_env() -> Self {
        Self::from_iter(env::vars_os())
    }

    /// Looks up the exact flag first, even if empty, then the normalized name.
    pub fn get_os(&self, name: &str) -> Option<&OsStr> {
        self.vars
            .get(name)
            .or_else(|| self.vars.get(&normalize_env_name(name)))
            .map(OsString::as_os_str)
    }

    /// Returns the flag as UTF-8, or `None` for missing or non-text values.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.get_os(name)?.to_str()
    }

    /// Returns a UTF-8 flag with a fallback for missing or non-text values.
    pub fn get_or<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.get(name).unwrap_or(default)
    }

    /// Parses signed decimal flags like Go `EnvFlag.GetValueAsInt` (32 bits).
    pub fn get_i32(&self, name: &str, default: i32) -> i32 {
        self.get(name)
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    }

    /// Whether `infra/conf/serial` would enable strict JSON parsing.
    pub fn strict_json(&self) -> bool {
        self.get("xray.json.strict") == Some("true")
    }

    fn location<'a>(&'a self, name: &str, executable_dir: &'a Path) -> &'a Path {
        self.get_os(name).map(Path::new).unwrap_or(executable_dir)
    }

    /// Optional directory for the config loader's multi-file merge.
    pub fn conf_dir(&self) -> Option<&Path> {
        self.get_os("xray.location.confdir")
            .filter(|s| !s.is_empty())
            .map(Path::new)
    }

    /// `config.json` under `xray.location.config` or next to the executable.
    pub fn config_path(&self, executable_dir: &Path) -> PathBuf {
        self.location("xray.location.config", executable_dir)
            .join("config.json")
    }

    /// Default lookup after explicit files and `confdir` have yielded nothing.
    /// Searches the working directory first and resolves relative config
    /// directories against it. `None` means `stdin:` in Go.
    pub fn find_config(&self, working_dir: &Path, executable_dir: &Path) -> Option<PathBuf> {
        CONFIG_FILES
            .iter()
            .map(|name| working_dir.join(name))
            .chain(std::iter::once_with(|| {
                working_dir.join(self.config_path(executable_dir))
            }))
            .find(|path| path.metadata().is_ok_and(|info| !info.is_dir()))
    }

    /// Resolves relative certificates against `xray.location.cert` or the
    /// executable directory. Absolute certificate paths pass through.
    pub fn cert_path(&self, executable_dir: &Path, file: &Path) -> PathBuf {
        self.location("xray.location.cert", executable_dir)
            .join(file)
    }

    /// Asset directories in search order. An explicit `xray.location.asset`
    /// replaces the executable directory; Unix share directories follow.
    pub fn asset_dirs<'a>(&'a self, executable_dir: &'a Path) -> impl Iterator<Item = &'a Path> {
        std::iter::once(self.location("xray.location.asset", executable_dir))
            .chain(ASSET_FALLBACKS.iter().map(Path::new))
    }

    /// Searches for a relative asset without parent components. If absent
    /// everywhere, returns the preferred path for the caller's open error.
    pub fn asset_path(&self, executable_dir: &Path, file: &Path) -> io::Result<PathBuf> {
        if file.as_os_str().is_empty()
            || file
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "asset path must stay in asset directory",
            ));
        }
        let path = self
            .asset_dirs(executable_dir)
            .map(|dir| dir.join(file))
            // Go only skips "not found", preserving permission errors on open.
            .find(|path| !matches!(path.try_exists(), Ok(false)))
            .unwrap_or_else(|| {
                self.location("xray.location.asset", executable_dir)
                    .join(file)
            });
        Ok(path)
    }
}
