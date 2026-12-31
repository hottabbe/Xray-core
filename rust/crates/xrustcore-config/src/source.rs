//! Configuration source resolution, `-confdir` scanning, and default discovery.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::ConfigError;
use crate::format::{ConfigFormat, FormatArg, STDIN_SOURCE};

/// Default config filenames probed in the working directory, in Go order.
pub const DEFAULT_CONFIG_FILENAMES: [&str; 5] = [
    "config.json",
    "config.jsonc",
    "config.toml",
    "config.yaml",
    "config.yml",
];

/// A resolved configuration source and its selected loader format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigSource {
    /// Source path, URL, Unix-socket target, or `stdin:`. Kept as a string to
    /// match Go's `ConfigSource.Name`.
    pub name: String,
    /// Concrete format chosen by `-format` or extension detection.
    pub format: ConfigFormat,
}

impl ConfigSource {
    /// Resolves a named source with the given `-format` selection.
    pub fn new(name: impl Into<String>, selection: FormatArg) -> Result<Self, ConfigError> {
        let name = name.into();
        let format = selection.resolve(&name)?;
        Ok(Self { name, format })
    }
}

/// Resolves all named sources like Go `core.configSources`.
pub fn config_sources(
    selection: FormatArg,
    files: &[String],
) -> Result<Vec<ConfigSource>, ConfigError> {
    files
        .iter()
        .map(|file| ConfigSource::new(file.clone(), selection))
        .collect()
}

/// Lists matching config files in a directory in Go `readConfDir` order.
///
/// Entries are sorted by filename (`os.ReadDir` order). Directories are
/// skipped, protobuf files are always excluded, and files of unsupported
/// formats are ignored. An explicit selection only keeps files of that format.
pub fn confdir_sources(dir: &Path, selection: FormatArg) -> Result<Vec<ConfigSource>, ConfigError> {
    let iter = fs::read_dir(dir).map_err(|error| ConfigError::Read {
        path: dir.display().to_string(),
        error,
    })?;
    let mut entries = Vec::new();
    for entry in iter {
        let entry = entry.map_err(|error| ConfigError::Read {
            path: dir.display().to_string(),
            error,
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());

    let mut sources = Vec::new();
    for entry in entries {
        let file_type = entry.file_type().map_err(|error| ConfigError::Read {
            path: entry.path().display().to_string(),
            error,
        })?;
        if file_type.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let path = Path::new(&file_name);
        let Some(format) = ConfigFormat::from_path(path) else {
            continue;
        };
        if !selection.includes_in_confdir(format) {
            continue;
        }
        let full_path = dir.join(&file_name);
        sources.push(ConfigSource {
            name: full_path.to_string_lossy().into_owned(),
            format,
        });
    }
    Ok(sources)
}

/// Inputs for [`discover_sources`] mirroring Go `getConfigFilePath`.
///
/// All environment-derived values are injected fields so tests and callers can
/// control them without mutating process environment state.
#[derive(Clone, Debug, Default)]
pub struct Discovery {
    /// Explicit `-c`/`-config` files, in command-line order.
    pub files: Vec<String>,
    /// Explicit `-confdir` path, if provided.
    pub confdir: Option<PathBuf>,
    /// Working directory probed for `config.{json,jsonc,toml,yaml,yml}`.
    pub working_dir: PathBuf,
    /// `xray.location.confdir` value, if present.
    pub env_confdir: Option<PathBuf>,
    /// Full path to the env/executable fallback config (for example
    /// `<exe_dir>/config.json`), if available.
    pub config_location: Option<PathBuf>,
}

impl Discovery {
    /// Creates a discovery input with only a working directory set.
    pub fn new(working_dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: working_dir.into(),
            ..Self::default()
        }
    }

    /// Builds discovery inputs from the current process environment.
    pub fn from_env(files: Vec<String>, confdir: Option<PathBuf>) -> Self {
        let working_dir = std::env::current_dir().unwrap_or_default();
        let executable_dir = crate::platform::executable_dir().unwrap_or_default();
        let config_location = crate::platform::configuration_path(&executable_dir);
        Self {
            files,
            confdir,
            working_dir,
            env_confdir: crate::platform::env_conf_dir_path(),
            config_location: Some(config_location),
        }
    }
}

fn file_exists(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| !metadata.is_dir())
        .unwrap_or(false)
}

fn dir_exists(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| metadata.is_dir())
        .unwrap_or(false)
}

/// Resolves the ordered list of configuration sources like Go `getConfigFilePath`.
///
/// Order:
/// 1. explicit `files` followed by matching entries from `confdir` (valid
///    explicit dir shadows `env_confdir`; an invalid explicit dir falls back to
///    `env_confdir`, matching `main/run.go`);
/// 2. if that list is still empty, `working_dir/config.{json,jsonc,toml,yaml,yml}`
///    in that order;
/// 3. if still empty, `config_location` (env/executable `config.json`);
/// 4. otherwise `stdin:`.
pub fn discover_sources(
    discovery: &Discovery,
    selection: FormatArg,
) -> Result<Vec<ConfigSource>, ConfigError> {
    let mut names = discovery.files.clone();

    let explicit_confdir = discovery.confdir.as_ref().filter(|path| dir_exists(path));
    let dir_to_scan = match explicit_confdir {
        Some(path) => Some(path),
        None => discovery
            .env_confdir
            .as_ref()
            .filter(|path| dir_exists(path)),
    };
    if let Some(dir) = dir_to_scan {
        let dir_sources = confdir_sources(dir, selection)?;
        names.extend(dir_sources.into_iter().map(|source| source.name));
    }

    if names.is_empty() {
        for candidate in DEFAULT_CONFIG_FILENAMES {
            let path = discovery.working_dir.join(candidate);
            if file_exists(&path) {
                names.push(path.to_string_lossy().into_owned());
                break;
            }
        }
    }

    if names.is_empty()
        && let Some(path) = &discovery.config_location
        && file_exists(path)
    {
        names.push(path.to_string_lossy().into_owned());
    }

    if names.is_empty() {
        names.push(STDIN_SOURCE.to_string());
    }

    config_sources(selection, &names)
}

/// Validates a regular file path like Go `readConfigFile` does for `xray run`.
///
/// Go only applies this check for the `run` command (including `-test`/`-dump`)
/// and regular files; library callers with an explicit format can bypass it.
pub fn validate_run_file_extension(path: &Path) -> Result<(), ConfigError> {
    if ConfigFormat::from_path(path).is_some() {
        Ok(())
    } else {
        Err(ConfigError::UnsupportedFileExtension {
            path: path.display().to_string(),
        })
    }
}

/// Reports whether Go's confloader opens a URL or Unix socket instead of a file.
pub(crate) fn is_remote_source(source: &str) -> bool {
    if source.starts_with("http://") || source.starts_with("https://") || source.starts_with('@') {
        return true;
    }
    source.starts_with('/') && (source.contains(":/") || is_socket_path(Path::new(source)))
}

#[cfg(unix)]
fn is_socket_path(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_socket_path(_: &Path) -> bool {
    false
}
