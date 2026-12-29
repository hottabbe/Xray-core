use std::{ffi::OsString, fmt::Display, io, path::Path};

use serde::Serialize;
use serde_json::ser::{PrettyFormatter, Serializer};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigSource, Discovery, FormatArg, LoadOptions, STDIN_SOURCE,
    build_config_with_env, discover_sources, dump_config, load_sources, merge_sources,
    validate_run_file_extension,
};
use xrustcore_runtime::Runtime;

use super::{CliError, CliResult, bad_flag, next_flag, write_line};

pub(super) const USAGE: &str = "Usage: xrustcore run [-test | -dump] [-c file] [-confdir dir] [-format auto|json|yaml|toml|protobuf]\n\
    Repeat -c or -config to merge files; use stdin: for standard input.\n\
    -test validates configuration without starting a server. -dump prints merged JSON.";

pub(super) fn execute(mut args: &[OsString]) -> CliResult {
    let mut files = vec![];
    let mut dir = None;
    let mut format = FormatArg::Auto;
    let (mut test, mut dump) = (false, false);
    while let Some(flag) = next_flag(&mut args) {
        let text = str::from_utf8(flag).map_err(|_| bad_flag(flag, USAGE))?;
        let (key, value) = text
            .split_once('=')
            .map_or((text, None), |(k, v)| (k, Some(v)));
        match key {
            "test" | "dump" => {
                let enabled = match value {
                    None | Some("1" | "t" | "T" | "true" | "True" | "TRUE") => true,
                    Some("0" | "f" | "F" | "false" | "False" | "FALSE") => false,
                    Some(s) => {
                        return Err(CliError::Usage(format!(
                            "invalid boolean value {s:?} for -{key}\n{USAGE}"
                        )));
                    }
                };
                if key == "test" {
                    test = enabled;
                } else {
                    dump = enabled;
                }
            }
            "c" | "config" | "format" | "confdir" => {
                let value = value
                    .or_else(|| args.split_off_first()?.to_str())
                    .ok_or_else(|| {
                        CliError::Usage(format!("flag needs an argument: -{key}\n{USAGE}"))
                    })?;
                match key {
                    "format" => format = FormatArg::parse_flag(value),
                    "confdir" => dir = Some(value.into()),
                    _ => files.push(value.to_string()),
                }
            }
            _ => return Err(bad_flag(flag, USAGE)),
        }
    }
    if let Some(extra) = args.first() {
        return Err(CliError::Usage(format!(
            "unexpected argument {extra:?} (use -c for each config file)\n{USAGE}"
        )));
    }
    let discovery = Discovery::from_env(files, dir);
    let sources = discover_sources(&discovery, format)
        .map_err(|err| config_error(err, &discovery.files.join(" "), &[], dump))?;
    let fail = |err| {
        let paths = sources
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        config_error(err, &paths, &sources, dump)
    };
    for source in &sources {
        let path = Path::new(&source.name);
        if source.name != STDIN_SOURCE && path.is_file() {
            validate_run_file_extension(path).map_err(fail)?;
        }
    }
    let options = LoadOptions::from_env();
    let mut stdin = io::stdin().lock();
    if dump {
        let config = merge_sources(&sources, &options, &mut stdin).map_err(fail)?;
        let json = dump_config(&config).map_err(fail)?;
        let formatter = PrettyFormatter::with_indent(b"    ");
        json.serialize(&mut Serializer::with_formatter(
            io::stdout().lock(),
            formatter,
        ))
        .map_err(|err| CliError::Failure(format!("failed to write output: {err}")))
    } else {
        let config = load_sources(&sources, &options, &mut stdin).map_err(fail)?;
        let built = build_config_with_env(&config).map_err(fail)?;
        drop(stdin);
        if test {
            return write_line("Configuration OK.");
        }
        let runtime = Runtime::from_built_config(&built).map_err(start_error)?;
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(start_error)?
            .block_on(serve(runtime))
    }
}

fn start_error(error: impl Display) -> CliError {
    CliError::Config {
        message: format!("Failed to start: {error}"),
        dump: false,
    }
}

async fn serve(runtime: Runtime) -> CliResult {
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::interrupt()).map_err(start_error)?,
            signal(SignalKind::terminate()).map_err(start_error)?,
        )
    };

    runtime.start().await.map_err(start_error)?;
    #[cfg(unix)]
    tokio::select! {
        _ = interrupt.recv() => {},
        _ = terminate.recv() => {},
    }
    #[cfg(not(unix))]
    let interrupt = tokio::signal::ctrl_c().await;

    runtime
        .shutdown()
        .await
        .map_err(|error| CliError::Failure(format!("Failed to shut down: {error}")))?;
    #[cfg(not(unix))]
    interrupt.map_err(|error| CliError::Failure(format!("Failed to receive Ctrl-C: {error}")))?;
    Ok(())
}

fn config_error(err: ConfigError, paths: &str, sources: &[ConfigSource], dump: bool) -> CliError {
    let origin = err.origin().unwrap_or_default();
    let format = sources.iter().find(|s| s.name == origin).map(|s| s.format);
    let file = format!(
        "&{{Name:{origin} Format:{}}}",
        format.map_or("", ConfigFormat::name)
    );
    let decode = |reason: &str| {
        format!("infra/conf/serial: failed to decode config: {file} > infra/conf/serial: {reason}")
    };
    let message = match &err {
        ConfigError::UnknownFormat { .. } if !dump => {
            format!("core: Failed to get format of {origin}")
        }
        ConfigError::UnknownFormat { .. } | ConfigError::UnsupportedFormatForMerging { .. } => {
            format!("core: unsupported config format for merging: {origin}")
        }
        ConfigError::MultipleProtobufFiles { .. } => {
            "core: Only one protobuf config file is allowed".into()
        }
        ConfigError::Read { error, .. } => {
            let reason = match error.kind() {
                io::ErrorKind::NotFound => "no such file or directory".into(),
                io::ErrorKind::PermissionDenied => "permission denied".into(),
                _ => error.to_string(),
            };
            if format == Some(ConfigFormat::Protobuf) {
                format!("open {origin}: {reason}")
            } else {
                format!(
                    "infra/conf/serial: failed to read config: {file} > open {origin}: {reason}"
                )
            }
        }
        ConfigError::UnsupportedFileExtension { .. } => {
            format!("infra/conf/serial: failed to read config: {file} > main/confloader: {err}")
        }
        ConfigError::MultipleYamlDocuments { .. } => decode("expected a single YAML document"),
        ConfigError::JsonComments { error, .. } => {
            decode(&format!("failed to read config file > {error}"))
        }
        ConfigError::JsonDecode {
            location, message, ..
        } => match (location.line, location.column) {
            (Some(line), Some(col)) => decode(&format!(
                "failed to read config file at line {line} char {col} > {message}"
            )),
            _ => decode(&format!("failed to read config file > {message}")),
        },
        ConfigError::Parse {
            format,
            location,
            go_location,
            message,
            ..
        } => {
            let location = go_location.as_ref().unwrap_or(location);
            let (line, col) = (location.line.unwrap_or(1), location.column.unwrap_or(1));
            match format {
                ConfigFormat::Json => decode(&format!(
                    "failed to read config file at line {line} char {col} > {message}"
                )),
                ConfigFormat::Toml => decode(&format!(
                    "failed to convert toml to map > ({line}, {col}): {message}"
                )),
                ConfigFormat::Yaml => {
                    decode(&format!("failed to convert yaml to json > {message}"))
                }
                ConfigFormat::Protobuf => err.to_string(),
            }
        }
        _ => err.to_string(),
    };
    let message = if dump {
        message
    } else {
        format!("Failed to start: main: failed to load config files: [{paths}] > {message}")
    };
    CliError::Config { message, dump }
}
