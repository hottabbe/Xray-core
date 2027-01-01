use std::{ffi::OsString, fmt::Display, io, path::Path};

use serde::Serialize;
use serde_json::ser::{PrettyFormatter, Serializer};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigSource, Discovery, FormatArg, LoadOptions, STDIN_SOURCE,
    build_config_with_env, discover_sources, dump_config, load_sources, merge_sources,
    validate_run_file_extension,
};
use xrustcore_runtime::{Runtime, tokio_runtime_builder};

use super::{CliError, CliResult, Flag, file_error, write_line};

pub(super) const USAGE: &str = "Usage: xrustcore run [-test | -dump] [-c file] [-confdir dir] [-format auto|json|yaml|toml|protobuf]\n\
    Repeat -c or -config to merge files; use stdin: for standard input.\n\
    -test validates configuration without starting a server. -dump prints merged JSON.";

pub(super) fn execute(mut args: &[OsString]) -> CliResult {
    let mut files = vec![];
    let mut dir = None;
    let mut format = FormatArg::Auto;
    let (mut test, mut dump) = (false, false);
    while let Some(flag) = Flag::next(&mut args, USAGE)? {
        match flag.name {
            "test" => test = flag.boolean()?,
            "dump" => dump = flag.boolean()?,
            "format" => format = FormatArg::parse_flag(flag.string(&mut args)?),
            "confdir" => dir = Some(flag.string(&mut args)?.into()),
            "c" | "config" => files.push(flag.string(&mut args)?.to_string()),
            _ => return Err(flag.unknown()),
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
        if source.name.starts_with("http+unix://") {
            let warning = "[Warning] common/errors: This feature \"http+unix://\" prefix is deprecated, will be removed soon and being migrated to direct Unix socket path (e.g. /path/socket.sock:/api or @abstract:/api). Please update your config(s) according to release note and documentation before removal.";
            if dump {
                eprintln!("{warning}");
            } else {
                write_line(warning)?;
            }
        }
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
        // The runtime owns its parsed settings. Avoid keeping both staging
        // representations alive for the lifetime of the listeners.
        drop(config);
        drop(stdin);
        let init_error = |error| start_error(format!("main: failed to create server > {error}"));
        let runtime = Runtime::from_built_config(&built).map_err(init_error)?;
        drop(built);
        if test {
            runtime.validate_for_test().map_err(init_error)?;
            return write_line("Configuration OK.");
        }
        tokio_runtime_builder()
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
    let message = config_message(err, sources, dump);
    let message = if dump {
        message
    } else {
        format!("Failed to start: main: failed to load config files: [{paths}] > {message}")
    };
    CliError::Config { message, dump }
}

pub(super) fn config_message(err: ConfigError, sources: &[ConfigSource], dump: bool) -> String {
    let origin = err.origin().unwrap_or_default();
    let format = sources.iter().find(|s| s.name == origin).map(|s| s.format);
    let file = format!(
        "&{{Name:{origin} Format:{}}}",
        format.map_or("", ConfigFormat::name)
    );
    let decode = |reason: &str| {
        format!("infra/conf/serial: failed to decode config: {file} > infra/conf/serial: {reason}")
    };
    match &err {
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
            let reason = file_error(origin, error);
            if format == Some(ConfigFormat::Protobuf) {
                reason
            } else {
                format!("infra/conf/serial: failed to read config: {file} > {reason}")
            }
        }
        ConfigError::Remote { message, .. } => {
            format!("infra/conf/serial: failed to read config: {file} > main/confloader: {message}")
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
    }
}
