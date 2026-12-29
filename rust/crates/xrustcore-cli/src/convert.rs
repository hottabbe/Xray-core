//! `convert pb` builds a core.Config. `convert json` instead accepts one
//! JSON-encoded common.serial.TypedMessage, not a binary config or protojson.

mod reflect;

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Write},
};

use serde::Serialize;
use serde_json::{Value, ser::PrettyFormatter};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigSource, FormatArg, LoadOptions, STDIN_SOURCE, build_config,
    load_sources, parse_json,
};
use xrustcore_proto::{Message, TypedMessage};
use xrustcore_util::base64::{DecodeError, STANDARD};

use super::{
    CliError, CliResult, Flag, file_error, read_error, read_limited, run::config_message,
    write_line,
};

const USAGE: &str = "Usage: xrustcore convert <pb|json> [arguments]\n\
                     Run 'xrustcore help convert <command>' for details.";
const PB: &str = "Usage: xrustcore convert pb [-o file | -debug] [-type] <config> ...\n\
                  Merge JSON/JSONC, YAML or TOML files, or read one protobuf. stdin: reads JSON.\n\
                  -o, -outpbfile  Write xray.core.Config to a file.\n\
                  -d, -debug      Print debug JSON (not a runnable configuration).\n\
                  -t, -type       Include TypedMessage type names in debug JSON.";
const JSON: &str = "Usage: xrustcore convert json [-type] <stdin: | typedMessage file>\n\
                    Decode a JSON object with a protobuf type and a standard Base64 value.\n\
                    -t, -type       Include TypedMessage type names.";

pub(super) fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] if cmd == "pb" => write_line(PB),
        [cmd] if cmd == "json" => write_line(JSON),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

pub(super) fn run(args: &[OsString]) -> CliResult {
    let Some((cmd, mut args)) = args.split_first() else {
        return Err(CliError::Usage(USAGE.into()));
    };
    let usage = match cmd.to_str() {
        Some("help") => return help(args),
        Some("pb") => PB,
        Some("json") => JSON,
        _ => return Err(CliError::Usage(USAGE.into())),
    };
    let mut output = "";
    let (mut debug, mut types) = (false, false);
    while let Some(flag) = Flag::next(&mut args, usage)? {
        match flag.name {
            "o" | "outpbfile" if cmd == "pb" => output = flag.string(&mut args)?,
            "d" | "debug" if cmd == "pb" => debug = flag.boolean()?,
            "t" | "type" => types = flag.boolean()?,
            _ => return Err(flag.unknown()),
        }
    }
    match args {
        [source] if cmd == "json" => json(source, types),
        [_, ..] if cmd == "pb" => protobuf(args, output, debug, types),
        _ => Err(CliError::Usage(usage.into())),
    }
}

fn load_error(err: ConfigError, sources: &[ConfigSource]) -> CliError {
    let reason = match err {
        ConfigError::ProtobufDecode { message, .. } if message.contains("invalid string value") => {
            "string field contains invalid UTF-8".into()
        }
        ConfigError::ProtobufDecode { .. } => "proto: cannot parse invalid wire-format data".into(),
        err => config_message(err, sources, false),
    };
    CliError::Failure(format!("failed to load config: {reason}"))
}

fn protobuf(args: &[OsString], output: &str, debug: bool, types: bool) -> CliResult {
    if debug && !output.is_empty() {
        return Err(CliError::Failure(
            "-debug and -outpbfile cannot be used together".into(),
        ));
    }
    if !debug && output.is_empty() {
        return Err(CliError::Failure("-outpbfile not specified".into()));
    }
    if ConfigFormat::from_filename(output).is_some_and(|f| f != ConfigFormat::Protobuf) {
        return Err(CliError::Failure(
            "-outpbfile followed by a possible original config.".into(),
        ));
    }

    let mut sources = Vec::with_capacity(args.len());
    for arg in args {
        let source = ConfigSource::new(arg.to_string_lossy(), FormatArg::Auto)
            .map_err(|e| load_error(e, &sources))?;
        if source.format == ConfigFormat::Protobuf && args.len() != 1 {
            return Err(load_error(
                ConfigError::MultipleProtobufFiles { count: args.len() },
                &sources,
            ));
        }
        sources.push(source);
    }
    let loaded = load_sources(&sources, &LoadOptions::from_env(), &mut io::stdin().lock())
        .map_err(|e| load_error(e, &sources))?;
    let config = build_config(&loaded).map_err(|e| load_error(e, &sources))?;
    if debug {
        return print_json(&TypedMessage::pack(&config), types, false);
    }
    // Keep unknown wire fields on an already validated protobuf input.
    let bytes = loaded
        .into_protobuf()
        .map_or_else(|| config.encode_to_vec(), |raw| raw.into_bytes());
    fs::write(output, bytes).map_err(|e| {
        CliError::Failure(format!(
            "failed to write proto file: {}",
            file_error(output, &e)
        ))
    })?;
    write_line(format_args!("Output ProtoBuf file is  {output}"))
}

fn json(source: &OsStr, types: bool) -> CliResult {
    const LIMIT: usize = 64 * 1024 * 1024;
    let bytes = if source == STDIN_SOURCE {
        read_limited(io::stdin().lock(), LIMIT)
    } else {
        File::open(source).and_then(|file| read_limited(file, LIMIT))
    }
    .map_err(|e| {
        let reason = read_error(&source.to_string_lossy(), &e);
        CliError::Failure(format!("failed to load config: {reason}"))
    })?;
    let message = envelope(&bytes)
        .map_err(|e| CliError::Failure(format!("failed to unmarshal config: {e}")))?;
    print_json(&message, types, true)
}

fn envelope(bytes: &[u8]) -> Result<TypedMessage, String> {
    let mut message = TypedMessage::default();
    let object = match parse_json(bytes, true) {
        Ok(Value::Object(map)) => map,
        Ok(Value::Null) => return Ok(message),
        Ok(other) => return Err(unmarshal(&other, "Go value of type serial.TypedMessage")),
        Err(ConfigError::Parse { message, .. }) if message.starts_with("EOF") => {
            return Err("unexpected end of JSON input".into());
        }
        Err(ConfigError::Parse { message, .. }) => return Err(message),
        Err(e) => return Err(e.to_string()),
    };
    for (name, value) in object {
        if value.is_null() {
            continue;
        }
        if name.eq_ignore_ascii_case("type") {
            let Value::String(name) = value else {
                return Err(unmarshal(
                    &value,
                    "Go struct field TypedMessage.type of type string",
                ));
            };
            message.r#type = name;
        } else if name.eq_ignore_ascii_case("value") {
            // encoding/json accepts either representation for []byte.
            message.value = match value {
                Value::String(s) => STANDARD.decode(&s).map_err(|e| base64_error(&s, e))?,
                Value::Array(_) => serde_json::from_value(value).map_err(|e| e.to_string())?,
                _ => {
                    return Err(unmarshal(
                        &value,
                        "Go struct field TypedMessage.value of type []uint8",
                    ));
                }
            };
        }
    }
    Ok(message)
}

fn unmarshal(value: &Value, target: &str) -> String {
    let kind = match value {
        Value::Bool(_) => "bool",
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "null",
    };
    format!("json: cannot unmarshal {kind} into {target}")
}

fn base64_error(input: &str, error: DecodeError) -> String {
    // The Rust decoder receives a CR/LF-stripped string. Go reports byte
    // offsets in the original, starting at the last quartet for short input.
    let mut symbols = input
        .bytes()
        .enumerate()
        .filter(|(_, b)| !matches!(b, b'\r' | b'\n'));
    let index = match error {
        DecodeError::InvalidByte(i, _) | DecodeError::InvalidLastSymbol { offset: i, .. } => i,
        DecodeError::InvalidLength(n) => n / 4 * 4,
        DecodeError::InvalidPadding => symbols.clone().count() / 4 * 4,
    };
    let offset = symbols.nth(index).map_or(input.len(), |(i, _)| i);
    format!(
        "json: cannot unmarshal string into Go struct field TypedMessage.value of type []uint8: illegal base64 data at input byte {offset}"
    )
}

fn print_json(message: &TypedMessage, types: bool, typed_root: bool) -> CliResult {
    let mut json = reflect::render(message, types, typed_root).ok_or_else(|| {
        let name = if typed_root {
            "serial.TypedMessage"
        } else {
            "core.Config"
        };
        CliError::Failure(format!("failed to marshal *{name} to JSON"))
    })?;
    json.sort_all_objects();
    let mut stdout = io::stdout().lock();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut stdout, PrettyFormatter::with_indent(b"    "));
    json.serialize(&mut serializer)
        .map_err(|e| CliError::Failure(format!("writing output: {e}")))?;
    // Go's JSON encoder appends a newline and printJSON adds another.
    stdout
        .write_all(b"\n\n")
        .map_err(|e| CliError::Failure(format!("writing output: {e}")))
}
