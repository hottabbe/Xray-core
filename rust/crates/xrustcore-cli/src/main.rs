//! XRustCore command-line entry point.

mod api;
mod base64;
mod convert;
mod keys;
mod probe;
mod reflect;
mod run;
mod tls;

use std::{
    env,
    ffi::OsString,
    fmt::Display,
    io::{self, Write},
    process::ExitCode,
};

use xrustcore_util::{Uuid, input::read_limited};

const USAGE: &str = "Usage: xrustcore <command> [arguments]

    run                 Run, test or dump configuration
    version, --version  Print version
    convert             Convert configs to protobuf or inspect messages as JSON
    tls                 Generate certificates and calculate certificate hashes
    uuid                Generate UUIDv4 or UUIDv5
    x25519, wg          Generate X25519 or WireGuard keys
    mlkem768, mldsa65   Generate ML-KEM-768 or ML-DSA-65 keys
    vlessenc            Generate VLESS decryption/encryption pairs
    base64              Encode and decode Base64
    api                 Call the Xray gRPC management API
    probe route12       Check for the Hray Route12 per-connection cutoff

Run 'xrustcore help <command>' for details.";
const UUID_USAGE: &str = "Usage: xrustcore uuid [-i \"example\"]\n\
                          Generate UUIDv4 (random) or UUIDv5 from a name of up to 30 bytes.";

enum CliError {
    Usage(String),
    Failure(String),
    Config { message: String, dump: bool },
}

type CliResult = Result<(), CliError>;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (code, message) = match run(&args) {
        Ok(()) => return ExitCode::SUCCESS,
        Err(CliError::Failure(message)) => (1, message),
        Err(CliError::Usage(message)) => (2, message),
        Err(CliError::Config {
            message,
            dump: true,
        }) => (23, message),
        Err(CliError::Config {
            message,
            dump: false,
        }) => {
            let _ = writeln!(io::stdout().lock(), "{message}");
            return ExitCode::from(23);
        }
    };
    let _ = writeln!(io::stderr().lock(), "{message}");
    ExitCode::from(code)
}

fn run(argv: &[OsString]) -> CliResult {
    let Some((command, args)) = argv.split_first() else {
        return run::execute(argv);
    };
    match command.to_str() {
        Some("version") => {
            let mut args = args;
            if let Some(flag) = Flag::next(&mut args, "Usage: xrustcore version")? {
                return Err(flag.unknown());
            }
            version()
        }
        Some("help") => help(args),
        Some("uuid") => uuid(args),
        Some("base64") => base64::run(args),
        Some("convert") => convert::run(args),
        Some("tls") => tls::run(args),
        Some("api") => api::run(args),
        Some("probe") => probe::run(args),
        Some("run") => run::execute(args),
        Some(flag) if flag.starts_with('-') => legacy(argv),
        _ => keys::Command::parse(command)?.run(args),
    }
}

fn version() -> CliResult {
    write_line(format_args!("XRustCore {}", xrustcore_core::VERSION))
}

// main.getArgsV4Compatible silently parses a FlagSet containing only
// -version. On an unknown flag it stops and keeps the last boolean value.
fn legacy(argv: &[OsString]) -> CliResult {
    let mut args = argv;
    let mut show_version = false;
    while let Ok(Some(flag)) = Flag::next(&mut args, USAGE) {
        match flag.name {
            "h" | "help" => return help(&[]),
            "version" => match flag.boolean() {
                Ok(value) => show_version = value,
                Err(_) => {
                    show_version = false;
                    break;
                }
            },
            _ => break,
        }
    }
    if show_version {
        version()
    } else {
        run::execute(argv)
    }
}

fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] if cmd == "version" => write_line("Usage: xrustcore version"),
        [cmd] if cmd == "uuid" => write_line(UUID_USAGE),
        [cmd] if cmd == "run" => write_line(run::USAGE),
        [cmd, rest @ ..] if cmd == "base64" => base64::help(rest),
        [cmd, rest @ ..] if cmd == "convert" => convert::help(rest),
        [cmd, rest @ ..] if cmd == "tls" => tls::help(rest),
        [cmd, rest @ ..] if cmd == "api" => api::help(rest),
        [cmd, rest @ ..] if cmd == "probe" => probe::help(rest),
        [cmd] => write_line(keys::Command::parse(cmd)?.usage()),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

fn write_line(value: impl Display) -> CliResult {
    writeln!(io::stdout().lock(), "{value}")
        .map_err(|err| CliError::Failure(format!("failed to write output: {err}")))
}

fn file_error(path: &str, error: &io::Error) -> String {
    let reason = match error.kind() {
        io::ErrorKind::NotFound => "no such file or directory".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::IsADirectory => "is a directory".into(),
        io::ErrorKind::NotADirectory => "not a directory".into(),
        _ => error.to_string(),
    };
    format!("open {path}: {reason}")
}

fn read_error(path: &str, error: &io::Error) -> String {
    if error.kind() == io::ErrorKind::IsADirectory {
        format!("read {path}: is a directory")
    } else {
        file_error(path, error)
    }
}

// Go's flag.FlagSet accepts one or two hyphens, stops at the first positional
// argument (including "-"), and consumes "--" as an explicit terminator.
fn next_flag<'a>(args: &mut &'a [OsString]) -> Option<&'a [u8]> {
    let (arg, rest) = args.split_first()?;
    let bytes = arg.as_encoded_bytes();
    if bytes == b"-" {
        return None;
    }
    let flag = bytes
        .strip_prefix(b"--")
        .or_else(|| bytes.strip_prefix(b"-"))?;
    *args = rest;
    (!flag.is_empty()).then_some(flag)
}

fn bad_flag(flag: &[u8], usage: &str) -> CliError {
    if matches!(flag, b"h" | b"help") {
        return CliError::Usage(usage.into());
    }
    let name = flag.split(|&b| b == b'=').next().unwrap_or_default();
    let name = String::from_utf8_lossy(name);
    CliError::Usage(format!("flag provided but not defined: -{name}\n{usage}"))
}

struct Flag<'a> {
    name: &'a str,
    value: Option<&'a str>,
    usage: &'static str,
}

impl<'a> Flag<'a> {
    fn next(args: &mut &'a [OsString], usage: &'static str) -> Result<Option<Self>, CliError> {
        let Some(flag) = next_flag(args) else {
            return Ok(None);
        };
        let text = str::from_utf8(flag).map_err(|_| bad_flag(flag, usage))?;
        let (name, value) = text
            .split_once('=')
            .map_or((text, None), |(k, v)| (k, Some(v)));
        Ok(Some(Self { name, value, usage }))
    }

    fn string(&self, args: &mut &'a [OsString]) -> Result<&'a str, CliError> {
        self.value
            .or_else(|| args.split_off_first()?.to_str())
            .ok_or_else(|| {
                CliError::Usage(format!(
                    "flag needs an argument: -{}\n{}",
                    self.name, self.usage
                ))
            })
    }

    fn boolean(&self) -> Result<bool, CliError> {
        match self.value {
            None | Some("1" | "t" | "T" | "true" | "True" | "TRUE") => Ok(true),
            Some("0" | "f" | "F" | "false" | "False" | "FALSE") => Ok(false),
            Some(s) => Err(CliError::Usage(format!(
                "invalid boolean value {s:?} for -{}: parse error\n{}",
                self.name, self.usage
            ))),
        }
    }

    fn unknown(&self) -> CliError {
        bad_flag(self.name.as_bytes(), self.usage)
    }
}

fn uuid(mut args: &[OsString]) -> CliResult {
    let mut input: &[u8] = &[];
    while let Some(flag) = next_flag(&mut args) {
        input = match flag {
            b"i" => args
                .split_off_first()
                .ok_or_else(|| {
                    CliError::Usage(format!("flag needs an argument: -i\n{UUID_USAGE}"))
                })?
                .as_encoded_bytes(),
            [b'i', b'=', value @ ..] => value,
            _ => return Err(bad_flag(flag, UUID_USAGE)),
        };
    }

    // Like executeUUID, ignore positional arguments and report oversized names
    // on stdout with a successful exit status.
    match input.len() {
        0 => write_line(
            Uuid::new_v4()
                .map_err(|err| CliError::Failure(format!("failed to generate UUID: {err}")))?,
        ),
        1..=Uuid::MAX_NAME_LEN => write_line(Uuid::new_v5(&Uuid::NIL, input)),
        _ => write_line("Input must be within 30 bytes."),
    }
}
