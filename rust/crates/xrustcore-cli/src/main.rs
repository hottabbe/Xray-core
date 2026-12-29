//! XRustCore command-line entry point.

mod base64;
mod run;

use std::{
    env,
    ffi::OsString,
    fmt::Display,
    io::{self, Write},
    process::ExitCode,
};

use xrustcore_util::Uuid;

const USAGE: &str = "Usage: xrustcore run | --version | version | uuid | base64 | help [command]\n\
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
        return Err(CliError::Usage(USAGE.into()));
    };
    match command.to_str() {
        Some("version" | "--version" | "-version") if args.is_empty() => {
            write_line(format_args!("XRustCore {}", xrustcore_core::VERSION))
        }
        Some("help") => help(args),
        Some("-h" | "-help" | "--help") => write_line(USAGE),
        Some("uuid") => uuid(args),
        Some("base64") => base64::run(args),
        Some("run") => run::execute(args),
        Some(flag) if flag.starts_with('-') => run::execute(argv),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] if cmd == "version" => write_line("Usage: xrustcore version"),
        [cmd] if cmd == "uuid" => write_line(UUID_USAGE),
        [cmd] if cmd == "run" => write_line(run::USAGE),
        [cmd, rest @ ..] if cmd == "base64" => base64::help(rest),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

fn write_line(value: impl Display) -> CliResult {
    writeln!(io::stdout().lock(), "{value}")
        .map_err(|err| CliError::Failure(format!("failed to write output: {err}")))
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
