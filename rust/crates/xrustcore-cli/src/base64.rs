use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Write},
};

use xrustcore_util::base64::{decode_xray, encode_xray};

use super::{CliError, CliResult, bad_flag, next_flag, write_line};

const USAGE: &str = "Usage: xrustcore base64 <encode|decode> [arguments]\n\
                     Run 'xrustcore help base64 <command>' for details.";
const ENCODE: &str = "Usage: xrustcore base64 encode [-gzip] <input-file | - | stdin:>\n\
                      Encode a file or stdin as base64: or, with -gzip, base64+gzip:.";
const DECODE: &str = "Usage: xrustcore base64 decode [-gzip] <value | - | stdin:> [output-file]\n\
                      Decode bare, base64: or base64+gzip: input to a file or stdout.\n\
                      Use -gzip to force decompression.";

// Keep the in-memory conversion bounded, including gzip expansion. Allow room
// for Base64, gzip framing and line breaks on the text side.
const MAX_BINARY: usize = 64 * 1024 * 1024;
const MAX_TEXT: usize = 2 * MAX_BINARY;

pub(super) fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [cmd] if cmd == "encode" => write_line(ENCODE),
        [cmd] if cmd == "decode" => write_line(DECODE),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

pub(super) fn run(args: &[OsString]) -> CliResult {
    let Some((cmd, mut args)) = args.split_first() else {
        return Err(CliError::Usage(USAGE.into()));
    };
    let usage = match cmd.to_str() {
        Some("help") => return help(args),
        Some("encode") => ENCODE,
        Some("decode") => DECODE,
        _ => return Err(CliError::Usage(USAGE.into())),
    };
    let mut gzip = false;
    while let Some(flag) = next_flag(&mut args) {
        gzip = match flag {
            b"gzip" => true,
            _ => match flag.strip_prefix(b"gzip=") {
                Some(b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True") => true,
                Some(b"0" | b"f" | b"F" | b"false" | b"FALSE" | b"False") => false,
                Some(_) => {
                    return Err(CliError::Usage(format!(
                        "invalid boolean value for -gzip\n{usage}"
                    )));
                }
                None => return Err(bad_flag(flag, usage)),
            },
        };
    }
    match args {
        [input] if cmd == "encode" => encode(input, gzip),
        [value, rest @ ..] if cmd == "decode" && rest.len() <= 1 => {
            decode(value, rest.first(), gzip)
        }
        _ => Err(CliError::Usage(usage.into())),
    }
}

fn is_stdin(input: &OsStr) -> bool {
    input == "-" || input == "stdin:"
}

fn read_limited(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(io::Error::other(format!("input exceeds {limit} bytes")));
    }
    Ok(data)
}

fn encode(input: &OsStr, gzip: bool) -> CliResult {
    let data = if is_stdin(input) {
        read_limited(io::stdin().lock(), MAX_BINARY)
    } else {
        File::open(input).and_then(|file| read_limited(file, MAX_BINARY))
    }
    .map_err(|err| CliError::Failure(format!("failed to read input: {err}")))?;
    let encoded = encode_xray(&data, gzip)
        .map_err(|err| CliError::Failure(format!("failed to encode input: {err}")))?;
    write_line(encoded)
}

fn decode(value: &OsStr, output: Option<&OsString>, gzip: bool) -> CliResult {
    let buffer;
    let bytes = if is_stdin(value) {
        buffer = read_limited(io::stdin().lock(), MAX_TEXT)
            .map_err(|err| CliError::Failure(format!("failed to read input: {err}")))?;
        buffer.as_slice()
    } else {
        value.as_encoded_bytes()
    };
    let text = str::from_utf8(bytes)
        .map_err(|err| CliError::Failure(format!("failed to decode input: {err}")))?;
    let data = decode_xray(text.trim(), gzip, MAX_BINARY)
        .map_err(|err| CliError::Failure(format!("failed to decode input: {err}")))?;
    if let Some(path) = output.filter(|path| *path != "-") {
        fs::write(path, data)
    } else {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&data).and_then(|()| stdout.flush())
    }
    .map_err(|err| CliError::Failure(format!("failed to write decoded output: {err}")))
}
