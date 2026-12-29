use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

use tempfile::tempdir;
use xrustcore_util::Uuid;

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn success(args: &[&str], input: &[u8]) -> Vec<u8> {
    let output = run(args, input);
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    output.stdout
}

fn failure(args: &[&str], code: i32, message: &str) {
    let output = run(args, &[]);
    assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(message), "{args:?}: {stderr}");
}

#[test]
fn uuid_defaults_and_empty_names_are_canonical_v4() {
    for args in [
        &["uuid"][..],
        &["uuid", "-i", ""],
        &["uuid", "--i="],
        &["uuid", "ignored", "-i", "example"],
    ] {
        let output = success(args, &[]);
        let text = str::from_utf8(&output).unwrap().strip_suffix('\n').unwrap();
        let id = text.parse::<Uuid>().unwrap();
        assert_eq!(text, id.to_string());
        assert_eq!(id.as_bytes()[6] >> 4, 4);
        assert_eq!(id.as_bytes()[8] >> 6, 2);
    }
}

#[test]
fn uuid_name_flag_matches_go_including_the_byte_limit() {
    for args in [
        &["uuid", "-i", "example"][..],
        &["uuid", "--i=example"],
        &["uuid", "-i=first", "--i", "example", "--", "-i=ignored"],
    ] {
        assert_eq!(
            success(args, &[]),
            b"feb54431-301b-52bb-a6dd-e1e93e81bb9e\n"
        );
    }
    let name = "я".repeat(15);
    assert_eq!(
        success(&["uuid", "-i", &name], &[]),
        b"01882c0c-023f-560a-9c0a-012d515f95d2\n"
    );
    assert_eq!(
        success(&["uuid", "-i", &format!("{name}a")], &[]),
        b"Input must be within 30 bytes.\n"
    );
    failure(&["uuid", "-i"], 2, "flag needs an argument");
    failure(&["uuid", "-uuid"], 2, "Usage:");
}

#[test]
fn base64_stdio_and_decode_argument_preserve_binary_bytes() {
    let data = b"\0\xfb\xff\n";
    for stdin in ["-", "stdin:"] {
        assert_eq!(
            success(&["base64", "encode", stdin], data),
            b"base64:APv/Cg==\n"
        );
        assert_eq!(
            success(
                &["base64", "decode", stdin, "-"],
                b"\tbase64:APv/\r\nCg== \n"
            ),
            data
        );
    }
    assert_eq!(success(&["base64", "decode", " APv/Cg== "], &[]), data);
    assert_eq!(success(&["base64", "encode", "-"], &[]), b"base64:\n");
    assert_eq!(success(&["base64", "decode", "base64:"], &[]), b"");
}

#[test]
fn base64_gzip_flag_and_prefix_work_independently() {
    let data = b"binary\0\xff";
    let encoded = success(&["base64", "encode", "--gzip", "-"], data);
    assert!(encoded.starts_with(b"base64+gzip:"));
    assert_eq!(success(&["base64", "decode", "stdin:"], &encoded), data);
    assert_eq!(success(&["base64", "decode", "-gzip", "-"], &encoded), data);
    let go = "H4sIAAAAAAAC/6oADACDFtyMAQAAAA==";
    assert_eq!(success(&["base64", "decode", "-gzip", go], &[]), b"x");
    assert_eq!(
        success(
            &["base64", "decode", "--gzip=1", &format!("base64:{go}")],
            &[]
        ),
        b"x"
    );
    assert_eq!(
        success(&["base64", "encode", "-gzip", "-gzip=false", "-"], b"x"),
        b"base64:eA==\n"
    );
}

#[test]
fn base64_reads_files_and_writes_only_after_successful_decode() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("input.bin");
    let output = dir.path().join("output.bin");
    let src = input.to_str().unwrap();
    let dst = output.to_str().unwrap();
    failure(&["base64", "encode", src], 1, "failed to read input");
    fs::write(&input, [0xfb, 0xff]).unwrap();
    assert_eq!(
        success(&["base64", "encode", "--", src], &[]),
        b"base64:+/8=\n"
    );
    assert!(success(&["base64", "decode", "base64:+/8=", dst], &[]).is_empty());
    assert_eq!(fs::read(&output).unwrap(), [0xfb, 0xff]);
    failure(
        &["base64", "decode", "base64+gzip:eA==", dst],
        1,
        "failed to decompress gzip",
    );
    assert_eq!(fs::read(&output).unwrap(), [0xfb, 0xff]);
    failure(
        &["base64", "decode", "eA==", dir.path().to_str().unwrap()],
        1,
        "failed to write decoded output",
    );
}

#[test]
fn base64_data_errors_are_distinct_from_usage_errors() {
    for value in [
        "!",
        "A",
        "Zg=",
        "+/8",
        "-_8=",
        "base64+gzip:",
        "base64:Zm 9v",
    ] {
        failure(
            &["base64", "decode", "--", value],
            1,
            "failed to decode input",
        );
    }
    // The Go command accepts standard padded values only. Raw and URL-safe
    // variants are library encodings, not CLI flags.
    for args in [
        &["base64"][..],
        &["base64", "-d", "Zg=="],
        &["base64", "encode"],
        &["base64", "encode", "-", "-"],
        &["base64", "decode"],
        &["base64", "decode", "-", "-", "-"],
        &["base64", "encode", "-u", "-"],
        &["base64", "decode", "-url", "-"],
        &["base64", "decode", "-raw", "Zg"],
        &["base64", "encode", "--gzip=invalid", "-"],
    ] {
        failure(args, 2, "Usage:");
    }
}

#[test]
fn help_topics_use_stdout_and_leaf_help_flags_use_stderr_like_go() {
    assert!(success(&["--help"], &[]).starts_with(b"Usage:"));
    assert!(success(&["help", "uuid"], &[]).starts_with(b"Usage: xrustcore uuid"));
    for cmd in ["encode", "decode"] {
        let help = success(&["help", "base64", cmd], &[]);
        assert!(help.starts_with(format!("Usage: xrustcore base64 {cmd} [-gzip]").as_bytes()));
        assert_eq!(success(&["base64", "help", cmd], &[]), help);
    }
    failure(&["uuid", "-h"], 2, "Usage:");
    failure(&["base64", "encode", "--help"], 2, "Usage:");
    failure(&["help", "unknown"], 2, "Usage:");
}
