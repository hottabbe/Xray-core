//! Golden vectors from Xray 26.12.22 + Hray. No Go binary or network required.

mod convert;
mod keys;
mod probe;
mod tls;

use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use sha2::{Digest, Sha256};

struct Cli(tempfile::TempDir);

impl Cli {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn dir(&self) -> &Path {
        self.0.path()
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .current_dir(self.dir())
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn stdin(&self, args: &[&str], input: &[u8]) -> String {
        let output = self.run(args, input);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        self.stdin(args, b"")
    }

    fn error(&self, args: &[&str], code: i32, expected: &str) {
        let output = self.run(args, b"");
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{args:?}: {output:?}"
        );
    }
}

fn sha256(input: &[u8]) -> String {
    Sha256::digest(input)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn local_help_topics_and_usage_statuses() {
    let cli = Cli::new();
    let root = cli.ok(&["help"]);
    for cmd in ["x25519", "wg", "mlkem768", "mldsa65", "vlessenc"] {
        assert!(root.contains(cmd));
        assert!(cli.ok(&["help", cmd]).contains(&format!("xrustcore {cmd}")));
        cli.error(&[cmd, "-h"], 2, "Usage:");
    }
    for (group, sub) in [
        ("convert", "pb"),
        ("convert", "json"),
        ("tls", "cert"),
        ("tls", "hash"),
        ("api", "stats"),
        ("probe", "route12"),
    ] {
        assert!(root.contains(group));
        assert!(cli.ok(&["help", group]).contains(sub));
        let help = cli.ok(&["help", group, sub]);
        assert_eq!(help, cli.ok(&[group, "help", sub]));
        assert!(help.contains(&format!("xrustcore {group} {sub}")));
        cli.error(&[group, sub, "--help"], 2, "Usage:");
        cli.error(&[group, "unknown"], 2, "Usage:");
    }
}

#[test]
fn unsupported_commands_explain_the_missing_functionality() {
    let cli = Cli::new();
    for args in [&["tls", "ping", "example.org"][..], &["tls", "ech"]] {
        cli.error(args, 1, "unsupported");
    }
    assert!(cli.ok(&["help", "api"]).contains("gRPC"));
    assert!(cli.ok(&["tls", "help", "ech"]).contains("unsupported"));
}
