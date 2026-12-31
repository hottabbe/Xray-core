use std::process::Command;

#[test]
fn version_and_legacy_booleans_report_the_workspace_release() {
    for args in [
        &["--version"][..],
        &["version"],
        &["version", "extra"],
        &["-version=true"],
        &["--version=1", "-test"],
        &["-version=0", "-version=T"],
        &["-version", "false"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            concat!("XRustCore ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn invalid_invocations_report_usage_on_stderr() {
    for args in [
        &["run", "-h"][..],
        &["version", "-test"],
        &["--version=0"],
        &["-version=bad"],
        &["-version", "-version=false"],
        &["-test", "-version=true"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage:"));
    }
}

#[test]
fn legacy_help_takes_precedence_over_version() {
    for args in [
        &["-version", "-help"][..],
        &["--h=false"],
        &["-version=0", "--help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stdout.starts_with(b"Usage:"));
        assert!(output.stderr.is_empty());
    }
}
