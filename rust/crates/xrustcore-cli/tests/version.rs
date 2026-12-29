use std::process::Command;

#[test]
fn both_version_forms_report_the_workspace_release() {
    for arg in ["--version", "version"] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .arg(arg)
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
    for args in [&[][..], &["run", "-h"], &["version", "extra"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_xrustcore"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.starts_with(b"Usage:"));
    }
}
