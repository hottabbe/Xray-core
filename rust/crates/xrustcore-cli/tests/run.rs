use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use xrustcore_proto::{Message, TypedMessage, xray};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xrustcore"));
    cmd.current_dir(dir)
        .env_clear()
        .env("XRAY_LOCATION_ASSET", "testdata/configs/fixtures");
    cmd
}

fn stdin(args: &[&str], input: &[u8]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut child = cli(dir.path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn dump(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn all_corpus_test_and_dump_results_match_go() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let cases: Vec<Value> =
        serde_json::from_slice(&fs::read(root.join("testdata/golden/configs/run.json")).unwrap())
            .unwrap();
    let mut manifest: Vec<Value> =
        serde_json::from_slice(&fs::read(root.join("testdata/configs/manifest.json")).unwrap())
            .unwrap();
    manifest.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    assert_eq!(cases.len(), manifest.len());
    let mut mismatches = vec![];
    for (case, entry) in cases.into_iter().zip(manifest) {
        assert_eq!(case["file"], entry["file"]);
        let expected = match entry["expected"].as_str() {
            Some("pass") => 0,
            Some("fail") => 23,
            other => panic!("invalid expected outcome {other:?} for {}", case["file"]),
        };
        assert_eq!(case["test"]["exit_code"], expected, "{}", case["file"]);
        let file = format!("testdata/configs/{}", case["file"].as_str().unwrap());
        for mode in ["test", "dump"] {
            let result = cli(&root)
                .args(["run", &format!("-{mode}"), "-c", &file])
                .output()
                .unwrap();
            let stdout = String::from_utf8(result.stdout).unwrap();
            let stderr = String::from_utf8(result.stderr).unwrap();
            // Only drop line terminators: a missing protocol leaves a
            // significant trailing space after "unknown config id: ".
            let text = if mode == "dump" && result.status.success() {
                match serde_json::from_str::<Value>(&stdout) {
                    Ok(json) if json == case["merged_json"] => (),
                    other => mismatches.push(format!(
                        "{file}: merged_json expected {}, got {other:?}",
                        case["merged_json"]
                    )),
                }
                ""
            } else {
                stdout.trim_end_matches(['\r', '\n'])
            };
            let actual = json!({
                "exit_code": result.status.code(),
                "stdout": text,
                "stderr": stderr.trim_end_matches(['\r','\n']),
            });
            if actual != case[mode] {
                mismatches.push(format!(
                    "{file} -{mode}: expected {}, got {actual}",
                    case[mode]
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn type_error_is_reported_before_another_source_can_override_the_field() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for (mode, dump) in [("-test", false), ("-dump", true)] {
        let result = cli(&root)
            .args([
                "run",
                mode,
                "-c",
                "testdata/configs/invalid/toml-env-type.toml",
                "-c",
                "testdata/configs/apps-services.jsonc",
            ])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(23));
        let (error, other) = if dump {
            (result.stderr, result.stdout)
        } else {
            (result.stdout, result.stderr)
        };
        assert!(other.is_empty());
        let error = String::from_utf8(error).unwrap();
        assert!(error.contains("Name:testdata/configs/invalid/toml-env-type.toml Format:toml"));
        assert!(error.contains("Config.env.xray.hray.uplink.kibps of type string"));
    }
}

#[test]
fn files_and_confdir_merge_in_order_with_legacy_flags() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(
        path.join("base.yaml"),
        "OutBounds: [{protocol: freedom, tag: direct}]",
    )
    .unwrap();
    fs::write(
        path.join("more.json"),
        r#"{"OUTBOUNDS":[{"protocol":"blackhole","Tag":"drop"}]}"#,
    )
    .unwrap();
    fs::create_dir(path.join("extra")).unwrap();
    fs::write(
        path.join("extra/20-tail.toml"),
        "[[outbounds]]\nprotocol='loopback'\ntag='tail'\n",
    )
    .unwrap();
    fs::write(
        path.join("extra/10.jsonc"),
        r#"{"stats":{}, "outbounds":[{"protocol":"dns","tag":"drop"}]}"#,
    )
    .unwrap();
    fs::write(path.join("extra/skip.pb"), [0xff]).unwrap();
    let result = cli(path)
        .args([
            "-c=base.yaml",
            "--config",
            "more.json",
            "-confdir=extra",
            "-test",
            "--dump=true",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dump(result),
        json!({"stats":{}, "outbounds":[
            {"protocol":"dns","tag":"drop"},
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"loopback","tag":"tail"}
        ]})
    );
    let result = cli(path)
        .env("XRAY_LOCATION_CONFDIR", "extra")
        .args(["run", "-dump", "-format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        dump(result),
        json!({"stats":{}, "outbounds":[{"protocol":"dns","tag":"drop"}]})
    );
}

#[test]
fn discovers_default_and_environment_files_and_honors_strict_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::create_dir(path.join("defaults")).unwrap();
    fs::write(
        path.join("defaults/config.json"),
        "// JSONC\n{\"stats\":{}}",
    )
    .unwrap();
    let run = || {
        let mut cmd = cli(path);
        cmd.env("XRAY_LOCATION_CONFIG", "defaults")
            .args(["run", "-dump"]);
        cmd
    };
    assert_eq!(dump(run().output().unwrap()), json!({"stats":{}}));
    assert_eq!(
        run()
            .env("XRAY_JSON_STRICT", "true")
            .output()
            .unwrap()
            .status
            .code(),
        Some(23)
    );
    fs::write(path.join("config.yaml"), "api: {tag: api}").unwrap();
    assert_eq!(dump(run().output().unwrap()), json!({"api":{"tag":"api"}}));
}

#[test]
fn no_arguments_runs_the_default_config() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("config.json"),
        r#"{"version":{"min":"27"}}"#,
    )
    .unwrap();
    let result = cli(dir.path()).output().unwrap();
    assert_eq!(result.status.code(), Some(23));
    assert!(String::from_utf8_lossy(&result.stdout).contains("version 27 or higher"));
    assert!(result.stderr.is_empty());
}

#[test]
fn test_constructs_handlers_and_log_sinks_without_binding() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let inbound = json!({"tag":"in","protocol":"socks","listen":"127.0.0.1","port":occupied.local_addr().unwrap().port()});
    let outbound = json!({"tag":"out","protocol":"freedom"});
    let check = |config: Value| stdin(&["run", "-test"], config.to_string().as_bytes());
    assert!(check(json!({"inbounds":[inbound]})).status.success());
    for (config, reason) in [
        (
            json!({"inbounds":[inbound,inbound]}),
            "existing tag found: in",
        ),
        (
            json!({"outbounds":[outbound,outbound]}),
            "existing tag found: out",
        ),
        (json!({"version":{"max":"26.12"}}), "version 26.12 or lower"),
        (
            json!({"version":{"min":"26.bad"}}),
            "invalid version component bad",
        ),
        (
            json!({"log":{"access":"missing/dir/access.log"}}),
            "access.log",
        ),
    ] {
        let output = check(config.clone());
        assert_eq!(output.status.code(), Some(23), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(reason),
            "{output:?}"
        );
        assert!(output.stderr.is_empty());
        assert!(
            stdin(&["run", "-dump"], config.to_string().as_bytes())
                .status
                .success()
        );
    }
    for min in ["25.bad", "026.12.22.0", "0"] {
        assert!(check(json!({"version":{"min":min}})).status.success());
    }
}

#[test]
fn protobuf_test_decodes_and_validates_every_application() {
    let check = |message| {
        let config = xray::core::Config {
            app: vec![message],
            ..Default::default()
        };
        stdin(&["-test", "-format=pb"], &config.encode_to_vec())
    };
    for (name, reason) in [
        ("unknown.Config", "proto: not found"),
        (
            "xray.proxy.freedom.Config",
            "core: unsupported app configuration: xray.proxy.freedom.Config",
        ),
        ("", "proto: not found"),
        ("xray.app.router.Config", "require a dispatcher"),
        ("xray.core.app.observatory.Config", "require a dispatcher"),
        (
            "xray.core.app.observatory.burst.Config",
            "require a dispatcher",
        ),
    ] {
        let result = check(TypedMessage {
            r#type: name.into(),
            value: vec![],
        });
        assert_eq!(result.status.code(), Some(23), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stdout).contains(reason));
    }
    let mut version = xray::app::version::Config {
        core_version: "1.0".into(),
        min_version: "2".into(),
        ..Default::default()
    };
    assert_eq!(check(TypedMessage::pack(&version)).status.code(), Some(23));
    version.core_version = "2".into();
    assert!(check(TypedMessage::pack(&version)).status.success());
    let mut malformed = TypedMessage::pack(&version);
    malformed.value = vec![0x80];
    let result = check(malformed);
    assert_eq!(result.status.code(), Some(23));
    assert!(
        String::from_utf8_lossy(&result.stdout)
            .contains("proto: cannot parse invalid wire-format data")
    );
}

#[test]
fn stdin_auto_explicit_and_protobuf() {
    assert_eq!(
        dump(stdin(&["run", "-dump"], br#"{"unknown":true}"#)),
        json!({})
    );
    let result = stdin(
        &["run", "-format=yml", "-test", "-config=stdin:"],
        b"stats: {}",
    );
    assert_eq!(result.stdout, b"Configuration OK.\n");
    assert!(result.status.success());
    // A valid empty protobuf is already built. An unterminated varint isn't.
    assert!(stdin(&["run", "-test", "-format=pb"], b"").status.success());
    let bad = stdin(&["run", "-test", "-format=protobuf"], &[0x80]);
    assert_eq!(bad.status.code(), Some(23));
    assert!(bad.stdout.starts_with(b"Failed to start:"));
    let bad = stdin(&["run", "-dump", "-format=pb"], b"");
    assert_eq!(bad.status.code(), Some(23));
    assert_eq!(
        bad.stderr,
        b"core: unsupported config format for merging: stdin:\n"
    );
}

#[test]
fn geodata_uses_config_env_and_checks_the_requested_code() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    // Two length-delimited entries with field 1 = "AB", "CD".
    fs::write(
        path.join("geoip.dat"),
        b"\x0a\x04\x0a\x02AB\x0a\x04\x0a\x02CD",
    )
    .unwrap();
    let run = |ip: &str| {
        let config = json!({
            "env":{"xray.location.asset":path},
            "routing":{"rules":[{"ip":[ip],"outboundTag":"direct"}]}
        });
        stdin(&["run", "-test"], config.to_string().as_bytes())
    };
    assert!(run("geoip:!cd").status.success());
    for rule in ["geoip:missing", "ext:../geoip.dat:ab", "ext:missing.dat:cd"] {
        assert_eq!(run(rule).status.code(), Some(23), "{rule}");
    }
    fs::write(path.join("geoip.dat"), [10, 0xff, 0xff, 0xff, 0x7f]).unwrap();
    assert_eq!(run("geoip:cd").status.code(), Some(23));
}

#[test]
fn test_compiles_application_scripts_without_executing_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hook.lua");
    for app in ["dns", "routing"] {
        let check = |script: &str| {
            let config = json!({ (app): { "script": script } });
            stdin(&["run", "-test"], config.to_string().as_bytes())
        };
        for script in ["missing.lua", "base64:eA==", "base64+gzip:eA=="] {
            assert_eq!(check(script).status.code(), Some(23));
        }
        fs::write(&path, "function Broken(").unwrap();
        assert_eq!(check(path.to_str().unwrap()).status.code(), Some(23));
        fs::write(&path, "error('only at startup')").unwrap();
        assert!(check(path.to_str().unwrap()).status.success());
    }
}

#[test]
fn run_usage_and_flag_errors() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["run", "-config"][..],
        &["run", "-test", "config.json"],
        &["run", "-test=maybe"],
        &["run", "-unknown"],
    ] {
        let output = cli(dir.path()).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage: xrustcore run"));
    }
    let help = cli(dir.path()).args(["help", "run"]).output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("-confdir"));
}

fn serve_http_once(status: u16, body: &'static str) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTP server");
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept config request");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&chunk[..read]),
            }
        }
        let reason = match status {
            200 => "OK",
            404 => "Not Found",
            _ => "Status",
        };
        let reply = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(reply.as_bytes())
            .expect("write config response");
        stream.flush().unwrap();
    });
    (format!("http://{address}/config.json"), handle)
}

#[test]
fn run_fetches_remote_http_config_sources() {
    let dir = tempfile::tempdir().unwrap();
    let (url, server) = serve_http_once(200, r#"{"stats":{}}"#);
    let output = cli(dir.path())
        .args(["run", "-test", "-c", &url])
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, b"Configuration OK.\n");
    assert!(output.stderr.is_empty(), "{output:?}");

    let (url, server) = serve_http_once(200, r#"{"stats":{}}"#);
    let output = cli(dir.path())
        .args(["run", "-dump", "-c", &url])
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(dump(output), json!({"stats": {}}));

    let (url, server) = serve_http_once(404, "missing");
    let output = cli(dir.path())
        .args(["run", "-test", "-c", &url])
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(output.status.code(), Some(23), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("main/confloader: unexpected HTTP status code: 404"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("&{{Name:{url} Format:json}}")),
        "{stdout}"
    );
}

#[test]
fn remote_config_uses_http_proxy_and_honors_no_proxy() {
    check_remote_config_proxy(false);
}

#[test]
#[ignore = "requires XRUSTCORE_GO_XRAY pointing to the Go reference binary"]
fn remote_config_proxy_matches_go() {
    check_remote_config_proxy(true);
}

fn check_remote_config_proxy(go: bool) {
    let dir = tempfile::tempdir().unwrap();
    let invoke = |url: &str, proxy: &str, no_proxy: &str| {
        let mut command = if go {
            let mut command =
                Command::new(std::env::var_os("XRUSTCORE_GO_XRAY").expect("Go binary"));
            command.current_dir(dir.path()).env_clear();
            command
        } else {
            cli(dir.path())
        };
        let output = command
            .args(["run", "-dump", "-c", url])
            .env("HTTP_PROXY", proxy)
            .env("NO_PROXY", no_proxy)
            .output()
            .unwrap();
        dump(output)
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://proxy:secret@{}", listener.local_addr().unwrap());
    // The proxy must be able to handle an origin which cannot resolve locally.
    let url = "http://origin.invalid/config.json";
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(
            head.starts_with("get http://origin.invalid/config.json http/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nproxy-authorization: basic chjvehk6c2vjcmv0\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nuser-agent: go-http-client/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("\r\naccept-encoding: gzip\r\n"), "{head}");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"stats\":{}}")
            .unwrap();
    });
    assert_eq!(invoke(url, &proxy, ""), json!({"stats": {}}));
    server.join().unwrap();

    let (url, server) = serve_http_once(200, r#"{"stats":{}}"#);
    // Use localhost with a trailing dot, which Go does not automatically
    // exempt, to prove that NO_PROXY rather than loopback bypasses the proxy.
    let url = url.replace("127.0.0.1", "localhost.");
    let host_port = url.trim_start_matches("http://").split('/').next().unwrap();
    assert_eq!(invoke(&url, &proxy, host_port), json!({"stats": {}}));
    server.join().unwrap();
}

#[cfg(unix)]
#[test]
fn deprecated_unix_config_warns_without_polluting_dump_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let source = format!(
        "http+unix://{}/absent.sock/config.json",
        dir.path().display()
    );
    for mode in ["-test", "-dump"] {
        let output = cli(dir.path())
            .args(["run", mode, "-c", &source])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23));
        let warning_stream = if mode == "-dump" {
            assert!(output.stdout.is_empty());
            output.stderr
        } else {
            assert!(output.stderr.is_empty());
            output.stdout
        };
        assert!(
            String::from_utf8_lossy(&warning_stream)
                .contains("\"http+unix://\" prefix is deprecated")
        );
    }
}

#[cfg(unix)]
#[test]
fn run_fetches_unix_socket_config_sources() {
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("config.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let source = format!("{}:/config.json", socket.display());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept config request");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&chunk[..read]),
            }
        }
        let body = r#"{"stats":{}}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(reply.as_bytes())
            .expect("write config response");
        stream.flush().unwrap();
    });
    let output = cli(dir.path())
        .args(["run", "-dump", "-c", &source])
        .output()
        .unwrap();
    server.join().unwrap();
    assert_eq!(dump(output), json!({"stats": {}}));
}
