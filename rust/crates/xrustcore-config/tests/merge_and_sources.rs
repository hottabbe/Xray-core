use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigSource, ConfigValue, Discovery, FormatArg, LoadOptions,
    confdir_sources, config_sources, discover_sources, load_file, load_reader, load_source,
    load_sources, load_stdin, merge_config_values, merge_sources, validate_run_file_extension,
};

#[test]
fn config_sources_reject_oversized_files_and_readers() {
    use xrustcore_util::input::CONFIG_LIMIT;

    let directory = TempDir::new("file-limit");
    let path = directory.write("config.json", "{}");
    let options = LoadOptions::default();
    assert!(load_file(&path, FormatArg::Auto, &options).is_ok());
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(CONFIG_LIMIT as u64 + 1)
        .unwrap();
    let name = path.to_str().unwrap();
    let source = ConfigSource {
        name: name.into(),
        format: ConfigFormat::Json,
    };
    let error_text = format!("input exceeds {CONFIG_LIMIT} bytes");
    for result in [
        load_file(&path, FormatArg::Auto, &options),
        load_source(name, FormatArg::Auto, &options, &mut std::io::empty()),
        load_sources(&[source], &options, &mut std::io::empty()),
        load_reader(
            &mut std::io::repeat(b' ').take(CONFIG_LIMIT as u64 + 1),
            ConfigFormat::Json,
            &options,
        ),
    ] {
        assert!(result.unwrap_err().to_string().contains(&error_text));
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "xrustcore-config-{}-{}-{}",
            std::process::id(),
            prefix,
            id
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, contents).expect("write fixture");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn json_value(value: Value) -> ConfigValue {
    ConfigValue::Json(value)
}

fn merge_ok(base: Value, over: Value, filename: &str) -> Value {
    let mut base = json_value(base);
    base.merge(json_value(over), filename)
        .unwrap_or_else(|error| panic!("merge failed: {error}"));
    base.into_json().expect("json")
}

#[test]
fn override_matches_go_combine_and_new_attributes() {
    let merged = merge_ok(
        json!({}),
        json!({
            "log": {}, "routing": {}, "dns": {}, "policy": {},
            "api": {}, "stats": {}, "reverse": {}
        }),
        "",
    );
    assert_eq!(
        merged,
        json!({
            "log": {}, "routing": {}, "dns": {}, "policy": {},
            "api": {}, "stats": {}, "reverse": {}
        })
    );

    let merged = merge_ok(
        json!({"inbounds": [{"tag": "old"}]}),
        json!({"log": {}}),
        "",
    );
    assert_eq!(merged, json!({"log": {}, "inbounds": [{"tag": "old"}]}));
}

#[test]
fn override_inbounds_by_tag_or_append() {
    let merged = merge_ok(
        json!({"inbounds": [{"tag": "pos0"}, {"protocol": "vmess", "tag": "pos1"}]}),
        json!({"inbounds": [{"tag": "pos1", "protocol": "kcp"}]}),
        "",
    );
    assert_eq!(
        merged["inbounds"],
        json!([{"tag": "pos0"}, {"tag": "pos1", "protocol": "kcp"}])
    );

    let merged = merge_ok(
        json!({"inbounds": [{"tag": "pos0"}, {"protocol": "vmess", "tag": "pos1"}]}),
        json!({"inbounds": [
            {"tag": "pos1", "protocol": "kcp"},
            {"tag": "pos2", "protocol": "kcp"}
        ]}),
        "",
    );
    assert_eq!(
        merged["inbounds"],
        json!([
            {"tag": "pos0"},
            {"tag": "pos1", "protocol": "kcp"},
            {"tag": "pos2", "protocol": "kcp"}
        ])
    );

    let merged = merge_ok(
        json!({"inbounds": [{}, {"protocol": "vmess"}]}),
        json!({"inbounds": [{"tag": "pos1", "protocol": "kcp"}]}),
        "",
    );
    assert_eq!(
        merged["inbounds"],
        json!([{}, {"protocol": "vmess"}, {"tag": "pos1", "protocol": "kcp"}])
    );
}

#[test]
fn override_outbounds_prepends_unless_filename_contains_tail() {
    let merged = merge_ok(
        json!({"outbounds": [
            {"tag": "pos0"},
            {"protocol": "vmess", "tag": "pos1"},
            {"tag": "pos3"}
        ]}),
        json!({"outbounds": [
            {"tag": "pos1", "protocol": "kcp"},
            {"tag": "pos2", "protocol": "kcp"},
            {"tag": "pos4", "protocol": "kcp"}
        ]}),
        "config.json",
    );
    assert_eq!(
        merged["outbounds"],
        json!([
            {"tag": "pos2", "protocol": "kcp"},
            {"tag": "pos4", "protocol": "kcp"},
            {"tag": "pos0"},
            {"tag": "pos1", "protocol": "kcp"},
            {"tag": "pos3"}
        ])
    );

    let merged = merge_ok(
        json!({"outbounds": [{"tag": "pos0"}, {"protocol": "vmess", "tag": "pos1"}]}),
        json!({"outbounds": [{"tag": "pos2", "protocol": "kcp"}]}),
        "config_tail.json",
    );
    assert_eq!(
        merged["outbounds"],
        json!([
            {"tag": "pos0"},
            {"protocol": "vmess", "tag": "pos1"},
            {"tag": "pos2", "protocol": "kcp"}
        ])
    );

    // Go uses strings.Contains(strings.ToLower(fn), "tail"), so case and
    // directory components also trigger append mode.
    let merged = merge_ok(
        json!({"outbounds": [{"tag": "base"}]}),
        json!({"outbounds": [{"tag": "new"}]}),
        "/etc/TAIL/config.json",
    );
    assert_eq!(
        merged["outbounds"],
        json!([{"tag": "base"}, {"tag": "new"}])
    );
}

#[test]
fn override_replaces_sections_wholesale_and_merges_env() {
    let merged = merge_ok(
        json!({
            "log": {"loglevel": "debug", "access": "none"},
            "dns": {"servers": ["1.1.1.1"], "tag": "old"},
            "routing": {"domainStrategy": "AsIs"},
            "env": {"ONE": "one", "TWO": "old"}
        }),
        json!({
            "log": {"loglevel": "warning"},
            "dns": {"servers": ["8.8.8.8"]},
            "env": {"TWO": "new", "THREE": "three"}
        }),
        "override.json",
    );
    assert_eq!(merged["log"], json!({"loglevel": "warning"}));
    assert_eq!(merged["dns"], json!({"servers": ["8.8.8.8"]}));
    assert_eq!(merged["routing"], json!({"domainStrategy": "AsIs"}));
    assert_eq!(
        merged["env"],
        json!({"ONE": "one", "TWO": "new", "THREE": "three"})
    );
}

#[test]
fn override_env_creates_object_for_empty_non_null_override() {
    let merged = merge_ok(json!({}), json!({"env": {}}), "override.json");
    assert_eq!(merged, json!({"env": {}}));

    let merged = merge_ok(
        json!({"env": null}),
        json!({"env": {"A": "1"}}),
        "override.json",
    );
    assert_eq!(merged, json!({"env": {"A": "1"}}));
}

#[test]
fn override_null_and_unknown_fields_match_go_struct_behavior() {
    let base = json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "in"}],
        "outbounds": [{"tag": "out"}],
        "env": {"A": "1"},
        "oracleUnknown": true
    });
    let merged = merge_ok(
        base.clone(),
        json!({
            "log": null,
            "routing": null,
            "dns": null,
            "inbounds": null,
            "outbounds": null,
            "env": null,
            "stats": null
        }),
        "override.json",
    );
    assert_eq!(merged, base);

    let merged = merge_ok(
        base,
        json!({
            "oracleUnknown": false,
            "anotherUnknown": 1,
            "log": {"loglevel": "warning"}
        }),
        "override.json",
    );
    assert_eq!(merged["oracleUnknown"], true);
    assert!(merged.get("anotherUnknown").is_none());
    assert_eq!(merged["log"], json!({"loglevel": "warning"}));
}

#[test]
fn override_replaces_first_matching_duplicate_tag_like_go() {
    let merged = merge_ok(
        json!({"inbounds": [{"tag": "dup", "v": 1}, {"tag": "dup", "v": 2}]}),
        json!({"inbounds": [{"tag": "dup", "v": 3}]}),
        "",
    );
    assert_eq!(
        merged["inbounds"],
        json!([{"tag": "dup", "v": 3}, {"tag": "dup", "v": 2}])
    );
}

#[test]
fn override_rejects_malformed_trees() {
    let error = merge_config_values(
        &mut json_value(json!({})),
        json_value(json!({"inbounds": {}})),
        "bad.json",
    )
    .expect_err("inbounds must be an array");
    assert!(matches!(error, ConfigError::Merge { .. }));
    assert!(
        error.to_string().contains("inbounds must be an array"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!({})),
        json_value(json!({"outbounds": [42]})),
        "bad.json",
    )
    .expect_err("outbounds entries must be objects");
    assert!(
        error
            .to_string()
            .contains("outbound entry must be an object"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!({})),
        json_value(json!({"env": []})),
        "bad.json",
    )
    .expect_err("env must be an object");
    assert!(
        error.to_string().contains("env must be an object"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!({"inbounds": "x"})),
        json_value(json!({"inbounds": [{"tag": "a"}]})),
        "bad.json",
    )
    .expect_err("base inbounds must be an array");
    assert!(
        error.to_string().contains("base inbounds must be an array"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!({"outbounds": [{"tag": 5}]})),
        json_value(json!({"outbounds": [{"tag": "a"}]})),
        "bad.json",
    )
    .expect_err("base tag must be a string");
    assert!(
        error.to_string().contains("tag must be a string"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!([1, 2])),
        json_value(json!({})),
        "bad.json",
    )
    .expect_err("base root must be an object");
    assert!(
        error
            .to_string()
            .contains("base config root must be an object"),
        "{error}"
    );

    let error = merge_config_values(
        &mut json_value(json!({})),
        json_value(json!([1, 2])),
        "bad.json",
    )
    .expect_err("override root must be an object");
    assert!(
        error
            .to_string()
            .contains("override config root must be an object"),
        "{error}"
    );
}

#[test]
fn protobuf_values_cannot_be_merged() {
    let mut base = json_value(json!({}));
    let error = merge_config_values(
        &mut base,
        ConfigValue::Protobuf(xrustcore_config::RawProtobuf::new(vec![1, 2])),
        "config.pb",
    )
    .expect_err("protobuf cannot be merged");
    assert!(matches!(error, ConfigError::ProtobufNotMergeable { .. }));
}

#[test]
fn load_sources_merges_files_and_applies_tail_rule() {
    let dir = TempDir::new("merge");
    let base = dir.write(
        "base.json",
        r#"{
            "log": {"loglevel": "debug"},
            "env": {"A": "1"},
            "inbounds": [{"tag": "in", "protocol": "socks", "port": 1080}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }"#,
    );
    let override_path = dir.write(
        "override.json",
        r#"{
            "log": {"loglevel": "warning"},
            "env": {"B": "2"},
            "inbounds": [{"tag": "in", "protocol": "socks", "port": 1081}],
            "outbounds": [{"tag": "proxy", "protocol": "freedom"}]
        }"#,
    );
    let sources = vec![
        ConfigSource::new(base.to_string_lossy().into_owned(), FormatArg::Auto).expect("source"),
        ConfigSource::new(
            override_path.to_string_lossy().into_owned(),
            FormatArg::Auto,
        )
        .expect("source"),
    ];
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let merged = load_sources(&sources, &LoadOptions::default(), &mut stdin)
        .expect("sources load")
        .into_json()
        .expect("json");
    assert_eq!(merged["log"], json!({"loglevel": "warning"}));
    assert_eq!(merged["env"], json!({"A": "1", "B": "2"}));
    assert_eq!(merged["inbounds"][0]["port"], 1081);
    assert_eq!(merged["inbounds"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        merged["outbounds"],
        json!([
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "direct", "protocol": "freedom"}
        ])
    );

    let tail_override = dir.write(
        "config_tail.json",
        r#"{"outbounds": [{"tag": "tail", "protocol": "freedom"}]}"#,
    );
    let sources = vec![
        ConfigSource::new(base.to_string_lossy().into_owned(), FormatArg::Auto).expect("source"),
        ConfigSource::new(
            tail_override.to_string_lossy().into_owned(),
            FormatArg::Auto,
        )
        .expect("source"),
    ];
    let merged = load_sources(&sources, &LoadOptions::default(), &mut stdin)
        .expect("sources load")
        .into_json()
        .expect("json");
    assert_eq!(
        merged["outbounds"],
        json!([
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "tail", "protocol": "freedom"}
        ])
    );
}

#[test]
fn load_sources_handles_empty_stdin_and_protobuf_rules() {
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let empty = load_sources(&[], &LoadOptions::default(), &mut stdin)
        .expect("empty source list")
        .into_json()
        .expect("json");
    assert_eq!(empty, json!({}));

    let stdin_source = vec![ConfigSource {
        name: "stdin:".to_string(),
        format: ConfigFormat::Json,
    }];
    let mut stdin = Cursor::new(b"{\"outbounds\": [{\"protocol\": \"freedom\"}]}");
    let loaded = merge_sources(&stdin_source, &LoadOptions::default(), &mut stdin)
        .expect("stdin merge source");
    assert_eq!(
        loaded.into_json().expect("json"),
        json!({"outbounds": [{"protocol": "freedom"}]})
    );

    let dir = TempDir::new("proto");
    let proto_path = dir.path().join("config.pb");
    fs::write(&proto_path, [0x08, 0x01, 0x10, 0x02]).expect("write proto");
    let proto_source =
        ConfigSource::new(proto_path.to_string_lossy().into_owned(), FormatArg::Auto)
            .expect("proto source resolves");
    assert_eq!(proto_source.format, ConfigFormat::Protobuf);
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let loaded = load_sources(
        std::slice::from_ref(&proto_source),
        &LoadOptions::default(),
        &mut stdin,
    )
    .expect("single protobuf source loads");
    assert_eq!(
        loaded.as_protobuf().map(|raw| raw.as_bytes()),
        Some(&[0x08, 0x01, 0x10, 0x02][..])
    );

    let error = merge_sources(
        std::slice::from_ref(&proto_source),
        &LoadOptions::default(),
        &mut stdin,
    )
    .expect_err("dump merge rejects protobuf");
    assert!(matches!(
        error,
        ConfigError::UnsupportedFormatForMerging { .. }
    ));

    let json_path = dir.write("config.json", "{}");
    let json_source =
        ConfigSource::new(json_path.to_string_lossy().into_owned(), FormatArg::Auto).expect("json");
    let error = load_sources(
        &[proto_source, json_source],
        &LoadOptions::default(),
        &mut stdin,
    )
    .expect_err("protobuf mixed with another source is rejected");
    assert!(matches!(
        error,
        ConfigError::MultipleProtobufFiles { count: 2 }
    ));
}

#[test]
fn stdin_reader_and_source_loading() {
    let json = br#"{"outbounds":[{"protocol":"freedom"}]}"#;
    let mut cursor = Cursor::new(&json[..]);
    let loaded = load_stdin(&mut cursor, FormatArg::Auto, &LoadOptions::default())
        .expect("stdin auto is JSON");
    assert_eq!(
        loaded.into_json().expect("json"),
        json!({"outbounds": [{"protocol": "freedom"}]})
    );

    let toml = b"[outbounds]\nprotocol = \"freedom\"\n";
    let mut cursor = Cursor::new(&toml[..]);
    let loaded = load_stdin(&mut cursor, FormatArg::Toml, &LoadOptions::default())
        .expect("stdin explicit TOML");
    assert_eq!(
        loaded.into_json().expect("json"),
        json!({"outbounds": {"protocol": "freedom"}})
    );

    let mut cursor = Cursor::new(&toml[..]);
    let loaded = load_reader(&mut cursor, ConfigFormat::Toml, &LoadOptions::default())
        .expect("reader explicit TOML");
    assert_eq!(
        loaded.into_json().expect("json")["outbounds"]["protocol"],
        "freedom"
    );

    let mut stdin = Cursor::new(&json[..]);
    let loaded = load_source(
        "stdin:",
        FormatArg::Auto,
        &LoadOptions::default(),
        &mut stdin,
    )
    .expect("stdin source");
    assert!(loaded.as_json().is_some());

    let mut stdin = Cursor::new(Vec::<u8>::new());
    let error = load_source(
        "https://example.test/config.json",
        FormatArg::Auto,
        &LoadOptions::default(),
        &mut stdin,
    )
    .expect_err("remote sources are deferred");
    assert!(matches!(error, ConfigError::UnsupportedSource { .. }));
    assert!(error.to_string().contains("not implemented"), "{error}");
}

#[test]
fn load_file_detection_missing_files_and_explicit_format() {
    let dir = TempDir::new("files");
    let yaml = dir.write("config.YAML", "outbounds: [{protocol: freedom}]\n");
    let loaded = load_file(&yaml, FormatArg::Auto, &LoadOptions::default())
        .expect("uppercase extension detected")
        .into_json()
        .expect("json");
    assert_eq!(loaded["outbounds"][0]["protocol"], "freedom");

    let no_ext = dir.write("config", "{\"outbounds\": []}");
    let error = load_file(&no_ext, FormatArg::Auto, &LoadOptions::default())
        .expect_err("auto needs a known extension");
    assert!(matches!(error, ConfigError::UnknownFormat { .. }));

    let loaded = load_file(&no_ext, FormatArg::Json, &LoadOptions::default())
        .expect("explicit format allows arbitrary extension at library layer");
    assert_eq!(loaded.into_json().expect("json")["outbounds"], json!([]));

    let missing = dir.path().join("missing.json");
    let error = load_file(&missing, FormatArg::Auto, &LoadOptions::default())
        .expect_err("missing file fails");
    let display = error.to_string();
    assert!(display.contains("missing.json"), "{display}");
    assert!(matches!(error, ConfigError::Read { .. }));

    let txt = dir.write("config.txt", "{}");
    let error = load_file(&txt, FormatArg::Auto, &LoadOptions::default())
        .expect_err("unknown extension rejected in auto mode");
    assert!(matches!(error, ConfigError::UnknownFormat { .. }));
}

#[test]
fn run_file_extension_validation_matches_go_list() {
    for allowed in [
        "config.json",
        "config.jsonc",
        "config.toml",
        "config.yaml",
        "config.yml",
        "config.pb",
        "config.protobuf",
        "config.JSONC",
    ] {
        assert!(
            validate_run_file_extension(Path::new(allowed)).is_ok(),
            "{allowed}"
        );
    }
    for rejected in ["config.txt", "config", "config.bin", "config."] {
        let error =
            validate_run_file_extension(Path::new(rejected)).expect_err("unsupported extension");
        assert!(matches!(
            error,
            ConfigError::UnsupportedFileExtension { .. }
        ));
    }
}

#[test]
fn confdir_scan_filters_sorts_and_matches_selection() {
    let dir = TempDir::new("confdir");
    dir.write("c.toml", "x = 1\n");
    dir.write("a.json", "{}");
    dir.write("b.yaml", "a: 1\n");
    dir.write("e.yml", "a: 1\n");
    dir.write("d.jsonc", "{}");
    dir.write("f.pb", "");
    dir.write("g.txt", "ignored");
    dir.write("UPPER.JSON", "{}");
    fs::create_dir_all(dir.path().join("z.json")).expect("create directory named like config");

    let sources = confdir_sources(dir.path(), FormatArg::Auto).expect("scan confdir");
    let names: Vec<String> = sources
        .iter()
        .map(|source| {
            Path::new(&source.name)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        names,
        [
            "UPPER.JSON",
            "a.json",
            "b.yaml",
            "c.toml",
            "d.jsonc",
            "e.yml"
        ]
    );
    assert_eq!(sources[0].format, ConfigFormat::Json);
    assert_eq!(sources[2].format, ConfigFormat::Yaml);
    assert_eq!(sources[3].format, ConfigFormat::Toml);
    assert_eq!(sources[4].format, ConfigFormat::Json);

    let json_only = confdir_sources(dir.path(), FormatArg::Json).expect("json confdir");
    let names: Vec<&str> = json_only
        .iter()
        .filter_map(|source| Path::new(&source.name).file_name().and_then(|n| n.to_str()))
        .collect();
    assert_eq!(names, ["UPPER.JSON", "a.json", "d.jsonc"]);

    let yaml_only = confdir_sources(dir.path(), FormatArg::Yaml).expect("yaml confdir");
    let names: Vec<&str> = yaml_only
        .iter()
        .filter_map(|source| Path::new(&source.name).file_name().and_then(|n| n.to_str()))
        .collect();
    assert_eq!(names, ["b.yaml", "e.yml"]);

    let proto_only = confdir_sources(dir.path(), FormatArg::Protobuf).expect("proto confdir");
    assert!(proto_only.is_empty());

    let error = confdir_sources(&dir.path().join("missing"), FormatArg::Auto)
        .expect_err("missing confdir errors");
    assert!(matches!(error, ConfigError::Read { .. }));
}

#[test]
fn discovery_appends_confdir_to_explicit_files_in_order() {
    let dir = TempDir::new("discover");
    dir.write("a.json", "{}");
    dir.write("b.txt", "ignored");
    let env_dir = TempDir::new("envdir");
    env_dir.write("env.yaml", "a: 1\n");

    let mut discovery = Discovery::new(dir.path());
    discovery.files = vec!["explicit.toml".to_string()];
    discovery.confdir = Some(dir.path().to_path_buf());
    discovery.env_confdir = Some(env_dir.path().to_path_buf());

    let sources = discover_sources(&discovery, FormatArg::Auto).expect("discover");
    let names: Vec<&str> = sources.iter().map(|source| source.name.as_str()).collect();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0], "explicit.toml");
    assert!(
        names[1].ends_with("a.json"),
        "unexpected confdir path: {}",
        names[1]
    );
    assert_eq!(sources[0].format, ConfigFormat::Toml);
    assert_eq!(sources[1].format, ConfigFormat::Json);
}

#[test]
fn discovery_confdir_fallback_from_invalid_arg_to_env() {
    let env_dir = TempDir::new("envfallback");
    env_dir.write("env.yaml", "a: 1\n");
    let working = TempDir::new("work");
    let missing_arg_dir = working.path().join("not-a-dir");

    let mut discovery = Discovery::new(working.path());
    discovery.confdir = Some(missing_arg_dir);
    discovery.env_confdir = Some(env_dir.path().to_path_buf());
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("discover");
    assert_eq!(sources.len(), 1);
    assert!(sources[0].name.ends_with("env.yaml"));
    assert_eq!(sources[0].format, ConfigFormat::Yaml);
}

#[test]
fn discovery_falls_back_working_dir_then_config_location_then_stdin() {
    let work = TempDir::new("cwd");
    let fallback_dir = TempDir::new("fallback");
    let fallback = fallback_dir.write("config-location.json", "{}");

    let mut discovery = Discovery::new(work.path());
    discovery.config_location = Some(fallback.clone());
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("fallback config path");
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].name, fallback.to_string_lossy());
    assert_eq!(sources[0].format, ConfigFormat::Json);

    // Default suffix priority is json, jsonc, toml, yaml, yml.
    let toml_path = work.write("config.toml", "a = 1\n");
    let yaml_path = work.write("config.yaml", "a: 1\n");
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("toml before yaml");
    assert_eq!(sources[0].name, toml_path.to_string_lossy());
    assert_eq!(sources[0].format, ConfigFormat::Toml);
    assert!(yaml_path.exists());

    let jsonc_path = work.write("config.jsonc", "{}\n");
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("jsonc before toml");
    assert_eq!(sources[0].name, jsonc_path.to_string_lossy());
    assert_eq!(sources[0].format, ConfigFormat::Json);

    let json_path = work.write("config.json", "{}\n");
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("json first");
    assert_eq!(sources[0].name, json_path.to_string_lossy());

    // No files anywhere: stdin:, auto defaults to JSON, explicit follows flag.
    let empty = TempDir::new("empty");
    let mut discovery = Discovery::new(empty.path());
    discovery.config_location = None;
    let sources = discover_sources(&discovery, FormatArg::Auto).expect("stdin auto");
    assert_eq!(
        sources,
        vec![ConfigSource {
            name: "stdin:".to_string(),
            format: ConfigFormat::Json,
        }]
    );
    let sources = discover_sources(&discovery, FormatArg::Toml).expect("stdin toml");
    assert_eq!(
        sources,
        vec![ConfigSource {
            name: "stdin:".to_string(),
            format: ConfigFormat::Toml,
        }]
    );
}

#[test]
fn config_sources_detection_and_errors() {
    let sources = config_sources(
        FormatArg::Auto,
        &[
            "a.json".to_string(),
            "b.jsonc".to_string(),
            "c.yaml".to_string(),
            "d.yml".to_string(),
            "e.toml".to_string(),
            "f.protobuf".to_string(),
            "stdin:".to_string(),
        ],
    )
    .expect("sources resolve");
    assert_eq!(
        sources
            .iter()
            .map(|source| source.format)
            .collect::<Vec<_>>(),
        [
            ConfigFormat::Json,
            ConfigFormat::Json,
            ConfigFormat::Yaml,
            ConfigFormat::Yaml,
            ConfigFormat::Toml,
            ConfigFormat::Protobuf,
            ConfigFormat::Json,
        ]
    );

    let error = config_sources(FormatArg::Auto, &["config.txt".to_string()])
        .expect_err("unknown extension in auto mode");
    assert!(matches!(error, ConfigError::UnknownFormat { .. }));

    let explicit = config_sources(FormatArg::Json, &["config.txt".to_string()])
        .expect("explicit format ignores extension");
    assert_eq!(explicit[0].format, ConfigFormat::Json);
}
