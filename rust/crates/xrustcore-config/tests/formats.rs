use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigValue, FormatArg, JsoncError, JsoncErrorKind, LoadOptions,
    RawProtobuf, TextLocation, load_bytes, load_file, parse_json, parse_toml, parse_yaml,
    strip_comments,
};

fn configs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/configs")
}

fn config_path(relative: &str) -> PathBuf {
    configs_dir().join(relative)
}

fn load_ok(path: &Path) -> Value {
    let loaded = load_file(path, FormatArg::Auto, &LoadOptions::default())
        .unwrap_or_else(|error| panic!("failed to load {}: {error}", path.display()));
    loaded
        .into_json()
        .unwrap_or_else(|| panic!("{} did not yield a JSON tree", path.display()))
}

fn parse_error(error: ConfigError) -> (ConfigFormat, TextLocation, String) {
    match error {
        ConfigError::Parse {
            format,
            location,
            message,
            ..
        } => (format, location, message),
        other => panic!("expected parse error, got {other:?}"),
    }
}

#[test]
fn valid_config_corpus_loads_by_extension() {
    let files = [
        "apps.jsonc",
        "dns-loopback.toml",
        "hray-route12.json",
        "hray-xhttp-tls12.json",
        "hysteria-masque.json",
        "local-proxies.yaml",
        "shadowsocks.json",
        "stream-proxies.json",
        "tun-wireguard.json",
        "unknown-fields-ignored.json",
        "xdrive.json",
    ];
    for file in files {
        let value = load_ok(&config_path(file));
        assert!(value.is_object(), "{file} root must be an object");
    }
}

#[test]
fn valid_config_corpus_has_expected_representative_fields() {
    let apps = load_ok(&config_path("apps.jsonc"));
    assert_eq!(apps["log"]["loglevel"], "warning");
    assert_eq!(apps["outbounds"][0]["protocol"], "freedom");
    assert_eq!(apps["policy"]["levels"]["0"]["connIdle"], 120);
    assert_eq!(apps["routing"]["rules"][0]["outboundTag"], "direct");

    let toml = load_ok(&config_path("dns-loopback.toml"));
    assert_eq!(toml["dns"]["tag"], "internal-dns");
    assert_eq!(toml["inbounds"][0]["protocol"], "dokodemo-door");
    assert_eq!(toml["inbounds"][0]["settings"]["rewritePort"], 53);
    assert_eq!(toml["outbounds"].as_array().map(Vec::len), Some(3));
    assert_eq!(toml["routing"]["rules"][1]["port"], "53");

    let yaml = load_ok(&config_path("local-proxies.yaml"));
    assert_eq!(yaml["inbounds"][0]["tag"], "socks-in");
    assert_eq!(yaml["inbounds"][0]["settings"]["udp"], true);
    assert_eq!(yaml["inbounds"][1]["protocol"], "http");
    assert_eq!(yaml["outbounds"][2]["settings"]["address"], "127.0.0.1");
    assert_eq!(yaml["routing"]["rules"][0]["inboundTag"][0], "http-in");
}

#[test]
fn unknown_fields_are_preserved_at_the_format_layer() {
    let value = load_ok(&config_path("unknown-fields-ignored.json"));
    assert_eq!(value["oracleUnknown"], true);
    assert_eq!(value["outbounds"][0]["settings"]["oracleUnknown"], 123);
}

#[test]
fn invalid_corpus_syntax_and_multi_document_fail() {
    let json_path = config_path("invalid/bad-syntax.json");
    let error = load_file(&json_path, FormatArg::Auto, &LoadOptions::default())
        .expect_err("bad JSON must fail");
    let (format, location, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Json);
    assert_eq!(location.line, Some(1));
    assert!(location.column.is_some());
    assert!(!message.is_empty());

    let toml_path = config_path("invalid/bad-syntax.toml");
    let error = load_file(&toml_path, FormatArg::Auto, &LoadOptions::default())
        .expect_err("bad TOML must fail");
    let display = error.to_string();
    let (format, location, _) = parse_error(error);
    assert_eq!(format, ConfigFormat::Toml);
    assert_eq!(location.line, Some(3));
    assert!(display.contains("toml"), "{display}");
    assert!(display.contains("line 3"), "{display}");

    let yaml_path = config_path("invalid/multi-document.yaml");
    let error = load_file(&yaml_path, FormatArg::Auto, &LoadOptions::default())
        .expect_err("multi-document YAML must fail");
    assert!(
        matches!(error, ConfigError::MultipleYamlDocuments { ref origin } if origin.ends_with("multi-document.yaml")),
        "{error:?}"
    );
    let display = error.to_string();
    assert!(
        display.contains("expected a single YAML document"),
        "{display}"
    );
    assert!(display.contains("multi-document.yaml"), "{display}");
}

#[test]
fn json_comments_and_strict_mode() {
    let commented = b"{\n // line comment\n \"a\": 1, /* block */\n \"b\": \"#not-a-comment\"\n}\n";
    let value = load_bytes(commented, ConfigFormat::Json, &LoadOptions::default())
        .expect("commented JSON must load by default")
        .into_json()
        .expect("json");
    assert_eq!(value, json!({"a": 1, "b": "#not-a-comment"}));

    let error = load_bytes(
        commented,
        ConfigFormat::Json,
        &LoadOptions::default().with_strict_json(true),
    )
    .expect_err("strict JSON must reject comments");
    let (format, location, _) = parse_error(error);
    assert_eq!(format, ConfigFormat::Json);
    assert_eq!(location.line, Some(2));

    let strict_ok = load_bytes(
        br#"{"a": 1}"#,
        ConfigFormat::Json,
        &LoadOptions::default().with_strict_json(true),
    )
    .expect("plain JSON works in strict mode");
    assert_eq!(strict_ok.into_json(), Some(json!({"a": 1})));

    let trailing_comma = load_bytes(br#"{"a": 1,}"#, ConfigFormat::Json, &LoadOptions::default())
        .expect_err("trailing commas are not valid Xray JSON");
    assert_eq!(parse_error(trailing_comma).0, ConfigFormat::Json);
}

#[test]
fn json_preserves_int64_uint64_and_key_order() {
    let input =
        br#"{"z":1,"a":18446744073709551615,"b":-9223372036854775808,"c":9223372036854775807}"#;
    let value = parse_json(input, false).expect("json parses");
    let object = value.as_object().expect("object");
    let keys: Vec<&str> = object.keys().map(String::as_str).collect();
    assert_eq!(keys, ["z", "a", "b", "c"]);
    assert_eq!(value["a"].as_u64(), Some(u64::MAX));
    assert_eq!(value["b"].as_i64(), Some(i64::MIN));
    assert_eq!(value["c"].as_i64(), Some(i64::MAX));
    assert_eq!(
        serde_json::to_string(&value).expect("serialize"),
        r#"{"z":1,"a":18446744073709551615,"b":-9223372036854775808,"c":9223372036854775807}"#
    );
}

#[test]
fn json_error_locations_match_go_loader_tests() {
    let first = "{\n\t\t\t\t\"log\": {\n\t\t\t\t\t// abcd\n\t\t\t\t\t0,\n\t\t\t\t\t\"logLevel\": \"info\"\n\t\t\t\t}\n\t\t}";
    let error = load_bytes(
        first.as_bytes(),
        ConfigFormat::Json,
        &LoadOptions::default(),
    )
    .expect_err("numeric key is invalid JSON");
    let (format, location, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Json);
    assert_eq!(location, TextLocation::new(4, 6));
    assert!(message.contains("key"), "{message}");

    let second = "{\n\t\t\t\t\"log\": {\n\t\t\t\t\t// abcd\n\t\t\t\t\t\"logLevel\": \"info\",\n\t\t\t\t}\n\t\t}";
    let error = load_bytes(
        second.as_bytes(),
        ConfigFormat::Json,
        &LoadOptions::default(),
    )
    .expect_err("trailing comma is invalid JSON");
    let (_, location, _) = parse_error(error);
    assert_eq!(location, TextLocation::new(5, 5));
}

#[test]
fn json_stripper_errors_propagate_with_source() {
    let error = load_file(
        config_path("invalid/does-not-exist.json"),
        FormatArg::Auto,
        &LoadOptions::default(),
    )
    .expect_err("missing file must fail");
    assert!(matches!(error, ConfigError::Read { .. }));

    assert_eq!(
        strip_comments(b"{\"a\": \"open"),
        Err(JsoncError {
            kind: JsoncErrorKind::UnterminatedDoubleQuotedString,
            location: TextLocation::new(1, 7),
        })
    );
}

#[test]
fn yaml_types_tags_and_keys_are_normalized() {
    let yaml = r#"
a: 1
b: 18446744073709551615
c: -9223372036854775808
d: "yes"
e: true
f: 2020-01-02T03:04:05Z
g: !!str 123
h: !!binary aGVsbG8=
list: [1, 2]
nested: {x: y}
1: int-key
true: bool-key
1.5: float-key
"#;
    let value = parse_yaml(yaml.as_bytes()).expect("yaml parses");
    assert_eq!(value["a"], 1);
    assert_eq!(value["b"].as_u64(), Some(u64::MAX));
    assert_eq!(value["c"].as_i64(), Some(i64::MIN));
    assert_eq!(value["d"], "yes");
    assert_eq!(value["e"], true);
    assert_eq!(value["f"], "2020-01-02T03:04:05Z");
    assert_eq!(value["g"], "123");
    assert_eq!(value["h"], "aGVsbG8=");
    assert_eq!(value["list"], json!([1, 2]));
    assert_eq!(value["nested"], json!({"x": true}));
    assert_eq!(value["1"], "int-key");
    assert_eq!(value["true"], "bool-key");
    assert_eq!(value["1.5"], "float-key");
}

#[test]
fn yaml_anchors_and_aliases_are_resolved() {
    let yaml = "base: &base\n  host: 127.0.0.1\n  port: 443\nref: *base\n";
    let value = parse_yaml(yaml.as_bytes()).expect("anchors resolve");
    assert_eq!(value["base"], value["ref"]);
    assert_eq!(value["ref"]["port"], 443);
}

#[test]
fn yaml_go_merge_order_and_scalar_style() {
    let value = parse_yaml(
        br#"
base: &base {a: 1, b: 2}
other: &other {a: 3, c: 4}
before: {b: 9, <<: [*base, *other]}
after: {<<: *base, b: 9}
flags: [On, OFF, Yes, y, no, N, "on", 'yes', !!str off]
numbers: [012, 08, -010, "012", !!str 012]
literal: |-
  yes
"#,
    )
    .unwrap();
    assert_eq!(value["before"], json!({"a": 1, "b": 2, "c": 4}));
    assert_eq!(value["after"], json!({"a": 1, "b": 9}));
    assert_eq!(
        value["flags"],
        json!([true, false, true, true, false, false, "on", "yes", "off"])
    );
    assert_eq!(value["numbers"], json!([10, 8, -8, "012", "012"]));
    assert_eq!(value["literal"], "yes");
}

#[test]
fn yaml_rejects_custom_tags_nonfinite_numbers_and_bad_roots() {
    let error = parse_yaml(b"a: !custom value\n").expect_err("custom tags are rejected");
    let (format, _, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Yaml);
    assert!(message.contains("unsupported YAML tag"), "{message}");
    assert!(message.contains("!custom"), "{message}");

    let error = parse_yaml(b"a: .nan\n").expect_err("NaN cannot be JSON");
    let (format, _, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Yaml);
    assert!(message.contains("not representable in JSON"), "{message}");

    assert_eq!(parse_yaml(b"a: 1\na: 2\n").unwrap(), json!({"a": 2}));

    let error = load_bytes(b"- 1\n- 2\n", ConfigFormat::Yaml, &LoadOptions::default())
        .expect_err("array root is invalid config");
    assert!(matches!(
        error,
        ConfigError::InvalidRoot {
            format: ConfigFormat::Yaml,
            found: "array",
            ..
        }
    ));
}

#[test]
fn yaml_single_document_and_empty_rules() {
    let multi = b"outbounds: [{protocol: freedom}]\n---\noutbounds: [{protocol: blackhole}]\n";
    let error = load_bytes(multi, ConfigFormat::Yaml, &LoadOptions::default())
        .expect_err("multi-document YAML fails");
    assert!(matches!(error, ConfigError::MultipleYamlDocuments { .. }));

    let trailing_marker = b"outbounds: [{protocol: freedom}]\n---\n";
    let error = load_bytes(trailing_marker, ConfigFormat::Yaml, &LoadOptions::default())
        .expect_err("trailing document marker creates an empty second doc");
    assert!(matches!(error, ConfigError::MultipleYamlDocuments { .. }));

    let leading_marker = b"---\noutbounds: [{protocol: freedom}]\n";
    let value = load_bytes(leading_marker, ConfigFormat::Yaml, &LoadOptions::default())
        .expect("single document with leading marker is valid")
        .into_json()
        .expect("json");
    assert_eq!(value["outbounds"][0]["protocol"], "freedom");

    assert_eq!(parse_yaml(b"").expect("empty YAML parses"), Value::Null);
    let empty = load_bytes(b"", ConfigFormat::Yaml, &LoadOptions::default())
        .expect("empty YAML loads as empty config")
        .into_json()
        .expect("json");
    assert_eq!(empty, json!({}));

    let error = parse_yaml(b"a: [1, 2\n").expect_err("broken YAML fails");
    let (_, location, _) = parse_error(error);
    assert!(location.line.is_some());
}

#[test]
fn toml_types_dates_and_errors() {
    let toml = r#"
title = "x"
max = 9223372036854775807
min = -9223372036854775808
float = 1.5
bool = true
dt = 2020-01-02T03:04:05Z
local = 2020-01-02
arr = [1, 2]

[table]
key = "value"
"#;
    let value = parse_toml(toml.as_bytes()).expect("toml parses");
    assert_eq!(value["title"], "x");
    assert_eq!(value["max"].as_i64(), Some(i64::MAX));
    assert_eq!(value["min"].as_i64(), Some(i64::MIN));
    assert_eq!(value["float"], 1.5);
    assert_eq!(value["bool"], true);
    assert_eq!(value["dt"], "2020-01-02T03:04:05Z");
    assert_eq!(value["local"], "2020-01-02");
    assert_eq!(value["arr"], json!([1, 2]));
    assert_eq!(value["table"]["key"], "value");

    assert_eq!(parse_toml(b"").expect("empty TOML"), json!({}));

    let error = parse_toml(b"x = nan\n").expect_err("NaN cannot be JSON");
    let (format, _, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Toml);
    assert!(message.contains("not representable in JSON"), "{message}");

    let error = parse_toml(b"a = 1\na = 2\n").expect_err("duplicate TOML key fails");
    let (format, location, _) = parse_error(error);
    assert_eq!(format, ConfigFormat::Toml);
    assert_eq!(location.line, Some(2));

    let error = load_bytes(&[0xff, 0xfe], ConfigFormat::Toml, &LoadOptions::default())
        .expect_err("invalid UTF-8 fails");
    let (format, _, message) = parse_error(error);
    assert_eq!(format, ConfigFormat::Toml);
    assert!(message.contains("invalid UTF-8"), "{message}");
}

#[test]
fn root_type_is_validated_and_null_becomes_empty_object() {
    let error = load_bytes(b"[1,2]", ConfigFormat::Json, &LoadOptions::default())
        .expect_err("array root fails");
    assert!(matches!(
        error,
        ConfigError::InvalidRoot {
            format: ConfigFormat::Json,
            found: "array",
            ..
        }
    ));

    let error = load_bytes(b"\"string\"", ConfigFormat::Json, &LoadOptions::default())
        .expect_err("string root fails");
    assert!(matches!(
        error,
        ConfigError::InvalidRoot {
            format: ConfigFormat::Json,
            found: "string",
            ..
        }
    ));

    let null = load_bytes(b"null", ConfigFormat::Json, &LoadOptions::default())
        .expect("null decodes as empty config")
        .into_json()
        .expect("json");
    assert_eq!(null, json!({}));
}

#[test]
fn protobuf_payloads_are_kept_raw_and_decoder_is_pluggable() {
    let bytes = [0x08, 0x96, 0x01, 0xff];
    let loaded = load_bytes(&bytes, ConfigFormat::Protobuf, &LoadOptions::default())
        .expect("protobuf is loaded as raw bytes");
    let raw = loaded.as_protobuf().expect("protobuf value");
    assert_eq!(raw.as_bytes(), bytes);
    assert_eq!(raw.len(), 4);
    assert!(!raw.is_empty());

    struct EchoLength;
    impl xrustcore_config::ProtobufDecoder for EchoLength {
        type Output = usize;
        fn decode(&self, raw: &RawProtobuf) -> Result<usize, ConfigError> {
            Ok(raw.len())
        }
    }
    assert_eq!(raw.decode_with(&EchoLength).expect("decode"), 4);
    assert!(loaded.as_json().is_none());
    assert!(!ConfigValue::Json(json!({})).is_protobuf());
}
