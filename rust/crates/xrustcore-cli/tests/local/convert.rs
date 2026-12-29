use std::fs;

use serde_json::{Value, json};
use xrustcore_proto::{CONFIG_FULL_NAME, Message, TypedMessage, xray::core::Config};
use xrustcore_util::base64::STANDARD;

use super::{Cli, sha256};

#[test]
fn protobuf_file_matches_go_and_roundtrips_to_debug_and_typed_json() {
    let cli = Cli::new();
    let input = br#"{
        "inbounds":[{"protocol":"socks","port":1080,"listen":"::1","tag":"in"}],
        "outbounds":[{"protocol":"freedom","tag":"direct"}]
    }"#;
    let output = cli.stdin(&["convert", "pb", "-o", "mix.pb", "stdin:"], input);
    assert_eq!(output, "Output ProtoBuf file is  mix.pb\n");
    let bytes = fs::read(cli.dir().join("mix.pb")).unwrap();
    // No maps or random fields in this Go golden.
    assert_eq!(
        sha256(&bytes),
        "b6c620b05732d6ded3d8e7eeed83da96ae08718e51ff4045549c1dc54c53bec5"
    );
    let config = Config::decode(bytes.as_slice()).unwrap();
    assert_eq!(config.inbound[0].tag, "in");
    assert_eq!(config.outbound[0].tag, "direct");
    assert_eq!(config.app[0].r#type, "xray.app.log.Config");
    assert_eq!(
        cli.ok(&["run", "-test", "-c", "mix.pb"]),
        "Configuration OK.\n"
    );

    let debug = cli.ok(&["convert", "pb", "-debug", "mix.pb"]);
    assert_eq!(debug, cli.stdin(&["convert", "pb", "-d", "stdin:"], input));
    let actual: Value = serde_json::from_str(&debug).unwrap();
    assert_eq!(
        actual,
        json!({
            "app": [{"errorLogLevel":"Warning", "errorLogType":"Console"}, {}, {}, {}],
            "inbound": [{"proxySettings":{}, "receiverSettings":{"listen":"[::1]","portList":1080}, "tag":"in"}],
            "outbound": [{"proxySettings":{}, "senderSettings":{}, "tag":"direct"}]
        })
    );
    let envelope = json!({"type": CONFIG_FULL_NAME, "value": STANDARD.encode(&bytes)});
    let typed = cli.stdin(
        &["convert", "json", "-t", "stdin:"],
        envelope.to_string().as_bytes(),
    );
    let mut typed: Value = serde_json::from_str(&typed).unwrap();
    assert_eq!(
        typed
            .as_object_mut()
            .unwrap()
            .remove("_TypedMessage_")
            .unwrap(),
        CONFIG_FULL_NAME
    );
    assert_eq!(
        typed["inbound"][0]["proxySettings"]["_TypedMessage_"],
        "xray.proxy.socks.ServerConfig"
    );
    let debug = cli.ok(&["convert", "pb", "-d", "--type", "mix.pb"]);
    assert_eq!(typed, serde_json::from_str::<Value>(&debug).unwrap());
}

#[test]
fn auto_formats_merge_and_protobuf_copy_preserves_unknown_fields() {
    let cli = Cli::new();
    let file = |name| cli.dir().join(name);
    fs::write(
        file("base.yml"),
        "outbounds: [{protocol: freedom, tag: direct}]",
    )
    .unwrap();
    fs::write(
        file("head.jsonc"),
        "// head\n{\"outbounds\":[{\"protocol\":\"dns\",\"tag\":\"dns\"}]}",
    )
    .unwrap();
    fs::write(
        file("tail.toml"),
        "[[outbounds]]\nprotocol='freedom'\ntag='tail'",
    )
    .unwrap();
    cli.ok(&[
        "convert",
        "pb",
        "--outpbfile=out.protobuf",
        "base.yml",
        "head.jsonc",
        "tail.toml",
    ]);
    let mut bytes = fs::read(file("out.protobuf")).unwrap();
    let config = Config::decode(bytes.as_slice()).unwrap();
    let tags: Vec<_> = config.outbound.iter().map(|out| out.tag.as_str()).collect();
    assert_eq!(tags, ["dns", "direct", "tail"]);
    bytes.extend_from_slice(&[0xa0, 0x06, 1]); // field 100
    fs::write(file("out.protobuf"), &bytes).unwrap();
    cli.ok(&["convert", "pb", "-t", "-o=copy.bin", "out.protobuf"]);
    assert_eq!(fs::read(file("copy.bin")).unwrap(), bytes);
}

#[test]
fn debug_reflection_honors_go_oneofs_maps_optional_presence_and_ports() {
    let input = br#"{
        "inbounds":[{"protocol":"socks","port":"10,30-50","listen":"127.0.0.1"}],
        "routing":{"rules":[{"network":"tcp,udp","port":"443","outboundTag":"direct","ip":["1.1.1.1"]}]},
        "dns":{"servers":[{"address":"localhost","disableCache":false}]},
        "policy":{"levels":{"5":{"handshake":1}}}
    }"#;
    let debug = Cli::new().stdin(&["convert", "pb", "-debug", "-t", "stdin:"], input);
    let tree: Value = serde_json::from_str(&debug).unwrap();
    let receiver = &tree["inbound"][0]["receiverSettings"];
    assert_eq!(receiver["portList"], "10,30-50");
    assert_eq!(receiver["listen"], "127.0.0.1");
    let rule = &tree["app"][3]["rule"][0];
    assert_eq!(rule["TargetTag"], json!({"Tag":"direct"}));
    assert_eq!(rule["networks"], json!(["TCP", "UDP"]));
    assert_eq!(rule["portList"], 443);
    assert_eq!(
        rule["ip"][0]["Value"]["Custom"]["cidr"]["ip"],
        json!([1, 1, 1, 1])
    );
    assert_eq!(tree["app"][4]["nameServer"][0]["disableCache"], false);
    assert_eq!(
        tree["app"][5]["level"]["5"]["timeout"]["handshake"]["value"],
        1
    );
}

#[test]
fn typed_message_file_and_stdin_match_go_help_example_exactly() {
    let cli = Cli::new();
    let input = br#"{"type":"xray.proxy.shadowsocks.Account","value":"CgMxMTEQBg=="}"#;
    fs::write(cli.dir().join("user.tmsg"), input).unwrap();
    let typed = cli.ok(&["convert", "json", "--type", "user.tmsg"]);
    assert_eq!(
        typed,
        "{\n    \"_TypedMessage_\": \"xray.proxy.shadowsocks.Account\",\n    \"cipherType\": \"AES_256_GCM\",\n    \"password\": \"111\"\n}\n\n"
    );
    let plain = cli.stdin(&["convert", "json", "-t=false", "stdin:"], input);
    assert_eq!(
        plain,
        "{\n    \"cipherType\": \"AES_256_GCM\",\n    \"password\": \"111\"\n}\n\n"
    );
    let array = br#"{"Type":"xray.proxy.shadowsocks.Account","Value":[10,3,49,49,49,16,6]}"#;
    assert_eq!(plain, cli.stdin(&["convert", "json", "stdin:"], array));
}

#[test]
fn invalid_envelopes_and_excessive_typed_nesting_fail_without_panicking() {
    let cli = Cli::new();
    let path = cli.dir().join("message");
    for (input, message) in [
        (
            "{",
            "failed to unmarshal config: unexpected end of JSON input",
        ),
        (
            "[]",
            "cannot unmarshal array into Go value of type serial.TypedMessage",
        ),
        (r#"{"type":3}"#, "TypedMessage.type of type string"),
        (r#"{"value":"@@"}"#, "illegal base64 data at input byte 0"),
        (
            r#"{"value":"AAAA\n@@"}"#,
            "illegal base64 data at input byte 5",
        ),
        (
            r#"{"value":"CgMxMTEQBg"}"#,
            "illegal base64 data at input byte 8",
        ),
        (
            r#"{"type":"no.such.Type"}"#,
            "failed to marshal *serial.TypedMessage",
        ),
        (
            r#"{"type":"xray.core.Config","value":"gA=="}"#,
            "failed to marshal *serial.TypedMessage",
        ),
    ] {
        fs::write(&path, input).unwrap();
        cli.error(&["convert", "json", "message"], 1, message);
    }
    // Unknown and empty *nested* messages are null rather than fatal.
    let bytes = b"\x22\x03\x0a\x01z\x22\x00";
    let input = json!({"type": CONFIG_FULL_NAME, "value": STANDARD.encode(bytes)});
    let output = cli.stdin(&["convert", "json", "stdin:"], input.to_string().as_bytes());
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        json!({"app":[null,null]})
    );
    let mut msg = TypedMessage::pack(&Config::default());
    for _ in 0..100 {
        msg = TypedMessage::pack(&msg);
    }
    fs::write(
        &path,
        json!({"type":msg.r#type,"value":STANDARD.encode(&msg.value)}).to_string(),
    )
    .unwrap();
    cli.error(&["convert", "json", "message"], 1, "failed to marshal");
}

#[test]
fn convert_errors_precede_writes_and_distinguish_usage_from_load_failures() {
    let cli = Cli::new();
    for args in [
        &["convert"][..],
        &["convert", "pb"],
        &["convert", "pb", "-o"],
        &["convert", "pb", "-format=json", "stdin:"],
        &["convert", "json", "-debug", "stdin:"],
        &["convert", "json", "a", "b"],
    ] {
        cli.error(args, 2, "Usage:");
    }
    cli.error(&["convert", "pb", "stdin:"], 1, "-outpbfile not specified");
    cli.error(
        &["convert", "pb", "-d", "-o=x.pb", "stdin:"],
        1,
        "cannot be used together",
    );
    cli.error(
        &["convert", "pb", "-o=x.json", "stdin:"],
        1,
        "possible original config",
    );
    cli.error(
        &["convert", "pb", "-d", "-"],
        1,
        "Failed to get format of -",
    );
    cli.error(
        &["convert", "pb", "-d", "a.pb", "b.json"],
        1,
        "Only one protobuf",
    );
    cli.error(
        &["convert", "pb", "-d", "missing.json"],
        1,
        "failed to read config",
    );
    cli.error(
        &["convert", "json", "missing.tmsg"],
        1,
        "failed to load config: open missing.tmsg: no such file or directory",
    );
    fs::write(cli.dir().join("broken.pb"), [0x80]).unwrap();
    cli.error(
        &["convert", "pb", "-d", "broken.pb"],
        1,
        "cannot parse invalid wire-format data",
    );
    fs::write(cli.dir().join("broken.json"), "{").unwrap();
    cli.error(
        &["convert", "pb", "-o=broken.pb", "broken.json"],
        1,
        "failed to decode config",
    );
    assert_eq!(fs::read(cli.dir().join("broken.pb")).unwrap(), [0x80]);
}
