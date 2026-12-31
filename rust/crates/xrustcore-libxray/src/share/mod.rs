//! libXray share-link and subscription helpers.
//!
//! The implementation mirrors the Go libXray `share` reference and validates
//! outbound projections through `xrustcore-config`.

mod generate;
mod hysteria2;
mod parse;
mod project;
mod transport;
mod url;
mod validate;

use serde_json::Value;

use crate::age::{self, AgeError, AgeKeyPair};

pub(crate) use validate::validate_outbound;

const ERR_NO_VALID_OUTBOUND: &str = "no valid outbound found";
const ERR_UNSUPPORTED_SHARE_FORMAT: &str = "unsupported share format";
const ERR_INVALID_SHARE_JSON_OUTBOUNDS: &str = "invalid share JSON outbounds";

const SHARE_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "socks://",
    "ss://",
    "trojan://",
    "hysteria2://",
    "hy2://",
];

/// Generates an X25519 or hybrid age keypair.  An empty key type defaults to
/// `x25519`, matching the Go helper.
pub fn generate_age_key_pair(key_type: &str) -> Result<AgeKeyPair, String> {
    age::generate_age_key_pair(key_type).map_err(|error| error.to_string())
}

/// Decrypts an age-armored subscription or returns the original plaintext.
pub fn decode_subscription_text(text: &str, secret_key: &str) -> Result<String, String> {
    age::decode_subscription_text(text, secret_key).map_err(|error| error.to_string())
}

/// Parses share links, base64 subscriptions or native Xray JSON outbounds.
pub fn convert_share_links_to_xray_json(links: &str, secret_key: &str) -> Result<Value, String> {
    let (plaintext, encrypted) =
        age::decrypt_share_text(links, secret_key).map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&plaintext);
    match convert_plaintext_share_text(&text) {
        Ok(value) => Ok(value),
        Err(_) if encrypted => Err(AgeError::PlaintextUnsupported.to_string()),
        Err(error) => Err(error),
    }
}

/// Converts Xray JSON outbounds into share links.
pub fn convert_xray_json_to_share_links(xray_json: &str) -> Result<String, String> {
    generate::convert_xray_json_to_share_links(xray_json.as_bytes())
}

fn fix_windows_return(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn has_share_scheme_line(text: &str) -> bool {
    for raw in text.split('\n') {
        let line = raw.trim();
        if SHARE_SCHEMES.iter().any(|prefix| line.starts_with(prefix)) {
            return true;
        }
    }
    false
}

fn parse_share_candidates(links: &str, allow_base64: bool) -> Result<Vec<Value>, String> {
    let text = fix_windows_return(links);
    let text = text.trim();
    if text.starts_with('{') {
        let value: Value =
            serde_json::from_str(text).map_err(|_| ERR_INVALID_SHARE_JSON_OUTBOUNDS.to_string())?;
        let document = value
            .as_object()
            .ok_or_else(|| ERR_INVALID_SHARE_JSON_OUTBOUNDS.to_string())?;
        let Some(outbounds) = project::ci(document, "outbounds").and_then(Value::as_array) else {
            return Err(ERR_INVALID_SHARE_JSON_OUTBOUNDS.into());
        };
        let mut candidates = Vec::new();
        for raw in outbounds {
            if raw.is_object() {
                candidates.push(raw.clone());
            } else if raw.is_null() {
                // Go unmarshals JSON null into a zero OutboundDetourConfig; it
                // is later rejected as unsupported by validation.
            }
        }
        return Ok(candidates);
    }
    if has_share_scheme_line(text) {
        let mut candidates = Vec::new();
        for raw in text.split('\n') {
            let line = raw.trim();
            let Some((scheme, _)) = line.split_once("://") else {
                continue;
            };
            if scheme.contains([' ', '\t', '#']) {
                continue;
            }
            let Ok(outbound) = parse::parse_outbound_share_link(line) else {
                continue;
            };
            candidates.push(outbound);
        }
        return Ok(candidates);
    }
    if allow_base64 && let Ok(decoded) = url::decode_base64_text(text) {
        let decoded =
            String::from_utf8(decoded).map_err(|_| ERR_UNSUPPORTED_SHARE_FORMAT.to_string())?;
        return parse_share_candidates(&decoded, false);
    }
    Err(ERR_UNSUPPORTED_SHARE_FORMAT.into())
}

fn convert_plaintext_share_text(links: &str) -> Result<Value, String> {
    let candidates = parse_share_candidates(links, true)?;
    let valid = filter_buildable_outbounds(candidates)?;
    marshal_share_config_json(&valid)
}

fn filter_buildable_outbounds(candidates: Vec<Value>) -> Result<Vec<Value>, String> {
    let mut valid = Vec::new();
    for candidate in candidates {
        if validate::validate_outbound(&candidate).is_ok() {
            valid.push(candidate);
        }
    }
    if valid.is_empty() {
        return Err(ERR_NO_VALID_OUTBOUND.into());
    }
    Ok(valid)
}

fn marshal_share_config_json(candidates: &[Value]) -> Result<Value, String> {
    let mut outbounds = Vec::new();
    for source in candidates {
        let Some(projected) = project::project_share_outbound(source) else {
            continue;
        };
        if validate::validate_outbound(&projected).is_ok() {
            outbounds.push(projected);
        }
    }
    if outbounds.is_empty() {
        return Err(ERR_NO_VALID_OUTBOUND.into());
    }
    Ok(project::share_config_from_outbounds(outbounds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_UUID: &str = "12345678-abcd-abcd-abcd-123456789abc";
    const AGE_LINK: &str = "vless://12345678-abcd-abcd-abcd-123456789abc@example.com:443?encryption=none&security=tls&sni=example.com#AgeTest";

    fn convert_links(links: &str) -> Result<Value, String> {
        convert_share_links_to_xray_json(links, "")
    }

    fn outbounds(value: &Value) -> &Vec<Value> {
        value["outbounds"].as_array().expect("outbounds")
    }

    fn ss_user_b64(cipher: &str, password: &str) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        STANDARD.encode(format!("{cipher}:{password}"))
    }

    #[test]
    fn round_trips_xray_json() {
        let link = format!(
            "vless://{TEST_UUID}@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fp&host=cdn.example.com#tag1"
        );
        let original = convert_links(&link).unwrap();
        assert_eq!(outbounds(&original).len(), 1);
        let raw = serde_json::to_string(&original).unwrap();
        let again = convert_links(&raw).unwrap();
        assert_eq!(outbounds(&again).len(), 1);
        assert_eq!(
            original["outbounds"][0]["protocol"],
            again["outbounds"][0]["protocol"]
        );
    }

    #[test]
    fn xray_json_keeps_only_outbounds_and_filters_invalid() {
        let config = convert_links(
            r#"{
                "env": {"TEST_ENV": "value"},
                "log": {"loglevel": "debug"},
                "routing": {"rules": []},
                "dns": {"servers": ["8.8.8.8"]},
                "inbounds": [{"protocol": "http", "listen": "127.0.0.1", "port": 1080, "settings": {}}],
                "outbounds": [{"protocol": "trojan", "tag": "direct", "settings": {"address":"127.0.0.1","port":443,"password":"pw"}}],
                "policy": {"levels": {}},
                "metrics": {"tag": "metrics"},
                "stats": {},
                "fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}
            }"#,
        )
        .unwrap();
        assert_eq!(outbounds(&config).len(), 1);
        assert_eq!(outbounds(&config)[0]["tag"], "direct");
        assert!(config.as_object().unwrap().len() == 1);
    }

    #[test]
    fn rejects_invalid_documents_and_formats() {
        for input in ["{not json", "{", r#"{"outbounds":[]}"#] {
            let error = convert_links(input).unwrap_err();
            assert!(!error.is_empty());
        }
        assert_eq!(
            convert_links(r#"{"outbounds":null}"#).unwrap_err(),
            "invalid share JSON outbounds"
        );
        assert!(
            convert_links(r#"{"outbounds":[]}"#)
                .unwrap_err()
                .contains("no valid outbound")
        );
        assert_eq!(
            convert_links("not a subscription").unwrap_err(),
            "unsupported share format"
        );
    }

    #[test]
    fn filters_build_invalid_links_and_keeps_valid() {
        let links = format!(
            "vless://2418d087-648k-4990-86e8-19dca1d006d3@invalid-id.example:443?encryption=none&security=tls&sni=invalid-id.example&fp=chrome\n\
             vless://{TEST_UUID}@invalid-reality.example:443?encryption=none&security=reality&sni=invalid-reality.example&pbk=invalid&fp=chrome\n\
             vless://{TEST_UUID}@valid.example:443?encryption=none&security=tls&sni=valid.example&fp=chrome#Valid"
        );
        let config = convert_links(&links).unwrap();
        assert_eq!(outbounds(&config).len(), 1);
        assert_eq!(outbounds(&config)[0]["tag"], "Valid");
        assert!(outbounds(&config)[0].get("sendThrough").is_none());
        let invalid_only =
            "vless://2418d087-648k-4990-86e8-19dca1d006d3@invalid.example:443?encryption=none&security=tls&sni=invalid.example&fp=chrome"
                .to_string();
        assert_eq!(
            convert_links(&invalid_only).unwrap_err(),
            "no valid outbound found"
        );
    }

    #[test]
    fn base64_subscriptions_and_urlsafe() {
        let lines = format!(
            "trojan://secret@trojan.example.com:443?sni=trojan.example.com\nss://{}@ss.example.com:8388#ssn\nvmess://{TEST_UUID}@vm.example:443?encryption=auto&type=ws#VMessAEAD",
            ss_user_b64("aes-128-gcm", "pwd")
        );
        use base64::{
            Engine as _,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        for blob in [
            STANDARD.encode(lines.as_bytes()),
            URL_SAFE_NO_PAD.encode(
                format!("vless://{TEST_UUID}@10.0.0.1:443?encryption=none&security=none")
                    .as_bytes(),
            ),
        ] {
            let config = convert_links(&blob).unwrap();
            assert!(!outbounds(&config).is_empty());
            if blob.starts_with("dHJv") {
                assert_eq!(outbounds(&config).len(), 3);
                assert_eq!(outbounds(&config)[0]["protocol"], "trojan");
                assert_eq!(outbounds(&config)[1]["protocol"], "shadowsocks");
                assert_eq!(outbounds(&config)[2]["protocol"], "vmess");
            } else {
                assert_eq!(outbounds(&config)[0]["protocol"], "vless");
            }
        }
    }

    #[test]
    fn shadowsocks_plain_and_legacy_userinfo() {
        let password = "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI=";
        let link = format!(
            "ss://2022-blake3-aes-256-gcm:{}@192.168.100.1:8888#Example3",
            url::query_escape_spaces(password)
        );
        let config = convert_links(&link).unwrap();
        let settings = &outbounds(&config)[0]["settings"];
        assert_eq!(settings["method"], "2022-blake3-aes-256-gcm");
        assert_eq!(settings["password"], password);
        assert_eq!(settings["port"], 8888);

        let link = format!(
            "ss://{}@10.0.0.1:8388#frag",
            ss_user_b64("chacha20-ietf-poly1305", "mypass")
        );
        let config = convert_links(&link).unwrap();
        let settings = &outbounds(&config)[0]["settings"];
        assert_eq!(settings["method"], "chacha20-ietf-poly1305");
        assert_eq!(settings["password"], "mypass");
        assert_eq!(outbounds(&config)[0]["tag"], "frag");
    }

    #[test]
    fn plain_percent_encoded_shadowsocks_userinfo() {
        let link = "ss://aes-128-gcm:p%40ss%3Aword%2Fwith%2Bsymbols@ss.example.com:8388";
        let config = convert_links(link).unwrap();
        let settings = &outbounds(&config)[0]["settings"];
        assert_eq!(settings["method"], "aes-128-gcm");
        assert_eq!(settings["password"], "p@ss:word/with+symbols");
    }

    #[test]
    fn vless_ws_tls_and_reality_fields() {
        let link = format!(
            "vless://{TEST_UUID}@edge.example:443?encryption=none&type=ws&path=%2Fws&host=cdn.edge&security=tls&sni=edge.example&alpn=h2%2Ch3&fp=chrome&vcn=edge.example"
        );
        let config = convert_links(&link).unwrap();
        let stream = &outbounds(&config)[0]["streamSettings"];
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["wsSettings"]["path"], "/ws");
        assert_eq!(stream["wsSettings"]["host"], "cdn.edge");
        assert_eq!(stream["tlsSettings"]["serverName"], "edge.example");
        assert_eq!(stream["tlsSettings"]["fingerprint"], "chrome");
        assert_eq!(
            stream["tlsSettings"]["verifyPeerCertByName"],
            "edge.example"
        );
        assert_eq!(stream["tlsSettings"]["alpn"], json!(["h2", "h3"]));

        let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let link = format!(
            "vless://{TEST_UUID}@reality.example:443?encryption=none&security=reality&type=tcp&sni=reality.example&pbk={pbk}&sid=abcd&fp=chrome&spx=%2F"
        );
        let config = convert_links(&link).unwrap();
        let reality = &outbounds(&config)[0]["streamSettings"]["realitySettings"];
        assert_eq!(reality["password"], pbk);
        assert_eq!(reality["shortId"], "abcd");
        assert_eq!(reality["fingerprint"], "chrome");
        assert_eq!(reality["spiderX"], "/");
        assert!(reality.get("publicKey").is_none());
    }

    #[test]
    fn trojan_socks_vmess_and_other_transports() {
        let link = "trojan://tpw@trojan.host:4443?sni=trojan.host#tname";
        let config = convert_links(link).unwrap();
        assert_eq!(outbounds(&config)[0]["settings"]["password"], "tpw");
        assert_eq!(outbounds(&config)[0]["settings"]["port"], 4443);
        assert_eq!(
            outbounds(&config)[0]["streamSettings"]["tlsSettings"]["serverName"],
            "trojan.host"
        );

        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let u = STANDARD.encode("socksuser:sockspass");
        let link = format!("socks://{u}@127.0.0.1:1081#sk");
        let config = convert_links(&link).unwrap();
        assert_eq!(outbounds(&config)[0]["settings"]["user"], "socksuser");
        assert_eq!(outbounds(&config)[0]["settings"]["pass"], "sockspass");

        let link = format!(
            "vmess://{TEST_UUID}@vm.example:443?encryption=auto&type=tcp&headerType=http&path=%2Fpath1%2C%2Fpath2&host=h1%2Ch2"
        );
        let config = convert_links(&link).unwrap();
        assert_eq!(outbounds(&config)[0]["settings"]["id"], TEST_UUID);
        assert_eq!(outbounds(&config)[0]["settings"]["security"], "auto");
        let raw = &outbounds(&config)[0]["streamSettings"]["rawSettings"];
        assert_eq!(raw["header"]["type"], "http");
        assert_eq!(
            raw["header"]["request"]["path"],
            json!(["/path1", "/path2"])
        );
        assert_eq!(
            raw["header"]["request"]["headers"]["Host"],
            json!(["h1", "h2"])
        );

        for (query, field, check) in [
            ("type=kcp&headerType=srtp&seed=myseed", "kcpSettings", None),
            (
                "type=grpc&serviceName=svc&authority=auth.here&mode=multi",
                "grpcSettings",
                Some(("multiMode", json!(true))),
            ),
            (
                "type=httpupgrade&path=%2Fup&host=hu.host",
                "httpupgradeSettings",
                Some(("path", json!("/up"))),
            ),
        ] {
            let link = format!("vless://{TEST_UUID}@127.0.0.1:443?encryption=none&{query}");
            let config = convert_links(&link).unwrap();
            let stream = &outbounds(&config)[0]["streamSettings"];
            if let Some((key, value)) = check {
                assert_eq!(stream[field][key], value);
            } else {
                assert!(stream.get(field).is_none());
            }
        }

        let extra = r#"{"host":"xh.extra"}"#;
        let link = format!(
            "vless://{TEST_UUID}@xh.example:443?encryption=none&type=xhttp&path=%2Fx&host=xh.host&mode=stream-up&extra={}",
            url::query_escape_spaces(extra)
        );
        let config = convert_links(&link).unwrap();
        let xhttp = &outbounds(&config)[0]["streamSettings"]["xhttpSettings"];
        assert_eq!(xhttp["mode"], "stream-up");
        assert_eq!(xhttp["extra"]["host"], "xh.extra");
    }

    #[test]
    fn finalmask_query_and_multi_line_skips_bad() {
        let fm = r#"{"udp":[{"type":"noise","settings":{}}]}"#;
        let link = format!(
            "vless://{TEST_UUID}@127.0.0.1:443?encryption=none&type=tcp&fm={}",
            url::query_escape_spaces(fm)
        );
        let config = convert_links(&link).unwrap();
        let mask = &outbounds(&config)[0]["streamSettings"]["finalmask"]["udp"][0];
        assert_eq!(mask["type"], "noise");

        let bad = format!("vmess://{TEST_UUID}@bad.example:notaport?encryption=none");
        let good = format!("vless://{TEST_UUID}@127.0.0.1:443?encryption=none");
        let config = convert_links(&format!("{bad}\n\n{good}")).unwrap();
        assert_eq!(outbounds(&config).len(), 1);
        assert_eq!(outbounds(&config)[0]["protocol"], "vless");
    }

    #[test]
    fn tests_transport_field_round_trips_and_rejections() {
        for protocol in ["vmess", "vless"] {
            let link = format!("{protocol}://{TEST_UUID}@127.0.0.1:443?type=kcp&mtu=1350&tti=30");
            let config = convert_links(&link).unwrap();
            let kcp = &outbounds(&config)[0]["streamSettings"]["kcpSettings"];
            assert_eq!(kcp["mtu"], 1350);
            assert_eq!(kcp["tti"], 30);
            let exported =
                convert_xray_json_to_share_links(&serde_json::to_string(&config).unwrap()).unwrap();
            assert!(exported.contains("mtu=1350"));
            assert!(exported.contains("tti=30"));
        }
        let good = format!("vless://{TEST_UUID}@127.0.0.1:443");
        for query in [
            "type=kcp&mtu=abc",
            "type=kcp&mtu=-1",
            "type=kcp&mtu=4294967296",
            "type=kcp&mtu=20",
            "type=kcp&tti=9",
            "type=kcp&tti=1001",
            "type=kcp&tti=1.5",
            "type=grpc&mode=guna",
            "type=xhttp&extra=%7B",
            "type=xhttp&extra=123",
        ] {
            let bad = format!("vless://{TEST_UUID}@127.0.0.1:443?{query}");
            assert!(convert_links(&bad).is_err(), "{query}");
            let config = convert_links(&format!("{bad}\n{good}")).unwrap();
            assert_eq!(outbounds(&config).len(), 1, "{query}");
            assert_eq!(outbounds(&config)[0]["settings"]["address"], "127.0.0.1");
        }
    }

    #[test]
    fn finalmask_and_security_fields_round_trip() {
        let fm = r#"{"tcp":null,"udp":[{"type":"noise","settings":{"futureOption":{"enabled":false,"empty":null}}}],"quicParams":{"congestion":"bbr","debug":true,"bbrProfile":"conservative","brutalUp":"50 mbps","brutalDown":"100 mbps","brutalDisableLossCompensation":true,"initStreamReceiveWindow":65536,"maxStreamReceiveWindow":131072,"initConnectionReceiveWindow":262144,"maxConnectionReceiveWindow":524288,"maxIdleTimeout":45,"keepAlivePeriod":10,"disablePathMTUDiscovery":true,"disableChromeParrot":true,"disableGSO":true,"maxIncomingStreams":32,"disableStatelessReset":true}}"#;
        let original = format!(
            "vless://{TEST_UUID}@127.0.0.1:443?fm={}#Field%20test",
            url::query_escape_spaces(fm)
        );
        let raw = convert_links(&original).unwrap();
        let exported =
            convert_xray_json_to_share_links(&serde_json::to_string(&raw).unwrap()).unwrap();
        let query = url::ShareUrl::parse(&exported).unwrap().query_lenient();
        assert_eq!(
            serde_json::from_str::<Value>(&query.get("fm")).unwrap(),
            serde_json::from_str::<Value>(fm).unwrap()
        );
        let again = convert_links(&exported).unwrap();
        assert_eq!(
            serde_json::from_value::<Value>(raw).unwrap(),
            serde_json::from_value::<Value>(again).unwrap()
        );

        let query_string = "security=tls&fp=chrome&sni=tls.example&alpn=h2%2Chttp%2F1.1&ech=a%2Bb%2Fc%3D&pcs=0101010101010101010101010101010101010101010101010101010101010101&vcn=one.example".to_string();
        let link = format!("vless://{TEST_UUID}@127.0.0.1:443?{query_string}");
        let config = convert_links(&link).unwrap();
        let tls = &outbounds(&config)[0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["echConfigList"], "a+b/c=");
        assert_eq!(tls["alpn"], json!(["h2", "http/1.1"]));
    }

    #[test]
    fn default_sni_uses_remote_host() {
        for protocol in ["vmess", "vless"] {
            let link = format!(
                "{protocol}://{TEST_UUID}@remote.example:443?type=ws&host=cdn.example&security=tls"
            );
            let config = convert_links(&link).unwrap();
            assert_eq!(
                outbounds(&config)[0]["streamSettings"]["tlsSettings"]["serverName"],
                "remote.example"
            );
            let exported =
                convert_xray_json_to_share_links(&serde_json::to_string(&config).unwrap()).unwrap();
            let query = url::ShareUrl::parse(&exported).unwrap().query_lenient();
            assert_eq!(query.get("sni"), "remote.example");
        }
    }

    #[test]
    fn export_transport_aliases_and_errors() {
        for (name, stream, expect_type) in [
            (
                "tcp",
                r#"{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"path":["/a"],"headers":{"Host":["cdn.example"]}}}}}"#,
                "tcp",
            ),
            (
                "websocket",
                r#"{"network":"websocket","wsSettings":{"path":"/a","host":"cdn.example"}}"#,
                "ws",
            ),
            (
                "splithttp",
                r#"{"network":"splithttp","splithttpSettings":{"path":"/a","host":"cdn.example","mode":"stream-up","extra":{"futureOption":true}}}"#,
                "xhttp",
            ),
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":443,"id":"{TEST_UUID}","encryption":"none"}},"streamSettings":{stream}}}]}}"#
            );
            let text = convert_xray_json_to_share_links(&input).unwrap();
            let parsed = url::ShareUrl::parse(&text).unwrap();
            let query = parsed.query_lenient();
            assert_eq!(query.get("type"), expect_type, "{name}");
            if name != "splithttp" {
                assert_eq!(query.get("path"), "/a");
                assert_eq!(query.get("host"), "cdn.example");
            }
            assert!(convert_links(&text).is_ok());
        }
        for invalid in [
            r#"{"outbounds":[]}"#,
            r#"{"outbounds":[{"protocol":"shadowsocks"}]}"#,
            r#"{"outbounds":[{"protocol":"shadowsocks","settings":null}]}"#,
            r#"{"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#,
        ] {
            assert!(convert_xray_json_to_share_links(invalid).is_err());
        }
    }

    #[test]
    fn export_protocol_links_roundtrip() {
        let cases = [
            format!(
                "vless://{TEST_UUID}@127.0.0.1:443?encryption=none&security=tls&sni=r1.example&type=ws&path=%2Fr&host=h.r1"
            ),
            "trojan://trpass@127.0.0.1:443?sni=r2.example".into(),
            format!("ss://{}@127.0.0.1:8389", ss_user_b64("aes-128-gcm", "pw")),
            format!("vmess://{TEST_UUID}@127.0.0.1:443?encryption=none&type=tcp"),
            "socks://dTpw@127.0.0.1:1090".into(),
            "hy2://user:password@hy.example/?sni=hy.example#Hysteria2".into(),
        ];
        for link in cases {
            let cfg = convert_links(&link).unwrap();
            let out = serde_json::to_string(&cfg).unwrap();
            let text = convert_xray_json_to_share_links(&out).unwrap();
            assert!(!text.is_empty(), "{link}");
            let again = convert_links(&text).unwrap();
            assert_eq!(
                outbounds(&cfg)[0]["protocol"],
                outbounds(&again)[0]["protocol"]
            );
        }
    }

    #[test]
    fn export_kcp_ignores_seed_and_header() {
        let input = json!({
            "outbounds": [{
                "protocol":"vless",
                "settings":{"address":"127.0.0.1","port":443,"id":TEST_UUID,"encryption":"none"},
                "streamSettings":{
                    "network":"mkcp",
                    "kcpSettings":{"mtu":1350,"tti":30,"seed":"legacy-seed","header":{"type":"srtp"}}
                }
            }]
        });
        let link = convert_xray_json_to_share_links(&input.to_string()).unwrap();
        let query = url::ShareUrl::parse(&link).unwrap().query_lenient();
        assert_eq!(query.get("type"), "kcp");
        assert_eq!(query.get("mtu"), "1350");
        assert_eq!(query.get("tti"), "30");
        assert!(query.get("seed").is_empty());
        assert!(query.get("headerType").is_empty());
    }

    #[test]
    fn export_reality_public_key_and_ss2022() {
        let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let input = format!(
            r#"{{"outbounds":[{{"protocol":"vless","settings":{{"address":"127.0.0.1","port":443,"id":"{TEST_UUID}","encryption":"none"}},"streamSettings":{{"security":"reality","realitySettings":{{"fingerprint":"chrome","publicKey":"{pbk}"}}}}}}]}}"#
        );
        let text = convert_xray_json_to_share_links(&input).unwrap();
        let config = convert_links(&text).unwrap();
        assert_eq!(
            outbounds(&config)[0]["streamSettings"]["realitySettings"]["password"],
            pbk
        );

        let original = "ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example3";
        let config = convert_links(original).unwrap();
        let generated =
            convert_xray_json_to_share_links(&serde_json::to_string(&config).unwrap()).unwrap();
        assert_eq!(generated, original);
    }

    #[test]
    fn export_ignores_send_through_for_name() {
        let input =
            r#"{"outbounds":[{"protocol":"trojan","tag":"named-by-tag","sendThrough":"127.0.0.1","settings":{"address":"tag.example","port":443,"password":"pw"}}]}"#
                .to_string();
        let link = convert_xray_json_to_share_links(&input).unwrap();
        assert!(link.contains("#named-by-tag"));
    }

    #[test]
    fn hysteria2_import_and_roundtrip() {
        for (text, host, auth, port) in [
            ("hy2://password@example.com", "example.com", "password", 443),
            ("hysteria2://example.com/", "example.com", "", 443),
            (
                "hysteria2://user:p%3Aa%25ss%40word@example.com:8443/",
                "example.com",
                "user:p:a%ss@word",
                8443,
            ),
            (
                "hy2://a+b%2Bc%252B@example.com#Test%20%E6%B5%8B%E8%AF%95",
                "example.com",
                "a+b+c%2B",
                443,
            ),
            ("hy2://auth@[2001:db8::1]", "2001:db8::1", "auth", 443),
            (
                "hysteria2://auth@[2001:db8::2]:8443?sni=server.example",
                "2001:db8::2",
                "auth",
                8443,
            ),
        ] {
            let config = convert_links(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            let outbound = &outbounds(&config)[0];
            let settings = &outbound["settings"];
            let expected_address = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            assert_eq!(settings["address"], expected_address, "{text}");
            assert_eq!(settings["port"], port);
            assert_eq!(settings["version"], 2);
            assert_eq!(outbound["protocol"], "hysteria");
            assert_eq!(outbound["streamSettings"]["security"], "tls");
            let auth_value = outbound["streamSettings"]["hysteriaSettings"]
                .get("auth")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert_eq!(auth_value, auth, "{text}");
            let generated =
                convert_xray_json_to_share_links(&serde_json::to_string(&config).unwrap()).unwrap();
            assert!(generated.starts_with("hysteria2://"));
            let mut expected = config.clone();
            if expected["outbounds"][0].get("tag").is_none() {
                expected["outbounds"][0]["tag"] = Value::String("hysteria".into());
            }
            let again = convert_links(&generated).unwrap();
            assert_eq!(again, expected, "{text} -> {generated}");
        }
    }

    #[test]
    fn hysteria2_tls_and_mask_roundtrip() {
        for authority in ["example.com:443,5000-5002", "[2001:db8::1]:5000-5002"] {
            let input = format!(
                "hy2://auth@{authority}/?sni=server.example&obfs=salamander&obfs-password=pass%2Bword&hop-interval=5&fp=chrome&alpn=h3&ech=aGVsbG8%3D&pcs={}&vcn=server.example#Node",
                "ab".repeat(32)
            );
            let data = convert_links(&input).unwrap();
            let out = serde_json::to_string(&data).unwrap();
            let generated = convert_xray_json_to_share_links(&out).unwrap();
            assert!(generated.contains(&format!("@{authority}")), "{generated}");
            assert!(!generated.contains("fm="));
            assert!(!generated.contains("security="));
            assert!(!generated.contains("type="));
            let again = convert_links(&generated).unwrap();
            assert_eq!(data, again, "{input} -> {generated}");
        }
    }

    #[test]
    fn hysteria2_legacy_ports_and_bandwidth() {
        for key in ["ports", "mport"] {
            let input = format!("hy2://auth@host:443?{key}=5000-5002&up=50%20mbps&down=100%20mbps");
            let config = convert_links(&input).unwrap();
            let mask = &outbounds(&config)[0]["streamSettings"]["finalmask"];
            assert_eq!(mask["quicParams"]["brutalUp"], "50 mbps");
            assert_eq!(mask["udp"][0]["type"], "udphop");
            let generated =
                convert_xray_json_to_share_links(&serde_json::to_string(&config).unwrap()).unwrap();
            assert!(generated.contains("host:5000-5002"));
            assert!(!generated.contains("up="));
            assert!(!generated.contains("down="));
            assert!(!generated.contains("fm="));
            assert!(!generated.contains("security="));
        }
    }

    #[test]
    fn hysteria2_rejects_invalid_links_without_leaking_password() {
        let suffixes = [
            "",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:-1",
            "example.com:5002-5000",
            "example.com:443,",
            "example.com:443,,444",
            "example.com:env:PORT",
            "2001:db8::1",
            "[example.com]:443",
            "[2001:db8::1",
            "example.com/path",
            "example.com?insecure=1",
            "example.com?allowInsecure=true",
            "example.com?insecure=invalid",
            "example.com?insecure=0&insecure=1",
            "example.com?pinSHA256=abab",
            "example.com?insecure=1&pinSHA256=abab",
            "example.com?security=none",
            "example.com?security=reality",
            "example.com?obfs=gecko&obfs-password=secret",
            "example.com?obfs=salamander",
            "example.com?obfs=salamander&obfs-password=abc",
            "example.com?obfs-password=secret",
            "example.com?pcs=not-a-pin",
            "example.com?hop-interval=5",
            "example.com:443,444?hop-interval=0",
            "example.com:443,444?hop-interval=4",
            "example.com:443,444?hop-interval=no",
            "example.com:443,444?ports=445,446",
            "example.com?ports=443,444&mport=445,446",
            "example.com?ports=",
            "example.com?obfs=salamander&obfs-password=%zz",
            "example.com?up=not-bandwidth",
        ];
        for suffix in suffixes {
            let input = format!("hy2://private-password@{suffix}");
            let error = convert_links(&input).unwrap_err();
            assert!(!error.contains("private-password"), "{suffix}: {error}");
        }
        for value in ["0", "false"] {
            let input = format!("hy2://auth@host?insecure={value}");
            assert!(convert_links(&input).is_ok(), "{value}");
        }
    }

    #[test]
    fn hysteria2_subscriptions_keep_order() {
        let text = format!(
            "hy2://one@first.example#First\n{AGE_LINK}\nhy2://bad@bad.example?insecure=1\nhysteria2://last@last.example#Last"
        );
        use base64::{
            Engine as _,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        for input in [
            text.clone(),
            STANDARD.encode(text.as_bytes()),
            URL_SAFE_NO_PAD.encode(text.as_bytes()),
        ] {
            let config = convert_links(&input).unwrap();
            assert_eq!(outbounds(&config).len(), 3);
            assert_eq!(outbounds(&config)[0]["tag"], "First");
            assert_eq!(outbounds(&config)[1]["protocol"], "vless");
            assert_eq!(outbounds(&config)[2]["tag"], "Last");
        }
    }

    #[test]
    fn hysteria2_export_rejects_unrepresentable_settings() {
        let base = r#"{"protocol":"hysteria","settings":{"version":2,"address":"host","port":443},"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"auth"},"tlsSettings":{},"finalmask":null}}"#;
        type Mutation = Box<dyn Fn(&mut Value)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|o| {
                o["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
            }),
            Box::new(|o| {
                o["streamSettings"]["tlsSettings"]["disableSystemRoot"] = json!(true);
            }),
            Box::new(|o| {
                o["streamSettings"]["tlsSettings"]["minVersion"] = json!("1.3");
            }),
            Box::new(|o| {
                o["streamSettings"]["method"] = json!("ws");
            }),
            Box::new(|o| {
                o["streamSettings"]["finalmask"] = json!({"udp":[{"type":"noise"}]});
            }),
            Box::new(|o| {
                o["streamSettings"]["finalmask"] = json!({"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"100-200"}}]});
            }),
            Box::new(|o| {
                o["streamSettings"]["finalmask"] = json!({"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","interval":"30","remotePorts":"443,444"}}]});
            }),
            Box::new(|o| {
                o["streamSettings"]["finalmask"] = json!({"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","interval":"30","remotePorts":"443,444","sockopt":{}}}]});
            }),
        ];
        for mutate in mutations {
            let mut outbound: Value = serde_json::from_str(base).unwrap();
            mutate(&mut outbound);
            let config = json!({"outbounds":[outbound]});
            assert!(convert_xray_json_to_share_links(&config.to_string()).is_err());
        }
    }

    #[test]
    fn hysteria2_share_does_not_use_query_escaping_for_userinfo() {
        let data = convert_links("hy2://user%3Apassword%2B%25@example.com").unwrap();
        let text =
            convert_xray_json_to_share_links(&serde_json::to_string(&data).unwrap()).unwrap();
        let parsed = url::ShareUrl::parse(&text).unwrap();
        assert_eq!(parsed.user.as_ref().unwrap().username, "user:password+%");
    }

    #[test]
    fn age_subscription_conversion_and_errors() {
        use crate::age::encrypt_for_test;
        let pair = generate_age_key_pair("x25519").unwrap();
        let armored = encrypt_for_test(AGE_LINK.as_bytes(), &pair.public_key).unwrap();
        let config = convert_share_links_to_xray_json(&armored, &pair.secret_key).unwrap();
        assert_eq!(outbounds(&config).len(), 1);

        let encrypted_invalid = encrypt_for_test(b"not a subscription", &pair.public_key).unwrap();
        assert_eq!(
            convert_share_links_to_xray_json(&encrypted_invalid, &pair.secret_key).unwrap_err(),
            "decrypted subscription is unsupported"
        );
        assert_eq!(
            convert_share_links_to_xray_json(&armored, "").unwrap_err(),
            "missing age secret key"
        );
        assert_eq!(
            convert_share_links_to_xray_json(
                &armored,
                &generate_age_key_pair("x25519").unwrap().secret_key
            )
            .unwrap_err(),
            "unable to decrypt age subscription"
        );
    }

    #[test]
    fn age_subscription_decrypts_hybrid_and_preserves_valid_candidates() {
        use crate::age::encrypt_for_test;
        for key_type in ["x25519", "hybrid"] {
            let pair = generate_age_key_pair(key_type).unwrap();
            let plaintext = format!("{AGE_LINK}\nvless://secret-not-a-uuid@example.com:443");
            let armored = encrypt_for_test(plaintext.as_bytes(), &pair.public_key).unwrap();
            let config = convert_share_links_to_xray_json(&armored, &pair.secret_key).unwrap();
            assert_eq!(outbounds(&config).len(), 1);
        }
        let pair = generate_age_key_pair("x25519").unwrap();
        for input in [
            "vless://secret-not-a-uuid@example.com:443",
            r#"{"outbounds":"private-source"}"#,
            "hysteria2://private-password@hy.example:443?insecure=1",
            "hy2://private-password@hy.example:443?obfs=unsupported",
        ] {
            let armored = encrypt_for_test(input.as_bytes(), &pair.public_key).unwrap();
            let error = convert_share_links_to_xray_json(&armored, &pair.secret_key).unwrap_err();
            assert_eq!(error, "decrypted subscription is unsupported");
            assert!(!error.contains("private-password"));
        }
        let armored = encrypt_for_test(AGE_LINK.as_bytes(), &pair.public_key).unwrap();
        assert_eq!(
            convert_share_links_to_xray_json(&armored, "private-invalid-key").unwrap_err(),
            "invalid or unsupported age secret key"
        );
    }

    #[test]
    fn newline_fix_and_text_headers() {
        assert_eq!(fix_windows_return("a\r\nb\r\nc"), "a\nb\nc");
        let good = format!("vless://{TEST_UUID}@127.0.0.1:443?encryption=none");
        let text = format!(
            "Subscription export\n# generated by a client\n\nupdated: today\nnodes:\n---\n{good}"
        );
        let config = convert_links(&text).unwrap();
        assert_eq!(outbounds(&config).len(), 1);
        let bad = format!("vmess://{TEST_UUID}@bad.example:notaport?encryption=none");
        let error = convert_links(&format!("Subscription export\n{bad}")).unwrap_err();
        assert!(error.contains("no valid outbound found"));
    }

    #[test]
    fn malformed_documents_do_not_leak_sources() {
        for input in [
            r#"{"outbounds":["#,
            r#"{"outbounds":"private-source"}"#,
            r#"{"outbounds":null}"#,
            "proxies: [",
            "proxies: private-source",
            "not a subscription",
        ] {
            let error = convert_links(input).unwrap_err();
            assert!(!error.contains("private-source"));
        }
    }
    #[test]
    fn native_json_preserves_hysteria_port_hopping_fields() {
        let input = r#"{
            "outbounds": [{
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "host", "port": 443},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "tlsSettings": {"serverName": "example.com", "fingerprint": "chrome"},
                    "hysteriaSettings": {"version": 2, "auth": "auth"},
                    "finalmask": {
                        "quicParams": {"congestion": "brutal", "brutalUp": "50 mbps", "brutalDown": "100 mbps"},
                        "udp": [{"type": "udphop", "settings": {"mode": "intervalRemote", "remotePorts": "20000-40000", "interval": "30"}}]
                    }
                }
            }]
        }"#;
        let raw = convert_links(input).unwrap();
        let outbound = &outbounds(&raw)[0];
        let stream = &outbound["streamSettings"];
        let final_mask = &stream["finalmask"];
        assert!(final_mask["quicParams"].get("udpHop").is_none());
        assert_eq!(final_mask["udp"][0]["type"], "udphop");
        let hop = &final_mask["udp"][0]["settings"];
        assert_eq!(hop["mode"], "intervalRemote");
        assert_eq!(hop["remotePorts"], "20000-40000");
        assert_eq!(hop["interval"], "30");
    }

    #[test]
    fn base64_encoded_json_config_is_parsed() {
        let raw = convert_links(&format!(
            "vless://{TEST_UUID}@127.0.0.1:443?encryption=none"
        ))
        .unwrap();
        let encoded = {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            STANDARD.encode(serde_json::to_vec(&raw).unwrap())
        };
        let again = convert_links(&encoded).unwrap();
        assert_eq!(outbounds(&again).len(), 1);
        assert_eq!(outbounds(&again)[0]["protocol"], "vless");
    }

    #[test]
    fn kcp_fields_round_trip_all_variants() {
        for protocol in ["vmess", "vless"] {
            for params in ["", "&mtu=1350", "&tti=30", "&mtu=1350&tti=30"] {
                let original = format!("{protocol}://{TEST_UUID}@127.0.0.1:443?type=kcp{params}#k");
                let config = convert_links(&original).unwrap();
                let stream = &outbounds(&config)[0]["streamSettings"];
                if params.is_empty() {
                    assert!(stream.get("kcpSettings").is_none());
                } else {
                    let kcp = &stream["kcpSettings"];
                    if params.contains("mtu=") {
                        assert_eq!(kcp["mtu"], 1350);
                    } else {
                        assert!(kcp.get("mtu").is_none());
                    }
                    if params.contains("tti=") {
                        assert_eq!(kcp["tti"], 30);
                    } else {
                        assert!(kcp.get("tti").is_none());
                    }
                }
                let exported = convert_xray_json_to_share_links(&config.to_string()).unwrap();
                let query = url::ShareUrl::parse(&exported).unwrap().query_lenient();
                assert_eq!(query.get("type"), "kcp");
                if params.contains("mtu=") {
                    assert_eq!(query.get("mtu"), "1350");
                } else {
                    assert!(query.get("mtu").is_empty());
                }
                if params.contains("tti=") {
                    assert_eq!(query.get("tti"), "30");
                } else {
                    assert!(query.get("tti").is_empty());
                }
                let again = convert_links(&exported).unwrap();
                assert_eq!(
                    outbounds(&config)[0]["protocol"],
                    outbounds(&again)[0]["protocol"]
                );
            }
        }
    }

    #[test]
    fn xhttp_extra_preserves_large_numbers_and_nested_content() {
        const EXTRA: &str = r#"{
            "headers":{"X-Test":"a + b / c"},"noGRPCHeader":true,
            "downloadSettings":{"network":"xhttp","xhttpSettings":{"path":"/download","headers":{"X-Download":"yes"}}},
            "futureOption":{"number":9007199254740993,"empty":null,"enabled":false}
        }"#;
        for protocol in ["vmess", "vless"] {
            let query = format!(
                "type=xhttp&host=cdn.example&path=%2Fpath%20with%20%2B%20space&mode=stream-up&extra={}",
                url::query_escape_spaces(EXTRA)
            );
            let link = format!("{protocol}://{TEST_UUID}@127.0.0.1:443?{query}#Field%20test");
            let config = convert_links(&link).unwrap();
            let extra = &outbounds(&config)[0]["streamSettings"]["xhttpSettings"]["extra"];
            assert_eq!(extra["futureOption"]["number"], 9007199254740993u64);
            let exported = convert_xray_json_to_share_links(&config.to_string()).unwrap();
            let parsed = url::ShareUrl::parse(&exported).unwrap();
            let query = parsed.query_lenient();
            assert_eq!(query.get("path"), "/path with + space");
            assert_eq!(
                serde_json::from_str::<Value>(&query.get("extra")).unwrap(),
                serde_json::from_str::<Value>(EXTRA).unwrap()
            );
            assert!(query.get("extra").contains("9007199254740993"));
            assert!(!exported.contains('+'));
            let again = convert_links(&exported).unwrap();
            assert_eq!(config, again, "{protocol}");
        }
    }

    #[test]
    fn share_security_fields_round_trip() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let pbk = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let pqv = URL_SAFE_NO_PAD.encode([0u8; 1952]);
        let pcs = format!("{},{}", "01".repeat(32), "02".repeat(32));
        let tls_query = [
            ("security", "tls".to_owned()),
            ("fp", "chrome".into()),
            ("sni", "tls.example".into()),
            ("alpn", "h2,http/1.1".into()),
            ("ech", "config+with/padding=".into()),
            ("pcs", pcs.clone()),
            ("vcn", "one.example,two.example".into()),
        ];
        let encode_pairs = |pairs: &[(&str, String)]| {
            pairs
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{}={}",
                        url::query_escape_spaces(key),
                        url::query_escape_spaces(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("&")
        };
        let link = format!(
            "vless://{TEST_UUID}@127.0.0.1:443?{}#tls",
            encode_pairs(&tls_query)
        );
        let config = convert_links(&link).unwrap();
        let tls = &outbounds(&config)[0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["fingerprint"], "chrome");
        assert_eq!(tls["serverName"], "tls.example");
        assert_eq!(tls["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(tls["echConfigList"], "config+with/padding=");
        assert_eq!(tls["pinnedPeerCertSha256"], pcs);
        assert_eq!(tls["verifyPeerCertByName"], "one.example,two.example");
        let exported = convert_xray_json_to_share_links(&config.to_string()).unwrap();
        let query = url::ShareUrl::parse(&exported).unwrap().query_lenient();
        for (key, value) in tls_query {
            assert_eq!(query.get(key), value, "{key}");
        }
        assert_eq!(convert_links(&exported).unwrap(), config);

        let reality_query = [
            ("security", "reality".to_owned()),
            ("fp", "chrome".into()),
            ("sni", "reality.example".into()),
            ("pbk", pbk.clone()),
            ("sid", "abcd".into()),
            ("pqv", pqv.clone()),
            ("spx", "/path?key=a + b".into()),
            ("flow", "xtls-rprx-vision".into()),
            ("type", "tcp".into()),
        ];
        let link = format!(
            "vless://{TEST_UUID}@127.0.0.1:443?{}#reality",
            encode_pairs(&reality_query)
        );
        let config = convert_links(&link).unwrap();
        let outbound = &outbounds(&config)[0];
        assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
        let reality = &outbound["streamSettings"]["realitySettings"];
        assert_eq!(reality["password"], pbk);
        assert_eq!(reality["shortId"], "abcd");
        assert_eq!(reality["mldsa65Verify"], pqv);
        assert_eq!(reality["spiderX"], "/path?key=a + b");
        let exported = convert_xray_json_to_share_links(&config.to_string()).unwrap();
        let query = url::ShareUrl::parse(&exported).unwrap().query_lenient();
        for (key, value) in reality_query {
            assert_eq!(query.get(key), value, "{key}");
        }
        assert_eq!(convert_links(&exported).unwrap(), config);
    }

    #[test]
    fn json_projection_keeps_supported_fields_and_drops_others() {
        let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let input = format!(
            r#"{{
                "log": {{"loglevel": "warning"}},
                "outbounds": [
                    {{"protocol": "freedom", "settings": {{}}}},
                    {{"protocol": "vless", "settings": {{"address": "drop.example", "port": 443, "id": "{TEST_UUID}", "encryption": "none"}}, "streamSettings": {{"network": "quic", "security": "tls", "tlsSettings": {{"fingerprint": "chrome"}}}}}},
                    {{"protocol": "vless", "settings": {{"address": "drop.example", "port": 443, "id": "{TEST_UUID}", "encryption": "none"}}, "streamSettings": {{"network": "raw", "security": "xtls"}}}},
                    {{
                        "protocol": "VLESS",
                        "sendThrough": "127.0.0.1",
                        "tag": "Node name",
                        "settings": {{"address": "example.com", "port": 443, "id": "{TEST_UUID}", "flow": "", "encryption": "none", "level": 1, "email": "drop@example.com", "seed": "drop"}},
                        "streamSettings": {{
                            "address": "drop.example", "port": 8443,
                            "network": "splithttp", "security": "REALITY",
                            "xhttpSettings": {{"host": "cdn.example.com", "path": "/xhttp", "mode": "stream-up", "headers": {{"X-Drop": "yes"}}, "extra": {{"maxConcurrency": "1-2", "empty": null}}}},
                            "realitySettings": {{"show": false, "target": null, "dest": null, "serverNames": null, "privateKey": "", "serverName": "example.com", "fingerprint": "chrome", "password": "", "publicKey": "{pbk}", "shortId": "abcd", "spiderX": "/"}},
                            "sockopt": {{"dialerProxy": "drop"}}
                        }},
                        "mux": {{"enabled": true}}, "targetStrategy": "UseIP"
                    }}
                ]
            }}"#
        );
        let config = convert_links(&input).unwrap();
        let expected = json!({
            "outbounds": [{
                "protocol": "vless",
                "sendThrough": "127.0.0.1",
                "tag": "Node name",
                "settings": {"address": "example.com", "port": 443, "id": TEST_UUID, "encryption": "none"},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "xhttpSettings": {"host": "cdn.example.com", "path": "/xhttp", "mode": "stream-up", "extra": {"maxConcurrency": "1-2", "empty": null}},
                    "realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "password": pbk, "shortId": "abcd", "spiderX": "/"}
                }
            }]
        });
        assert_eq!(config, expected);
    }
}
