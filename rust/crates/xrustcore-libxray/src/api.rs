//! libXray invoke API v3 envelope and dispatch (`invoke.go`, `invoke_model.go`).

pub mod model;

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::{geo, nodep, share, xray, xray::PingBatchItem};
use model::{
    ConvertShareLinksToXrayJsonRequest, ConvertXrayJsonToShareLinksRequest,
    ConvertXrayJsonToShareLinksResponse, CountGeoDataRequest, DecodeSubscriptionTextRequest,
    DecodeSubscriptionTextResponse, GenerateAgeKeyPairRequest, GenerateAgeKeyPairResponse,
    GetFreePortsRequest, GetFreePortsResponse, GetXrayStateResponse, InvokeResponse,
    PingBatchItemRequest, PingBatchItemResponse, PingBatchRequest, PingBatchResponse,
    RunXrayRequest, TestXrayRequest, XrayVersionResponse,
};

pub const API_VERSION: i32 = 3;
const MAX_INVOKE_JSON_SIZE_MIB: usize = 16;
pub const MAX_INVOKE_JSON_BYTES: usize = MAX_INVOKE_JSON_SIZE_MIB * 1024 * 1024;
const FAILED_ENCODE_RESPONSE: &str =
    r#"{"success":false,"data":null,"error":"failed to encode response"}"#;

/// Executes a libXray API v3 request and returns the response JSON envelope.
pub fn invoke(request_json: &str) -> String {
    if request_json.len() > MAX_INVOKE_JSON_BYTES {
        return encode_invoke_failure(&invoke_size_limit_message("request"));
    }
    let request = match parse_request(request_json) {
        Ok(request) => request,
        Err(error) => return encode_invoke_response(Value::Null, Some(error)),
    };
    if request.api_version != i64::from(API_VERSION) {
        return encode_invoke_response(Value::Null, Some("unsupported apiVersion".into()));
    }
    match dispatch(&request.method, &request.payload) {
        Ok(data) => encode_invoke_response(data, None),
        Err(error) => encode_invoke_response(Value::Null, Some(error)),
    }
}

struct ParsedRequest {
    api_version: i64,
    method: String,
    payload: Option<Value>,
}

fn parse_request(request_json: &str) -> Result<ParsedRequest, String> {
    let value: Value = serde_json::from_str(request_json)
        .map_err(|error| go_json_parse_error(request_json, error))?;
    match value {
        Value::Null => Ok(ParsedRequest {
            api_version: 0,
            method: String::new(),
            payload: None,
        }),
        Value::Object(map) => {
            let api_version = match get_ci(&map, "apiVersion") {
                None | Some(Value::Null) => 0,
                Some(Value::Number(number)) => number.as_i64().ok_or_else(|| {
                    go_type_error("LibXrayInvokeRequest", "apiVersion", "int", number_value())
                })?,
                Some(other) => {
                    return Err(go_type_error(
                        "LibXrayInvokeRequest",
                        "apiVersion",
                        "int",
                        go_kind(other),
                    ));
                }
            };
            let method = match get_ci(&map, "method") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(method)) => method.clone(),
                Some(other) => {
                    return Err(go_type_error(
                        "LibXrayInvokeRequest",
                        "method",
                        "string",
                        go_kind(other),
                    ));
                }
            };
            let payload = get_ci(&map, "payload")
                .filter(|value| !value.is_null())
                .cloned();
            Ok(ParsedRequest {
                api_version,
                method,
                payload,
            })
        }
        other => Err(format!(
            "json: cannot unmarshal {} into Go value of type libXray.LibXrayInvokeRequest",
            go_kind(&other)
        )),
    }
}

fn number_value() -> &'static str {
    "number"
}

fn go_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn go_type_error(struct_name: &str, field: &str, expected: &str, found: &str) -> String {
    format!(
        "json: cannot unmarshal {found} into Go struct field {struct_name}.{field} of type {expected}"
    )
}

fn go_json_parse_error(input: &str, error: serde_json::Error) -> String {
    let message = error.to_string();
    if message.contains("EOF while parsing") || input.trim().is_empty() {
        return "unexpected end of JSON input".into();
    }
    let line = error.line();
    let column = error.column();
    let offending = || -> Option<char> {
        let row = input.split('\n').nth(line.saturating_sub(1))?;
        row.chars().nth(column.saturating_sub(1))
    };
    if message.starts_with("key must be a string") {
        if let Some(ch) = offending() {
            return format!(
                "invalid character {} looking for beginning of object key string",
                go_quote_char(ch)
            );
        }
    } else if message.starts_with("expected value") || message.starts_with("expected ident") {
        if let Some(ch) = offending() {
            return format!(
                "invalid character {} looking for beginning of value",
                go_quote_char(ch)
            );
        }
        return "unexpected end of JSON input".into();
    } else if message.starts_with("trailing characters") {
        if let Some(ch) = offending() {
            return format!(
                "invalid character {} after top-level value",
                go_quote_char(ch)
            );
        }
    } else if (message.starts_with("expected `:`)") || message.starts_with("expected `:`"))
        && let Some(ch) = offending()
    {
        return format!("invalid character {} after object key", go_quote_char(ch));
    }
    message
}

fn go_quote_char(ch: char) -> String {
    match ch {
        '\'' => "'\\''".into(),
        '\n' => "'\\n'".into(),
        '\r' => "'\\r'".into(),
        '\t' => "'\\t'".into(),
        other => format!("'{other}'"),
    }
}

fn get_ci<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

fn dispatch(method: &str, payload: &Option<Value>) -> Result<Value, String> {
    match method {
        "getFreePorts" => {
            let request: GetFreePortsRequest = decode_payload(payload)?;
            let ports = nodep::get_free_ports(request.count, &request.exclude_ports)?;
            to_value(&GetFreePortsResponse { ports })
        }
        "decodeSubscriptionText" => {
            let request: DecodeSubscriptionTextRequest = decode_payload(payload)?;
            let secret_key = request
                .age
                .as_ref()
                .map(|age| age.secret_key.as_str())
                .unwrap_or("");
            let text = share::decode_subscription_text(&request.text, secret_key)?;
            to_value(&DecodeSubscriptionTextResponse { text })
        }
        "convertShareLinksToXrayJson" => {
            let request: ConvertShareLinksToXrayJsonRequest = decode_payload(payload)?;
            let secret_key = request
                .age
                .as_ref()
                .map(|age| age.secret_key.as_str())
                .unwrap_or("");
            share::convert_share_links_to_xray_json(&request.text, secret_key)
        }
        "convertXrayJsonToShareLinks" => {
            let request: ConvertXrayJsonToShareLinksRequest = decode_payload(payload)?;
            let links = share::convert_xray_json_to_share_links(&request.xray_json)?;
            to_value(&ConvertXrayJsonToShareLinksResponse { links })
        }
        "generateAgeKeyPair" => {
            let request: GenerateAgeKeyPairRequest = decode_payload(payload)?;
            let pair = share::generate_age_key_pair(&request.key_type)?;
            to_value(&GenerateAgeKeyPairResponse {
                secret_key: pair.secret_key,
                public_key: pair.public_key,
            })
        }
        "countGeoData" => {
            let request: CountGeoDataRequest = decode_payload(payload)?;
            if request.dat_dir.is_empty() {
                return Err("missing datDir".into());
            }
            geo::count_geo_data(&request.dat_dir, &request.name, &request.geo_type)?;
            Ok(json!({}))
        }
        "pingBatch" => {
            let request: PingBatchRequest = decode_payload(payload)?;
            let items: Vec<PingBatchItem> = request
                .configs
                .iter()
                .map(|config: &PingBatchItemRequest| PingBatchItem {
                    xray_json: config.xray_json.clone(),
                    outbound_tag: config.outbound_tag.clone(),
                })
                .collect();
            let results = xray::ping_batch(&items, request.timeout, &request.url)?;
            let response_results: Vec<PingBatchItemResponse> =
                results.into_iter().map(Into::into).collect();
            to_value(&PingBatchResponse {
                results: response_results,
            })
        }
        "testXray" => {
            let request: TestXrayRequest = decode_payload(payload)?;
            xray::test_xray(&request.xray_json)?;
            Ok(json!({}))
        }
        "runXray" => {
            let request: RunXrayRequest = decode_payload(payload)?;
            xray::run_xray(&request.xray_json)?;
            Ok(json!({}))
        }
        "stopXray" => {
            xray::stop_xray()?;
            Ok(json!({}))
        }
        "xrayVersion" => to_value(&XrayVersionResponse {
            version: xray::xray_version(),
        }),
        "getXrayState" => to_value(&GetXrayStateResponse {
            running: xray::get_xray_state(),
        }),
        _ => Err("unknown method".into()),
    }
}

fn decode_payload<T: DeserializeOwned + Default>(payload: &Option<Value>) -> Result<T, String> {
    let Some(value) = payload else {
        return Ok(T::default());
    };
    if value.is_null() {
        return Ok(T::default());
    }
    if !value.is_object() {
        let model = std::any::type_name::<T>()
            .rsplit("::")
            .next()
            .unwrap_or("Request");
        return Err(format!(
            "json: cannot unmarshal {} into Go value of type libXray.{model}",
            go_kind(value)
        ));
    }
    let mut normalized = value.clone();
    strip_null_object_fields(&mut normalized);
    serde_json::from_value(normalized).map_err(sanitize_payload_error)
}

fn sanitize_payload_error(error: serde_json::Error) -> String {
    let message = error.to_string();
    let message_no_location = message.split(" at line ").next().unwrap_or(&message);
    if let Some(rest) = message_no_location.strip_prefix("invalid type: ") {
        let (found, expected) = rest.split_once(", expected ").unwrap_or((rest, ""));
        let found_kind = found.split_whitespace().next().unwrap_or(found);
        let go_kind = match found_kind {
            "string" => "string",
            "integer" | "floating" => "number",
            "boolean" => "bool",
            "sequence" => "array",
            "map" => "object",
            "null" => "null",
            other => other,
        };
        return format!("json: cannot unmarshal {go_kind} into Go value of type {expected}");
    }
    if let Some(rest) = message_no_location.strip_prefix("invalid value: ") {
        let found = rest
            .split_once(", expected ")
            .map_or(rest, |(found, _)| found);
        let found_kind = found.split_whitespace().next().unwrap_or(found);
        let go_kind = match found_kind {
            "integer" | "floating" => "number",
            other => other,
        };
        return format!("json: cannot unmarshal {go_kind} into Go value");
    }
    format!("json: {message_no_location}")
}

fn strip_null_object_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, value| !value.is_null());
            for value in map.values_mut() {
                strip_null_object_fields(value);
            }
        }
        Value::Array(values) => {
            for value in values {
                strip_null_object_fields(value);
            }
        }
        _ => {}
    }
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

fn encode_invoke_response(data: Value, error: Option<String>) -> String {
    let success = error.is_none();
    let response = InvokeResponse {
        success,
        data: if success { data } else { Value::Null },
        error: error.unwrap_or_default(),
    };
    let Ok(raw) = serde_json::to_string(&response) else {
        return FAILED_ENCODE_RESPONSE.into();
    };
    let raw = escape_go_json_html(raw);
    if raw.len() > MAX_INVOKE_JSON_BYTES {
        return encode_invoke_failure(&invoke_size_limit_message("response"));
    }
    raw
}

fn encode_invoke_failure(message: &str) -> String {
    let response = InvokeResponse {
        success: false,
        data: Value::Null,
        error: message.to_owned(),
    };
    let Ok(raw) = serde_json::to_string(&response) else {
        return FAILED_ENCODE_RESPONSE.into();
    };
    escape_go_json_html(raw)
}

fn invoke_size_limit_message(kind: &str) -> String {
    format!("invoke {kind} exceeds the {MAX_INVOKE_JSON_SIZE_MIB} MiB size limit")
}

/// Go `encoding/json` escapes HTML-significant characters and JS line
/// separators inside strings by default.  The escaped bytes are part of the
/// 16 MiB response envelope limit.
fn escape_go_json_html(input: String) -> String {
    if !input
        .chars()
        .any(|ch| matches!(ch, '<' | '>' | '&' | '\u{2028}' | '\u{2029}'))
    {
        return input;
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::model::*;
    use super::*;

    fn parse_response(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn invoke_payload(method: &str, payload: Value) -> Value {
        let request = json!({
            "apiVersion": 3,
            "method": method,
            "payload": payload,
        });
        parse_response(&invoke(&request.to_string()))
    }

    #[test]
    fn response_shape_and_api_version_validation() {
        let response = parse_response(&invoke(r#"{"apiVersion":3,"method":"xrayVersion"}"#));
        assert!(response["success"].as_bool().unwrap());
        assert!(response.get("error").is_some());
        assert_eq!(response["error"], "");
        assert!(!response["data"]["version"].as_str().unwrap().is_empty());
        let raw = invoke(r#"{"apiVersion":3,"method":"xrayVersion"}"#);
        assert!(raw.starts_with(r#"{"success":true,"data":"#));
        assert!(raw.ends_with(r#","error":""}"#));

        for bad in [
            r#"{"method":"xrayVersion"}"#,
            r#"{"apiVersion":2,"method":"xrayVersion"}"#,
            r#"{"apiVersion":4,"method":"xrayVersion"}"#,
        ] {
            let response = parse_response(&invoke(bad));
            assert!(!response["success"].as_bool().unwrap());
            assert!(response["data"].is_null());
            assert_eq!(response["error"], "unsupported apiVersion");
        }
        let response = parse_response(&invoke(r#"{"apiVersion":3,"method":"nope"}"#));
        assert_eq!(response["error"], "unknown method");
        assert!(response["data"].is_null());
        let response = parse_response(&invoke("{not json"));
        assert_eq!(
            response["error"],
            "invalid character 'n' looking for beginning of object key string"
        );
        assert!(response["data"].is_null());
        let response = parse_response(&invoke(
            r#"{"apiVersion":3,"method":"runXray","payload":"invalid"}"#,
        ));
        assert_eq!(
            response["error"],
            "json: cannot unmarshal string into Go value of type libXray.RunXrayRequest"
        );
        assert!(response["data"].is_null());
        for method in [
            "ping",
            "runXrayFromJson",
            "deriveAgePublicKey",
            "checkRoute",
        ] {
            let response = parse_response(&invoke(&format!(
                r#"{{"apiVersion":3,"method":"{method}","payload":{{}}}}"#
            )));
            assert_eq!(response["error"], "unknown method");
        }
    }

    #[test]
    fn request_and_response_size_limits() {
        let oversized = " ".repeat(MAX_INVOKE_JSON_BYTES + 1);
        let response = parse_response(&invoke(&oversized));
        assert_eq!(
            response["error"],
            "invoke request exceeds the 16 MiB size limit"
        );
        assert!(response["data"].is_null());

        let data = Value::String("x".repeat(MAX_INVOKE_JSON_BYTES));
        let response = parse_response(&encode_invoke_response(data, None));
        assert_eq!(
            response["error"],
            "invoke response exceeds the 16 MiB size limit"
        );
        assert!(response["data"].is_null());
    }

    #[test]
    fn go_html_escaping_can_overflow_response_limit() {
        let escaped = escape_go_json_html(r#"{"text":"<&>"}"#.to_string());
        assert_eq!(escaped, r#"{"text":"\u003c\u0026\u003e"}"#);
        let data = json!({"text": "<".repeat(3 * 1024 * 1024)});
        let response = parse_response(&encode_invoke_response(data, None));
        assert_eq!(
            response["error"],
            "invoke response exceeds the 16 MiB size limit"
        );
    }

    #[test]
    fn decode_subscription_preserves_whole_document() {
        let config = r#"{"remarks":"完整配置","outbounds":[{"tag":"proxy","protocol":"future-protocol"}],"dns":{"servers":["fakedns"]}}"#;
        for text in ["", config, "not JSON"] {
            let response = invoke_payload("decodeSubscriptionText", json!({"text": text}));
            assert!(response["success"].as_bool().unwrap());
            let data = response["data"].as_object().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(response["data"]["text"], text);
        }
        let failed = invoke_payload(
            "decodeSubscriptionText",
            json!({"text":"-----BEGIN AGE ENCRYPTED FILE-----\ninvalid"}),
        );
        assert!(!failed["success"].as_bool().unwrap());
        assert!(failed["data"].is_null());
        assert!(!failed["error"].as_str().unwrap().is_empty());
        let failed = invoke_payload("decodeSubscriptionText", json!({"text":["bad"]}));
        assert!(!failed["success"].as_bool().unwrap());
        assert!(failed["data"].is_null());
    }

    #[test]
    fn get_free_ports_shape_and_validation() {
        let response = invoke_payload(
            "getFreePorts",
            json!({"count":2,"excludePorts":[18587,9000,18587]}),
        );
        assert!(response["success"].as_bool().unwrap());
        let ports = response["data"]["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_ne!(ports[0], ports[1]);
        for port in ports {
            let port = port.as_u64().unwrap();
            assert!(port != 18587 && port != 9000);
        }
        let response = invoke_payload("getFreePorts", json!({"count":1,"excludePorts":[0]}));
        assert!(!response["success"].as_bool().unwrap());
        assert!(response["data"].is_null());
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("excluded port")
        );
        let response = invoke_payload("getFreePorts", json!({"count":1,"excludePorts":["18587"]}));
        assert!(!response["success"].as_bool().unwrap());
        let response = invoke_payload("getFreePorts", json!({"count":0}));
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"], json!({}));
    }

    #[test]
    fn payload_decode_errors_and_no_data_shapes() {
        let _lock = crate::xray::test_lock();
        let response = parse_response(&invoke(
            r#"{"apiVersion":3,"method":"runXray","payload":"invalid"}"#,
        ));
        assert!(!response["success"].as_bool().unwrap());
        assert!(response["data"].is_null());
        assert!(!response["error"].as_str().unwrap().is_empty());

        let response = invoke_payload("stopXray", Value::Null);
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"], json!({}));
        let response = invoke_payload("runXray", json!({"xrayJson":"not JSON"}));
        assert!(!response["success"].as_bool().unwrap());
        assert!(response["data"].is_null());
        assert!(!response["error"].as_str().unwrap().is_empty());
        let response = invoke_payload(
            "testXray",
            json!({
                "xrayJson": r#"{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}"#
            }),
        );
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"], json!({}));
        let response = invoke_payload("countGeoData", json!({"name":"geoip","geoType":"ip"}));
        assert_eq!(response["error"], "missing datDir");
        assert!(response["data"].is_null());
        let response = invoke_payload(
            "countGeoData",
            json!({"name":"geoip","geoType":"bad","datDir":"/tmp"}),
        );
        assert_eq!(response["error"], "wrong geoType: bad");
    }

    #[test]
    fn convert_share_links_response_shape_and_errors() {
        let valid = "vless://12345678-abcd-abcd-abcd-123456789abc@127.0.0.1:443?encryption=none&security=tls&sni=example.com#Valid";
        let response = invoke_payload(
            "convertShareLinksToXrayJson",
            json!({"text": format!("{valid}\nvless://bad@example.com:443")}),
        );
        assert!(response["success"].as_bool().unwrap());
        let root = response["data"].as_object().unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(response["data"]["outbounds"].as_array().unwrap().len(), 1);
        for text in [
            "vless://bad@example.com:443",
            r#"{"outbounds":[]}"#,
            r#"{"outbounds":"#,
            "-----BEGIN AGE ENCRYPTED FILE-----\ninvalid",
        ] {
            let response = invoke_payload("convertShareLinksToXrayJson", json!({"text": text}));
            assert!(!response["success"].as_bool().unwrap(), "{text}");
            assert!(response["data"].is_null());
            assert!(!response["error"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn convert_xray_json_to_links_shape_and_errors() {
        let input = r#"{"outbounds":[{"protocol":"trojan","settings":{"address":"127.0.0.1","port":443,"password":"pw"}}]}"#;
        let response = invoke_payload("convertXrayJsonToShareLinks", json!({"xrayJson": input}));
        assert!(response["success"].as_bool().unwrap());
        assert!(
            response["data"]["links"]
                .as_str()
                .unwrap()
                .starts_with("trojan://pw@127.0.0.1:443")
        );
        let response = invoke_payload(
            "convertXrayJsonToShareLinks",
            json!({"xrayJson": r#"{"outbounds":[]}"#}),
        );
        assert!(!response["success"].as_bool().unwrap());
        assert!(response["data"].is_null());
    }

    #[test]
    fn age_generation_keeps_response_fields_and_failures_null_data() {
        for key_type in ["x25519", "hybrid"] {
            let response = invoke_payload("generateAgeKeyPair", json!({"keyType": key_type}));
            assert!(response["success"].as_bool().unwrap());
            assert!(!response["data"]["secretKey"].as_str().unwrap().is_empty());
            assert!(!response["data"]["publicKey"].as_str().unwrap().is_empty());
        }
        let response = invoke_payload("generateAgeKeyPair", json!({"keyType":"invalid"}));
        assert!(!response["success"].as_bool().unwrap());
        assert!(response["data"].is_null());
        assert_eq!(response["error"], "unsupported age key type");
    }

    #[test]
    fn count_geo_data_writes_json_and_returns_empty_object() {
        let dir = tempfile::tempdir().unwrap();
        let list = xrustcore_geodata::GeoSiteList {
            entry: vec![xrustcore_geodata::GeoSite {
                code: "TEST".into(),
                domain: vec![xrustcore_geodata::Domain {
                    r#type: xrustcore_geodata::domain::Type::Domain.into(),
                    value: "example.com".into(),
                    attribute: vec![xrustcore_geodata::domain::Attribute {
                        key: "ads".into(),
                        typed_value: None,
                    }],
                }],
            }],
        };
        use xrustcore_proto::Message;
        std::fs::write(dir.path().join("geosite.dat"), list.encode_to_vec()).unwrap();
        let response = invoke_payload(
            "countGeoData",
            json!({
                "name": "geosite",
                "geoType": "domain",
                "datDir": dir.path().to_str().unwrap()
            }),
        );
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"], json!({}));
        let output: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("geosite.json")).unwrap())
                .unwrap();
        assert_eq!(output["categoryCount"], 1);
        assert_eq!(output["ruleCount"], 1);
    }

    #[test]
    fn xray_state_and_version_models() {
        let _lock = crate::xray::test_lock();
        let response = invoke_payload("getXrayState", Value::Null);
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"], json!({"running":false}));
        let response = invoke_payload("xrayVersion", Value::Null);
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(
            response["data"]["version"].as_str().unwrap(),
            xray::xray_version()
        );
    }

    #[test]
    fn ping_batch_wire_shape_and_zero_delay() {
        let _lock = crate::xray::test_lock();
        let raw = serde_json::to_string(&PingBatchItemResponse {
            success: true,
            delay: 0,
            error: String::new(),
        })
        .unwrap();
        assert_eq!(raw, r#"{"success":true,"delay":0}"#);

        let response = invoke_payload(
            "pingBatch",
            json!({
                "configs": [{"xrayJson": "not JSON"}],
                "timeout": 1,
                "url": "https://example.com"
            }),
        );
        assert!(response["success"].as_bool().unwrap());
        let results = response["data"]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0]["success"].as_bool().unwrap());
        assert_eq!(results[0]["delay"], 10000);
        assert!(!results[0]["error"].as_str().unwrap().is_empty());

        let response = invoke_payload(
            "pingBatch",
            json!({"configs": [], "timeout": 1, "url": "https://example.com"}),
        );
        assert!(!response["success"].as_bool().unwrap());
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("configs are empty")
        );
        assert!(response["data"].is_null());
    }

    #[test]
    fn invoke_ignores_top_level_env_and_deserializes_null_fields() {
        let request = r#"{"apiVersion":3,"method":"getFreePorts","payload":{"count":1,"excludePorts":null},"env":{"XRAY_TEST":"bad"}}"#;
        let response = parse_response(&invoke(request));
        assert!(response["success"].as_bool().unwrap());
        let request =
            r#"{"apiVersion":3,"method":"decodeSubscriptionText","payload":{"text":null}}"#;
        let response = parse_response(&invoke(request));
        assert!(response["success"].as_bool().unwrap());
        assert_eq!(response["data"]["text"], "");
    }

    #[test]
    fn model_json_names_match_contract() {
        let request: LibXrayInvokeRequest =
            serde_json::from_str(r#"{"apiVersion":3,"method":"x","payload":{}}"#).unwrap();
        assert_eq!(request.api_version, 3);
        assert_eq!(request.method, "x");
        let value = serde_json::to_value(PingBatchItemResponse {
            success: false,
            delay: 10000,
            error: "e".into(),
        })
        .unwrap();
        assert_eq!(value["delay"], 10000);
        let value = serde_json::to_value(AgeDecryptConfig {
            secret_key: "AGE-SECRET-KEY-1X".into(),
        })
        .unwrap();
        assert_eq!(value, json!({"secretKey":"AGE-SECRET-KEY-1X"}));
    }
}
