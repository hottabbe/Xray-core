//! Share outbound projection ported from `share/marshal_share.go`.

use serde_json::{Map, Value, json};

pub(crate) fn object(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value.and_then(Value::as_object)
}

pub(crate) fn exact<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key)
}

pub(crate) fn ci<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

pub(crate) fn share_string(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_default()
}

pub(crate) fn empty_share_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Bool(flag) => !*flag,
        Value::Number(number) => number.as_f64().is_some_and(|value| value == 0.0),
        Value::Array(values) => values.is_empty(),
        Value::Object(map) => map.is_empty(),
    }
}

fn copy_fields(target: &mut Map<String, Value>, source: &Map<String, Value>, fields: &[&str]) {
    for field in fields {
        if let Some(value) = exact(source, field)
            && !empty_share_value(value)
        {
            target.insert((*field).to_owned(), value.clone());
        }
    }
}

fn copy_fields_ci(target: &mut Map<String, Value>, source: &Map<String, Value>, fields: &[&str]) {
    for field in fields {
        if let Some(value) = ci(source, field)
            && !empty_share_value(value)
        {
            target.insert((*field).to_owned(), value.clone());
        }
    }
}

pub(crate) fn canonical_share_network(network: &str) -> Option<&'static str> {
    match network.to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => Some("raw"),
        "kcp" | "mkcp" => Some("kcp"),
        "ws" | "websocket" => Some("ws"),
        "grpc" => Some("grpc"),
        "httpupgrade" => Some("httpupgrade"),
        "xhttp" | "splithttp" => Some("xhttp"),
        "hysteria" => Some("hysteria"),
        _ => None,
    }
}

pub(crate) fn project_share_outbound(source: &Value) -> Option<Value> {
    let source = source.as_object()?;
    let protocol = share_string(ci(source, "protocol")).to_ascii_lowercase();
    let settings = object(ci(source, "settings"));
    let mut projected_settings = Map::new();
    match protocol.as_str() {
        "shadowsocks" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["address", "port", "method", "password"],
                );
            }
        }
        "vmess" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["address", "port", "id", "security"],
                );
            }
        }
        "vless" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["address", "port", "id", "flow", "encryption"],
                );
            }
        }
        "socks" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["address", "port", "user", "pass"],
                );
            }
        }
        "trojan" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["address", "port", "password"],
                );
            }
        }
        "hysteria" => {
            if let Some(settings) = settings {
                copy_fields(
                    &mut projected_settings,
                    settings,
                    &["version", "address", "port"],
                );
            }
        }
        _ => return None,
    }

    let mut projected = Map::new();
    projected.insert("protocol".into(), Value::String(protocol));
    projected.insert("settings".into(), Value::Object(projected_settings));
    copy_fields_ci(&mut projected, source, &["sendThrough", "tag"]);

    if let Some(stream) = object(ci(source, "streamSettings")) {
        let projected_stream = project_share_stream(stream)?;
        if !projected_stream.is_empty() {
            projected.insert("streamSettings".into(), Value::Object(projected_stream));
        }
    }
    Some(Value::Object(projected))
}

pub(crate) fn project_share_stream(source: &Map<String, Value>) -> Option<Map<String, Value>> {
    let mut network_value = share_string(ci(source, "network"));
    let method = share_string(ci(source, "method"));
    if !method.is_empty() {
        network_value = method;
    }
    let network = canonical_share_network(&network_value)?;
    let security_value = share_string(ci(source, "security"));
    let security = security_value.to_ascii_lowercase();
    if !matches!(security.as_str(), "" | "none" | "tls" | "reality") {
        return None;
    }

    let mut projected = Map::new();
    if !network_value.is_empty() {
        projected.insert("network".into(), Value::String(network.into()));
    }
    if !security_value.is_empty() {
        projected.insert("security".into(), Value::String(security.clone()));
    }

    match network {
        "raw" => {
            let settings =
                object(ci(source, "rawSettings")).or_else(|| object(ci(source, "tcpSettings")));
            if let Some(settings) = settings
                && let Some(value) = project_raw_settings(settings)
            {
                projected.insert("rawSettings".into(), value);
            }
        }
        "kcp" => project_transport_settings(&mut projected, source, "kcpSettings", &["mtu", "tti"]),
        "ws" => project_transport_settings(&mut projected, source, "wsSettings", &["host", "path"]),
        "grpc" => project_transport_settings(
            &mut projected,
            source,
            "grpcSettings",
            &["authority", "serviceName", "multiMode"],
        ),
        "httpupgrade" => project_transport_settings(
            &mut projected,
            source,
            "httpupgradeSettings",
            &["host", "path"],
        ),
        "xhttp" => {
            let settings = object(ci(source, "xhttpSettings"))
                .or_else(|| object(ci(source, "splithttpSettings")));
            if let Some(settings) = settings {
                let mut value = Map::new();
                copy_fields_ci(&mut value, settings, &["host", "path", "mode", "extra"]);
                if !value.is_empty() {
                    projected.insert("xhttpSettings".into(), Value::Object(value));
                }
            }
        }
        "hysteria" => project_transport_settings(
            &mut projected,
            source,
            "hysteriaSettings",
            &["version", "auth"],
        ),
        _ => {}
    }

    match security.as_str() {
        "tls" => {
            if let Some(settings) = object(ci(source, "tlsSettings")) {
                let mut value = Map::new();
                copy_fields_ci(
                    &mut value,
                    settings,
                    &[
                        "serverName",
                        "alpn",
                        "fingerprint",
                        "echConfigList",
                        "pinnedPeerCertSha256",
                        "verifyPeerCertByName",
                    ],
                );
                if !value.is_empty() {
                    projected.insert("tlsSettings".into(), Value::Object(value));
                }
            }
        }
        "reality" => {
            if let Some(settings) = object(ci(source, "realitySettings")) {
                let mut value = Map::new();
                copy_fields_ci(
                    &mut value,
                    settings,
                    &[
                        "serverName",
                        "fingerprint",
                        "shortId",
                        "mldsa65Verify",
                        "spiderX",
                    ],
                );
                let password = share_string(ci(settings, "password"));
                if !password.is_empty() {
                    value.insert("password".into(), Value::String(password));
                } else {
                    let public_key = share_string(ci(settings, "publicKey"));
                    if !public_key.is_empty() {
                        value.insert("password".into(), Value::String(public_key));
                    }
                }
                if !value.is_empty() {
                    projected.insert("realitySettings".into(), Value::Object(value));
                }
            }
        }
        _ => {}
    }

    if let Some(final_mask) = object(ci(source, "finalmask")) {
        let value = project_final_mask(final_mask);
        if !value.is_empty() {
            projected.insert("finalmask".into(), Value::Object(value));
        }
    }
    Some(projected)
}

fn project_raw_settings(source: &Map<String, Value>) -> Option<Value> {
    let header = object(ci(source, "header"))?;
    if !share_string(ci(header, "type")).eq_ignore_ascii_case("http") {
        return None;
    }
    let mut projected_header = Map::new();
    projected_header.insert("type".into(), Value::String("http".into()));
    if let Some(request) = object(ci(header, "request")) {
        let mut projected_request = Map::new();
        copy_fields(&mut projected_request, request, &["path"]);
        if let Some(headers) = object(ci(request, "headers")) {
            let mut projected_headers = Map::new();
            copy_fields(&mut projected_headers, headers, &["Host"]);
            if !projected_headers.is_empty() {
                projected_request.insert("headers".into(), Value::Object(projected_headers));
            }
        }
        if !projected_request.is_empty() {
            projected_header.insert("request".into(), Value::Object(projected_request));
        }
    }
    let mut stream = Map::new();
    stream.insert("header".into(), Value::Object(projected_header));
    Some(Value::Object(stream))
}

fn project_transport_settings(
    projected: &mut Map<String, Value>,
    source: &Map<String, Value>,
    field: &str,
    keys: &[&str],
) {
    let Some(settings) = object(ci(source, field)) else {
        return;
    };
    let mut value = Map::new();
    copy_fields_ci(&mut value, settings, keys);
    if !value.is_empty() {
        projected.insert(field.to_owned(), Value::Object(value));
    }
}

fn project_final_mask(source: &Map<String, Value>) -> Map<String, Value> {
    let mut projected = Map::new();
    for field in ["tcp", "udp"] {
        let Some(masks) = ci(source, field).and_then(Value::as_array) else {
            continue;
        };
        let mut projected_masks = Vec::new();
        for item in masks {
            let Some(mask) = item.as_object() else {
                continue;
            };
            let mask_type = share_string(ci(mask, "type"));
            if mask_type.is_empty() {
                continue;
            }
            let mut projected_mask = Map::new();
            projected_mask.insert("type".into(), Value::String(mask_type));
            if let Some(settings) = ci(mask, "settings")
                && !empty_share_value(settings)
            {
                projected_mask.insert("settings".into(), settings.clone());
            }
            projected_masks.push(Value::Object(projected_mask));
        }
        if !projected_masks.is_empty() {
            projected.insert(field.into(), Value::Array(projected_masks));
        }
    }
    if let Some(params) = object(ci(source, "quicParams")) {
        let mut projected_params = Map::new();
        for (field, value) in params {
            if !empty_share_value(value) {
                projected_params.insert(field.clone(), value.clone());
            }
        }
        if !projected_params.is_empty() {
            projected.insert("quicParams".into(), Value::Object(projected_params));
        }
    }
    projected
}

pub(crate) fn sort_json_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (_, item) in &mut entries {
                sort_json_keys(item);
            }
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            for (key, item) in entries {
                map.insert(key, item);
            }
        }
        Value::Array(values) => {
            for item in values {
                sort_json_keys(item);
            }
        }
        _ => {}
    }
}

pub(crate) fn share_config_from_outbounds(outbounds: Vec<Value>) -> Value {
    let mut outbounds = outbounds;
    for outbound in &mut outbounds {
        sort_json_keys(outbound);
    }
    json!({"outbounds": outbounds})
}
