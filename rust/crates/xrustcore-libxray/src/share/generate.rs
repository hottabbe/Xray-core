//! Xray JSON -> share links ported from `share/generate_share.go`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};

use super::{
    project::{canonical_share_network, ci},
    url::{
        QueryMap, add_query, canonical_address_for_json, fragment_escape, query_escape_spaces,
        userinfo_escape,
    },
};

pub(crate) struct GeneratedLink {
    pub scheme: String,
    /// Raw, already escaped userinfo (without `@`). `Some("")` still emits `@`.
    pub userinfo: Option<String>,
    pub host: String,
    pub query: String,
    pub fragment: String,
}

impl GeneratedLink {
    pub(crate) fn new(scheme: &str, username: &str, host: String, fragment: String) -> Self {
        Self {
            scheme: scheme.into(),
            userinfo: Some(userinfo_escape(username)),
            host,
            query: String::new(),
            fragment,
        }
    }

    pub(crate) fn with_raw_userinfo(
        scheme: &str,
        userinfo: Option<String>,
        host: String,
        fragment: String,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            userinfo,
            host,
            query: String::new(),
            fragment,
        }
    }

    pub(crate) fn query_map_lenient(&self) -> QueryMap {
        QueryMap::from_raw_lenient(&self.query)
    }

    pub(crate) fn set_query_map(&mut self, query: &QueryMap) {
        self.query = query.encode();
    }

    pub(crate) fn url_string(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.scheme);
        out.push_str("://");
        if let Some(userinfo) = &self.userinfo {
            out.push_str(userinfo);
            out.push('@');
        }
        out.push_str(&self.host);
        if !self.query.is_empty() {
            out.push('?');
            out.push_str(&self.query);
        }
        if !self.fragment.is_empty() {
            out.push('#');
            out.push_str(&fragment_escape(&self.fragment));
        }
        out
    }
}

pub(crate) fn read_str_field(map: &Map<String, Value>, key: &str) -> Result<String, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn opt_string_field(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn read_u16_field(map: &Map<String, Value>, key: &str) -> Result<u16, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| format!("invalid {key}")),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn read_i32_field(map: &Map<String, Value>, key: &str) -> Result<i32, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_i64()
            .and_then(|value| i32::try_from(value).ok())
            .ok_or_else(|| format!("invalid {key}")),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn read_address_field(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match ci(map, key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(canonical_address_for_json(""))),
        Some(Value::String(text)) => Ok(Some(canonical_address_for_json(text))),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn decode_settings<'a>(
    protocol: &str,
    outbound: &'a Map<String, Value>,
) -> Result<&'a Map<String, Value>, String> {
    match ci(outbound, "settings") {
        None => Err(format!("missing {protocol} outbound settings")),
        Some(Value::Null) => Err(format!("missing {protocol} outbound settings")),
        Some(Value::Object(settings)) => Ok(settings),
        Some(_) => Err(format!("invalid {protocol} outbound settings")),
    }
}

fn outbound_name(outbound: &Map<String, Value>) -> Result<String, String> {
    let tag = read_str_field(outbound, "tag")?;
    if !tag.is_empty() {
        return Ok(tag);
    }
    read_str_field(outbound, "protocol")
}

pub(crate) fn convert_xray_json_to_share_links(bytes: &[u8]) -> Result<String, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let config = match &value {
        Value::Null => return Err("no valid outbounds".into()),
        Value::Object(config) => config,
        _ => return Err("invalid Xray JSON config".into()),
    };
    let outbounds = match ci(config, "outbounds") {
        None | Some(Value::Null) => return Err("no valid outbounds".into()),
        Some(Value::Array(outbounds)) => outbounds,
        Some(_) => return Err("invalid outbounds".into()),
    };
    let mut links = Vec::new();
    for outbound in outbounds {
        if outbound.is_null() {
            continue;
        }
        let Some(outbound) = outbound.as_object() else {
            return Err("invalid outbound".into());
        };
        if let Ok(link) = share_link(outbound)
            && !link.is_empty()
        {
            links.push(link);
        }
    }
    if links.is_empty() {
        return Err("no valid outbounds".into());
    }
    Ok(links.join("\n"))
}

pub(crate) fn share_link(outbound: &Map<String, Value>) -> Result<String, String> {
    let protocol = read_str_field(outbound, "protocol")?;
    if protocol == "hysteria" {
        return super::hysteria2::hysteria2_share_link(outbound);
    }
    let fragment = outbound_name(outbound)?;
    let mut link = match protocol.as_str() {
        "shadowsocks" => {
            let settings = decode_settings("shadowsocks", outbound)?;
            let address = read_address_field(settings, "address")?
                .ok_or_else(|| "missing shadowsocks outbound settings".to_string())?;
            let port = read_u16_field(settings, "port")?;
            let cipher = read_str_field(settings, "method")?;
            let password = read_str_field(settings, "password")?;
            let host = format!("{address}:{port}");
            if is_shadowsocks_aead2022(&cipher) {
                let userinfo = format!(
                    "{}:{}",
                    query_escape_spaces(&cipher),
                    query_escape_spaces(&password)
                );
                GeneratedLink::with_raw_userinfo("ss", Some(userinfo), host, fragment)
            } else {
                let username = STANDARD.encode(format!("{cipher}:{password}"));
                GeneratedLink::new("ss", &username, host, fragment)
            }
        }
        "vmess" => {
            let settings = decode_settings("vmess", outbound)?;
            let address = read_address_field(settings, "address")?
                .ok_or_else(|| "missing vmess outbound settings".to_string())?;
            let port = read_u16_field(settings, "port")?;
            let id = read_str_field(settings, "id")?;
            let security = read_str_field(settings, "security")?;
            let mut link = GeneratedLink::new("vmess", &id, format!("{address}:{port}"), fragment);
            if !security.is_empty() {
                link.query = add_query(&link.query, "encryption", &security);
            }
            link
        }
        "vless" => {
            let settings = decode_settings("vless", outbound)?;
            let address = read_address_field(settings, "address")?
                .ok_or_else(|| "missing vless outbound settings".to_string())?;
            let port = read_u16_field(settings, "port")?;
            let id = read_str_field(settings, "id")?;
            let flow = read_str_field(settings, "flow")?;
            let encryption = read_str_field(settings, "encryption")?;
            let mut link = GeneratedLink::new("vless", &id, format!("{address}:{port}"), fragment);
            if !flow.is_empty() {
                link.query = add_query(&link.query, "flow", &flow);
            }
            if !encryption.is_empty() {
                link.query = add_query(&link.query, "encryption", &encryption);
            }
            link
        }
        "socks" => {
            let settings = decode_settings("socks", outbound)?;
            let address = read_address_field(settings, "address")?
                .ok_or_else(|| "missing socks outbound settings".to_string())?;
            let port = read_u16_field(settings, "port")?;
            let user = read_str_field(settings, "user")?;
            let pass = read_str_field(settings, "pass")?;
            let username = STANDARD.encode(format!("{user}:{pass}"));
            GeneratedLink::new("socks", &username, format!("{address}:{port}"), fragment)
        }
        "trojan" => {
            let settings = decode_settings("trojan", outbound)?;
            let address = read_address_field(settings, "address")?
                .ok_or_else(|| "missing trojan outbound settings".to_string())?;
            let port = read_u16_field(settings, "port")?;
            let password = read_str_field(settings, "password")?;
            GeneratedLink::new("trojan", &password, format!("{address}:{port}"), fragment)
        }
        _ => return Err(format!("unsupported outbound protocol {protocol:?}")),
    };
    stream_settings_query(outbound, &mut link)?;
    Ok(link.url_string())
}

fn is_shadowsocks_aead2022(cipher: &str) -> bool {
    matches!(
        cipher.to_ascii_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

pub(crate) fn stream_settings_query(
    outbound: &Map<String, Value>,
    link: &mut GeneratedLink,
) -> Result<(), String> {
    let Some(stream) = ci(outbound, "streamSettings").and_then(Value::as_object) else {
        return Ok(());
    };
    let mut query = link.query.clone();

    let mut network = opt_string_field(stream, "network")?.unwrap_or_else(|| "raw".into());
    if let Some(method) = opt_string_field(stream, "method")? {
        network = method;
    }
    if let Some(canonical) = canonical_share_network(&network) {
        network = canonical.to_owned();
    }
    let share_network = if network == "raw" {
        "tcp".to_owned()
    } else {
        network.clone()
    };
    query = add_query(&query, "type", &share_network);

    let security_raw = read_str_field(stream, "security")?;
    let security = if security_raw.is_empty() {
        "none".to_owned()
    } else {
        security_raw.clone()
    };
    query = add_query(&query, "security", &security);

    match network.as_str() {
        "raw" => {
            let raw_settings = ci(stream, "rawSettings")
                .and_then(Value::as_object)
                .or_else(|| ci(stream, "tcpSettings").and_then(Value::as_object));
            if let Some(settings) = raw_settings
                && let Some(header_raw) = ci(settings, "header")
                && !header_raw.is_null()
                && let Some((header_type, path, host)) = parse_raw_header(header_raw)
                && !header_type.is_empty()
            {
                query = add_query(&query, "headerType", &header_type);
                if !path.is_empty() {
                    query = add_query(&query, "path", &path.join(","));
                }
                if !host.is_empty() {
                    query = add_query(&query, "host", &host.join(","));
                }
            }
        }
        "kcp" => {
            if let Some(settings) = ci(stream, "kcpSettings").and_then(Value::as_object) {
                if let Some(mtu) = opt_u32_field(settings, "mtu")? {
                    query = add_query(&query, "mtu", &mtu.to_string());
                }
                if let Some(tti) = opt_u32_field(settings, "tti")? {
                    query = add_query(&query, "tti", &tti.to_string());
                }
            }
        }
        "ws" => {
            if let Some(settings) = ci(stream, "wsSettings").and_then(Value::as_object) {
                let path = read_str_field(settings, "path")?;
                let host = read_str_field(settings, "host")?;
                if !path.is_empty() {
                    query = add_query(&query, "path", &path);
                }
                if !host.is_empty() {
                    query = add_query(&query, "host", &host);
                }
            }
        }
        "grpc" => {
            if let Some(settings) = ci(stream, "grpcSettings").and_then(Value::as_object) {
                let multi = read_bool_field(settings, "multiMode")?;
                query = add_query(&query, "mode", if multi { "multi" } else { "gun" });
                let service_name = read_str_field(settings, "serviceName")?;
                if !service_name.is_empty() {
                    query = add_query(&query, "serviceName", &service_name);
                }
                let authority = read_str_field(settings, "authority")?;
                if !authority.is_empty() {
                    query = add_query(&query, "authority", &authority);
                }
            }
        }
        "httpupgrade" => {
            if let Some(settings) = ci(stream, "httpupgradeSettings").and_then(Value::as_object) {
                let host = read_str_field(settings, "host")?;
                if !host.is_empty() {
                    query = add_query(&query, "host", &host);
                }
                let path = read_str_field(settings, "path")?;
                if !path.is_empty() {
                    query = add_query(&query, "path", &path);
                }
            }
        }
        "xhttp" => {
            let settings = ci(stream, "xhttpSettings")
                .and_then(Value::as_object)
                .or_else(|| ci(stream, "splithttpSettings").and_then(Value::as_object));
            if let Some(settings) = settings {
                let host = read_str_field(settings, "host")?;
                if !host.is_empty() {
                    query = add_query(&query, "host", &host);
                }
                let path = read_str_field(settings, "path")?;
                if !path.is_empty() {
                    query = add_query(&query, "path", &path);
                }
                let mode = read_str_field(settings, "mode")?;
                if !mode.is_empty() {
                    query = add_query(&query, "mode", &mode);
                }
                if let Some(extra) = extra_field(settings)? {
                    query = add_query(&query, "extra", &extra);
                }
            }
        }
        _ => {}
    }

    match security_raw.as_str() {
        "tls" => {
            if let Some(settings) = ci(stream, "tlsSettings").and_then(Value::as_object) {
                let fp = read_str_field(settings, "fingerprint")?;
                if !fp.is_empty() {
                    query = add_query(&query, "fp", &fp);
                }
                let sni = read_str_field(settings, "serverName")?;
                if !sni.is_empty() {
                    query = add_query(&query, "sni", &sni);
                }
                if let Some(alpn) = opt_string_list_field(settings, "alpn")?
                    && !alpn.is_empty()
                {
                    query = add_query(&query, "alpn", &alpn.join(","));
                }
                let ech = read_str_field(settings, "echConfigList")?;
                if !ech.is_empty() {
                    query = add_query(&query, "ech", &ech);
                }
                let pcs = read_str_field(settings, "pinnedPeerCertSha256")?;
                if !pcs.is_empty() {
                    query = add_query(&query, "pcs", &pcs);
                }
                let vcn = read_str_field(settings, "verifyPeerCertByName")?;
                if !vcn.is_empty() {
                    query = add_query(&query, "vcn", &vcn);
                }
            }
        }
        "reality" => {
            if let Some(settings) = ci(stream, "realitySettings").and_then(Value::as_object) {
                let fp = read_str_field(settings, "fingerprint")?;
                if !fp.is_empty() {
                    query = add_query(&query, "fp", &fp);
                }
                let sni = read_str_field(settings, "serverName")?;
                if !sni.is_empty() {
                    query = add_query(&query, "sni", &sni);
                }
                let mut pbk = read_str_field(settings, "password")?;
                if pbk.is_empty() {
                    pbk = read_str_field(settings, "publicKey")?;
                }
                if !pbk.is_empty() {
                    query = add_query(&query, "pbk", &pbk);
                }
                let sid = read_str_field(settings, "shortId")?;
                if !sid.is_empty() {
                    query = add_query(&query, "sid", &sid);
                }
                let pqv = read_str_field(settings, "mldsa65Verify")?;
                if !pqv.is_empty() {
                    query = add_query(&query, "pqv", &pqv);
                }
                let spx = read_str_field(settings, "spiderX")?;
                if !spx.is_empty() {
                    query = add_query(&query, "spx", &spx);
                }
            }
        }
        _ => {}
    }

    if let Some(final_mask) = ci(stream, "finalmask")
        && !final_mask.is_null()
    {
        let normalized = normalize_final_mask_for_query(final_mask)?;
        let text = serde_json::to_string(&normalized).map_err(|error| error.to_string())?;
        query = add_query(&query, "fm", &text);
    }
    link.query = query;
    Ok(())
}

fn parse_raw_header(value: &Value) -> Option<(String, Vec<String>, Vec<String>)> {
    let header = value.as_object()?;
    let header_type = match ci(header, "type") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => return None,
    };
    let Some(request_value) = ci(header, "request") else {
        return Some((header_type, Vec::new(), Vec::new()));
    };
    if request_value.is_null() {
        return Some((header_type, Vec::new(), Vec::new()));
    }
    let request = request_value.as_object()?;
    let path = read_string_array_field_optional(request, "path")
        .ok()?
        .unwrap_or_default();
    let mut host = Vec::new();
    if let Some(headers_value) = ci(request, "headers")
        && !headers_value.is_null()
    {
        let headers = headers_value.as_object()?;
        host = read_string_array_field_optional(headers, "Host")
            .ok()?
            .unwrap_or_default();
    }
    Some((header_type, path, host))
}

fn read_string_array_field_optional(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, ()> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(value.as_str().ok_or(())?.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(()),
    }
}

pub(crate) fn opt_u32_field(map: &Map<String, Value>, key: &str) -> Result<Option<u32>, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| format!("invalid {key}")),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn read_bool_field(map: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("invalid {key}")),
    }
}

pub(crate) fn opt_string_list_field(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, String> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.split(',').map(str::to_owned).collect())),
        Some(Value::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(
                    value
                        .as_str()
                        .ok_or_else(|| format!("invalid {key}"))?
                        .to_owned(),
                );
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("invalid {key}")),
    }
}

fn extra_field(settings: &Map<String, Value>) -> Result<Option<String>, String> {
    match ci(settings, "extra") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some("null".into())),
        Some(value) => serde_json::to_string(value)
            .map(Some)
            .map_err(|error| error.to_string()),
    }
}

fn normalize_final_mask_for_query(value: &Value) -> Result<Value, String> {
    let mask = value
        .as_object()
        .ok_or_else(|| "invalid finalmask".to_string())?;
    let mut out = Map::new();
    for field in ["tcp", "udp"] {
        let value = match ci(mask, field) {
            None | Some(Value::Null) => Value::Null,
            Some(Value::Array(entries)) => {
                let mut masks = Vec::with_capacity(entries.len());
                for entry in entries {
                    if entry.is_null() {
                        masks.push(json!({"type": "", "settings": null}));
                        continue;
                    }
                    let entry = entry
                        .as_object()
                        .ok_or_else(|| "invalid finalmask mask".to_string())?;
                    let mask_type = read_str_field(entry, "type")?;
                    let settings = match ci(entry, "settings") {
                        None | Some(Value::Null) => Value::Null,
                        Some(settings) => settings.clone(),
                    };
                    let mut projected = Map::new();
                    projected.insert("type".into(), Value::String(mask_type));
                    projected.insert("settings".into(), settings);
                    masks.push(Value::Object(projected));
                }
                Value::Array(masks)
            }
            Some(_) => return Err("invalid finalmask".into()),
        };
        out.insert(field.into(), value);
    }
    let quic = match ci(mask, "quicParams") {
        None | Some(Value::Null) => Value::Null,
        Some(value) => normalize_quic_params(value)?,
    };
    out.insert("quicParams".into(), quic);
    Ok(Value::Object(out))
}

fn normalize_quic_params(value: &Value) -> Result<Value, String> {
    let source = value
        .as_object()
        .ok_or_else(|| "invalid finalmask quicParams".to_string())?;
    let string = |key: &str| -> Result<Value, String> {
        match ci(source, key) {
            None | Some(Value::Null) => Ok(Value::String(String::new())),
            Some(Value::String(text)) => Ok(Value::String(text.clone())),
            Some(_) => Err(format!("invalid {key}")),
        }
    };
    let boolean = |key: &str| -> Result<Value, String> {
        match ci(source, key) {
            None | Some(Value::Null) => Ok(Value::Bool(false)),
            Some(Value::Bool(flag)) => Ok(Value::Bool(*flag)),
            Some(_) => Err(format!("invalid {key}")),
        }
    };
    let u64_field = |key: &str| -> Result<Value, String> {
        match ci(source, key) {
            None | Some(Value::Null) => Ok(Value::from(0u64)),
            Some(Value::Number(number)) => number
                .as_u64()
                .map(Value::from)
                .ok_or_else(|| format!("invalid {key}")),
            Some(_) => Err(format!("invalid {key}")),
        }
    };
    let i64_field = |key: &str| -> Result<Value, String> {
        match ci(source, key) {
            None | Some(Value::Null) => Ok(Value::from(0i64)),
            Some(Value::Number(number)) => number
                .as_i64()
                .map(Value::from)
                .ok_or_else(|| format!("invalid {key}")),
            Some(_) => Err(format!("invalid {key}")),
        }
    };
    let mut out = Map::new();
    out.insert("congestion".into(), string("congestion")?);
    out.insert("debug".into(), boolean("debug")?);
    out.insert("bbrProfile".into(), string("bbrProfile")?);
    out.insert("brutalUp".into(), string("brutalUp")?);
    out.insert("brutalDown".into(), string("brutalDown")?);
    out.insert(
        "brutalDisableLossCompensation".into(),
        boolean("brutalDisableLossCompensation")?,
    );
    out.insert(
        "initStreamReceiveWindow".into(),
        u64_field("initStreamReceiveWindow")?,
    );
    out.insert(
        "maxStreamReceiveWindow".into(),
        u64_field("maxStreamReceiveWindow")?,
    );
    out.insert(
        "initConnectionReceiveWindow".into(),
        u64_field("initConnectionReceiveWindow")?,
    );
    out.insert(
        "maxConnectionReceiveWindow".into(),
        u64_field("maxConnectionReceiveWindow")?,
    );
    out.insert("maxIdleTimeout".into(), i64_field("maxIdleTimeout")?);
    out.insert("keepAlivePeriod".into(), i64_field("keepAlivePeriod")?);
    out.insert(
        "disablePathMTUDiscovery".into(),
        boolean("disablePathMTUDiscovery")?,
    );
    out.insert(
        "disableChromeParrot".into(),
        boolean("disableChromeParrot")?,
    );
    out.insert("disableGSO".into(), boolean("disableGSO")?);
    out.insert(
        "maxIncomingStreams".into(),
        i64_field("maxIncomingStreams")?,
    );
    out.insert(
        "disableStatelessReset".into(),
        boolean("disableStatelessReset")?,
    );
    Ok(Value::Object(out))
}
