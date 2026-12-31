//! Share query -> transport/stream settings ported from Go `share/transport_build.go`
//! and `share/stream.go`.

use serde_json::{Map, Value, json};

use super::url::{QueryMap, ShareUrl};

pub(crate) struct TransportFields {
    pub network: String,
    pub header_type: String,
    pub path: String,
    pub host: String,
    pub kcp_mtu: String,
    pub kcp_tti: String,
    pub grpc_authority: String,
    pub grpc_service_name: String,
    pub grpc_mode: String,
    pub xhttp_mode: String,
    pub extra_json: String,
    pub fm_json: String,
}

impl TransportFields {
    fn new(query: &QueryMap) -> Self {
        let mut network = query.get("type");
        if network.is_empty() {
            network = "raw".into();
        }
        let header_type = if network == "raw" || network == "tcp" {
            query.get("headerType")
        } else {
            String::new()
        };
        Self {
            network,
            header_type,
            path: query.get("path"),
            host: query.get("host"),
            kcp_mtu: query.get("mtu"),
            kcp_tti: query.get("tti"),
            grpc_authority: query.get("authority"),
            grpc_service_name: query.get("serviceName"),
            grpc_mode: query.get("mode"),
            xhttp_mode: query.get("mode"),
            extra_json: query.get("extra"),
            fm_json: query.get("fm"),
        }
    }
}

pub(crate) fn parse_stream_settings(url: &ShareUrl) -> Result<Option<Value>, ()> {
    let query = url.query_lenient();
    if query.len() == 0 {
        return Ok(None);
    }
    let fields = TransportFields::new(&query);
    let mut stream = build_stream_from_transport_fields(fields)?;
    parse_security_from_url(url, &query, &mut stream)?;
    Ok(Some(Value::Object(stream)))
}

fn build_stream_from_transport_fields(fields: TransportFields) -> Result<Map<String, Value>, ()> {
    let mut stream = Map::new();
    let network = if fields.network.is_empty() {
        "raw".to_string()
    } else {
        fields.network.clone()
    };
    stream.insert("network".into(), Value::String(network.clone()));

    match network.as_str() {
        "raw" | "tcp" => {
            if fields.header_type == "http" {
                let mut request = Map::new();
                if !fields.path.is_empty() {
                    request.insert(
                        "path".into(),
                        Value::Array(
                            fields
                                .path
                                .split(',')
                                .map(|part| Value::String(part.into()))
                                .collect(),
                        ),
                    );
                }
                if !fields.host.is_empty() {
                    let mut headers = Map::new();
                    headers.insert(
                        "Host".into(),
                        Value::Array(
                            fields
                                .host
                                .split(',')
                                .map(|part| Value::String(part.into()))
                                .collect(),
                        ),
                    );
                    request.insert("headers".into(), Value::Object(headers));
                }
                let header = json!({
                    "type": "http",
                    "request": Value::Object(request),
                });
                stream.insert("rawSettings".into(), json!({"header": header}));
            }
        }
        "kcp" | "mkcp" => {
            if !fields.kcp_mtu.is_empty() || !fields.kcp_tti.is_empty() {
                let mtu = parse_kcp_parameter(&fields.kcp_mtu)?;
                let tti = parse_kcp_parameter(&fields.kcp_tti)?;
                let mut kcp = Map::new();
                if let Some(mtu) = mtu {
                    kcp.insert("mtu".into(), Value::from(mtu));
                }
                if let Some(tti) = tti {
                    kcp.insert("tti".into(), Value::from(tti));
                }
                stream.insert("kcpSettings".into(), Value::Object(kcp));
            }
        }
        "ws" | "websocket" => {
            stream.insert(
                "wsSettings".into(),
                json!({"path": fields.path, "host": fields.host}),
            );
        }
        "grpc" | "gun" => {
            if !fields.grpc_mode.is_empty()
                && fields.grpc_mode != "gun"
                && fields.grpc_mode != "multi"
            {
                return Err(());
            }
            stream.insert(
                "grpcSettings".into(),
                json!({
                    "authority": fields.grpc_authority,
                    "serviceName": fields.grpc_service_name,
                    "multiMode": fields.grpc_mode == "multi",
                }),
            );
        }
        "httpupgrade" => {
            stream.insert(
                "httpupgradeSettings".into(),
                json!({"host": fields.host, "path": fields.path}),
            );
        }
        "xhttp" | "splithttp" => {
            let mut xhttp = Map::new();
            xhttp.insert("host".into(), Value::String(fields.host));
            xhttp.insert("path".into(), Value::String(fields.path));
            xhttp.insert("mode".into(), Value::String(fields.xhttp_mode));
            if !fields.extra_json.is_empty() {
                let extra: Value = serde_json::from_str(&fields.extra_json).map_err(|_| ())?;
                if !extra.is_null() {
                    xhttp.insert("extra".into(), extra);
                }
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
        _ => {}
    }

    if !fields.fm_json.is_empty()
        && let Some(final_mask) = parse_final_mask_query(&fields.fm_json)?
    {
        stream.insert("finalmask".into(), Value::Object(final_mask));
    }
    Ok(stream)
}

fn parse_kcp_parameter(value: &str) -> Result<Option<u32>, ()> {
    if value.is_empty() {
        return Ok(None);
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    value.parse::<u32>().map(Some).map_err(|_| ())
}

fn parse_final_mask_query(input: &str) -> Result<Option<Map<String, Value>>, ()> {
    let value: Value = serde_json::from_str(input).map_err(|_| ())?;
    match value {
        Value::Null => Ok(None),
        Value::Object(source) => {
            let mut final_mask = Map::new();
            for field in ["tcp", "udp"] {
                if let Some(masks) = get_ci(&source, field) {
                    if masks.is_null() {
                        continue;
                    }
                    let Some(masks) = masks.as_array() else {
                        return Err(());
                    };
                    let mut out_masks = Vec::with_capacity(masks.len());
                    for item in masks {
                        match item {
                            Value::Null => {
                                out_masks.push(json!({"type": "", "settings": null}));
                            }
                            Value::Object(mask) => {
                                let mask_type = match get_ci(mask, "type") {
                                    None | Some(Value::Null) => String::new(),
                                    Some(Value::String(text)) => text.clone(),
                                    Some(_) => return Err(()),
                                };
                                let mut out_mask = Map::new();
                                out_mask.insert("type".into(), Value::String(mask_type));
                                if let Some(settings) = get_ci(mask, "settings")
                                    && !settings.is_null()
                                {
                                    out_mask.insert("settings".into(), settings.clone());
                                }
                                out_masks.push(Value::Object(out_mask));
                            }
                            _ => return Err(()),
                        }
                    }
                    if !out_masks.is_empty() {
                        final_mask.insert(field.into(), Value::Array(out_masks));
                    }
                }
            }
            if let Some(params) = get_ci(&source, "quicParams") {
                if params.is_null() {
                    // nil pointer
                } else if let Some(params) = params.as_object() {
                    let mut out = Map::new();
                    for field in QUIC_PARAM_FIELDS {
                        if let Some(value) = get_ci(params, field)
                            && !value.is_null()
                        {
                            out.insert((*field).into(), value.clone());
                        }
                    }
                    if !out.is_empty() {
                        final_mask.insert("quicParams".into(), Value::Object(out));
                    }
                } else {
                    return Err(());
                }
            }
            Ok(Some(final_mask))
        }
        _ => Err(()),
    }
}

const QUIC_PARAM_FIELDS: &[&str] = &[
    "congestion",
    "debug",
    "bbrProfile",
    "brutalUp",
    "brutalDown",
    "brutalDisableLossCompensation",
    "initStreamReceiveWindow",
    "maxStreamReceiveWindow",
    "initConnectionReceiveWindow",
    "maxConnectionReceiveWindow",
    "maxIdleTimeout",
    "keepAlivePeriod",
    "disablePathMTUDiscovery",
    "disableChromeParrot",
    "disableGSO",
    "maxIncomingStreams",
    "disableStatelessReset",
];

fn get_ci<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

pub(crate) fn transport_protocol_build(network: &str) -> Result<&'static str, ()> {
    match network.to_ascii_lowercase().as_str() {
        "raw" | "tcp" => Ok("raw"),
        "xhttp" | "splithttp" => Ok("xhttp"),
        "chimera" => Ok("chimera"),
        "kcp" | "mkcp" => Ok("mkcp"),
        "grpc" => Ok("grpc"),
        "ws" | "websocket" => Ok("websocket"),
        "httpupgrade" => Ok("httpupgrade"),
        "hysteria" => Ok("hysteria"),
        "masque" => Ok("masque"),
        "xdrive" => Ok("xdrive"),
        _ => Err(()),
    }
}

pub(crate) fn parse_security_from_url(
    url: &ShareUrl,
    query: &QueryMap,
    stream: &mut Map<String, Value>,
) -> Result<(), ()> {
    let fp = query.get("fp");
    let mut sni = query.get("sni");
    if sni.is_empty() && (url.scheme == "vmess" || url.scheme == "vless") {
        sni = url.hostname.clone();
    }

    let mut tls = Map::new();
    if !fp.is_empty() {
        tls.insert("fingerprint".into(), Value::String(fp.clone()));
    }
    if !sni.is_empty() {
        tls.insert("serverName".into(), Value::String(sni.clone()));
    }
    let ech = query.get("ech");
    if !ech.is_empty() {
        tls.insert("echConfigList".into(), Value::String(ech));
    }
    let pcs = query.get("pcs");
    if !pcs.is_empty() {
        tls.insert("pinnedPeerCertSha256".into(), Value::String(pcs));
    }
    let vcn = query.get("vcn");
    if !vcn.is_empty() {
        tls.insert("verifyPeerCertByName".into(), Value::String(vcn));
    }
    let alpn = query.get("alpn");
    if !alpn.is_empty() {
        tls.insert(
            "alpn".into(),
            Value::Array(
                alpn.split(',')
                    .map(|part| Value::String(part.into()))
                    .collect(),
            ),
        );
    }

    let mut reality = Map::new();
    if !fp.is_empty() {
        reality.insert("fingerprint".into(), Value::String(fp));
    }
    if !sni.is_empty() {
        reality.insert("serverName".into(), Value::String(sni.clone()));
    }
    let pbk = query.get("pbk");
    if !pbk.is_empty() {
        reality.insert("password".into(), Value::String(pbk.clone()));
        reality.insert("publicKey".into(), Value::String(pbk));
    }
    let sid = query.get("sid");
    if !sid.is_empty() {
        reality.insert("shortId".into(), Value::String(sid));
    }
    let pqv = query.get("pqv");
    if !pqv.is_empty() {
        reality.insert("mldsa65Verify".into(), Value::String(pqv));
    }
    let spx = query.get("spx");
    if !spx.is_empty() {
        reality.insert("spiderX".into(), Value::String(spx));
    }

    let mut security = query.get("security");
    if security.is_empty() {
        security = "none".into();
    }
    if matches!(url.scheme.as_str(), "trojan" | "hysteria2" | "hy2") && security == "none" {
        security = "tls".into();
    }
    stream.insert("security".into(), Value::String(security.clone()));

    let network_value = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("raw");
    let normalized = transport_protocol_build(network_value)?;
    if normalized == "websocket"
        && sni.is_empty()
        && let Some(host) = stream
            .get("wsSettings")
            .and_then(Value::as_object)
            .and_then(|ws| ws.get("host"))
            .and_then(Value::as_str)
        && !host.is_empty()
    {
        tls.insert("serverName".into(), Value::String(host.into()));
    }

    match security.as_str() {
        "tls" => {
            if !tls.is_empty() {
                stream.insert("tlsSettings".into(), Value::Object(tls));
            }
        }
        "reality" => {
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
        _ => {}
    }
    Ok(())
}
