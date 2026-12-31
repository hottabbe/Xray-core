//! Hysteria2 link parsing and export ported from `share/hysteria2.go`.

use serde_json::{Map, Value, json};

use super::{
    generate::{
        GeneratedLink, decode_settings, read_address_field, read_i32_field, read_str_field,
        read_u16_field, stream_settings_query,
    },
    project::ci,
    transport::parse_security_from_url,
    url::{ShareUrl, canonical_address_for_json, join_host_port},
    validate::validate_outbound,
};

const HYSTERIA2_ERROR: &str = "unsupported or invalid Hysteria2 share link";

pub(crate) fn parse_hysteria2_link(text: &str) -> Result<Value, ()> {
    let (url, mut ports) = hysteria2_url(text)?;
    let query = url.query_strict()?;
    if query.has_duplicate_values() {
        return Err(());
    }

    for key in ["insecure", "allowInsecure"] {
        if query.has(key) {
            let value = parse_bool_go(&query.get(key))?;
            if value {
                return Err(());
            }
        }
    }
    if !query.get("pinSHA256").is_empty()
        || (!query.get("security").is_empty() && query.get("security") != "tls")
    {
        return Err(());
    }

    for key in ["ports", "mport"] {
        if query.has(key) {
            if ports.len() != 1
                || ports[0].0 != ports[0].1
                || (key == "mport" && query.has("ports"))
            {
                return Err(());
            }
            ports = hysteria2_ports(&query.get(key))?;
        }
    }

    let settings = json!({
        "version": 2,
        "address": canonical_address_for_json(&url.hostname),
        "port": ports[0].0,
    });
    let auth = match &url.user {
        Some(user) => {
            let mut auth = user.username.clone();
            if let Some(password) = &user.password {
                auth.push(':');
                auth.push_str(password);
            }
            auth
        }
        None => String::new(),
    };
    let mut stream = Map::new();
    stream.insert("network".into(), Value::String("hysteria".into()));
    let mut hysteria_settings = Map::new();
    hysteria_settings.insert("version".into(), Value::from(2));
    if !auth.is_empty() {
        hysteria_settings.insert("auth".into(), Value::String(auth));
    }
    stream.insert("hysteriaSettings".into(), Value::Object(hysteria_settings));
    parse_security_from_url(&url, &query, &mut stream)?;

    let mut masks: Vec<Value> = Vec::new();
    let obfs = query.get("obfs");
    if !obfs.is_empty() && obfs != "none" {
        let password = query.get("obfs-password");
        if obfs != "salamander" || password.len() < 4 {
            return Err(());
        }
        masks.push(json!({
            "type": "salamander",
            "settings": {"password": password, "packetSize": "0"},
        }));
    } else if !query.get("obfs-password").is_empty() {
        return Err(());
    }

    if ports.len() > 1 || ports[0].0 != ports[0].1 {
        let mut interval: i64 = 30;
        if query.has("hop-interval") {
            interval = query
                .get("hop-interval")
                .parse::<i32>()
                .map_err(|_| ())?
                .into();
            if interval < 5 {
                return Err(());
            }
        }
        let remote_ports = format_ports(&ports);
        masks.push(json!({
            "type": "udphop",
            "settings": {
                "mode": "intervalLocal,intervalRemote",
                "interval": interval.to_string(),
                "remoteIPs": Value::Null,
                "remotePorts": remote_ports,
            },
        }));
    } else if query.has("hop-interval") {
        return Err(());
    }

    let up = query.get("up");
    let down = query.get("down");
    let mut final_mask = Map::new();
    if !masks.is_empty() {
        final_mask.insert("udp".into(), Value::Array(masks));
    }
    if !up.is_empty() || !down.is_empty() {
        let mut quic = Map::new();
        quic.insert("congestion".into(), Value::String("brutal".into()));
        if !up.is_empty() {
            quic.insert("brutalUp".into(), Value::String(up));
        }
        if !down.is_empty() {
            quic.insert("brutalDown".into(), Value::String(down));
        }
        final_mask.insert("quicParams".into(), Value::Object(quic));
    }
    if !final_mask.is_empty() {
        stream.insert("finalmask".into(), Value::Object(final_mask));
    }

    let mut outbound = Map::new();
    outbound.insert("protocol".into(), Value::String("hysteria".into()));
    if !url.fragment.is_empty() {
        outbound.insert("tag".into(), Value::String(url.fragment.clone()));
    }
    outbound.insert("settings".into(), settings);
    outbound.insert("streamSettings".into(), Value::Object(stream));
    Ok(Value::Object(outbound))
}

fn hysteria2_url(text: &str) -> Result<(ShareUrl, Vec<(u16, u16)>), ()> {
    let (scheme, rest) = text.split_once("://").ok_or(())?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let suffix = &rest[end..];
    let (user, host_port) = match authority.rfind('@') {
        Some(index) => (&authority[..=index], &authority[index + 1..]),
        None => ("", authority),
    };
    let (host, port_text) = if let Some(rest_bracket) = host_port.strip_prefix('[') {
        let close = rest_bracket.find(']').ok_or(())?;
        let inside = &host_port[1..close + 1];
        if inside.parse::<std::net::IpAddr>().is_err() {
            return Err(());
        }
        let host = &host_port[..close + 2];
        let tail = &host_port[close + 2..];
        let port = if tail.is_empty() {
            "443".to_owned()
        } else {
            tail.strip_prefix(':').ok_or(())?.to_owned()
        };
        (host.to_owned(), port)
    } else if let Some((host, port)) = host_port.split_once(':') {
        (host.to_owned(), port.to_owned())
    } else {
        (host_port.to_owned(), "443".to_owned())
    };
    let ports = hysteria2_ports(&port_text)?;
    let reconstructed = format!("{scheme}://{user}{host}:{}{suffix}", ports[0].0);
    let link = ShareUrl::parse(&reconstructed)?;
    if link.hostname.is_empty() || (!link.path.is_empty() && link.path != "/") {
        return Err(());
    }
    Ok((link, ports))
}

fn hysteria2_ports(text: &str) -> Result<Vec<(u16, u16)>, ()> {
    let mut ports = Vec::new();
    for item in text.split(',') {
        let (from, to) = item.split_once('-').unwrap_or((item, item));
        let left = parse_port_u16(from)?;
        let right = parse_port_u16(to)?;
        if left == 0 || left > right {
            return Err(());
        }
        ports.push((left, right));
    }
    if ports.is_empty() {
        return Err(());
    }
    Ok(ports)
}

fn parse_port_u16(text: &str) -> Result<u16, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<u16>().map_err(|_| ())
}

fn parse_bool_go(text: &str) -> Result<bool, ()> {
    match text {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(()),
    }
}

fn format_ports(ports: &[(u16, u16)]) -> String {
    ports
        .iter()
        .map(|(from, to)| {
            if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

pub(crate) fn hysteria2_share_link(outbound: &Map<String, Value>) -> Result<String, String> {
    let err = || HYSTERIA2_ERROR.to_string();
    let settings = decode_settings("hysteria", outbound).map_err(|_| err())?;
    let version = read_i32_field(settings, "version").map_err(|_| err())?;
    let address = read_address_field(settings, "address")
        .map_err(|_| err())?
        .ok_or_else(err)?;
    let port = read_u16_field(settings, "port").map_err(|_| err())?;
    if version != 2 || port == 0 {
        return Err(err());
    }
    let stream = ci(outbound, "streamSettings")
        .and_then(Value::as_object)
        .ok_or_else(err)?;
    let security = read_str_field(stream, "security").map_err(|_| err())?;
    if security != "tls" {
        return Err(err());
    }
    let hysteria_settings = ci(stream, "hysteriaSettings")
        .and_then(Value::as_object)
        .ok_or_else(err)?;
    let hs_version = read_i32_field(hysteria_settings, "version").map_err(|_| err())?;
    if hs_version != 2 {
        return Err(err());
    }
    let auth = read_str_field(hysteria_settings, "auth").map_err(|_| err())?;

    let network = if let Some(method) =
        super::generate::opt_string_field(stream, "method").map_err(|_| err())?
    {
        Some(method)
    } else {
        super::generate::opt_string_field(stream, "network").map_err(|_| err())?
    };
    if network.as_deref() != Some("hysteria") {
        return Err(err());
    }

    let host = super::url::hysteria_host(&address);
    let mut host_port = join_host_port(&host, &port.to_string());
    let name = {
        let tag = read_str_field(outbound, "tag").map_err(|_| err())?;
        if !tag.is_empty() {
            tag
        } else {
            read_str_field(outbound, "protocol").map_err(|_| err())?
        }
    };
    let mut link = GeneratedLink::new("hysteria2", &auth, host_port.clone(), name);
    stream_settings_query(outbound, &mut link).map_err(|_| err())?;
    let mut query = link.query_map_lenient();
    query.del("type");
    query.del("security");
    query.del("fm");

    if let Some(tls) = ci(stream, "tlsSettings")
        && !tls.is_null()
    {
        validate_hysteria_tls(tls)?;
    }

    if let Some(mask_value) = ci(stream, "finalmask")
        && !mask_value.is_null()
    {
        let mask = mask_value.as_object().ok_or_else(err)?;
        if let Some(tcp) = ci(mask, "tcp") {
            if tcp.is_null() {
                // nil slice
            } else if let Some(entries) = tcp.as_array() {
                if !entries.is_empty() {
                    return Err(err());
                }
            } else {
                return Err(err());
            }
        }
        let udp_entries: Vec<&Value> = match ci(mask, "udp") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(entries)) => entries.iter().collect(),
            Some(_) => return Err(err()),
        };
        for (index, entry) in udp_entries.iter().enumerate() {
            let entry = entry.as_object().ok_or_else(err)?;
            let settings_value = ci(entry, "settings").ok_or_else(err)?;
            let mask_settings = settings_value.as_object().ok_or_else(err)?;
            let mask_type = read_str_field(entry, "type").map_err(|_| err())?;
            match mask_type.as_str() {
                "salamander" => {
                    let password = read_str_field(mask_settings, "password").map_err(|_| err())?;
                    let packet_size =
                        parse_int32_range_field(mask_settings, "packetSize").map_err(|_| err())?;
                    if index != 0 || password.len() < 4 || !packet_size.is_zero() {
                        return Err(err());
                    }
                    query.set("obfs", "salamander");
                    query.set("obfs-password", password);
                }
                "udphop" => {
                    let mode = read_str_field(mask_settings, "mode").map_err(|_| err())?;
                    let interval =
                        parse_int32_range_field(mask_settings, "interval").map_err(|_| err())?;
                    let remote_ips =
                        read_string_array_field(mask_settings, "remoteIPs").map_err(|_| err())?;
                    let sockopt =
                        ci(mask_settings, "sockopt").is_some_and(|value| !value.is_null());
                    let remote_ports = parse_port_list_value(ci(mask_settings, "remotePorts"))
                        .map_err(|_| err())?;
                    let remote_string = format_ports_u32(&remote_ports);
                    let ports = hysteria2_ports(&remote_string).map_err(|_| err())?;
                    if index != udp_entries.len() - 1
                        || mode != "intervalLocal,intervalRemote"
                        || !remote_ips.is_empty()
                        || sockopt
                        || interval.from < 5
                        || interval.from != interval.to
                        || (ports.len() == 1 && ports[0].0 == ports[0].1)
                    {
                        return Err(err());
                    }
                    host_port = join_host_port(&host, &remote_string);
                    if interval.from != 30 {
                        query.set("hop-interval", interval.from.to_string());
                    }
                }
                _ => return Err(err()),
            }
        }
    }
    link.host = host_port;
    link.set_query_map(&query);
    Ok(link.url_string())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Int32Range {
    left: i32,
    right: i32,
    from: i32,
    to: i32,
}

impl Int32Range {
    fn new(left: i32, right: i32) -> Self {
        let (from, to) = if left <= right {
            (left, right)
        } else {
            (right, left)
        };
        Self {
            left,
            right,
            from,
            to,
        }
    }

    fn is_zero(self) -> bool {
        self.left == 0 && self.right == 0 && self.from == 0 && self.to == 0
    }
}

fn parse_int32_range_field(map: &Map<String, Value>, key: &str) -> Result<Int32Range, ()> {
    match ci(map, key) {
        None => Ok(Int32Range::default()),
        Some(Value::Null) => Err(()),
        Some(Value::Number(number)) => {
            let value = number
                .as_i64()
                .and_then(|value| i32::try_from(value).ok())
                .ok_or(())?;
            Ok(Int32Range::new(value, value))
        }
        Some(Value::String(text)) => parse_go_range_string(text),
        Some(_) => Err(()),
    }
}

fn parse_go_range_string(text: &str) -> Result<Int32Range, ()> {
    if let Ok(value) = text.parse::<i64>() {
        let value = value as i32;
        return Ok(Int32Range::new(value, value));
    }
    if text.is_empty() {
        return Ok(Int32Range::new(0, 0));
    }
    let (left_text, right_text) = if text.starts_with('-') {
        let parts: Vec<&str> = text.splitn(3, '-').collect();
        if parts.len() < 3 {
            return Err(());
        }
        (format!("{}-{}", parts[0], parts[1]), parts[2].to_owned())
    } else {
        let Some((left, right)) = text.split_once('-') else {
            return Err(());
        };
        (left.to_owned(), right.to_owned())
    };
    let left = left_text.parse::<i64>().map_err(|_| ())? as i32;
    let right = right_text.parse::<i64>().map_err(|_| ())? as i32;
    Ok(Int32Range::new(left, right))
}

fn read_string_array_field(map: &Map<String, Value>, key: &str) -> Result<Vec<String>, ()> {
    match ci(map, key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(value.as_str().ok_or(())?.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(()),
    }
}

fn parse_port_list_value(value: Option<&Value>) -> Result<Vec<(u32, u32)>, ()> {
    let mut ranges = Vec::new();
    match value {
        None | Some(Value::Null) => {}
        Some(Value::Number(number)) => {
            let value = number
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or(())?;
            if value != 0 {
                ranges.push((value, value));
            }
        }
        Some(Value::String(text)) => {
            for part in text.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.contains('-') || trimmed.starts_with("env:") {
                    if trimmed.starts_with("env:") {
                        return Err(());
                    }
                    let (from, to) = trimmed.split_once('-').ok_or(())?;
                    let from = parse_string_port(from)?;
                    let to = parse_string_port(to)?;
                    ranges.push((from, to));
                } else {
                    let port = parse_json_u32(trimmed)?;
                    if port > 65535 {
                        return Err(());
                    }
                    ranges.push((port, port));
                }
            }
        }
        Some(_) => return Err(()),
    }
    Ok(ranges)
}

fn parse_json_u32(text: &str) -> Result<u32, ()> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(());
    }
    text.parse::<u32>().map_err(|_| ())
}

fn parse_string_port(text: &str) -> Result<u32, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let value = text.parse::<u32>().map_err(|_| ())?;
    if value > 65535 {
        return Err(());
    }
    Ok(value)
}

fn format_ports_u32(ports: &[(u32, u32)]) -> String {
    ports
        .iter()
        .map(|(from, to)| {
            if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn validate_hysteria_tls(value: &Value) -> Result<(), String> {
    let err = || HYSTERIA2_ERROR.to_string();
    let tls = value.as_object().ok_or_else(err)?;
    let mut cleaned = Map::new();
    for (key, field) in tls {
        let lower = key.to_ascii_lowercase();
        match lower.as_str() {
            "allowinsecure"
            | "enablesessionresumption"
            | "disablesystemroot"
            | "rejectunknownsni"
            | "usesystemca" => match field {
                Value::Null => {}
                Value::Bool(false) => {}
                Value::Bool(true) => return Err(err()),
                _ => return Err(err()),
            },
            "certificates" | "curvepreferences" | "echsockopt" => {
                if !field.is_null() {
                    return Err(err());
                }
            }
            "minversion" | "maxversion" | "ciphersuites" | "masterkeylog" | "echserverkeys" => {
                match field {
                    Value::Null => {}
                    Value::String(text) if text.is_empty() => {}
                    Value::String(_) => return Err(err()),
                    _ => return Err(err()),
                }
            }
            "servername"
            | "fingerprint"
            | "pinnedpeercertsha256"
            | "verifypeercertbyname"
            | "echconfiglist" => {
                let Some(text) = string_or_null(field)? else {
                    continue;
                };
                let canonical = match lower.as_str() {
                    "servername" => "serverName",
                    "fingerprint" => "fingerprint",
                    "pinnedpeercertsha256" => "pinnedPeerCertSha256",
                    "verifypeercertbyname" => "verifyPeerCertByName",
                    _ => "echConfigList",
                };
                if !text.is_empty() {
                    cleaned.insert(canonical.into(), Value::String(text));
                }
            }
            "alpn" => {
                if field.is_null() {
                    continue;
                }
                let list = read_string_list_value(field).map_err(|_| err())?;
                cleaned.insert(
                    "alpn".into(),
                    Value::Array(list.into_iter().map(Value::String).collect()),
                );
            }
            _ => {
                // Unknown fields are ignored by the Go struct unmarshaler.
            }
        }
    }
    let synthetic = json!({
        "outbounds": [{
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": 443},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "hysteriaSettings": {"version": 2, "auth": ""},
                "tlsSettings": {},
            }
        }]
    });
    let mut synthetic = synthetic;
    synthetic["outbounds"][0]["streamSettings"]["tlsSettings"] = Value::Object(cleaned);
    validate_outbound(&synthetic["outbounds"][0]).map_err(|_| err())
}

fn string_or_null(value: &Value) -> Result<Option<String>, String> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(HYSTERIA2_ERROR.into()),
    }
}

fn read_string_list_value(value: &Value) -> Result<Vec<String>, ()> {
    match value {
        Value::String(text) => Ok(text.split(',').map(str::to_owned).collect()),
        Value::Array(values) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                out.push(value.as_str().ok_or(())?.to_owned());
            }
            Ok(out)
        }
        _ => Err(()),
    }
}
