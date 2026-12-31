//! Share-link parsing ported from Go `share/parse_share.go`.

use serde_json::{Map, Value, json};

use super::{
    hysteria2::parse_hysteria2_link,
    transport::parse_stream_settings,
    url::{ShareUrl, canonical_address_for_json, decode_base64_text},
};

pub(crate) fn parse_outbound_share_link(text: &str) -> Result<Value, ()> {
    if text.starts_with("hysteria2://") || text.starts_with("hy2://") {
        return parse_hysteria2_link(text);
    }
    let url = ShareUrl::parse(text)?;
    match url.scheme.as_str() {
        "ss" => shadowsocks_outbound(&url),
        "vmess" => vmess_outbound(&url),
        "vless" => vless_outbound(&url),
        "socks" => socks_outbound(&url),
        "trojan" => trojan_outbound(&url),
        _ => Err(()),
    }
}

fn outbound(protocol: &str, tag: &str, settings: Value, url: &ShareUrl) -> Result<Value, ()> {
    let stream = parse_stream_settings(url)?;
    let mut outbound = Map::new();
    outbound.insert("protocol".into(), Value::String(protocol.into()));
    if !tag.is_empty() {
        outbound.insert("tag".into(), Value::String(tag.into()));
    }
    outbound.insert("settings".into(), settings);
    if let Some(stream) = stream {
        outbound.insert("streamSettings".into(), stream);
    }
    Ok(Value::Object(outbound))
}

fn parse_port(url: &ShareUrl) -> Result<u16, ()> {
    if url.port.is_empty() {
        return Err(());
    }
    let port = url.port.parse::<i64>().map_err(|_| ())?;
    Ok(port as u16)
}

fn shadowsocks_outbound(url: &ShareUrl) -> Result<Value, ()> {
    let port = parse_port(url)?;
    let user = url.user.as_ref().ok_or(())?;
    let (cipher, password) = if let Some(password) = &user.password {
        if user.username.is_empty() {
            return Err(());
        }
        (user.username.clone(), password.clone())
    } else {
        let decoded = decode_base64_text(&user.string())?;
        let decoded = String::from_utf8(decoded).map_err(|_| ())?;
        let (cipher, password) = decoded.split_once(':').ok_or(())?;
        if cipher.is_empty() {
            return Err(());
        }
        (cipher.to_owned(), password.to_owned())
    };
    let settings = json!({
        "address": canonical_address_for_json(&url.hostname),
        "port": port,
        "method": cipher,
        "password": password,
    });
    outbound("shadowsocks", &url.fragment, settings, url)
}

fn vmess_outbound(url: &ShareUrl) -> Result<Value, ()> {
    let port = parse_port(url)?;
    let id = url.query_unescape_user()?;
    let query = url.query_lenient();
    let mut settings = Map::new();
    settings.insert(
        "address".into(),
        Value::String(canonical_address_for_json(&url.hostname)),
    );
    settings.insert("port".into(), Value::from(port));
    settings.insert("id".into(), Value::String(id));
    let encryption = query.get("encryption");
    if !encryption.is_empty() {
        settings.insert("security".into(), Value::String(encryption));
    }
    outbound("vmess", &url.fragment, Value::Object(settings), url)
}

fn vless_outbound(url: &ShareUrl) -> Result<Value, ()> {
    let port = parse_port(url)?;
    let id = url.query_unescape_user()?;
    let query = url.query_lenient();
    let mut settings = Map::new();
    settings.insert(
        "address".into(),
        Value::String(canonical_address_for_json(&url.hostname)),
    );
    settings.insert("port".into(), Value::from(port));
    settings.insert("id".into(), Value::String(id));
    let flow = query.get("flow");
    if !flow.is_empty() {
        settings.insert("flow".into(), Value::String(flow));
    }
    let encryption = query.get("encryption");
    let encryption = if encryption.is_empty() {
        "none".to_owned()
    } else {
        encryption
    };
    settings.insert("encryption".into(), Value::String(encryption));
    outbound("vless", &url.fragment, Value::Object(settings), url)
}

fn socks_outbound(url: &ShareUrl) -> Result<Value, ()> {
    let port = parse_port(url)?;
    let mut settings = Map::new();
    settings.insert(
        "address".into(),
        Value::String(canonical_address_for_json(&url.hostname)),
    );
    settings.insert("port".into(), Value::from(port));
    let user_password = url.user_string();
    if !user_password.is_empty() {
        let decoded = decode_base64_text(&user_password)?;
        let decoded = String::from_utf8(decoded).map_err(|_| ())?;
        let (username, password) = decoded.split_once(':').ok_or(())?;
        settings.insert("user".into(), Value::String(username.to_owned()));
        settings.insert("pass".into(), Value::String(password.to_owned()));
    }
    outbound("socks", &url.fragment, Value::Object(settings), url)
}

fn trojan_outbound(url: &ShareUrl) -> Result<Value, ()> {
    let port = parse_port(url)?;
    let password = url.query_unescape_user()?;
    let settings = json!({
        "address": canonical_address_for_json(&url.hostname),
        "port": port,
        "password": password,
    });
    outbound("trojan", &url.fragment, settings, url)
}
