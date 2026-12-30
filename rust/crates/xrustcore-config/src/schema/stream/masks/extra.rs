use std::net::IpAddr;

use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::finalmask::{realm, sudoku, turn};
use xrustcore_util::PlatformEnv;

use super::super::{
    Result, TypedMessage,
    common::{decode, split_host_port},
    invalid,
    security::Tls,
};

pub(in super::super) fn sudoku(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct Settings {
        password: String,
        ascii: String,
        custom_table: String,
        custom_tables: Vec<String>,
        padding_min: u32,
        padding_max: u32,
        #[serde(rename = "custom_table")]
        legacy_table: String,
        #[serde(rename = "custom_tables")]
        legacy_tables: Vec<String>,
        #[serde(rename = "padding_min")]
        legacy_min: u32,
        #[serde(rename = "padding_max")]
        legacy_max: u32,
    }
    let c: Settings = decode(settings)?;
    Ok(TypedMessage::pack(&sudoku::Config {
        password: c.password,
        ascii: c.ascii,
        custom_table: if c.custom_table.is_empty() {
            c.legacy_table
        } else {
            c.custom_table
        },
        custom_tables: if c.custom_tables.is_empty() {
            c.legacy_tables
        } else {
            c.custom_tables
        },
        padding_min: if c.padding_min == 0 {
            c.legacy_min
        } else {
            c.padding_min
        },
        padding_max: if c.padding_max == 0 {
            c.legacy_max
        } else {
            c.padding_max
        },
    }))
}

pub(super) fn endpoint(raw: &str, default: u16) -> Result<(&str, u16)> {
    let (host, port) = match split_host_port(raw) {
        Some((host, port)) => (
            host,
            port.parse().map_err(|_| invalid("invalid mask port"))?,
        ),
        None => (
            raw.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw),
            default,
        ),
    };
    if host.is_empty()
        || host.contains(['/', '@', '[', ']', '#'])
        || port == 0
        || host.chars().any(char::is_whitespace)
        || (host.contains(':') && host.parse::<IpAddr>().is_err())
    {
        return Err(invalid("invalid mask host or port"));
    }
    Ok((host, port))
}

fn turn_server(s: &str) -> Result<String> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    let s = if lower.starts_with("turn://") {
        &s[7..]
    } else if lower.starts_with("turn:") {
        &s[5..]
    } else if lower.starts_with("stun:")
        || lower.starts_with("stuns:")
        || lower.starts_with("turns:")
    {
        return Err(invalid("expected a UDP TURN server"));
    } else {
        s
    };
    let (host, query) = s.split_once('?').unwrap_or((s, ""));
    if query.split('&').any(|kv| {
        kv.strip_prefix("transport=")
            .is_some_and(|v| !v.eq_ignore_ascii_case("udp"))
    }) {
        return Err(invalid("TURN only supports UDP"));
    }
    let (host, port) = endpoint(host, 3478)?;
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

pub(in super::super) fn turn(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct Settings {
        servers: Vec<Server>,
        timeout: i64,
        lifetime: i64,
        idle: i64,
        no_channel_bind: bool,
    }
    #[derive(Deserialize)]
    struct Server {
        server: String,
        username: String,
        password: String,
    }
    let c: Settings = decode(settings)?;
    if c.servers.is_empty() {
        return Err(invalid("empty TURN servers"));
    }
    let mut servers = Vec::new();
    for s in c.servers {
        if s.username.is_empty() || s.password.is_empty() {
            return Err(invalid("TURN username and password are required"));
        }
        servers.push(turn::Server {
            server: turn_server(&s.server)?,
            username: s.username,
            password: s.password,
        });
    }
    Ok(TypedMessage::pack(&turn::Config {
        servers,
        timeout: c.timeout,
        lifetime: c.lifetime,
        idle: c.idle,
        disable_channel_bind: c.no_channel_bind,
    }))
}

fn unescape(raw: &str) -> Result<String> {
    if raw.is_empty()
        || raw.split('%').skip(1).any(|s| {
            !s.as_bytes()
                .get(..2)
                .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(invalid("invalid REALM token or id"));
    }
    percent_decode_str(raw)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| invalid("invalid REALM UTF-8"))
}

pub(in super::super) fn realm(settings: &Value, platform: &PlatformEnv) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct Settings {
        url: String,
        stun_servers: Vec<String>,
        tls_config: Option<Tls>,
        ip_mode: String,
        port_mapping: Option<Mapping>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Mapping {
        enabled: bool,
        timeout: i64,
        lifetime: i64,
    }

    let c: Settings = decode(settings)?;
    let bad = || invalid("invalid REALM URL");
    let (scheme, rest) = c.url.split_once("://").ok_or_else(bad)?;
    let (scheme, default) = match scheme.to_ascii_lowercase().as_str() {
        "realm" => ("https", 443),
        "realm+http" => ("http", 80),
        _ => return Err(bad()),
    };
    let (authority, id) = rest
        .split(['?', '#'])
        .next()
        .and_then(|s| s.split_once('/'))
        .ok_or_else(bad)?;
    let (user, addr) = authority.rsplit_once('@').ok_or_else(bad)?;
    let (host, port) = endpoint(addr, default)?;
    if c.stun_servers.is_empty() || c.stun_servers.iter().any(|s| split_host_port(s).is_none()) {
        return Err(invalid("missing or invalid REALM STUN servers"));
    }
    Ok(TypedMessage::pack(&realm::Config {
        scheme: scheme.into(),
        host: host.into(),
        port: port.to_string(),
        token: unescape(user)?,
        id: unescape(id)?,
        stun_servers: c.stun_servers,
        tls_config: c
            .tls_config
            .map(|tls| tls.build("", platform))
            .transpose()?,
        ip_mode: c.ip_mode.to_ascii_lowercase(),
        port_mapping: c.port_mapping.map(|m| realm::PortMapping {
            enabled: m.enabled,
            timeout: m.timeout,
            lifetime: m.lifetime,
        }),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn go_finalmask_build_fields_defaults_and_aliases() {
        let s: sudoku::Config = sudoku(
            &json!({"custom_table":"xpxvvpvv","padding_min":4,"paddingMin":5,"padding_max":25}),
        )
        .unwrap()
        .unpack()
        .unwrap();
        assert_eq!((s.padding_min, s.padding_max), (5, 25));
        assert_eq!(s.custom_table, "xpxvvpvv");
        let t: turn::Config = turn(&json!({"servers":[{"server":"TURN:2001:db8::1?transport=udp","username":"u","password":"p"}],"noChannelBind":true,"timeout":800})).unwrap().unpack().unwrap();
        assert_eq!(t.servers[0].server, "[2001:db8::1]:3478");
        assert!(t.disable_channel_bind);
        assert_eq!(t.timeout, 800);
        let r: realm::Config = realm(&json!({"url":"realm+http://foo%40bar@[::1]/a%2Fb","stunServers":["localhost:3478"],"ipMode":"V6","portMapping":{"enabled":true}}), &PlatformEnv::default()).unwrap().unpack().unwrap();
        assert_eq!(
            [r.scheme, r.host, r.port, r.token, r.id, r.ip_mode],
            ["http", "::1", "80", "foo@bar", "a/b", "v6"]
        );
        assert!(r.port_mapping.unwrap().enabled);
        for s in [
            "turns:x",
            "stun:x",
            "turn://example:0",
            "turn:foo?transport=tcp",
        ] {
            assert!(turn_server(s).is_err());
        }
        assert!(
            realm(
                &json!({"url":"realm://host/id","stunServers":["host:1"]}),
                &PlatformEnv::default()
            )
            .is_err()
        );
    }
}
