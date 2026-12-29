use xrustcore_proto::xray::{
    common::protocol::User,
    proxy::{
        shadowsocks::{self as ss, CipherType},
        shadowsocks_2022 as modern,
    },
};

use super::{Result, Settings, TypedMessage, invalid};

fn modern_cipher(method: &str) -> bool {
    matches!(
        method,
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

fn legacy_user(s: Settings) -> Result<User> {
    s.read::<u8>("level")?;
    let password = s.text("password")?;
    if password.is_empty() {
        return Err(invalid("Shadowsocks password is not specified."));
    }
    let cipher_type = match s.text("method")?.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => CipherType::Aes128Gcm,
        "aes-256-gcm" | "aead_aes_256_gcm" => CipherType::Aes256Gcm,
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
            CipherType::Chacha20Poly1305
        }
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
            CipherType::Xchacha20Poly1305
        }
        method => return Err(invalid(format!("unknown cipher method: {method}"))),
    };
    s.user(TypedMessage::pack(&ss::Account {
        password: password.into(),
        cipher_type: cipher_type.into(),
        iv_check: false,
    }))
}

pub(super) fn inbound(s: Settings, require_modern: bool) -> Result<TypedMessage> {
    let method = s.text("method")?.to_ascii_lowercase();
    let network = s.networks()?;
    let entries = s.users()?;
    if !modern_cipher(&method) {
        if require_modern {
            return Err(invalid(
                "shadowsocks-2022 requires a Shadowsocks 2022 method",
            ));
        }
        let users = if s.field("clients").or(s.field("users")).is_some() {
            entries
                .into_iter()
                .map(legacy_user)
                .collect::<Result<_>>()?
        } else {
            vec![legacy_user(s)?]
        };
        return Ok(TypedMessage::pack(&ss::ServerConfig { users, network }));
    }
    let key = s.read("password")?;
    let Some(first) = entries.first() else {
        return Ok(TypedMessage::pack(&modern::ServerConfig {
            method,
            key,
            network,
            level: s.read::<u8>("level")?.into(),
            email: s.read("email")?,
        }));
    };
    if !method.contains("aes") {
        return Err(invalid(
            "shadowsocks 2022 (multi-user): only blake3-aes-*-gcm methods are supported",
        ));
    }
    let relay = first.field("address").is_some();
    let mut users = vec![];
    let mut destinations = vec![];
    for user in entries {
        let level = user.read::<u8>("level")?;
        if !user.text("method")?.is_empty() {
            return Err(invalid(
                "shadowsocks 2022 (multi-user): users must have empty method",
            ));
        }
        let key = user.read("password")?;
        if relay {
            if user.field("address").is_none() {
                return Err(invalid(
                    "shadowsocks 2022 (relay): all users must have relay address",
                ));
            }
            let server = user.server(None)?;
            destinations.push(modern::RelayDestination {
                key,
                email: user.read("email")?,
                address: server.address,
                port: server.port,
                level: level.into(),
            });
        } else {
            users.push(user.user(TypedMessage::pack(&modern::Account { key }))?);
        }
    }
    Ok(if relay {
        TypedMessage::pack(&modern::RelayServerConfig {
            method,
            key,
            network,
            destinations,
        })
    } else {
        TypedMessage::pack(&modern::MultiUserServerConfig {
            method,
            key,
            network,
            users,
        })
    })
}

pub(super) fn outbound(s: Settings, require_modern: bool) -> Result<TypedMessage> {
    let mut server = s.server(None)?;
    if server.port == 0 {
        return Err(invalid("Invalid Shadowsocks port."));
    }
    let key = s.text("password")?;
    if key.is_empty() {
        return Err(invalid("Shadowsocks password is not specified."));
    }
    let method = s.text("method")?;
    if modern_cipher(&method.to_ascii_lowercase()) {
        s.read::<u8>("level")?;
        return Ok(TypedMessage::pack(&modern::ClientConfig {
            method: method.into(),
            key: key.into(),
            address: server.address,
            port: server.port,
        }));
    }
    if require_modern {
        return Err(invalid(
            "shadowsocks-2022 requires a Shadowsocks 2022 method",
        ));
    }
    server.user = Some(legacy_user(s)?);
    Ok(TypedMessage::pack(&ss::ClientConfig {
        server: Some(server),
    }))
}
