//! Text schema (`infra/conf`) is distinct from the generated protobuf schema.
//! `run -dump` stops after decoding the former. In particular proxy settings
//! and routing rules are still opaque JSON at this point.

mod apps;
mod common;
mod decode;
mod dns;
pub mod geodata;
mod handlers;
mod proxy;
mod routing;
mod stream;

use std::{collections::HashMap, fmt::Display};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::{Message, TypedMessage, xray::core::Config};
use xrustcore_util::PlatformEnv;

use crate::{
    ConfigError, ConfigValue, ProtobufDecoder, RawProtobuf, parse::location_from_byte_offset,
};

type Result<T> = std::result::Result<T, ConfigError>;

fn invalid(message: impl Display) -> ConfigError {
    ConfigError::Schema(format!("infra/conf: {message}"))
}

fn removed(feature: &str, replacement: &str) -> ConfigError {
    ConfigError::Schema(format!(
        "common/errors: The feature {feature} has been removed and migrated to {replacement}. Please update your config(s) according to release note and documentation."
    ))
}

trait Context<T> {
    fn context(self, message: impl Display) -> Result<T>;
}

impl<T, E: Display> Context<T> for std::result::Result<T, E> {
    fn context(self, message: impl Display) -> Result<T> {
        self.map_err(|err| invalid(format_args!("{message} > {err}")))
    }
}

/// Prost decoder for an already built `xray.core.Config`.
pub struct CoreDecoder;

impl ProtobufDecoder for CoreDecoder {
    type Output = Config;

    fn decode(&self, raw: &RawProtobuf) -> Result<Config> {
        Config::decode(raw.as_bytes()).map_err(|err| ConfigError::ProtobufDecode {
            origin: "<protobuf>".into(),
            message: err.to_string(),
        })
    }
}

/// The environment belongs to the instance, not the process. In particular
/// building two configurations concurrently must not mutate `std::env`.
pub struct BuiltConfig {
    pub config: Config,
    /// Validated overrides, including custom names outside the `xray.*` space.
    pub env: HashMap<String, String>,
}

impl BuiltConfig {
    /// Resolve platform settings with the same precedence as applying `env`
    /// before the Xray platform reload, without process-wide writes.
    pub fn platform_env(&self) -> PlatformEnv {
        platform_env(&self.env)
    }
}

fn platform_env(overrides: &HashMap<String, String>) -> PlatformEnv {
    std::env::vars_os()
        .chain(overrides.iter().map(|(k, v)| (k.into(), v.into())))
        .collect()
}

pub(crate) fn validate_source_schema(
    json: &Value,
    origin: &str,
    encoded: impl FnOnce() -> Vec<u8>,
) -> Result<()> {
    decode::decode_text::<TextConfig>(json)
        .map(drop)
        .map_err(|error| {
            let encoded = encoded();
            let (offset, message) = error.go_diagnostic(&encoded);
            ConfigError::JsonDecode {
                origin: origin.into(),
                location: offset.filter(|&n| n <= encoded.len()).map_or(
                    crate::TextLocation::NONE,
                    |n| {
                        let mut location = location_from_byte_offset(&encoded, n);
                        location.column = location.column.map(|col| col - 1);
                        location
                    },
                ),
                message,
            }
        })
}

/// Build a merged configuration or decode a single raw protobuf input.
pub fn build_config(value: &ConfigValue) -> Result<Config> {
    Ok(build_config_with_env(value)?.config)
}

/// Build and retain per-instance environment overrides.
pub fn build_config_with_env(value: &ConfigValue) -> Result<BuiltConfig> {
    match value {
        ConfigValue::Protobuf(raw) => Ok(BuiltConfig {
            config: raw.decode_with(&CoreDecoder)?,
            env: HashMap::new(),
        }),
        ConfigValue::Json(json) => decode::decode::<TextConfig>(json)?.build(),
    }
}

/// Project the merged tree as Go's `common/reflect.MarshalToJson` would,
/// without running any proxy or application builders.
pub fn dump_config(value: &ConfigValue) -> Result<Value> {
    let json = value
        .as_json()
        .ok_or_else(|| ConfigError::ProtobufNotMergeable {
            origin: "<protobuf>".into(),
        })?;
    let config: TextConfig = decode::decode(json)?;
    let mut dump = serde_json::to_value(config).map_err(invalid)?;
    omit_absent(&mut dump, "", 0)?;
    dump.sort_all_objects();
    Ok(dump)
}

// Go reflection skips nil fields and empty string fields, but keeps scalar
// zeros, empty non-nil collections and every member of maps and RawMessages.
fn omit_absent(value: &mut Value, parent: &str, download_depth: usize) -> Result<()> {
    let opaque = |key: &str| {
        matches!(
            key,
            "settings"
                | "rules"
                | "proxySettings"
                | "mux"
                | "transport"
                | "reverse"
                | "env"
                | "headers"
                | "header"
                | "extra"
                | "h2Params"
                | "template"
                | "dest"
                | "target"
                | "Hosts"
        )
    };
    match value {
        Value::Object(fields) => {
            // Go checks emptiness before dereferencing pointers. An explicitly
            // supplied empty *string, *Address or *PortList survives reflection.
            fields.retain(|key, v| {
                let pointer = match key.as_str() {
                    "listen" => parent == "inbounds",
                    "domainStrategy" => parent == "routing",
                    "network" => matches!(parent, "streamSettings" | "downloadSettings"),
                    "sendThrough" | "method" | "seed" | "address" | "clientIp" | "cron"
                    | "port" => true,
                    _ => false,
                };
                !v.is_null() && (v.as_str() != Some("") || opaque(key) || pointer)
            });
            for (key, v) in fields {
                match key.as_str() {
                    key if opaque(key) => (),
                    "downloadSettings" => {
                        stream::check_depth(download_depth + 1)?;
                        let nested: Box<stream::Stream> = decode::decode(v)?;
                        *v = serde_json::to_value(nested).map_err(invalid)?;
                        omit_absent(v, key, download_depth + 1)?;
                    }
                    _ => omit_absent(v, key, download_depth)?,
                }
            }
        }
        Value::Array(values) => {
            for v in values {
                omit_absent(v, parent, download_depth)?;
            }
        }
        _ => (),
    }
    Ok(())
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct TextConfig {
    transport: Option<HashMap<String, Value>>,
    env: Option<HashMap<String, String>>,
    log: Option<apps::Log>,
    routing: Option<routing::Router>,
    dns: Option<dns::Dns>,
    inbounds: Option<Vec<handlers::Inbound>>,
    outbounds: Option<Vec<handlers::Outbound>>,
    policy: Option<apps::Policy>,
    api: Option<apps::Api>,
    metrics: Option<apps::Metrics>,
    stats: Option<apps::Stats>,
    reverse: Option<Value>,
    fake_dns: Option<dns::FakeDns>,
    observatory: Option<apps::Observatory>,
    burst_observatory: Option<apps::Burst>,
    version: Option<apps::Version>,
    geodata: Option<apps::Geodata>,
}

impl TextConfig {
    fn build(mut self) -> Result<BuiltConfig> {
        let _asset_cache = routing::CheckCacheGuard::enter();
        let mut env = self.env.take().unwrap_or_default();
        if env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
        {
            return Err(invalid(
                "failed to apply environment configuration > invalid argument",
            ));
        }
        let platform = platform_env(&env);
        let app = self.build_apps(&platform)?;
        if self.transport.is_some_and(|s| !s.is_empty()) {
            return Err(removed(
                "Global transport config",
                "streamSettings in inbounds and outbounds",
            ));
        }
        let mut config = Config {
            app,
            ..Default::default()
        };
        for inbound in self.inbounds.unwrap_or_default() {
            let context = format!("failed to build inbound config with tag {}", inbound.tag);
            config
                .inbound
                .push(inbound.build(&platform, &mut env).context(context)?);
        }
        for outbound in self.outbounds.unwrap_or_default() {
            let context = format!("failed to build outbound config with tag {}", outbound.tag);
            config
                .outbound
                .push(outbound.build(&platform, &mut env).context(context)?);
        }
        Ok(BuiltConfig { config, env })
    }
}
