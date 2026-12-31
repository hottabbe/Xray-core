//! Batch requests use the relevant section of each JSON document independently.
//! In particular, do not apply `run`'s merge-by-tag semantics to user additions.

use std::io;

use serde_json::{Value, json};
use xrustcore_api::{ApiClient, handler::*, routing::*};
use xrustcore_config::{
    ConfigError, ConfigFormat, ConfigSource, ConfigValue, LoadOptions, STDIN_SOURCE, build_config,
    fetch_remote_config, load_sources,
};
use xrustcore_proto::{
    Name, TypedMessage,
    xray::{app::router, common::protocol::User, core, proxy},
};
use xrustcore_util::input::{CONFIG_LIMIT, open_limited_file};

use super::{Options, json, rpc_error};
use crate::{CliError, CliResult, read_error, read_limited, write_line};

#[derive(Default)]
pub(super) struct Inputs {
    items: Vec<Value>,
    tags: Vec<String>,
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn tag(item: &Value) -> &str {
    field(item, "tag")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

// DecodeJSONConfig validates the entire document but doesn't run the builders
// for unrelated sections. Feed one bounded source at a time to the schema.
fn decode(mut bytes: &[u8]) -> Result<Value, String> {
    let source = ConfigSource {
        name: STDIN_SOURCE.into(),
        format: ConfigFormat::Json,
    };
    let empty = bytes.is_empty();
    match load_sources(&[source], &LoadOptions::default(), &mut bytes) {
        Ok(doc) => Ok(doc.into_json().unwrap_or_default()),
        Err(error) => {
            let (location, message) = match error {
                ConfigError::JsonDecode {
                    location, message, ..
                }
                | ConfigError::Parse {
                    location, message, ..
                } => (Some(location), message),
                ConfigError::JsonComments { error, .. } => (None, error.to_string()),
                other => return Err(other.to_string()),
            };
            let reason = if message.starts_with("EOF while parsing") {
                "unexpected end of JSON input"
            } else {
                &message
            };
            let position = location
                .and_then(|loc| loc.line.zip(loc.column))
                .filter(|_| !empty)
                .map(|(line, col)| format!(" at line {line} char {col}"))
                .unwrap_or_default();
            Err(format!(
                "infra/conf/serial: failed to read config file{position} > {reason}"
            ))
        }
    }
}

pub(super) fn load(opts: &Options<'_>) -> Result<Inputs, CliError> {
    let mut inputs = Inputs::default();
    let section = match opts.command {
        "adi" | "adu" | "rmi" => "inbounds",
        "ado" | "rmo" => "outbounds",
        "adrules" => "routing",
        _ => return Ok(inputs),
    };
    let remove = matches!(opts.command, "rmi" | "rmo");
    for arg in &opts.args {
        let bytes = if arg.starts_with("http://") || arg.starts_with("https://") {
            fetch_remote_config(arg)
                .map_err(|error| CliError::Failure(format!("failed to load {arg}: {error}")))?
        } else if arg == STDIN_SOURCE {
            read_limited(io::stdin().lock(), CONFIG_LIMIT).map_err(|e| {
                CliError::Failure(format!("failed to load {arg}: {}", read_error(arg, &e)))
            })?
        } else {
            match open_limited_file(arg, CONFIG_LIMIT) {
                Ok((file, _)) => read_limited(file, CONFIG_LIMIT),
                Err(e) if remove && e.kind() == io::ErrorKind::NotFound => {
                    inputs.tags.push(arg.clone());
                    continue;
                }
                Err(e) => Err(e),
            }
            .map_err(|e| {
                CliError::Failure(format!("failed to load {arg}: {}", read_error(arg, &e)))
            })?
        };
        let mut doc = decode(&bytes)
            .map_err(|e| CliError::Failure(format!("failed to decode {arg}: {e}")))?;
        let value = doc
            .as_object_mut()
            .and_then(|map| {
                map.iter_mut()
                    .find(|(key, _)| key.eq_ignore_ascii_case(section))
                    .map(|(_, v)| v.take())
            })
            .unwrap_or_default();
        match value {
            Value::Null if section == "routing" => {
                return Err(CliError::Failure(
                    "failed to add routing rule: config did not have \"routing\" field".into(),
                ));
            }
            value if section == "routing" => inputs.items.push(value),
            Value::Array(items) if remove => {
                inputs
                    .tags
                    .extend(items.iter().map(|item| tag(item).to_owned()));
            }
            Value::Array(items) => inputs.items.extend(items),
            Value::Null => {}
            _ => {
                return Err(CliError::Failure(format!(
                    "failed to decode {arg}: expected {section} array"
                )));
            }
        }
    }
    let kind = if section == "inbounds" {
        "inbound"
    } else {
        "outbound"
    };
    if remove && inputs.tags.is_empty() {
        return Err(CliError::Failure(format!("no {kind} to remove")));
    }
    if matches!(opts.command, "adi" | "ado") && inputs.items.is_empty() {
        return Err(CliError::Failure(format!("no valid {kind} found")));
    }
    if opts.command == "rmi" {
        write_line(format_args!(
            "removing inbounds: [{}]",
            inputs.tags.join(" ")
        ))?;
    }
    Ok(inputs)
}

fn build(section: &str, item: &Value) -> Result<core::Config, String> {
    let config = match section {
        "routing" => json!({"routing": item}),
        _ => json!({(section): [item]}),
    };
    // The Go commands call the individual section's Build, so omit the
    // extra context added by the full config builder.
    build_config(&ConfigValue::Json(config)).map_err(|err| {
        let ConfigError::Schema(message) = err else {
            return err.to_string();
        };
        let context = match section {
            "inbounds" => format!("inbound config with tag {}", tag(item)),
            "outbounds" => format!("outbound config with tag {}", tag(item)),
            _ => "routing configuration".into(),
        };
        message
            .strip_prefix(&format!("infra/conf: failed to build {context} > "))
            .unwrap_or(&message)
            .to_owned()
    })
}

fn build_error(reason: String) -> CliError {
    CliError::Failure(format!("failed to build conf: {reason}"))
}

fn routing(config: Value) -> Result<TypedMessage, CliError> {
    build("routing", &config)
        .map_err(build_error)?
        .app
        .into_iter()
        .find(|app| app.r#type == router::Config::full_name())
        .ok_or_else(|| CliError::Failure("no valid rule found in config".into()))
}

pub(super) async fn execute(api: &mut ApiClient, opts: Options<'_>, inputs: Inputs) -> CliResult {
    match opts.command {
        "adi" | "ado" => {
            for item in inputs.items {
                write_line(format_args!("adding: {}", tag(&item)))?;
                if opts.command == "adi" {
                    let inbound = build("inbounds", &item).map_err(build_error)?.inbound.pop();
                    json(
                        "add inbound",
                        call!(api, handler.add_inbound(AddInboundRequest { inbound })),
                    )?;
                } else {
                    let outbound = build("outbounds", &item)
                        .map_err(build_error)?
                        .outbound
                        .pop();
                    json(
                        "add outbound",
                        call!(api, handler.add_outbound(AddOutboundRequest { outbound })),
                    )?;
                }
            }
        }
        "rmi" | "rmo" => {
            for tag in inputs.tags {
                write_line(format_args!("removing: {tag}"))?;
                if opts.command == "rmi" {
                    json(
                        "remove inbound",
                        call!(api, handler.remove_inbound(RemoveInboundRequest { tag })),
                    )?;
                } else {
                    json(
                        "remove outbound",
                        call!(api, handler.remove_outbound(RemoveOutboundRequest { tag })),
                    )?;
                }
            }
        }
        "adu" => add_users(api, inputs.items).await?,
        "rmu" => {
            let mut success = 0;
            for email in opts.args {
                write_line(format_args!("remove user: {email}"))?;
                let operation = Some(TypedMessage::pack(&RemoveUserOperation { email }));
                let request = AlterInboundRequest {
                    tag: opts.tag.into(),
                    operation,
                };
                match call!(api, handler.alter_inbound(request)) {
                    Ok(_) => success += 1,
                    Err(status) => write_line(rpc_error(status))?,
                }
            }
            write_line(format_args!("Removed {success} user(s) in total."))?;
        }
        "adrules" => {
            for (index, item) in inputs.items.into_iter().enumerate() {
                add_rule(api, routing(item)?, opts.append || index != 0).await?;
            }
        }
        "rmrules" => {
            for tag in opts.args {
                remove_rule(api, tag).await?;
            }
        }
        "sib" => {
            let inbound: Vec<_> = (!opts.inbound.is_empty())
                .then_some(opts.inbound)
                .into_iter()
                .collect();
            let config = routing(json!({"rules": [{
                "ruleTag": opts.rule_tag, "inboundTag": inbound,
                "outboundTag": opts.outbound, "source": opts.args,
            }]}))?;
            if opts.reset {
                remove_rule(api, opts.rule_tag.into()).await?;
            }
            add_rule(api, config, true).await?;
        }
        _ => return Err(CliError::Usage("unknown API command".into())),
    }
    Ok(())
}

async fn add_rule(api: &mut ApiClient, config: TypedMessage, should_append: bool) -> CliResult {
    let request = AddRuleRequest {
        config: Some(config),
        should_append,
    };
    json("perform AddRule", call!(api, routing.add_rule(request)))
}

async fn remove_rule(api: &mut ApiClient, rule_tag: String) -> CliResult {
    json(
        "perform RemoveRule",
        call!(api, routing.remove_rule(RemoveRuleRequest { rule_tag })),
    )
}

// These are the seven user-bearing inbound types supported by Go's `adu`.
fn users(proxy: TypedMessage) -> Option<Vec<User>> {
    macro_rules! extract {
        ($($config:ty => $field:ident),+ $(,)?) => {
            $(if proxy.r#type == <$config>::full_name() {
                return Some(proxy.unpack::<$config>().ok()?.$field);
            })+
        };
    }
    extract! {
        proxy::vmess::inbound::Config => user,
        proxy::vless::inbound::Config => users,
        proxy::trojan::ServerConfig => users,
        proxy::shadowsocks::ServerConfig => users,
        proxy::shadowsocks_2022::MultiUserServerConfig => users,
        proxy::masque::ServerConfig => users,
        proxy::hysteria::ServerConfig => users,
    }
    None
}

async fn add_users(api: &mut ApiClient, items: Vec<Value>) -> CliResult {
    let mut success = 0;
    for item in items {
        let tag = tag(&item);
        if tag.is_empty() {
            continue;
        }
        write_line(format_args!("processing inbound: {tag}"))?;
        let mut config = match build("inbounds", &item) {
            Ok(config) => config,
            Err(error) => {
                write_line(format_args!("failed to build config: {error}"))?;
                continue;
            }
        };
        let Some(users) = config
            .inbound
            .pop()
            .and_then(|i| i.proxy_settings)
            .and_then(users)
        else {
            write_line("unsupported inbound type")?;
            continue;
        };
        for user in users.into_iter().filter(|u| !u.email.is_empty()) {
            write_line(format_args!("add user: {}", user.email))?;
            let operation = Some(TypedMessage::pack(&AddUserOperation { user: Some(user) }));
            let request = AlterInboundRequest {
                tag: tag.into(),
                operation,
            };
            match call!(api, handler.alter_inbound(request)) {
                Ok(_) => {
                    success += 1;
                    write_line("result: ok")?;
                }
                Err(status) => write_line(rpc_error(status))?,
            }
        }
    }
    write_line(format_args!("Added {success} user(s) in total."))
}
