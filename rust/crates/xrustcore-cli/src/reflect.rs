//! Go common/reflect/marshal.go walks exported Go fields, not protojson.
//! In particular, it unpacks TypedMessage, prints bytes and int64 as numbers,
//! and gives real oneofs an extra object named after the Go interface field.

use std::{
    io::{self, Write},
    net::{Ipv4Addr, Ipv6Addr},
};

use serde::Serialize;
use serde_json::{Map, Value as Json, ser::PrettyFormatter};
use xrustcore_proto::{
    Message, TypedMessage,
    prost_reflect::{DynamicMessage, Kind, MapKey, ReflectMessage, Value},
    typed_message::new_message,
    xray::common::net::{IpOrDomain, PortList, ip_or_domain::Address},
};

use crate::{CliError, CliResult};

pub(super) fn print(
    message: &TypedMessage,
    types: bool,
    typed_root: bool,
    error: &str,
) -> CliResult {
    let mut json =
        render(message, types, typed_root).ok_or_else(|| CliError::Failure(error.into()))?;
    json.sort_all_objects();
    let mut stdout = io::stdout().lock();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut stdout, PrettyFormatter::with_indent(b"    "));
    json.serialize(&mut serializer)
        .map_err(|e| CliError::Failure(format!("writing output: {e}")))?;
    // Go's JSON encoder appends a newline and printJSON adds another.
    stdout
        .write_all(b"\n\n")
        .map_err(|e| CliError::Failure(format!("writing output: {e}")))
}

fn render(message: &TypedMessage, types: bool, typed_root: bool) -> Option<Json> {
    let mut renderer = Renderer {
        types,
        remaining: 8 * 1024 * 1024,
    };
    let root = message.unpack_dynamic().ok()?;
    let mut result = renderer.message(root, 0)?;
    if types && typed_root {
        tag(&mut result, message.r#type.clone());
    }
    (!result.is_null()).then_some(result)
}

fn tag(result: &mut Json, name: String) {
    if let Json::Object(map) = result {
        map.insert("_TypedMessage_".into(), name.into());
    }
}

struct Renderer {
    types: bool,
    // Limit expansion of compact byte fields into arrays of JSON numbers.
    remaining: usize,
}

impl Renderer {
    fn typed(&mut self, mut envelope: DynamicMessage, depth: usize) -> Option<Json> {
        // Move Bytes straight into prost: transcoding each envelope to a
        // fresh Vec would retain a full payload copy per level of nesting.
        // Go preserves an unresolvable nested envelope as null.
        let Some(Value::String(name)) = envelope.take_field_by_name("type") else {
            return Some(Json::Null);
        };
        let Ok(mut inner) = new_message(&name) else {
            return Some(Json::Null);
        };
        if let Some(Value::Bytes(payload)) = envelope.take_field_by_name("value")
            && inner.merge(payload).is_err()
        {
            return Some(Json::Null);
        }
        let mut result = self.message(inner, depth)?;
        if self.types {
            tag(&mut result, name);
        }
        Some(result)
    }

    fn message(&mut self, mut msg: DynamicMessage, depth: usize) -> Option<Json> {
        // Each TypedMessage starts a new protobuf decoder with its own limit.
        // Bound the whole traversal, including chains of nested envelopes.
        if depth >= 64 {
            return None;
        }
        match msg.descriptor().full_name() {
            "xray.common.serial.TypedMessage" => return self.typed(msg, depth + 1),
            "xray.common.net.IPOrDomain" => return address(msg.transcode_to().ok()?),
            "xray.common.net.PortList" => return Some(ports(msg.transcode_to().ok()?)),
            _ => {}
        }
        let mut map = Map::new();
        for (field, value) in msg.take_fields() {
            let json = self.value(value, &field.kind(), depth + 1)?;
            let name = field.json_name();
            if let Some(oneof) = field.containing_oneof().filter(|o| !o.is_synthetic()) {
                // A wrapper has no json tag. A protobuf json= tag, when
                // present, still takes precedence over the Go field name.
                let mut wrapper = Map::new();
                if json.as_str() != Some("") {
                    let key = if name == field.name() {
                        go_name(name)
                    } else {
                        name.into()
                    };
                    wrapper.insert(key, json);
                }
                map.insert(go_name(oneof.name()), Json::Object(wrapper));
            } else {
                map.insert(name.into(), json);
            }
        }
        Some(Json::Object(map))
    }

    fn value(&mut self, value: Value, kind: &Kind, depth: usize) -> Option<Json> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(match value {
            Value::Bool(v) => v.into(),
            Value::I32(v) => v.into(),
            Value::I64(v) => v.into(),
            Value::U32(v) => v.into(),
            Value::U64(v) => v.into(),
            Value::F32(v) => v.to_string().parse::<serde_json::Number>().ok()?.into(),
            Value::F64(v) => serde_json::Number::from_f64(v)?.into(),
            Value::String(v) => v.into(),
            Value::Bytes(bytes) => {
                self.remaining = self.remaining.checked_sub(bytes.len())?;
                Json::Array(bytes.iter().copied().map(Json::from).collect())
            }
            Value::EnumNumber(n) => {
                let desc = kind.as_enum()?;
                desc.get_value(n)
                    .map_or_else(|| n.to_string(), |v| v.name().into())
                    .into()
            }
            Value::List(items) => Json::Array(
                items
                    .into_iter()
                    .map(|v| self.value(v, kind, depth))
                    .collect::<Option<_>>()?,
            ),
            Value::Map(items) => {
                let kind = kind.as_message()?.map_entry_value_field().kind();
                let mut map = Map::new();
                for (key, value) in items {
                    let key = match key {
                        MapKey::String(s) => s,
                        MapKey::Bool(n) => n.to_string(),
                        MapKey::I32(n) => n.to_string(),
                        MapKey::I64(n) => n.to_string(),
                        MapKey::U32(n) => n.to_string(),
                        MapKey::U64(n) => n.to_string(),
                    };
                    let value = self.value(value, &kind, depth)?;
                    if !value.is_null() {
                        map.insert(key, value);
                    }
                }
                Json::Object(map)
            }
            Value::Message(msg) => self.message(msg, depth)?,
        })
    }
}

fn go_name(name: &str) -> String {
    let mut result = String::new();
    for word in name.split('_') {
        if let Some((head, tail)) = word.split_at_checked(1) {
            result.push_str(&head.to_ascii_uppercase());
            result.push_str(tail);
        }
    }
    result
}

fn address(addr: IpOrDomain) -> Option<Json> {
    let text = match addr.address? {
        Address::Domain(name) => name,
        Address::Ip(ip) => match ip.as_slice() {
            [a, b, c, d] => Ipv4Addr::new(*a, *b, *c, *d).to_string(),
            bytes => {
                let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
                v6.to_ipv4_mapped()
                    .map_or_else(|| format!("[{v6}]"), |v4| v4.to_string())
            }
        },
    };
    Some(text.into())
}

fn ports(list: PortList) -> Json {
    if let [port] = list.range.as_slice()
        && port.from == port.to
    {
        return port.from.into();
    }
    list.range
        .iter()
        .map(|r| {
            if r.from == r.to {
                r.from.to_string()
            } else {
                format!("{}-{}", r.from, r.to)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
        .into()
}
