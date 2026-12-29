use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::finalmask::header::custom as proto;

use super::{Range, Result, TypedMessage, decode, invalid, packet_bytes, random_bounds};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Item {
    delay: Range,
    rand: i32,
    rand_range: Option<Range>,
    capture: String,
    r#type: String,
    reuse: String,
    transform: Option<Transform>,
    packet: Option<Value>,
}

impl Item {
    fn build(self) -> Result<proto::UdpItem> {
        let kinds = [
            self.packet.is_some(),
            self.rand > 0,
            !self.reuse.is_empty(),
            self.transform.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        if kinds > 1 || (kinds == 0 && !self.capture.is_empty()) {
            return Err(invalid("exactly one custom item kind must be set"));
        }
        let (rand_min, rand_max) = random_bounds(self.rand_range)?;
        Ok(proto::UdpItem {
            rand: self.rand,
            rand_min,
            rand_max,
            packet: packet_bytes(&self.r#type, self.packet)?,
            save: variable(self.capture)?,
            var: variable(self.reuse)?,
            expr: self.transform.map(Transform::build).transpose()?,
        })
    }

    fn build_tcp(self) -> Result<proto::TcpItem> {
        let (delay_min, delay_max) = self.delay.bounds();
        let item = self.build()?;
        Ok(proto::TcpItem {
            delay_min: delay_min.into(),
            delay_max: delay_max.into(),
            rand: item.rand,
            rand_min: item.rand_min,
            rand_max: item.rand_max,
            packet: item.packet,
            save: item.save,
            var: item.var,
            expr: item.expr,
        })
    }
}

fn variable(name: String) -> Result<String> {
    if let Some((first, rest)) = name.as_bytes().split_first()
        && ((!first.is_ascii_alphabetic() && *first != b'_')
            || !rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
    {
        return Err(invalid("invalid custom variable name"));
    }
    Ok(name)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Transform {
    op: String,
    args: Vec<TransformArg>,
}

impl Transform {
    fn build(self) -> Result<proto::Expr> {
        if self.op.is_empty() || self.args.is_empty() {
            return Err(invalid("custom transform requires op and args"));
        }
        Ok(proto::Expr {
            op: self.op,
            args: self
                .args
                .into_iter()
                .map(TransformArg::build)
                .collect::<Result<_>>()?,
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct TransformArg {
    r#type: String,
    bytes: Option<Value>,
    u64: Option<u64>,
    reuse: String,
    metadata: String,
    transform: Option<Transform>,
}

impl TransformArg {
    fn build(self) -> Result<proto::ExprArg> {
        use proto::expr_arg::Value;
        let value = match (
            self.bytes,
            self.u64,
            self.reuse.is_empty(),
            self.metadata.is_empty(),
            self.transform,
        ) {
            (Some(bytes), None, true, true, None) => {
                Value::Bytes(packet_bytes(&self.r#type, Some(bytes))?)
            }
            (None, Some(n), true, true, None) => Value::U64(n),
            (None, None, false, true, None) => Value::Var(variable(self.reuse)?),
            (None, None, true, false, None) => Value::Metadata(self.metadata),
            (None, None, true, true, Some(expr)) => Value::Expr(expr.build()?),
            _ => return Err(invalid("custom transform arg must set exactly one value")),
        };
        Ok(proto::ExprArg { value: Some(value) })
    }
}

pub(in crate::schema::stream) fn tcp(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Config {
        clients: Vec<Vec<Item>>,
        servers: Vec<Vec<Item>>,
        errors: Vec<Vec<Item>>,
    }
    fn sequences(items: Vec<Vec<Item>>) -> Result<Vec<proto::TcpSequence>> {
        items
            .into_iter()
            .map(|sequence| {
                Ok(proto::TcpSequence {
                    sequence: sequence
                        .into_iter()
                        .map(Item::build_tcp)
                        .collect::<Result<_>>()?,
                })
            })
            .collect()
    }

    let c: Config = decode(settings)?;
    Ok(TypedMessage::pack(&proto::TcpConfig {
        clients: sequences(c.clients)?,
        servers: sequences(c.servers)?,
        errors: sequences(c.errors)?,
    }))
}

pub(in crate::schema::stream) fn udp(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Config {
        mode: String,
        client: Vec<Item>,
        server: Vec<Item>,
    }
    let c: Config = decode(settings)?;
    let client = c
        .client
        .into_iter()
        .map(Item::build)
        .collect::<Result<_>>()?;
    let server = c
        .server
        .into_iter()
        .map(Item::build)
        .collect::<Result<_>>()?;
    match c.mode.as_str() {
        "" | "prefix" => Ok(TypedMessage::pack(&proto::UdpConfig { client, server })),
        "standalone" => Ok(TypedMessage::pack(&proto::UdpStandaloneConfig {
            client,
            server,
        })),
        _ => Err(invalid("unknown custom UDP mode")),
    }
}
