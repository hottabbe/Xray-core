//! Fixed-size custom templates. Validate the entire program (including
//! variable references and expression sizes) before doing any socket I/O.

use std::{collections::HashMap, net::SocketAddr, sync::Mutex, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

use super::{
    BoxStream, InvalidMask, TransportError, UDP_SIZE, UnsupportedSetting, between, delay,
    proto::header::custom::{Expr, TcpConfig, TcpItem, UdpConfig, UdpItem, expr_arg::Value},
    random_bytes, range,
};

const BAD: TransportError = InvalidMask("invalid custom header template");
const MISMATCH: TransportError = InvalidMask("custom header mismatch");
const LIMIT: usize = 65536;
type Vars = HashMap<String, Vec<u8>>;
type Result<T> = std::result::Result<T, TransportError>;

// Numeric operands are constants: captures are byte values, never integers.
enum Eval {
    Bytes(Vec<u8>),
    Num(u64),
}

impl Eval {
    fn bytes(self) -> Result<Vec<u8>> {
        match self {
            Eval::Bytes(b) => Ok(b),
            _ => Err(BAD),
        }
    }

    fn number(self) -> Result<u64> {
        match self {
            Eval::Num(n) => Ok(n),
            _ => Err(BAD),
        }
    }
}

fn size(n: u64) -> Result<usize> {
    if n > LIMIT as u64 {
        Err(BAD)
    } else {
        Ok(n as usize)
    }
}

fn eval(expr: &Expr, vars: &Vars, depth: usize) -> Result<Eval> {
    if depth > 16 || expr.args.len() > 256 {
        return Err(BAD);
    }
    let arg = |i: usize| -> Result<Eval> {
        let value = expr.args.get(i).and_then(|a| a.value.as_ref()).ok_or(BAD)?;
        match value {
            Value::Bytes(b) if b.len() <= LIMIT => Ok(Eval::Bytes(b.clone())),
            Value::Var(v) => Ok(Eval::Bytes(vars.get(v).ok_or(BAD)?.clone())),
            Value::U64(n) => Ok(Eval::Num(*n)),
            Value::Expr(e) => eval(e, vars, depth + 1),
            Value::Metadata(_) => Err(UnsupportedSetting("custom header metadata")),
            _ => Err(BAD),
        }
    };
    let num = |i| arg(i)?.number();
    let op = expr.op.as_str();
    Ok(match (op, expr.args.len()) {
        ("concat", n) => {
            let mut out = Vec::new();
            for i in 0..n {
                let part = arg(i)?.bytes()?;
                if part.len() + out.len() > LIMIT {
                    return Err(BAD);
                }
                out.extend(part);
            }
            Eval::Bytes(out)
        }
        ("slice", 3) | ("truncate", 2) => {
            let b = arg(0)?.bytes()?;
            let (start, n) = if op == "slice" {
                (size(num(1)?)?, size(num(2)?)?)
            } else {
                (0, size(num(1)?)?)
            };
            Eval::Bytes(b.get(start..start + n).ok_or(BAD)?.to_vec())
        }
        ("pad", 3) => {
            let mut b = arg(0)?.bytes()?;
            let n = size(num(1)?)?;
            let fill = arg(2)?.bytes()?;
            if n < b.len() || fill.is_empty() {
                return Err(BAD);
            }
            b.extend(fill.iter().copied().cycle().take(n - b.len()));
            Eval::Bytes(b)
        }
        ("be16" | "be32" | "le16" | "le32" | "le64", 1) => {
            let width = match op {
                "be16" | "le16" => 2,
                "le64" => 8,
                _ => 4,
            };
            let n = num(0)?;
            if width < 8 && n >> (width * 8) != 0 {
                return Err(BAD);
            }
            let mut out = n.to_le_bytes()[..width].to_vec();
            if op.starts_with("be") {
                out.reverse();
            }
            Eval::Bytes(out)
        }
        ("xor16" | "xor32" | "add" | "sub" | "and" | "or" | "shl" | "shr", 2) => {
            let (a, b) = (num(0)?, num(1)?);
            Eval::Num(match op {
                "xor16" if a.max(b) <= u16::MAX as u64 => a ^ b,
                "xor32" if a.max(b) <= u32::MAX as u64 => a ^ b,
                "add" => a.checked_add(b).ok_or(BAD)?,
                "sub" => a.checked_sub(b).ok_or(BAD)?,
                "and" => a & b,
                "or" => a | b,
                "shl" if b < 64 && a <= u64::MAX >> b => a << b,
                "shr" if b < 64 => a >> b,
                _ => return Err(BAD),
            })
        }
        _ => return Err(UnsupportedSetting("custom header expression or arity")),
    })
}

fn value(item: &TcpItem, vars: &Vars) -> Result<Vec<u8>> {
    if !item.var.is_empty() {
        return vars.get(&item.var).cloned().ok_or(BAD);
    }
    if let Some(expr) = &item.expr {
        return eval(expr, vars, 0)?.bytes();
    }
    Ok(item.packet.clone())
}

fn save(item: &TcpItem, vars: &mut Vars, bytes: &[u8]) {
    if !item.save.is_empty() {
        vars.insert(item.save.clone(), bytes.to_vec());
    }
}

#[derive(Default)]
struct Sequence {
    items: Vec<(TcpItem, usize)>,
    len: usize,
}

impl Sequence {
    fn compile(items: Vec<TcpItem>, vars: &mut Vars, max: usize) -> Result<Self> {
        if items.len() > 256 {
            return Err(BAD);
        }
        let mut seq = Self::default();
        for item in items {
            range(item.delay_min, item.delay_max, 60_000)?;
            range(item.rand_min.into(), item.rand_max.into(), 255)?;
            range(0, item.rand.into(), max as i64)?;
            let kinds = [
                item.rand > 0,
                !item.packet.is_empty(),
                !item.var.is_empty(),
                item.expr.is_some(),
            ]
            .into_iter()
            .filter(|x| *x)
            .count();
            if kinds > 1 || (kinds == 0 && !item.save.is_empty()) || item.save.len() > 128 {
                return Err(BAD);
            }
            let n = if item.rand > 0 {
                item.rand as usize
            } else {
                value(&item, vars)?.len()
            };
            seq.len += n;
            if seq.len > max {
                return Err(BAD);
            }
            if !item.save.is_empty() {
                vars.insert(item.save.clone(), vec![0; n]);
            }
            seq.items.push((item, n));
        }
        Ok(seq)
    }

    fn emit(item: &TcpItem, n: usize, vars: &mut Vars, dst: &mut Vec<u8>) -> Result<()> {
        let bytes = if item.rand > 0 {
            random_bytes(n, item.rand_min, item.rand_max)?
        } else {
            value(item, vars)?
        };
        if bytes.len() != n {
            return Err(BAD);
        }
        save(item, vars, &bytes);
        dst.extend(bytes);
        Ok(())
    }

    fn check(&self, mut data: &[u8], vars: &mut Vars) -> Result<()> {
        for (item, n) in &self.items {
            let (part, rest) = data.split_at_checked(*n).ok_or(MISMATCH)?;
            if item.rand == 0 && part != value(item, vars)? {
                return Err(MISMATCH);
            }
            save(item, vars, part);
            data = rest;
        }
        Ok(())
    }

    async fn write(&self, stream: &mut BoxStream, vars: &mut Vars) -> Result<()> {
        let mut bytes = Vec::with_capacity(self.len);
        for (item, n) in &self.items {
            if item.delay_max > 0 {
                if !bytes.is_empty() {
                    stream.write_all(&bytes).await?;
                    stream.flush().await?;
                    bytes.clear();
                }
                delay(between(item.delay_min, item.delay_max)).await;
            }
            Self::emit(item, *n, vars, &mut bytes)?;
        }
        if !bytes.is_empty() {
            stream.write_all(&bytes).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    async fn read(&self, stream: &mut BoxStream, vars: &mut Vars) -> Result<()> {
        let mut bytes = vec![0; self.len];
        stream.read_exact(&mut bytes).await?;
        self.check(&bytes, vars)
    }
}

struct Round {
    client: Sequence,
    server: Sequence,
    error: Sequence,
}

pub(super) struct Handshake(Vec<Round>);

impl Handshake {
    pub(super) fn new(c: TcpConfig) -> Result<Self> {
        let rounds = c.clients.len().max(c.servers.len());
        if rounds > 64 || c.errors.len() > c.clients.len() {
            return Err(BAD);
        }
        let mut clients = c.clients.into_iter();
        let mut servers = c.servers.into_iter();
        let mut errors = c.errors.into_iter();
        let mut vars = Vars::new();
        let mut plan = Vec::new();
        let mut left = LIMIT;
        for _ in 0..rounds {
            let client =
                Sequence::compile(clients.next().unwrap_or_default().sequence, &mut vars, left)?;
            left -= client.len;
            let error = if let Some(e) = errors.next() {
                Sequence::compile(e.sequence, &mut vars.clone(), LIMIT)?
            } else {
                Sequence::default()
            };
            let server =
                Sequence::compile(servers.next().unwrap_or_default().sequence, &mut vars, left)?;
            left -= server.len;
            plan.push(Round {
                client,
                server,
                error,
            });
        }
        Ok(Self(plan))
    }

    pub(super) async fn run(&self, stream: &mut BoxStream, client: bool) -> Result<()> {
        let mut vars = Vars::new();
        for round in &self.0 {
            if client {
                round.client.write(stream, &mut vars).await?;
                round.server.read(stream, &mut vars).await?;
            } else {
                if let Err(e) = round.client.read(stream, &mut vars).await {
                    let _ = round.error.write(stream, &mut vars).await;
                    return Err(e);
                }
                round.server.write(stream, &mut vars).await?;
            }
        }
        Ok(())
    }
}

pub(super) struct Prefix {
    client: Sequence,
    server: Sequence,
    state: Mutex<HashMap<SocketAddr, (Instant, Vars)>>,
}

fn convert(items: Vec<UdpItem>) -> Vec<TcpItem> {
    items
        .into_iter()
        .map(|i| TcpItem {
            rand: i.rand,
            rand_min: i.rand_min,
            rand_max: i.rand_max,
            packet: i.packet,
            save: i.save,
            var: i.var,
            expr: i.expr,
            ..Default::default()
        })
        .collect()
}

impl Prefix {
    pub(super) fn new(c: UdpConfig) -> Result<Self> {
        let mut vars = Vars::new();
        Ok(Self {
            client: Sequence::compile(convert(c.client), &mut vars, UDP_SIZE)?,
            server: Sequence::compile(convert(c.server), &mut vars, UDP_SIZE)?,
            state: Mutex::default(),
        })
    }

    pub(super) fn overhead(&self) -> usize {
        self.client.len.max(self.server.len)
    }

    fn vars(&self, addr: SocketAddr) -> Vars {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(5))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn store(&self, addr: SocketAddr, vars: Vars) {
        if vars.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.len() >= 256 && !state.contains_key(&addr) {
            state.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
            if state.len() >= 256 {
                return;
            }
        }
        state.insert(addr, (Instant::now(), vars));
    }

    pub(super) fn prepend(&self, client: bool, addr: SocketAddr, buf: &mut Vec<u8>) -> Result<()> {
        let seq = if client { &self.client } else { &self.server };
        if seq.len > 0 && buf.len() + seq.len > UDP_SIZE {
            return Err(InvalidMask("custom datagram exceeds 4096 bytes"));
        }
        let mut vars = self.vars(addr);
        for (item, n) in &seq.items {
            Sequence::emit(item, *n, &mut vars, buf)?;
        }
        buf.rotate_right(seq.len);
        self.store(addr, vars);
        Ok(())
    }

    pub(super) fn strip(&self, client: bool, addr: SocketAddr, data: &[u8]) -> Option<usize> {
        let seq = if client { &self.server } else { &self.client };
        let mut vars = self.vars(addr);
        seq.check(data, &mut vars).ok()?;
        self.store(addr, vars);
        Some(seq.len)
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::header::custom::ExprArg;
    use super::*;
    use Value::{Bytes, U64};

    fn expr(op: &str, args: Vec<Value>) -> Expr {
        Expr {
            op: op.into(),
            args: args
                .into_iter()
                .map(|value| ExprArg { value: Some(value) })
                .collect(),
        }
    }

    #[test]
    fn transforms_captured_bytes_and_checked_numbers() {
        let vars = Vars::from([("txid".into(), b"abcd".to_vec())]);
        let program = expr(
            "concat",
            vec![
                Value::Expr(expr(
                    "slice",
                    vec![Value::Var("txid".into()), U64(1), U64(2)],
                )),
                Value::Expr(expr(
                    "be16",
                    vec![Value::Expr(expr("xor16", vec![U64(0x2112), U64(0x1234)]))],
                )),
                Value::Expr(expr(
                    "le32",
                    vec![Value::Expr(expr("shl", vec![U64(1), U64(16)]))],
                )),
                Value::Expr(expr("pad", vec![Bytes(vec![1]), U64(4), Bytes(vec![2, 3])])),
            ],
        );
        assert_eq!(
            eval(&program, &vars, 0).unwrap().bytes().unwrap(),
            b"bc\x33\x26\0\0\x01\0\x01\x02\x03\x02"
        );
    }

    #[test]
    fn oversized_unsupported_or_malformed_programs() {
        for bad in [
            expr("slice", vec![Bytes(vec![1]), U64(u64::MAX), U64(1)]),
            expr("pad", vec![Bytes(vec![]), U64(u64::MAX), Bytes(vec![0])]),
            expr("shl", vec![U64(1), U64(64)]),
            expr("be16", vec![U64(65536)]),
            expr("le64", vec![Value::Metadata("remote_port".into())]),
            expr("concat", vec![Value::Var("missing".into())]),
            expr("unsupported", vec![]),
        ] {
            assert!(eval(&bad, &Vars::new(), 0).is_err());
        }
    }
}
