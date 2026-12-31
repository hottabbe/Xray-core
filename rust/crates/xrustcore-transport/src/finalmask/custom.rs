//! Fixed-size custom templates. Measure byte widths before socket I/O and
//! evaluate values against this stream or datagram's endpoints at runtime.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
    time::Instant,
};

use super::{
    BoxStream, InvalidMask, TransportError, UDP_SIZE, UnsupportedSetting, between, delay,
    ip_socket,
    proto::header::custom::{
        Expr, TcpConfig, TcpItem, UdpConfig, UdpItem, UdpStandaloneConfig, expr_arg::Value,
    },
    random_bytes, range,
    udp::{Completion, PacketIo, Tunnel},
};

const BAD: TransportError = InvalidMask("invalid custom header template");
const MISMATCH: TransportError = InvalidMask("custom header mismatch");
const LIMIT: usize = 65536;
const UDP_STATE_TTL: Duration = Duration::from_secs(5);
type Vars = HashMap<String, Vec<u8>>;
type Sizes = HashMap<String, usize>;
type Result<T> = std::result::Result<T, TransportError>;

#[derive(Clone, Copy, Default)]
pub(super) struct Endpoints {
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
}

impl Endpoints {
    fn metadata(self, name: &str) -> Result<u64> {
        let value = match name {
            "local_port" | "dst_port_u16" => self.local.map(|addr| u64::from(addr.port())),
            "remote_port" | "src_port_u16" => self.remote.map(|addr| u64::from(addr.port())),
            "local_ip4_u32" | "dst_ip4_u32" => ipv4(self.local),
            "remote_ip4_u32" | "src_ip4_u32" => ipv4(self.remote),
            _ => None,
        };
        value.ok_or_else(|| TransportError::CustomExpression(format!("unknown metadata: {name}")))
    }
}

fn ipv4(addr: Option<SocketAddr>) -> Option<u64> {
    let ip = match addr?.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => ip.to_ipv4_mapped()?,
    };
    Some(u64::from(ip.to_bits()))
}

#[derive(Default)]
struct EvalContext {
    endpoints: Endpoints,
    vars: Vars,
}

enum Eval {
    Bytes(Vec<u8>),
    Num(u64),
}

impl Eval {
    fn bytes(self) -> Result<Vec<u8>> {
        match self {
            Eval::Bytes(b) => Ok(b),
            _ => Err(InvalidMask("expr value is not bytes")),
        }
    }

    fn number(self) -> Result<u64> {
        match self {
            Eval::Num(n) => Ok(n),
            _ => Err(InvalidMask("expr value is not u64")),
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

fn pack_width(op: &str) -> Option<usize> {
    match op {
        "be16" | "le16" => Some(2),
        "be32" | "le32" => Some(4),
        "le64" => Some(8),
        _ => None,
    }
}

fn eval(expr: &Expr, ctx: &EvalContext, depth: usize) -> Result<Eval> {
    if depth > 16 || expr.args.len() > 256 {
        return Err(BAD);
    }
    let arg = |i: usize| -> Result<Eval> {
        let value = expr.args.get(i).and_then(|a| a.value.as_ref()).ok_or(BAD)?;
        match value {
            Value::Bytes(b) if b.len() <= LIMIT => Ok(Eval::Bytes(b.clone())),
            Value::Var(v) => Ok(Eval::Bytes(ctx.vars.get(v).ok_or(BAD)?.clone())),
            Value::U64(n) => Ok(Eval::Num(*n)),
            Value::Expr(e) => eval(e, ctx, depth + 1),
            Value::Metadata(name) => ctx.endpoints.metadata(name).map(Eval::Num),
            _ => Err(BAD),
        }
    };
    let op = expr.op.as_str();
    if let Some(width) = pack_width(op)
        && expr.args.len() == 1
    {
        let n = arg(0)?.number()?;
        if width < 8 && n >> (width * 8) != 0 {
            return Err(TransportError::CustomExpression(format!("{op} overflow")));
        }
        let bytes = if op.starts_with("be") {
            n.to_be_bytes()[8 - width..].to_vec()
        } else {
            n.to_le_bytes()[..width].to_vec()
        };
        return Ok(Eval::Bytes(bytes));
    }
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
        ("slice", 3) => {
            let (source, offset, length) = (arg(0)?, arg(1)?, arg(2)?);
            let bytes = source.bytes()?;
            let (start, n) = (size(offset.number()?)?, size(length.number()?)?);
            let slice = bytes
                .get(start..start + n)
                .ok_or(InvalidMask("slice out of bounds"))?;
            Eval::Bytes(slice.to_vec())
        }
        ("truncate", 2) => {
            let (source, length) = (arg(0)?, arg(1)?);
            let mut bytes = source.bytes()?;
            let n = size(length.number()?)?;
            if n > bytes.len() {
                return Err(InvalidMask("truncate out of bounds"));
            }
            bytes.truncate(n);
            Eval::Bytes(bytes)
        }
        ("pad", 3) => {
            let (source, target, fill) = (arg(0)?, arg(1)?, arg(2)?);
            let mut b = source.bytes()?;
            let n = size(target.number()?)?;
            let fill = fill.bytes()?;
            if fill.is_empty() {
                return Err(InvalidMask("pad fill must not be empty"));
            }
            if n < b.len() {
                return Err(InvalidMask("pad target shorter than source"));
            }
            b.extend(fill.iter().copied().cycle().take(n - b.len()));
            Eval::Bytes(b)
        }
        ("xor16" | "xor32" | "add" | "sub" | "and" | "or" | "shl" | "shr", 2) => {
            let (left, right) = (arg(0)?, arg(1)?);
            let (a, b) = (left.number()?, right.number()?);
            Eval::Num(match op {
                "xor16" if a.max(b) <= u16::MAX as u64 => a ^ b,
                "xor32" if a.max(b) <= u32::MAX as u64 => a ^ b,
                "add" => a.checked_add(b).ok_or(InvalidMask("add overflow"))?,
                "sub" => a.checked_sub(b).ok_or(InvalidMask("sub underflow"))?,
                "and" => a & b,
                "or" => a | b,
                "shl" | "shr" if b >= 64 => return Err(InvalidMask("shift out of range")),
                "shl" if a <= u64::MAX >> b => a << b,
                "shl" => return Err(InvalidMask("shl overflow")),
                "shr" => a >> b,
                "xor16" => return Err(InvalidMask("xor16 overflow")),
                _ => return Err(InvalidMask("xor32 overflow")),
            })
        }
        _ => return Err(UnsupportedSetting("custom header expression or arity")),
    })
}

fn measure(expr: &Expr, vars: &Sizes, depth: usize) -> Result<usize> {
    if depth > 16 || expr.args.len() > 256 {
        return Err(BAD);
    }
    if let Some(width) = pack_width(&expr.op) {
        return Ok(width);
    }
    match (expr.op.as_str(), expr.args.as_slice()) {
        ("concat", args) => {
            let mut total = 0;
            for arg in args {
                total += match arg.value.as_ref() {
                    Some(Value::Bytes(bytes)) => bytes.len(),
                    Some(Value::Var(name)) => *vars.get(name).ok_or(BAD)?,
                    Some(Value::Expr(expr)) => measure(expr, vars, depth + 1)?,
                    Some(Value::U64(_)) => return Err(InvalidMask("u64 arg has no byte width")),
                    Some(Value::Metadata(name)) => {
                        return Err(TransportError::CustomExpression(format!(
                            "metadata not implemented: {name}"
                        )));
                    }
                    None => return Err(InvalidMask("empty expr arg")),
                };
                if total > LIMIT {
                    return Err(BAD);
                }
            }
            Ok(total)
        }
        ("slice", [_, _, length]) | ("pad", [_, length, _]) | ("truncate", [_, length]) => {
            match length.value {
                Some(Value::U64(n)) => size(n),
                _ => Err(TransportError::CustomExpression(format!(
                    "{} length must be u64",
                    expr.op
                ))),
            }
        }
        ("slice" | "pad" | "truncate", _) => {
            Err(UnsupportedSetting("custom header expression or arity"))
        }
        (op, _) => Err(TransportError::CustomExpression(format!(
            "expr size is not bytes for op: {op}"
        ))),
    }
}

fn value(item: &TcpItem, ctx: &EvalContext) -> Result<Vec<u8>> {
    if !item.var.is_empty() {
        return ctx.vars.get(&item.var).cloned().ok_or(BAD);
    }
    if let Some(expr) = &item.expr {
        return eval(expr, ctx, 0)?.bytes();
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
    fn compile(items: Vec<TcpItem>, vars: &mut Sizes, max: usize) -> Result<Self> {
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
            // Protobuf does not distinguish an empty configured packet from
            // an omitted packet. Go permits saving the resulting empty value.
            if kinds > 1 || item.save.len() > 128 {
                return Err(BAD);
            }
            let n = if item.rand > 0 {
                item.rand as usize
            } else if !item.var.is_empty() {
                *vars.get(&item.var).ok_or(BAD)?
            } else if let Some(expr) = &item.expr {
                measure(expr, vars, 0)?
            } else {
                item.packet.len()
            };
            seq.len += n;
            if seq.len > max {
                return Err(BAD);
            }
            if !item.save.is_empty() {
                vars.insert(item.save.clone(), n);
            }
            seq.items.push((item, n));
        }
        Ok(seq)
    }

    fn emit(item: &TcpItem, n: usize, ctx: &mut EvalContext, dst: &mut Vec<u8>) -> Result<()> {
        let bytes = if item.rand > 0 {
            random_bytes(n, item.rand_min, item.rand_max)?
        } else {
            value(item, ctx)?
        };
        if bytes.len() != n {
            return Err(BAD);
        }
        save(item, &mut ctx.vars, &bytes);
        dst.extend(bytes);
        Ok(())
    }

    fn generate(&self, ctx: &mut EvalContext) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.len);
        for (item, n) in &self.items {
            Self::emit(item, *n, ctx, &mut bytes)?;
        }
        Ok(bytes)
    }

    fn check_item(item: &TcpItem, part: &[u8], ctx: &mut EvalContext) -> Result<()> {
        if item.rand == 0 && part != value(item, ctx)? {
            return Err(MISMATCH);
        }
        save(item, &mut ctx.vars, part);
        Ok(())
    }

    fn check(&self, mut data: &[u8], ctx: &mut EvalContext) -> Result<()> {
        for (item, n) in &self.items {
            let (part, rest) = data.split_at_checked(*n).ok_or(MISMATCH)?;
            Self::check_item(item, part, ctx)?;
            data = rest;
        }
        Ok(())
    }

    async fn write(&self, stream: &mut BoxStream, ctx: &mut EvalContext) -> Result<()> {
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
            Self::emit(item, *n, ctx, &mut bytes)?;
        }
        if !bytes.is_empty() {
            stream.write_all(&bytes).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    async fn read(&self, stream: &mut BoxStream, ctx: &mut EvalContext) -> Result<()> {
        let mut bytes = Vec::new();
        for (item, n) in &self.items {
            bytes.resize(*n, 0);
            stream.read_exact(&mut bytes).await?;
            Self::check_item(item, &bytes, ctx)?;
        }
        Ok(())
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
        let mut vars = Sizes::new();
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
        let mut ctx = EvalContext {
            endpoints: Endpoints {
                local: ip_socket(stream.local_addr().ok().flatten()),
                remote: ip_socket(stream.peer_addr().ok().flatten()),
            },
            ..Default::default()
        };
        for round in &self.0 {
            if client {
                round.client.write(stream, &mut ctx).await?;
                round.server.read(stream, &mut ctx).await?;
            } else {
                if let Err(e) = round.client.read(stream, &mut ctx).await {
                    let _ = round.error.write(stream, &mut ctx).await;
                    return Err(e);
                }
                round.server.write(stream, &mut ctx).await?;
            }
        }
        Ok(())
    }
}

// A transparent listener shares its socket across original destinations.
// Do not replay a capture from one destination in another's reply.
type CaptureKey = (SocketAddr, Option<SocketAddr>);

pub(super) struct Prefix {
    client: Sequence,
    server: Sequence,
    state: Mutex<HashMap<CaptureKey, (Instant, Vars)>>,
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
        let mut vars = Sizes::new();
        Ok(Self {
            client: Sequence::compile(convert(c.client), &mut vars, UDP_SIZE)?,
            server: Sequence::compile(convert(c.server), &mut vars, UDP_SIZE)?,
            state: Mutex::default(),
        })
    }

    pub(super) fn overhead(&self) -> usize {
        self.client.len.max(self.server.len)
    }

    fn vars(&self, addr: CaptureKey) -> Vars {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .filter(|(t, _)| t.elapsed() < UDP_STATE_TTL)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn store(&self, addr: CaptureKey, vars: Vars) {
        if vars.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.len() >= 256 && !state.contains_key(&addr) {
            state.retain(|_, (t, _)| t.elapsed() < UDP_STATE_TTL);
            if state.len() >= 256 {
                return;
            }
        }
        state.insert(addr, (Instant::now(), vars));
    }

    pub(super) fn prepend(
        &self,
        client: bool,
        addr: SocketAddr,
        endpoints: Endpoints,
        buf: &mut Vec<u8>,
    ) -> Result<()> {
        let seq = if client { &self.client } else { &self.server };
        let addr = (addr, if client { None } else { endpoints.local });
        if seq.len > 0 && buf.len() + seq.len > UDP_SIZE {
            return Err(InvalidMask("custom datagram exceeds 4096 bytes"));
        }
        let mut ctx = EvalContext {
            endpoints,
            vars: self.vars(addr),
        };
        buf.extend(seq.generate(&mut ctx)?);
        buf.rotate_right(seq.len);
        self.store(addr, ctx.vars);
        Ok(())
    }

    pub(super) fn strip(
        &self,
        client: bool,
        addr: SocketAddr,
        endpoints: Endpoints,
        data: &[u8],
    ) -> Option<usize> {
        let seq = if client { &self.server } else { &self.client };
        let addr = (addr, if client { None } else { endpoints.local });
        let mut ctx = EvalContext {
            endpoints,
            vars: self.vars(addr),
        };
        seq.check(data, &mut ctx).ok()?;
        self.store(addr, ctx.vars);
        Some(seq.len)
    }
}

pub(super) struct Standalone {
    client: Sequence,
    server: Sequence,
}

impl Standalone {
    pub(super) fn new(c: UdpStandaloneConfig) -> Result<Self> {
        let mut vars = Sizes::new();
        Ok(Self {
            client: Sequence::compile(convert(c.client), &mut vars, UDP_SIZE)?,
            server: Sequence::compile(convert(c.server), &mut vars, UDP_SIZE)?,
        })
    }

    pub(super) fn handshake_size(&self) -> usize {
        self.client.len.max(self.server.len)
    }

    pub(super) fn response(&self, endpoints: Endpoints, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        if packet.len() != self.client.len {
            return Ok(None);
        }
        let mut ctx = EvalContext {
            endpoints,
            ..Default::default()
        };
        if self.client.check(packet, &mut ctx).is_err() {
            return Ok(None);
        }
        self.server.generate(&mut ctx).map(Some)
    }

    pub(super) fn client(
        self,
        socket: Arc<PacketIo>,
        local: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> Tunnel {
        Tunnel::spawn_proxy(local, peer, move |mut requests, inbox| async move {
            struct Pending {
                vars: Vars,
                writes: Vec<(Bytes, oneshot::Sender<io::Result<()>>)>,
            }
            let mut pending = HashMap::<SocketAddr, Pending>::new();
            let mut ready = HashMap::<SocketAddr, Instant>::new();
            let mut wire = vec![0; LIMIT];
            // A silent DNS candidate must not hold up the other peers or
            // consume their responses. Only the matching source can release
            // queued writes; the caller owns the handshake timeout.
            loop {
                tokio::select! {
                    packet = socket.recv_from(&mut wire) => {
                        let Ok((n, from)) = packet else { break };
                        if n == self.server.len && let Some(wait) = pending.get(&from) {
                            let mut ctx = EvalContext {
                                endpoints: socket.endpoints(from),
                                vars: wait.vars.clone(),
                            };
                            if self.server.check(&wire[..n], &mut ctx).is_ok() {
                                let wait = pending.remove(&from).unwrap();
                                if ready.len() < 256 {
                                    ready.insert(from, Instant::now());
                                }
                                for (data, done) in wait.writes {
                                    if !done.is_closed() {
                                        let _ = done.send(socket.send_to(&data, from).await.map(|_| ()));
                                    }
                                }
                                continue;
                            }
                        }
                        if inbox.send((Bytes::copy_from_slice(&wire[..n]), from)).await.is_err() {
                            break;
                        }
                    }
                    request = requests.recv() => {
                        let Some(((payload, peer), Completion::Report(done))) = request else { break };
                        if done.is_closed() {
                            continue;
                        }
                        ready.retain(|_, t| t.elapsed() < UDP_STATE_TTL);
                        if ready.contains_key(&peer) {
                            let _ = done.send(socket.send_to(&payload, peer).await.map(|_| ()));
                            continue;
                        }
                        pending.retain(|_, p| {
                            p.writes.retain(|(_, done)| !done.is_closed());
                            !p.writes.is_empty()
                        });
                        if pending.values().map(|p| p.writes.len()).sum::<usize>() >= 256 {
                            let _ = done.send(Err(io::ErrorKind::WouldBlock.into()));
                            continue;
                        }
                        if let Some(wait) = pending.get_mut(&peer) {
                            wait.writes.push((payload, done));
                            continue;
                        }
                        let mut ctx = EvalContext {
                            endpoints: socket.endpoints(peer),
                            ..Default::default()
                        };
                        let result = async {
                            let bytes = self.client.generate(&mut ctx).map_err(io::Error::other)?;
                            socket.send_to(&bytes, peer).await
                        }.await;
                        if let Err(error) = result {
                            let _ = done.send(Err(error));
                        } else {
                            pending.insert(peer, Pending { vars: ctx.vars, writes: vec![(payload, done)] });
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::header::custom::ExprArg;
    use super::*;
    use Value::{Bytes, Metadata, U64};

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
        let ctx = EvalContext {
            vars: Vars::from([("txid".into(), b"abcd".to_vec())]),
            endpoints: Endpoints {
                local: None,
                remote: Some("203.0.113.9:4660".parse().unwrap()),
            },
        };
        let program = expr(
            "concat",
            vec![
                Value::Expr(expr(
                    "slice",
                    vec![Value::Var("txid".into()), U64(1), U64(2)],
                )),
                Value::Expr(expr(
                    "be16",
                    vec![Value::Expr(expr(
                        "xor16",
                        vec![U64(0x2112), Metadata("remote_port".into())],
                    ))],
                )),
                Value::Expr(expr(
                    "le32",
                    vec![Value::Expr(expr("shl", vec![U64(1), U64(16)]))],
                )),
                Value::Expr(expr("pad", vec![Bytes(vec![1]), U64(4), Bytes(vec![2, 3])])),
            ],
        );
        assert_eq!(
            eval(&program, &ctx, 0).unwrap().bytes().unwrap(),
            b"bc\x33\x26\0\0\x01\0\x01\x02\x03\x02"
        );
    }

    #[test]
    fn metadata_aliases_and_ipv6() {
        let mut endpoints = Endpoints {
            local: Some("10.0.0.1:3478".parse().unwrap()),
            remote: Some("203.0.113.9:54321".parse().unwrap()),
        };
        for (alias, name, expected) in [
            ("src_port_u16", "remote_port", 54321),
            ("dst_port_u16", "local_port", 3478),
            ("src_ip4_u32", "remote_ip4_u32", 0xcb007109),
            ("dst_ip4_u32", "local_ip4_u32", 0x0a000001),
        ] {
            assert_eq!(endpoints.metadata(name).unwrap(), expected);
            assert_eq!(endpoints.metadata(alias).unwrap(), expected);
        }

        endpoints.remote = Some("[::ffff:203.0.113.9]:54321".parse().unwrap());
        assert_eq!(endpoints.metadata("remote_ip4_u32").unwrap(), 0xcb007109);
        endpoints.remote = Some("[::1]:54321".parse().unwrap());
        assert_eq!(endpoints.metadata("src_port_u16").unwrap(), 54321);
        endpoints.local = None;
        for name in ["remote_ip4_u32", "src_ip4_u32", "local_port", "nope"] {
            let err = endpoints.metadata(name).unwrap_err();
            assert!(
                err.to_string()
                    .ends_with(&format!("unknown metadata: {name}"))
            );
        }
    }

    #[test]
    fn measure_expression_width_without_evaluating_metadata() {
        let packed = expr("be16", vec![Metadata("nope".into())]);
        let program = expr("concat", vec![Value::Expr(packed), Bytes(vec![1])]);
        let mut vars = Sizes::new();
        let seq = Sequence::compile(
            vec![
                TcpItem {
                    expr: Some(program),
                    save: "packed".into(),
                    ..Default::default()
                },
                TcpItem {
                    var: "packed".into(),
                    ..Default::default()
                },
            ],
            &mut vars,
            LIMIT,
        )
        .unwrap();
        assert_eq!(seq.len, 6);
        assert_eq!(vars["packed"], 3);
        let err = seq.generate(&mut EvalContext::default()).unwrap_err();
        assert!(err.to_string().ends_with("unknown metadata: nope"));

        let metadata = Metadata("remote_port".into());
        for (bad, expected) in [
            (
                expr("concat", vec![metadata.clone()]),
                "metadata not implemented: remote_port",
            ),
            (
                expr("add", vec![metadata.clone(), U64(2)]),
                "expr size is not bytes for op: add",
            ),
            (
                expr("slice", vec![Bytes(vec![1]), U64(0), metadata.clone()]),
                "slice length must be u64",
            ),
            (
                expr("pad", vec![Bytes(vec![]), metadata.clone(), Bytes(vec![1])]),
                "pad length must be u64",
            ),
            (
                expr("truncate", vec![Bytes(vec![1]), metadata]),
                "truncate length must be u64",
            ),
        ] {
            let err = measure(&bad, &vars, 0).unwrap_err();
            assert!(err.to_string().ends_with(expected));
        }
    }

    #[test]
    fn slice_offset_can_use_metadata_and_empty_saves_keep_their_width() {
        let mut vars = Sizes::new();
        let seq = Sequence::compile(
            vec![
                TcpItem {
                    save: "empty".into(),
                    ..Default::default()
                },
                TcpItem {
                    expr: Some(expr(
                        "concat",
                        vec![
                            Value::Var("empty".into()),
                            Value::Expr(expr(
                                "slice",
                                vec![Bytes(vec![1, 2, 3]), Metadata("local_port".into()), U64(1)],
                            )),
                            Value::Expr(expr("truncate", vec![Bytes(vec![4, 5]), U64(1)])),
                        ],
                    )),
                    ..Default::default()
                },
            ],
            &mut vars,
            LIMIT,
        )
        .unwrap();
        let mut ctx = EvalContext {
            endpoints: Endpoints {
                local: Some("127.0.0.1:2".parse().unwrap()),
                remote: None,
            },
            ..Default::default()
        };
        assert_eq!(seq.generate(&mut ctx).unwrap(), [3, 4]);
        assert_eq!(vars["empty"], 0);
        assert!(ctx.vars["empty"].is_empty());
    }

    #[test]
    fn oversized_unsupported_or_malformed_programs() {
        for bad in [
            expr("slice", vec![Bytes(vec![1]), U64(u64::MAX), U64(1)]),
            expr("pad", vec![Bytes(vec![]), U64(u64::MAX), Bytes(vec![0])]),
            expr("shl", vec![U64(1), U64(64)]),
            expr("shl", vec![U64(u64::MAX), U64(1)]),
            expr("add", vec![U64(u64::MAX), U64(1)]),
            expr("sub", vec![U64(0), U64(1)]),
            expr("xor16", vec![U64(0), U64(65536)]),
            expr("xor32", vec![U64(0), U64(1 << 32)]),
            expr("truncate", vec![Bytes(vec![0]), U64(2)]),
            expr("pad", vec![Bytes(vec![1]), U64(1), Bytes(vec![])]),
            expr("be16", vec![U64(65536)]),
            expr("be16", vec![Bytes(vec![1, 2])]),
            expr("concat", vec![Value::Var("missing".into())]),
            expr("unsupported", vec![]),
        ] {
            assert!(eval(&bad, &EvalContext::default(), 0).is_err());
        }
    }
}
