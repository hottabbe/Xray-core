use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use xrustcore_lua::{
    LuaError, Module, NativeError, Pool, Program, StateSetup,
    log::{NoopLogger, module as log_module},
    mlua::{
        self, AnyUserData, IntoLua, Lua, MultiValue, UserData, UserDataMethods, Value, Variadic,
    },
    read_error, wrap_function,
};
use xrustcore_util::{PlatformEnv, fill_random};

use super::{
    InvalidMask, TransportError, UDP_SIZE, between,
    proto::noise::{Config, Item, segment::Kind},
    random_bytes, range,
};

const NOISE_VALUE_LIMIT: usize = 65535;
const NOISE_PACKET_LIMIT: usize = 64;
const NOISE_PLAN_KEY: &str = "xray.finalmask.noise.plan";
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(1);
const SCRIPT_INIT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
struct ScriptPacket {
    packet: Vec<u8>,
    delay: Duration,
}

struct NoisePlanState {
    packets: Vec<ScriptPacket>,
    bytes: usize,
    open: bool,
}

struct LuaNoisePlan {
    state: Mutex<NoisePlanState>,
}

fn lua_runtime_error(message: impl Into<String>) -> mlua::Error {
    mlua::Error::runtime(message.into())
}

fn parse_size(value: Option<&Value>, message: &str) -> mlua::Result<usize> {
    let number = match value {
        Some(Value::Integer(value)) => *value as f64,
        Some(Value::Number(value)) => *value,
        _ => return Err(lua_runtime_error(message)),
    };
    if !(number >= 0.0 && number <= NOISE_VALUE_LIMIT as f64) {
        return Err(lua_runtime_error(message));
    }
    Ok(number as usize)
}

fn parse_number(value: Option<&Value>, message: &str) -> mlua::Result<f64> {
    let number = match value {
        Some(Value::Integer(value)) => *value as f64,
        Some(Value::Number(value)) => *value,
        _ => return Err(lua_runtime_error(message)),
    };
    if !number.is_finite() {
        return Err(lua_runtime_error(message));
    }
    Ok(number)
}

fn parse_delay(args: &[Value], index: usize) -> mlua::Result<Duration> {
    let Some(value) = args.get(index) else {
        return Ok(Duration::ZERO);
    };
    match value {
        Value::Nil => Ok(Duration::ZERO),
        Value::Integer(value) if *value >= 0 && *value <= NOISE_VALUE_LIMIT as mlua::Integer => {
            Ok(Duration::from_millis(*value as u64))
        }
        Value::Number(value)
            if value.is_finite() && *value >= 0.0 && *value <= NOISE_VALUE_LIMIT as f64 =>
        {
            Ok(Duration::from_millis(value.trunc() as u64))
        }
        _ => Err(lua_runtime_error(
            "the delay must be 0 to 65535 milliseconds",
        )),
    }
}

fn fill_packet(buffer: &mut [u8]) -> mlua::Result<()> {
    fill_random(buffer).map_err(|error| lua_runtime_error(format!("noise.Random failed: {error}")))
}

impl LuaNoisePlan {
    fn reserve(&self, size: usize) -> mlua::Result<()> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.open {
            return Err(lua_runtime_error(
                "the plan only takes packets while HandleNoise runs",
            ));
        }
        if state.packets.len() >= NOISE_PACKET_LIMIT {
            return Err(lua_runtime_error(format!(
                "the plan takes at most {NOISE_PACKET_LIMIT} packets per call"
            )));
        }
        if state.bytes + size > NOISE_VALUE_LIMIT {
            return Err(lua_runtime_error(format!(
                "the plan takes at most {NOISE_VALUE_LIMIT} bytes of noise per call"
            )));
        }
        Ok(())
    }

    fn push(&self, packet: Vec<u8>, delay: Duration) -> mlua::Result<()> {
        self.reserve(packet.len())?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.bytes += packet.len();
        state.packets.push(ScriptPacket { packet, delay });
        Ok(())
    }
}

impl UserData for LuaNoisePlan {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Add", |_, this, args: Variadic<Value>| {
            let packet = match args.first() {
                Some(Value::String(packet)) => packet.as_bytes().to_vec(),
                _ => return Err(lua_runtime_error("Add requires a packet string")),
            };
            let delay = parse_delay(args.as_slice(), 1)?;
            this.push(packet, delay)
        });
        methods.add_method("AddRandom", |_, this, args: Variadic<Value>| {
            let size = parse_size(args.first(), "AddRandom requires a size of 0 to 65535")?;
            let delay = parse_delay(args.as_slice(), 1)?;
            let mut packet = vec![0; size];
            fill_packet(&mut packet)?;
            this.push(packet, delay)
        });
    }
}

fn register_plan(lua: &Lua) -> Result<(), LuaError> {
    let plan = lua.create_userdata(LuaNoisePlan {
        state: Mutex::new(NoisePlanState {
            packets: Vec::new(),
            bytes: 0,
            open: false,
        }),
    })?;
    lua.set_named_registry_value(NOISE_PLAN_KEY, plan)?;
    Ok(())
}

fn random_between(from: u64, to_inclusive: u64) -> io::Result<u64> {
    if to_inclusive <= from {
        return Ok(from);
    }
    let range = to_inclusive - from + 1;
    let zone = u64::MAX - (u64::MAX % range);
    let mut bytes = [0; 8];
    loop {
        fill_random(&mut bytes)?;
        let value = u64::from_le_bytes(bytes);
        if value < zone {
            return Ok(from + value % range);
        }
    }
}

fn noise_module() -> Module {
    Module::new("xray.finalmask.noise", |lua| {
        let table = lua.create_table()?;
        let random = wrap_function(
            lua,
            lua.create_function(|lua, args: Variadic<Value>| {
                let size = parse_size(args.first(), "noise.Random requires a size of 0 to 65535")?;
                let mut bytes = vec![0; size];
                fill_random(&mut bytes)
                    .map_err(|error| lua_runtime_error(format!("noise.Random failed: {error}")))?;
                Ok(Value::String(lua.create_string(&bytes)?))
            })?,
        )?;
        table.set("Random", random)?;
        let random_between_fn = wrap_function(
            lua,
            lua.create_function(|lua, args: Variadic<Value>| {
                let message = "noise.RandomBetween requires 0 <= from <= to <= 65535";
                let from = parse_number(args.first(), message)?;
                let to = parse_number(args.get(1), message)?;
                if !(from >= 0.0 && from <= to && to <= NOISE_VALUE_LIMIT as f64) {
                    return Err(lua_runtime_error(message));
                }
                let value =
                    random_between(from.trunc() as u64, to.trunc() as u64).map_err(|error| {
                        lua_runtime_error(format!("noise.RandomBetween failed: {error}"))
                    })?;
                value.into_lua(lua)
            })?,
        )?;
        table.set("RandomBetween", random_between_fn)?;
        Ok(Value::Table(table))
    })
}

struct NoiseScriptEngine {
    pool: Pool,
}

impl NoiseScriptEngine {
    fn new(script: &str, env: &PlatformEnv) -> Result<Self, String> {
        let program = Program::compile(script, env).map_err(|error| error.to_string())?;
        let setup = StateSetup::new()
            .module(log_module(Arc::new(NoopLogger)))
            .module(noise_module())
            .register(register_plan)
            .validate(|lua| {
                let value: Value = lua.globals().get("HandleNoise")?;
                if !matches!(value, Value::Function(_)) {
                    return Err(LuaError::message(
                        "noise script must define HandleNoise(...)",
                    ));
                }
                Ok(())
            });
        let pool = Pool::new(
            SCRIPT_TIMEOUT,
            program.new_state_factory(SCRIPT_INIT_TIMEOUT, setup),
        )
        .map_err(|error| error.to_string())?;
        Ok(Self { pool })
    }

    fn packets(&self, addr: SocketAddr, cancel: &CancellationToken) -> Burst {
        self.pool
            .with_state(None, cancel, |lua| call_hook(lua, &addr.to_string()))
            .and_then(|result| result.map_err(LuaError::Native))
            .unwrap_or_default()
            .into_iter()
            .map(|packet| (packet.packet, packet.delay.as_millis() as u64))
            .collect()
    }
}

fn call_hook(lua: &Lua, addr: &str) -> Result<Result<Vec<ScriptPacket>, NativeError>, LuaError> {
    let plan: AnyUserData = lua
        .named_registry_value(NOISE_PLAN_KEY)
        .map_err(|_| LuaError::message("noise script has no plan"))?;
    let hook: Value = lua.globals().get("HandleNoise")?;
    let Value::Function(hook) = hook else {
        return Err(LuaError::message(
            "noise script must define HandleNoise(...)",
        ));
    };
    {
        let plan = plan.borrow::<LuaNoisePlan>()?;
        let mut state = plan.state.lock().unwrap_or_else(|e| e.into_inner());
        state.packets.clear();
        state.bytes = 0;
        state.open = true;
    }
    let args = MultiValue::from_vec(vec![
        Value::UserData(plan.clone()),
        Value::String(lua.create_string(addr)?),
    ]);
    let call = hook.call::<MultiValue>(args);
    let packets = {
        let plan = plan.borrow::<LuaNoisePlan>()?;
        let mut state = plan.state.lock().unwrap_or_else(|e| e.into_inner());
        state.open = false;
        state.bytes = 0;
        std::mem::take(&mut state.packets)
    };
    match call {
        Err(error) => Err(LuaError::from(error)),
        Ok(values) => {
            let first = values.into_iter().next().unwrap_or(Value::Nil);
            match read_error(&first, "noise script error must be an error or a string") {
                Err(error) => Ok(Err(NativeError::message(error.to_string()))),
                Ok(Some(error)) => Ok(Err(error)),
                Ok(None) => Ok(Ok(packets)),
            }
        }
    }
}

pub(super) type Burst = Vec<(Vec<u8>, u64)>;

pub(super) struct Noise {
    config: Config,
    pub(super) max_size: usize,
    reset: Mutex<HashMap<SocketAddr, Instant>>,
    counter: AtomicU32,
    script: Option<Arc<NoiseScriptEngine>>,
}

impl Drop for Noise {
    fn drop(&mut self) {
        // The socket owns this VM pool. A canceled write may still have an
        // outstanding blocking job holding a reference to the engine.
        if let Some(script) = &self.script {
            script.pool.close();
        }
    }
}

impl Noise {
    pub(super) fn new(config: Config, env: &PlatformEnv) -> Result<Self, TransportError> {
        range(config.reset_min, config.reset_max, 86_400)?;
        if !config.script.is_empty() {
            let script = NoiseScriptEngine::new(&config.script, env).map_err(|error| {
                TransportError::Io(io::Error::other(format!(
                    "failed to initialize the noise script {}: {error}",
                    config.script
                )))
            })?;
            return Ok(Self {
                config,
                max_size: 0,
                reset: Mutex::default(),
                counter: AtomicU32::new(0),
                script: Some(Arc::new(script)),
            });
        }
        if config.items.len() > 32 {
            return Err(InvalidMask("too many noise packets"));
        }
        let mut max_size = 0;
        for item in &config.items {
            range(item.delay_min, item.delay_max, 60_000)?;
            range(item.rand_min, item.rand_max, UDP_SIZE as i64)?;
            range(item.rand_range_min.into(), item.rand_range_max.into(), 255)?;
            if item.segments.len() > 256 || item.rand_max > 0 && !item.packet.is_empty() {
                return Err(InvalidMask("invalid noise item"));
            }
            let mut size = if item.segments.is_empty() {
                item.packet.len().max(item.rand_max as usize)
            } else {
                0
            };
            for seg in &item.segments {
                range(seg.min_size, seg.max_size, UDP_SIZE as i64)?;
                size += match Kind::try_from(seg.kind)
                    .map_err(|_| InvalidMask("unknown noise segment"))?
                {
                    Kind::Bytes => seg.bytes.len(),
                    Kind::Timestamp | Kind::Counter => 4,
                    Kind::Nonce => 8,
                    _ => seg.max_size as usize,
                };
            }
            if size > UDP_SIZE {
                return Err(InvalidMask("noise packet exceeds 4096 bytes"));
            }
            max_size = max_size.max(size);
        }
        Ok(Self {
            config,
            max_size,
            reset: Mutex::default(),
            counter: AtomicU32::new(0),
            script: None,
        })
    }

    pub(super) fn may_delay(&self) -> bool {
        self.script.is_some() || self.config.items.iter().any(|i| i.delay_max > 0)
    }

    fn suppressed(&self, addr: SocketAddr) -> bool {
        self.reset
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .is_some_and(|t| self.config.reset_max == 0 || Instant::now() <= *t)
    }

    pub(super) async fn scripted_burst(&self, addr: SocketAddr) -> Option<Burst> {
        let script = self.script.clone()?;
        if self.suppressed(addr) {
            return Some(Vec::new());
        }
        let cancel = CancellationToken::new();
        let _guard = cancel.clone().drop_guard();
        Some(
            tokio::task::spawn_blocking(move || script.packets(addr, &cancel))
                .await
                .unwrap_or_default(),
        )
    }

    pub(super) fn before(&self, addr: SocketAddr) -> io::Result<Burst> {
        if self.suppressed(addr) {
            return Ok(Vec::new());
        }
        if let Some(script) = &self.script {
            return Ok(script.packets(addr, &CancellationToken::new()));
        }
        self.config
            .items
            .iter()
            .map(|item| Ok((self.packet(item)?, between(item.delay_min, item.delay_max))))
            .collect()
    }

    // Reset is measured from the latest application write, not the last
    // burst. Bound the server-side address table even for reset=0 (once).
    pub(super) fn sent(&self, addr: SocketAddr) {
        let mut reset = self.reset.lock().unwrap_or_else(|e| e.into_inner());
        if reset.len() >= 4096
            && !reset.contains_key(&addr)
            && let Some(key) = reset.keys().next().copied()
        {
            reset.remove(&key);
        }
        let secs = between(self.config.reset_min, self.config.reset_max);
        reset.insert(addr, Instant::now() + Duration::from_secs(secs));
    }

    fn packet(&self, item: &Item) -> io::Result<Vec<u8>> {
        if item.segments.is_empty() {
            if item.rand_max > 0 {
                return random_bytes(
                    between(item.rand_min, item.rand_max) as usize,
                    item.rand_range_min,
                    item.rand_range_max,
                );
            }
            return Ok(item.packet.clone());
        }
        let mut out = Vec::new();
        for seg in &item.segments {
            match seg.kind() {
                Kind::Bytes => out.extend_from_slice(&seg.bytes),
                Kind::Timestamp => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    out.extend((now.as_secs() as u32).to_be_bytes());
                }
                Kind::Counter => out.extend(
                    self.counter
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1)
                        .to_be_bytes(),
                ),
                kind => {
                    let len = if kind == Kind::Nonce {
                        8
                    } else {
                        between(seg.min_size, seg.max_size + 1) as usize
                    };
                    let start = out.len();
                    out.resize(start + len, 0);
                    fill_random(&mut out[start..])?;
                    let alphabet: &[u8] = match kind {
                        Kind::RandomAscii => {
                            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                        }
                        Kind::RandomDigit => b"0123456789",
                        _ => continue,
                    };
                    for b in &mut out[start..] {
                        *b = alphabet[*b as usize % alphabet.len()];
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::noise::Segment;
    use super::*;

    fn noise(config: Config) -> Result<Noise, TransportError> {
        Noise::new(config, &PlatformEnv::default())
    }

    fn script_config(script: &str) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("noise.lua");
        std::fs::write(&path, script).unwrap();
        (
            dir,
            Config {
                reset_min: 0,
                reset_max: 0,
                script: path.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
    }

    #[test]
    fn script_emits_packets_delays_random_and_resets() {
        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    plan:Add("first:" .. address)
    plan:Add("second", 5)
    plan:AddRandom(3, 1)
    plan:Add(noise.Random(2))
    plan:Add(tostring(noise.RandomBetween(4, 4)))
    plan:Add("call" .. calls)
end
"#,
        );
        let plan = noise(config).unwrap();
        assert_eq!(plan.max_size, 0);
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let burst = plan.before(addr).unwrap();
        assert_eq!(burst.len(), 6);
        assert_eq!(burst[0].0, b"first:127.0.0.1:443");
        assert_eq!(burst[0].1, 0);
        assert_eq!(burst[1].0, b"second");
        assert_eq!(burst[1].1, 5);
        assert_eq!(burst[2].0.len(), 3);
        assert_eq!(burst[2].1, 1);
        assert_eq!(burst[3].0.len(), 2);
        assert_eq!(burst[4].0, b"4");
        assert_eq!(burst[5].0, b"call1");
        plan.sent(addr);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                // reset=0 keeps the peer suppressed for the current burst.
                assert!(plan.before(addr).unwrap().is_empty());
            });
        let other: SocketAddr = "127.0.0.1:444".parse().unwrap();
        assert_eq!(plan.before(other).unwrap().last().unwrap().0, b"call2");
    }

    #[test]
    fn script_errors_drop_noise_and_state_rules_follow_go() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then
        plan:Add("n")
        return "refused"
    end
    plan:Add("call-" .. calls)
end
"#,
        );
        let plan = noise(config).unwrap();
        assert!(plan.before(addr).unwrap().is_empty());
        plan.sent(addr);
        plan.sent(addr);
        // Call 2 succeeds with the same state, proving a reported error is
        // reusable; reset=0 with sent suppresses subsequent bursts, so use a
        // fresh peer.
        let other: SocketAddr = "127.0.0.1:2".parse().unwrap();
        assert_eq!(plan.before(other).unwrap()[0].0, b"call-2");
        let (_dir2, config2) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then error("boom") end
    plan:Add("call-" .. calls)
end
"#,
        );
        let plan2 = noise(config2).unwrap();
        assert!(plan2.before(other).unwrap().is_empty());
    }

    #[test]
    fn script_state_is_dropped_after_exception_but_kept_after_bad_return() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then
        return {invalid = true}
    end
    plan:Add("call-" .. calls)
end
"#,
        );
        let plan = noise(Config {
            reset_min: 1,
            reset_max: 1,
            ..config
        })
        .unwrap();
        assert!(plan.before(addr).unwrap().is_empty());
        assert_eq!(plan.before(addr).unwrap()[0].0, b"call-2");

        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
local calls = 0
function HandleNoise(plan, address)
    calls = calls + 1
    if calls == 1 then error("boom") end
    plan:Add("call-" .. calls)
end
"#,
        );
        let plan = noise(Config {
            reset_min: 1,
            reset_max: 1,
            ..config
        })
        .unwrap();
        assert!(plan.before(addr).unwrap().is_empty());
        assert!(plan.before(addr).unwrap().is_empty());

        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    HandleNoise = nil
    plan:Add("once")
end
"#,
        );
        let plan = noise(Config {
            reset_min: 1,
            reset_max: 1,
            ..config
        })
        .unwrap();
        assert_eq!(plan.before(addr).unwrap()[0].0, b"once");
        assert!(plan.before(addr).unwrap().is_empty());
    }

    #[test]
    fn quic_rejects_scripted_noise_before_sending() {
        let (_dir, config) = script_config("function HandleNoise(plan) plan:Add('a', 1) end");
        let chain = crate::FinalMask {
            udp: vec![xrustcore_proto::TypedMessage::pack(&config)],
            ..Default::default()
        }
        .udp_chain()
        .unwrap();
        assert!(chain.validate_quic().is_err());
    }

    #[test]
    fn script_limits_and_validation() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for script in [
            r#"
function HandleNoise(plan, address)
    for i = 1, 65 do plan:Add("n") end
end
"#,
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(noise.Random(40000))
    plan:Add(noise.Random(40000))
end
"#,
            r#"
function HandleNoise(plan, address)
    plan:Add(true)
end
"#,
            r#"
function HandleNoise(plan, address)
    plan:Add("x", -1)
end
"#,
        ] {
            let (_dir, config) = script_config(script);
            let plan = noise(config).unwrap();
            assert!(plan.before(addr).unwrap().is_empty(), "{script}");
        }
        let (_dir, config) = script_config(
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(noise.Random(65524))
    plan:Add("x", 0)
    plan:Add(tostring(noise.RandomBetween(65535, 65535)))
end
"#,
        );
        let plan = noise(config).unwrap();
        let burst = plan.before(addr).unwrap();
        assert_eq!(burst.len(), 3);
        assert_eq!(burst[0].0.len(), 65524);
        assert_eq!(burst[1].0, b"x");
        assert_eq!(burst[2].0, b"65535");

        let (_dir, config) = script_config("function HandleNoise(");
        let error = noise(config).err().unwrap().to_string();
        assert!(error.contains("noise.lua"), "{error}");
        let (_dir, config) = script_config("value = 1");
        assert!(noise(config).is_err());
        let (_dir, config) = script_config("value = 1");
        let config = Config {
            reset_min: 0,
            reset_max: 0,
            script: config.script,
            ..Default::default()
        };
        let _ = config;
    }

    #[tokio::test(start_paused = true)]
    async fn all_segments_and_per_destination_idle_reset() {
        let seg = |kind: Kind| Segment {
            kind: kind.into(),
            min_size: 5,
            max_size: 5,
            ..Default::default()
        };
        let plan = noise(Config {
            reset_min: 5,
            reset_max: 5,
            items: vec![
                Item {
                    segments: vec![
                        Segment {
                            bytes: b"hdr".to_vec(),
                            ..Default::default()
                        },
                        seg(Kind::Counter),
                        seg(Kind::RandomAscii),
                        seg(Kind::RandomDigit),
                        seg(Kind::Timestamp),
                        seg(Kind::Nonce),
                        seg(Kind::Random),
                    ],
                    ..Default::default()
                },
                Item {
                    rand_min: 3,
                    rand_max: 4,
                    rand_range_min: 7,
                    rand_range_max: 7,
                    delay_min: 5,
                    delay_max: 5,
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
        .unwrap();
        let addr = "127.0.0.1:42".parse().unwrap();
        let burst = plan.before(addr).unwrap();
        let pkt = &burst[0].0;
        assert_eq!(&pkt[..7], b"hdr\0\0\0\x01");
        assert!(pkt[7..12].iter().all(u8::is_ascii_alphabetic));
        assert!(pkt[12..17].iter().all(u8::is_ascii_digit));
        assert_eq!(pkt.len(), 17 + 4 + 8 + 5);
        assert_eq!(burst[1], (vec![7; 3], 5));
        plan.sent(addr);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(plan.before(addr).unwrap().is_empty());
        plan.sent(addr);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(plan.before(addr).unwrap().is_empty());
        assert_eq!(
            plan.before("127.0.0.1:43".parse().unwrap()).unwrap()[0].0[6],
            2
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(plan.before(addr).unwrap()[0].0[6], 3);
    }
}
