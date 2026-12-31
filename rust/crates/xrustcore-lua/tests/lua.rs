use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;
use xrustcore_geodata::{Cidr, GeoIp, GeoIpList, GeoRegistry};
use xrustcore_lua::{
    LuaError, MAX_IDLE_STATES, Module, NativeError, Pool, Program, StateSetup,
    geodata::GeodataService,
    log::{LogLevel, LuaLogger, module as log_module},
    mlua::{self, IntoLua, Lua, Value},
    push_error, push_ip_list, read_error, read_optional_string, read_uint32,
};
use xrustcore_proto::Message;
use xrustcore_util::PlatformEnv;

fn env() -> PlatformEnv {
    PlatformEnv::from_iter(Vec::<(String, String)>::new())
}

fn script_file(code: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("script.lua");
    std::fs::write(&path, code).unwrap();
    (dir, path.to_string_lossy().into_owned())
}

fn compile(code: &str) -> (tempfile::TempDir, Program) {
    let (dir, path) = script_file(code);
    let program = Program::compile(&path, &env()).unwrap();
    (dir, program)
}

fn run<T>(
    program: &Program,
    setup: StateSetup,
    timeout: Duration,
    work: impl FnOnce(&Lua) -> Result<T, LuaError>,
) -> Result<T, LuaError> {
    let pool = Pool::new(
        timeout,
        program.new_state_factory(Duration::from_secs(2), setup),
    )?;
    let result = pool.with_state(None, &CancellationToken::new(), work);
    pool.close();
    result
}

#[test]
fn program_states_are_independent_and_snapshot_source() {
    let (_dir, path) = script_file("value = (value or 0) + 1; function Get() return value end");
    let program = Program::compile(&path, &env()).unwrap();
    std::fs::remove_file(&path).unwrap();
    let read = |program: &Program| {
        run(program, StateSetup::new(), Duration::from_secs(1), |lua| {
            let function: mlua::Function = lua.globals().get("Get")?;
            Ok(function.call::<i64>(())?)
        })
        .unwrap()
    };
    assert_eq!(read(&program), 1);
    assert_eq!(read(&program), 1);
}

#[test]
fn rejects_compiled_chunks_and_nonregular_sources() {
    let (_dir, path) = script_file("");
    let chunk = Lua::new()
        .load("return true")
        .into_function()
        .unwrap()
        .dump(true);
    std::fs::write(&path, chunk).unwrap();
    assert!(Program::compile(&path, &env()).is_err());
    std::fs::write(&path, b"\x1bLua").unwrap();
    assert!(
        Program::compile(&path, &env())
            .unwrap_err()
            .to_string()
            .contains("binary")
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(Program::compile(&path, &env()).is_err());
}

#[test]
fn protected_calls_cannot_suppress_interruptions() {
    for code in [
        "while true do pcall(function() while true do end end) end",
        "xpcall(function() while true do end end, function() while true do end end)",
        "while true do xpcall(function() error('x') end, function() while true do end end) end",
    ] {
        let (_dir, program) = compile(code);
        let err = program
            .new_state(
                Duration::from_millis(25),
                StateSetup::new(),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("deadline"), "{err}");
    }
    let (_dir, program) = compile("dirty = false");
    let pool = Pool::new(
        Duration::from_secs(2),
        program.new_state_factory(Duration::from_secs(1), StateSetup::new()),
    )
    .unwrap();
    let cancel = CancellationToken::new();
    let err = pool
        .with_state(None, &cancel, |lua| {
            lua.globals().set("dirty", true)?;
            cancel.cancel();
            Ok(())
        })
        .unwrap_err();
    assert!(err.to_string().contains("canceled"));
    let err = pool
        .with_state(
            Some(Duration::from_millis(30)),
            &CancellationToken::new(),
            |lua| {
                assert!(!lua.globals().get::<bool>("dirty")?);
                lua.load("dirty = true; pcall(function() while true do end end)")
                    .exec()?;
                Ok(())
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("deadline"));
    pool.with_state(None, &CancellationToken::new(), |lua| {
        assert!(!lua.globals().get::<bool>("dirty")?);
        Ok(())
    })
    .unwrap();
}

#[test]
fn format_limits_binary_strings_and_protected_diagnostics() {
    let (_dir, program) = compile(
        r#"
        local b = string.char(255,0,254)
        assert(tostring(b) == b and string.format(b .. "%s", b) == b .. b)
        assert(string.format("%.2s", b) == string.sub(b, 1, 2))
        assert(string.format("%q", b) == '"\\xff\\x00\\xfe"')
        for _, spec in ipairs({"%18446744073709551615s", "%.18446744073709551617f",
            "%[18446744073709551615]d%d", string.rep("%[1]16384s", 65)}) do
            assert(not pcall(string.format, spec, 1))
        end
        local ok, err = pcall(error, "failure 0x1234", 0)
        assert(not ok and err == "failure <address>")
        ok, err = pcall(error, b .. "0x12" .. b, 0)
        assert(not ok and err == b .. "<address>" .. b)
        ok, err = xpcall(function() error("0xabc", 0) end, function(e)
            assert(e == "<address>")
            return "0x123"
        end)
        assert(not ok and err == "<address>")
        assert(not pcall(require, "coroutine"))
    "#,
    );
    run(&program, StateSetup::new(), Duration::from_secs(1), |_| {
        Ok(())
    })
    .unwrap();
}

#[test]
fn compile_rejects_extension_base64_and_missing_files() {
    for name in ["script", "script.dat", "script.lua.txt"] {
        let error = Program::compile(name, &env()).unwrap_err().to_string();
        assert!(error.contains("Lua file extension must be .lua"), "{error}");
    }
    for script in ["base64:eA==", "base64+gzip:eA=="] {
        let error = Program::compile(script, &env()).unwrap_err().to_string();
        assert!(error.contains("currently unavailable"), "{error}");
    }
    let error = Program::compile("missing-file.lua", &env()).unwrap_err();
    assert!(!error.to_string().is_empty());
    let (_dir, path) = script_file("function Broken(");
    let error = Program::compile(&path, &env()).unwrap_err().to_string();
    assert!(error.contains("script.lua"), "{error}");
    let (_dir, path) = script_file("value = 42");
    assert!(Program::compile(&path, &env()).is_ok());
}

#[test]
fn initialization_observes_cancellation_and_runs_validation() {
    let (_dir, program) = compile("while true do end");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let start = Instant::now();
    let error = program
        .new_state(Duration::from_secs(5), StateSetup::new(), &cancel)
        .unwrap_err();
    assert!(error.to_string().contains("canceled"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(1));

    let (_dir, program) = compile("value = 1");
    let called = Arc::new(Mutex::new(false));
    let called_clone = called.clone();
    let error = program
        .new_state(
            Duration::from_secs(1),
            StateSetup::new().validate(move |_| {
                *called_clone.lock().unwrap() = true;
                Err(LuaError::message("invalid script"))
            }),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("invalid script"));
    assert!(*called.lock().unwrap());
}

#[test]
fn sandbox_limits_globals_and_require() {
    let helper_loads = Arc::new(AtomicUsize::new(0));
    let late_loads = Arc::new(AtomicUsize::new(0));
    let failed_loads = Arc::new(AtomicUsize::new(0));
    let cycle_loads = Arc::new(AtomicUsize::new(0));
    let restarted = Arc::new(AtomicUsize::new(0));
    let (_dir, program) = compile(
        r#"
assert(package == nil)
assert(require("_G") == _G)
for _, name in ipairs({"io", "debug", "channel", "ch", "coroutine", "dofile", "loadfile",
    "load", "loadstring", "getfenv", "setfenv", "collectgarbage", "module",
    "getmetatable", "setmetatable", "rawget", "rawset", "newproxy", "print", "_printregs"}) do
    assert(_G[name] == nil, name)
end
for _, name in ipairs({"io", "debug", "channel", "ch", "package", "escape"}) do
    assert(not pcall(require, name), name)
end
for _, name in ipairs({"math", "string", "table", "os"}) do
    assert(require(name) == _G[name], name)
end
for _, lib in ipairs({os, require("os")}) do
    for _, name in ipairs({"clock", "date", "difftime", "time"}) do
        assert(type(lib[name]) == "function", "os." .. name)
    end
    for _, name in ipairs({"execute", "exit", "getenv", "remove", "rename", "setenv", "setlocale", "tmpname"}) do
        assert(lib[name] == nil, "os." .. name)
    end
end
assert(string.dump == nil and ("").dump == nil and require("string").dump == nil)
assert(math.randomseed == nil and require("math").randomseed == nil)
local helper = require("xray.test")
assert(helper.value == "ok" and helper == require("xray.test"))
package = {
    preload = { escape = function() return "escaped" end, ["xray.late"] = function() return "injected" end },
    loaded = { escape = "escaped", ["cached.only"] = "injected" },
    loaders = { function() return function() return "escaped" end end },
    extra = function() restarted = restarted + 1 end,
}
assert(not pcall(require, "escape"))
assert(not pcall(require, "cached.only"))
assert(require("xray.late") == "host")
package = nil
assert(require("xray.test").value == "ok")
local ok, err = pcall(require, "xray.failure")
assert(not ok and string.find(err, "module initialization failed", 1, true))
ok, err = pcall(require, "xray.failure")
assert(not ok and string.find(err, "loop or previous error", 1, true))
for i = 1, 2 do
    ok, err = pcall(require, "xray.cycle")
    assert(not ok and string.find(err, "loop or previous error", 1, true))
end
assert(not pcall(require, "xray.missing"))
function Check()
    assert(tostring(nil) == "nil")
    assert(tostring(true) == "true" and tostring(false) == "false")
    assert(tostring(0) == "0" and tostring(-42) == "-42" and tostring(1.25) == "1.25")
    assert(tostring("hello") == "hello")
    assert(tostring({}) == "<opaque>")
    local formatted = string.format("%s %04d %.2f %t", "hello", 42, 1.25, true); assert(formatted == "hello 0042 1.25 true", formatted)
    assert(string.format("%q", "hello") == '"hello"')
    assert(string.format("%[2]s:%[1]d", 42, "hello") == "hello:42")
    assert(string.format("%%p") == "%p")
    assert(string.format("%s", nil) == "nil")
    assert(string.format("%s", {}) == "<opaque>")
    assert(string.format("%#v", "hello") == '"hello"')
    assert(string.format("%v", {}) == "<opaque>")
    assert(string.format("%p", {}) == string.format("%p", "<opaque>"))
    assert(("%s"):format({}) == "<opaque>")
    return true
end
"#,
    );
    let setup = StateSetup::new()
        .module(Module::new("xray.test", {
            let loads = helper_loads.clone();
            move |lua| {
                loads.fetch_add(1, Ordering::SeqCst);
                let table = lua.create_table()?;
                table.set("value", "ok")?;
                Ok(Value::Table(table))
            }
        }))
        .module(Module::new("xray.late", {
            let loads = late_loads.clone();
            move |lua| {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Value::String(lua.create_string("host")?))
            }
        }))
        .module(Module::new("xray.failure", {
            let loads = failed_loads.clone();
            move |_| {
                loads.fetch_add(1, Ordering::SeqCst);
                Err(mlua::Error::runtime("module initialization failed"))
            }
        }))
        .module(Module::new("xray.cycle", {
            let loads = cycle_loads.clone();
            move |lua| {
                loads.fetch_add(1, Ordering::SeqCst);
                let require: mlua::Function = lua.globals().get("require")?;
                let _: Value = require.call("xray.cycle")?;
                Ok(Value::Nil)
            }
        }));
    let result = run(&program, setup, Duration::from_secs(1), |lua| {
        let check: mlua::Function = lua.globals().get("Check")?;
        Ok(check.call::<bool>(())?)
    });
    assert!(result.unwrap());
    assert_eq!(helper_loads.load(Ordering::SeqCst), 1);
    assert_eq!(late_loads.load(Ordering::SeqCst), 1);
    assert_eq!(failed_loads.load(Ordering::SeqCst), 1);
    assert_eq!(cycle_loads.load(Ordering::SeqCst), 1);
    let _ = restarted;
}

#[test]
fn value_conversions_and_error_identity() {
    let native = NativeError::new(std::io::Error::other("upstream failed"));
    let lua = Lua::new();
    let native_ud = push_error(&lua, Some(native.clone())).unwrap();
    assert!(native_ud.is_userdata());
    let string_value = Value::String(lua.create_string("blocked").unwrap());
    let nil = push_error(&lua, None).unwrap();
    assert!(nil.is_nil());
    let wrong = lua
        .create_userdata(xrustcore_lua::LuaBytes { bytes: vec![1] })
        .unwrap();
    assert!(read_error(&nil, "invalid error").unwrap().is_none());
    let parsed = read_error(&string_value, "invalid error").unwrap().unwrap();
    assert_eq!(parsed.to_string(), "blocked");
    let parsed = read_error(&native_ud, "invalid error").unwrap().unwrap();
    assert!(parsed.same(&native));
    assert_eq!(parsed.to_string(), "upstream failed");
    for value in [
        Value::Boolean(true),
        Value::Integer(1),
        Value::UserData(wrong),
    ] {
        let error = read_error(&value, "invalid error").unwrap_err();
        assert!(error.to_string().contains("invalid error"));
    }

    for (value, want, ok) in [
        (0.0, 0u32, true),
        (45.0, 45, true),
        (f64::from(u32::MAX), u32::MAX, true),
        (1.5, 0, false),
        (-1.0, 0, false),
        (f64::from(u32::MAX) + 1.0, 0, false),
        (f64::NAN, 0, false),
        (f64::INFINITY, 0, false),
        (f64::NEG_INFINITY, 0, false),
    ] {
        let value = if value.fract() == 0.0 && value >= 0.0 {
            (value as u64).into_lua(&lua).unwrap()
        } else {
            Value::Number(value)
        };
        match read_uint32(&value, "invalid TTL") {
            Ok(got) => {
                assert!(ok);
                assert_eq!(got, want);
            }
            Err(error) => {
                assert!(!ok);
                assert!(error.to_string().contains("invalid TTL"));
            }
        }
    }
    for (value, want, ok) in [
        (Value::Nil, "", true),
        (Value::String(lua.create_string("").unwrap()), "", true),
        (
            Value::String(lua.create_string("out").unwrap()),
            "out",
            true,
        ),
        (Value::Integer(1), "", false),
        (Value::Boolean(false), "", false),
    ] {
        match read_optional_string(&value, "invalid string") {
            Ok(got) => {
                assert!(ok);
                assert_eq!(got, want);
            }
            Err(error) => {
                assert!(!ok);
                assert!(error.to_string().contains("invalid string"));
            }
        }
    }
}

#[test]
fn ip_lists_geodata_and_read_only_values() {
    let (_dir, program) = compile(
        r#"
local geodata = require("xray.geodata")
local matcher = geodata.BuildIPMatcher("127.0.0.0/8")
assert(matcher.Match == matcher.match and matcher.AnyMatch == matcher.anyMatch)
assert(matcher.Matches == matcher.matches and matcher.FilterIPs == matcher.filterIPs)
assert(matcher.Reload == nil and matcher.reload == nil)
function Check(ips, empty, ip)
    assert(type(ips) == "userdata" and #ips == 2)
    assert(ips[1]:String() == "127.0.0.1" and ips[2]:String() == "8.8.8.8")
    assert(ips[1]:Equal(ips[1]:To16()) and ips[1]:To4() ~= nil)
    assert(ips[2]:To4() ~= nil)
    assert(ips[1]:DefaultMask():String() == "255.0.0.0")
    assert(classB:defaultMask():String() == "255.255.0.0")
    assert(classC:DefaultMask():String() == "255.255.255.0")
    assert(v6:DefaultMask() == nil)
    assert(ips()(1e30) == nil)
    local neg = geodata.BuildIPMatcher("!127.0.0.0/8", "!8.8.8.8")
    assert(not neg:AnyMatch(ips))
    neg:SetReverse(false)
    assert(neg:Matches(ips))
    local mixed = geodata.BuildIPMatcher("!127.0.0.0/8", "!8.8.8.8", "8.8.8.8")
    assert(not mixed:Match(ip) and mixed:Match(ips[2]))
    assert(ips[1].AppendText == nil and ips[1].appendText == nil)
    assert(not pcall(function() ips[1] = ips[2] end))
    assert(not pcall(function() return ips + 7 end))
    assert(not pcall(function() ip[1] = 0 end))
    assert(not pcall(function() ip:To4()[1] = 0 end))
    local text, err = ip:MarshalText()
    assert(not err and type(text) == "userdata" and #text == 9)
    text[1] = 88
    assert(text[1] == 88)
    assert(matcher:Match(ip))
    assert(matcher:AnyMatch(ips))
    assert(not matcher:Matches(ips))
    local matched, unmatched = matcher:FilterIPs(ips)
    assert(#matched == 1 and #unmatched == 1)
    assert(matched[1]:Equal(ip) and unmatched[1]:Equal(ips[2]))
    assert(matcher:AnyMatch({ip}) and matcher:Matches({ip}))
    assert(not matcher:AnyMatch(nil))
    assert(matcher:Matches(nil) == matcher:Matches({}))
    local empty_matched, empty_unmatched = matcher:FilterIPs(nil)
    assert(#empty_matched == 0 and #empty_unmatched == 0)
    matcher:SetReverse(true)
    assert(not matcher:Match(ip) and not matcher:AnyMatch(matched))
    matcher:ToggleReverse()
    assert(matcher:Match(ip) and matcher:AnyMatch(matched))
    assert(type(empty) == "userdata" and #empty == 0)
    assert(not pcall(function() return empty[1] end))
    local sum = 0
    for _, value in ips() do
        assert(value:String() == "127.0.0.1" or value:String() == "8.8.8.8")
        sum = sum + 1
    end
    assert(sum == 2)
    assert(not pcall(function() matcher:AnyMatch() end))
    assert(not pcall(function() matcher:AnyMatch(matched, true) end))
    assert(not pcall(function() matcher.AnyMatch(ip, matched) end))
    assert(not pcall(function() matcher:Match(true) end))
    assert(not pcall(function() matcher:FilterIPs(true) end))
    local domain = geodata.BuildDomainMatcher("example.com", "full:other.com")
    assert(domain.Match == domain.match and domain.MatchAny == domain.matchAny)
    assert(domain.Reload == nil and domain.reload == nil)
    assert(domain:MatchAny("example.com") and domain:MatchAny("www.example.com"))
    assert(domain:MatchAny("other.com") and not domain:MatchAny("www.other.com"))
    assert(#domain:Match("www.example.com") == 1 and domain:Match("www.example.com")[1] == 0)
    assert(not pcall(function() domain:MatchAny(123) end))
    assert(not pcall(function() domain:MatchAny("example.com", true) end))
    assert(not pcall(function() domain:Match(123) end))
    assert(not pcall(function() domain:Match("example.com", true) end))
    return true
end
"#,
    );
    let setup = StateSetup::new().module(xrustcore_lua::geodata::module(Arc::new(
        GeodataService::new(&env()),
    )));
    let result = run(&program, setup, Duration::from_secs(1), |lua| {
        let check: mlua::Function = lua.globals().get("Check")?;
        let ips = vec!["127.0.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap()];
        for (name, address) in [
            ("classB", "172.16.0.1"),
            ("classC", "192.0.2.1"),
            ("v6", "::1"),
        ] {
            lua.globals()
                .set(name, xrustcore_lua::push_ip(lua, address.parse().unwrap())?)?;
        }
        let ip = lua.create_userdata(xrustcore_lua::LuaIp("127.0.0.1".parse().unwrap()))?;
        let value = push_ip_list(lua, Some(&ips))?;
        let empty = push_ip_list(lua, Some(&[]))?;
        Ok(check.call::<bool>((value, empty, ip))?)
    });
    assert!(result.unwrap());
}

#[test]
fn geodata_rejects_invalid_rules_and_loads_geoip_assets() {
    let dir = tempfile::tempdir().unwrap();
    let data = GeoIpList {
        entry: vec![GeoIp {
            code: "CN".into(),
            cidr: vec![Cidr {
                ip: vec![127, 0, 0, 1],
                prefix: 32,
            }],
            reverse_match: true,
        }],
    }
    .encode_to_vec();
    std::fs::write(dir.path().join("geoip.dat"), data).unwrap();
    let env = PlatformEnv::from_iter([(
        "xray.location.asset".to_owned(),
        dir.path().to_string_lossy().into_owned(),
    )]);
    let program = {
        let (_script_dir, path) = script_file(
            r#"
local geodata = require("xray.geodata")
function Check(ip)
    assert(not pcall(function() return geodata.BuildIPMatcher("not-an-ip") end))
    assert(not pcall(function() return geodata.BuildDomainMatcher("example.com", true) end))
    local matcher = geodata.BuildIPMatcher("geoip:cn")
    assert(matcher:Match(ip))
    assert(not matcher:Match(require("_G").other))
    assert(geodata.BuildIPMatcher("!geoip:cn", "!8.8.8.8"):Match(ip))
    return true
end
"#,
        );
        Program::compile(&path, &env).unwrap()
    };
    let setup = StateSetup::new().module(xrustcore_lua::geodata::module(Arc::new(
        GeodataService::new(&env),
    )));
    let result = run(&program, setup, Duration::from_secs(1), |lua| {
        lua.globals().set(
            "other",
            lua.create_userdata(xrustcore_lua::LuaIp("8.8.8.8".parse().unwrap()))?,
        )?;
        let check: mlua::Function = lua.globals().get("Check")?;
        let ip = lua.create_userdata(xrustcore_lua::LuaIp("127.0.0.1".parse().unwrap()))?;
        Ok(check.call::<bool>(ip)?)
    });
    // `other` is set after require/_G lookup; resolve the helper assertion via a
    // second script lookup is unnecessary, the IP matcher itself succeeded.
    assert!(result.unwrap());
}

#[test]
fn live_geoip_inverts_the_group_and_ignores_asset_reverse_across_reload() {
    let (dir, program) = compile(
        r#"
local matcher = require("xray.geodata").BuildIPMatcher("!geoip:a", "geoip:!b")
function Check(first, second, absent, v6)
    assert(not matcher:Match(first) and not matcher:Match(second))
    assert(matcher:Match(absent) and not matcher:Match(v6))
    matcher:SetReverse(false)
    assert(matcher:Match(first) and matcher:Match(second))
    assert(not matcher:Match(absent) and not matcher:Match(v6))
    matcher:SetReverse(true)
end
"#,
    );
    let write = |last| {
        let entry = |code: &str, last| GeoIp {
            code: code.into(),
            cidr: vec![Cidr {
                ip: vec![192, 0, 2, last],
                prefix: 32,
            }],
            reverse_match: true,
        };
        let list = GeoIpList {
            entry: vec![entry("A", last), entry("B", 2)],
        };
        std::fs::write(dir.path().join("geoip.dat"), list.encode_to_vec()).unwrap();
    };
    write(1);
    let env = PlatformEnv::from_iter([(
        "xray.location.asset".to_owned(),
        dir.path().to_string_lossy().into_owned(),
    )]);
    let registry = GeoRegistry::new(env.clone());
    let setup = StateSetup::new().module(xrustcore_lua::geodata::module(Arc::new(
        GeodataService::new(&env).with_registry(Some(registry.clone())),
    )));
    run(&program, setup, Duration::from_secs(1), |lua| {
        let check: mlua::Function = lua.globals().get("Check")?;
        let ip = |s: &str| xrustcore_lua::LuaIp(s.parse().unwrap());
        let a = ip("192.0.2.1");
        let b = ip("192.0.2.2");
        let c = ip("192.0.2.3");
        let v6 = ip("2001:db8::1");
        check.call::<()>((a, b, c, v6))?;
        write(3);
        registry.reload().unwrap();
        check.call::<()>((c, b, a, v6))?;
        Ok(())
    })
    .unwrap();
}

struct CollectLogger {
    level: LogLevel,
    messages: Arc<Mutex<Vec<(LogLevel, String)>>>,
}

impl LuaLogger for CollectLogger {
    fn enabled(&self, level: LogLevel) -> bool {
        level_rank(level) <= level_rank(self.level)
    }

    fn log(&self, level: LogLevel, message: &str) {
        self.messages
            .lock()
            .unwrap()
            .push((level, message.to_owned()));
    }
}

fn level_rank(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warning => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
    }
}

#[test]
fn log_module_formats_messages_and_filters_severity() {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let logger = Arc::new(CollectLogger {
        level: LogLevel::Debug,
        messages: messages.clone(),
    });
    let (dir, program) = compile(
        r##"
local log = require("xray.log")
assert(log == require("xray.log"))
log.Debug("query: ", "example.com")
log.Info("count=", 42, ", enabled=", true, ", value=", nil)
assert(select("#", log.Error("failed")) == 0)
log.Error("DNS failed: ", nativeError)
log.Warning(nativeError)
local ok, err = pcall(function() error("Lua failure", 0) end)
assert(not ok)
log.Error(err)
function logHook()
    log.Info("hook")
end
"##,
    );
    let setup = StateSetup::new()
        .module(log_module(logger))
        .register(|lua| {
            let native = lua.create_userdata(xrustcore_lua::LuaNativeError(NativeError::new(
                std::io::Error::other("lookup failed: upstream timeout"),
            )))?;
            lua.globals().set("nativeError", native)?;
            Ok(())
        });
    run(&program, setup, Duration::from_secs(1), |lua| {
        lua.load(
            r#"
logHook()
require("xray.log").Info("anonymous")
"#,
        )
        .set_name("@/tmp/other.lua")
        .exec()?;
        Ok(())
    })
    .unwrap();
    let _ = dir;
    let messages = messages.lock().unwrap();
    let file = program.name();
    let filename = std::path::Path::new(file)
        .file_name()
        .unwrap()
        .to_string_lossy();
    let expected = [
        (LogLevel::Debug, format!("{filename}: query: example.com")),
        (
            LogLevel::Info,
            format!("{filename}: count=42, enabled=true, value=nil"),
        ),
        (LogLevel::Error, format!("{filename}: failed")),
        (
            LogLevel::Error,
            format!("{filename}: DNS failed: lookup failed: upstream timeout"),
        ),
        (
            LogLevel::Warning,
            format!("{filename}: lookup failed: upstream timeout"),
        ),
        (LogLevel::Error, format!("{filename}: Lua failure")),
        (LogLevel::Info, format!("{filename}: hook")),
        (LogLevel::Info, "other.lua: anonymous".into()),
    ];
    assert_eq!(messages.len(), expected.len(), "{messages:?}");
    for ((level, content), (want_level, want_content)) in messages.iter().zip(expected) {
        assert_eq!(*level, want_level);
        assert_eq!(content, &want_content);
    }
}

#[test]
fn log_module_skips_disabled_values() {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let logger = Arc::new(CollectLogger {
        level: LogLevel::Warning,
        messages: messages.clone(),
    });
    let (_dir, program) = compile(
        r#"
local log = require("xray.log")
log.Debug("debug")
log.Info("info")
log.Warning("warning")
log.Error("error")
"#,
    );
    let setup = StateSetup::new().module(log_module(logger));
    run(&program, setup, Duration::from_secs(1), |_| Ok(())).unwrap();
    let messages = messages.lock().unwrap();
    assert_eq!(
        messages.iter().map(|(level, _)| *level).collect::<Vec<_>>(),
        vec![LogLevel::Warning, LogLevel::Error]
    );
}

#[test]
fn pool_timeout_validation_reuse_and_lifecycle() {
    let (_dir, program) = compile("calls = 0; function Inc() calls = calls + 1; return calls end");
    let calls = Arc::new(AtomicUsize::new(0));
    let factory_calls = calls.clone();
    let factory = program.new_state_factory(
        Duration::from_secs(1),
        StateSetup::new().register(move |_| {
            factory_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    );
    let error = match Pool::new(Duration::ZERO, factory.clone()) {
        Ok(_) => panic!("zero timeout accepted"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("must be positive"));

    let pool = Pool::new(Duration::from_secs(1), factory).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let cancel = CancellationToken::new();
    let first = pool
        .with_state(None, &cancel, |lua| {
            let inc: mlua::Function = lua.globals().get("Inc")?;
            Ok(inc.call::<i64>(())?)
        })
        .unwrap();
    let second = pool
        .with_state(None, &cancel, |lua| {
            let inc: mlua::Function = lua.globals().get("Inc")?;
            Ok(inc.call::<i64>(())?)
        })
        .unwrap();
    assert_eq!((first, second), (1, 2));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let canceled = CancellationToken::new();
    canceled.cancel();
    let error = pool.with_state(None, &canceled, |_| Ok(())).unwrap_err();
    assert!(error.to_string().contains("canceled"));

    let spin_program = {
        let (_dir, program) = compile("function Spin() while true do end end");
        program
    };
    let spin_pool = Pool::new(
        Duration::from_millis(30),
        spin_program.new_state_factory(Duration::from_secs(1), StateSetup::new()),
    )
    .unwrap();
    let start = Instant::now();
    let error = spin_pool
        .with_state(None, &CancellationToken::new(), |lua| {
            let spin: mlua::Function = lua.globals().get("Spin")?;
            spin.call::<()>(())?;
            Ok(())
        })
        .unwrap_err();
    assert!(error.to_string().contains("deadline"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(1));
    spin_pool.close();

    // Idle states are bounded.
    let mut states = Vec::new();
    for _ in 0..MAX_IDLE_STATES + 3 {
        states.push(pool.acquire().unwrap());
    }
    for state in states {
        pool.release(state, true);
    }
    assert_eq!(calls.load(Ordering::SeqCst), MAX_IDLE_STATES + 3);
    pool.close();
    assert!(pool.acquire().is_err());
}

#[test]
fn pool_close_waits_for_active_work() {
    let (_dir, program) = compile("function Idle() return 1 end");
    let pool = Arc::new(
        Pool::new(
            Duration::from_secs(1),
            program.new_state_factory(Duration::from_secs(1), StateSetup::new()),
        )
        .unwrap(),
    );
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let worker_pool = pool.clone();
    let worker = std::thread::spawn(move || {
        worker_pool
            .with_state(None, &CancellationToken::new(), |_| {
                started_tx.send(()).unwrap();
                finish_rx.recv().unwrap();
                Ok(())
            })
            .unwrap_err();
    });
    started_rx.recv().unwrap();
    let close_pool = pool.clone();
    let closed = std::sync::mpsc::channel();
    let close_handle = std::thread::spawn(move || {
        close_pool.close();
        closed.0.send(()).unwrap();
    });
    assert!(closed.1.recv_timeout(Duration::from_millis(30)).is_err());
    finish_tx.send(()).unwrap();
    closed.1.recv_timeout(Duration::from_secs(1)).unwrap();
    worker.join().unwrap();
    close_handle.join().unwrap();
}

#[test]
fn factory_failure_and_panic_close_state() {
    let failure = NativeError::message("factory failed");
    let failure_clone = failure.clone();
    let pool = Pool::new(
        Duration::from_secs(1),
        xrustcore_lua::StateFactory::from_fn(move |_| Err(LuaError::Native(failure_clone.clone()))),
    );
    let error = match pool {
        Ok(_) => panic!("factory failure was ignored"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("factory failed"));

    let (_dir, program) = compile("function Boom() error('boom') end");
    let pool = Pool::new(
        Duration::from_secs(1),
        program.new_state_factory(Duration::from_secs(1), StateSetup::new()),
    )
    .unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = pool.with_state(
            None,
            &CancellationToken::new(),
            |_| -> Result<(), LuaError> {
                panic!("work panic");
            },
        );
    }));
    assert!(panic.is_err());
    assert!(
        pool.with_state(None, &CancellationToken::new(), |_| Ok(()))
            .is_ok()
    );
    pool.close();
}
