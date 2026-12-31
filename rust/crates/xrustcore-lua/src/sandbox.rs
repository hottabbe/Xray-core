use std::sync::Arc;

use mlua::{Function, Lua, LuaOptions, MultiValue, StdLib, Table, Value, Variadic};

use crate::error::LuaError;
use crate::values::{LuaIp, LuaNativeError, display_value};

pub type ModuleInit = Arc<dyn Fn(&Lua) -> mlua::Result<Value> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct SandboxBuiltins {
    select: Function,
    unpack: Function,
    error: Function,
}

/// Wrap a Rust-backed Lua function so errors it returns become Lua string
/// errors instead of mlua's opaque wrapped-failure userdata. This matches the
/// Go script convention where `pcall` yields a readable message.
pub fn wrap_function(lua: &Lua, raw: Function) -> mlua::Result<Function> {
    let token = lua.create_table()?;
    let token_for_trampoline = token.clone();
    let trampoline =
        lua.create_function(
            move |lua, args: MultiValue| match raw.call::<MultiValue>(args) {
                Ok(values) => Ok(values),
                Err(error) => Ok(MultiValue::from_vec(vec![
                    Value::Table(token_for_trampoline.clone()),
                    Value::String(lua.create_string(error.to_string())?),
                ])),
            },
        )?;
    let builtins = lua
        .app_data_ref::<SandboxBuiltins>()
        .map(|builtins| (*builtins).clone())
        .ok_or_else(|| mlua::Error::runtime("Lua sandbox is not initialized"))?;
    lua.load(
        r##"
local trampoline, token, select, unpack, error = ...
local function pack(...) return {n = select("#", ...), ...} end
return function(...)
    local result = pack(trampoline(...))
    if result[1] == token then
        error(result[2], 0)
    end
    return unpack(result, 1, result.n)
end
"##,
    )
    .set_name("=xray.sandbox.wrapper")
    .call((
        trampoline,
        token,
        builtins.select,
        builtins.unpack,
        builtins.error,
    ))
}

/// A Lua module exposed to scripts through the sandboxed `require`.
#[derive(Clone)]
pub struct Module {
    pub name: String,
    pub init: ModuleInit,
}

impl Module {
    pub fn new<F>(name: impl Into<String>, init: F) -> Self
    where
        F: Fn(&Lua) -> mlua::Result<Value> + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            init: Arc::new(init),
        }
    }
}

fn tostring_value(lua: &Lua, original: &Function, value: &Value) -> mlua::Result<String> {
    match value {
        Value::Nil => Ok("nil".into()),
        Value::Boolean(value) => Ok(value.to_string()),
        Value::String(value) => Ok(value.to_string_lossy().to_owned()),
        Value::Integer(_) | Value::Number(_) => {
            let formatted: Value = original.call(value.clone())?;
            match formatted {
                Value::String(value) => Ok(value.to_string_lossy().to_owned()),
                other => Ok(display_value(&other)),
            }
        }
        Value::UserData(userdata) => {
            if let Ok(error) = userdata.borrow::<LuaNativeError>() {
                return Ok(crate::error::redact_memory_addresses(&error.0.to_string()));
            }
            if let Ok(ip) = userdata.borrow::<LuaIp>() {
                return Ok(crate::values::ip_string(ip.0));
            }
            Ok("<opaque>".into())
        }
        _ => {
            let _ = lua;
            Ok("<opaque>".into())
        }
    }
}

fn go_number_string(number: f64) -> String {
    if number.is_nan() {
        return "NaN".into();
    }
    if number.is_infinite() {
        return if number.is_sign_negative() {
            "-Inf".into()
        } else {
            "+Inf".into()
        };
    }
    if number.fract() == 0.0 && number.abs() < 1e15 {
        return format!("{}", number as i64);
    }
    format!("{number}")
}

fn string_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.to_string_lossy().to_owned(),
        Value::Boolean(value) => value.to_string(),
        Value::Integer(value) => value.to_string(),
        Value::Number(value) => go_number_string(*value),
        Value::Nil => "nil".into(),
        other => display_value(other),
    }
}

fn go_quote(text: &[u8]) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for chunk in text.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                ch if ch.is_control() => out.push_str(&format!("\\x{:02x}", ch as u32)),
                ch => out.push(ch),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out.push('"');
    out
}

fn pad_text(mut text: String, width: Option<usize>, flags: &str) -> String {
    let Some(width) = width else {
        return text;
    };
    let length = text.chars().count();
    if length >= width {
        return text;
    }
    let count = width - length;
    let fill = if flags.contains('0') && !flags.contains('-') {
        '0'
    } else {
        ' '
    };
    if flags.contains('-') {
        text.extend(std::iter::repeat_n(' ', count));
        return text;
    }
    let sign = text.starts_with(['-', '+']) && fill == '0';
    if sign {
        let rest = text.split_off(1);
        let sign_char = text.chars().next().unwrap_or('+');
        let mut out = String::with_capacity(width);
        out.push(sign_char);
        out.extend(std::iter::repeat_n(fill, count));
        out.push_str(&rest);
        out
    } else {
        let mut out = String::with_capacity(width);
        out.extend(std::iter::repeat_n(fill, count));
        out.push_str(&text);
        out
    }
}

#[allow(
    clippy::useless_conversion,
    reason = "mlua::Integer is i32 on 32-bit Android targets"
)]
fn number_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(value) => Some(i64::from(*value)),
        Value::Number(number)
            if number.is_finite()
                && number.fract() == 0.0
                && *number >= i64::MIN as f64
                && *number <= i64::MAX as f64 =>
        {
            Some(*number as i64)
        }
        _ => None,
    }
}

fn number_as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Integer(value) => Some(*value as f64),
        Value::Number(value) if value.is_finite() => Some(*value),
        _ => None,
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Nil => "nil",
        Value::Boolean(_) => "bool",
        Value::Integer(_) => "int64",
        Value::Number(_) => "float64",
        Value::String(_) => "string",
        _ => "other",
    }
}

fn fallback_verb(verb: char, value: Option<&Value>) -> String {
    match value {
        Some(value) => format!("%!{verb}({}={})", type_name(value), string_value(value)),
        None => format!("%!{verb}(MISSING)"),
    }
}

fn format_directive(
    verb: char,
    flags: &str,
    width: Option<usize>,
    precision: Option<usize>,
    value: Option<&Value>,
) -> String {
    let Some(value) = value else {
        return format!("%!{verb}(MISSING)");
    };
    match verb {
        's' => {
            let mut text = string_value(value);
            if let Some(precision) = precision {
                text = text.chars().take(precision).collect();
            }
            pad_text(text, width, flags)
        }
        'q' => {
            let text = match value {
                Value::String(value) => go_quote(&value.as_bytes()),
                _ => go_quote(string_value(value).as_bytes()),
            };
            pad_text(text, width, flags)
        }
        't' => match value {
            Value::Boolean(value) => pad_text(value.to_string(), width, flags),
            _ => fallback_verb(verb, Some(value)),
        },
        'v' => {
            if flags.contains('#') {
                let text = match value {
                    Value::String(value) => go_quote(&value.as_bytes()),
                    _ => string_value(value),
                };
                pad_text(text, width, flags)
            } else {
                pad_text(string_value(value), width, flags)
            }
        }
        'd' | 'i' => match number_as_i64(value) {
            Some(number) => {
                let sign = if number >= 0 && flags.contains('+') {
                    "+"
                } else {
                    ""
                };
                pad_text(format!("{sign}{number}"), width, flags)
            }
            None => fallback_verb(verb, Some(value)),
        },
        'f' | 'F' => match number_as_f64(value) {
            Some(number) => {
                let precision = precision.unwrap_or(6);
                let mut text = format!("{number:.precision$}");
                if number >= 0.0 && flags.contains('+') {
                    text.insert(0, '+');
                }
                pad_text(text, width, flags)
            }
            None => fallback_verb(verb, Some(value)),
        },
        'e' | 'E' => match number_as_f64(value) {
            Some(number) => {
                let precision = precision.unwrap_or(6);
                let text = if verb == 'e' {
                    format!("{number:.precision$e}")
                } else {
                    format!("{number:.precision$E}")
                };
                pad_text(text, width, flags)
            }
            None => fallback_verb(verb, Some(value)),
        },
        'x' | 'X' | 'o' | 'b' => match value {
            Value::String(value) => {
                let bytes = value.as_bytes();
                let mut text = String::new();
                if flags.contains('#') && matches!(verb, 'x' | 'X') {
                    text.push_str("0x");
                }
                for &byte in bytes.iter() {
                    match verb {
                        'x' => text.push_str(&format!("{byte:02x}")),
                        'X' => text.push_str(&format!("{byte:02X}")),
                        _ => text.push_str(&format!("{byte:02x}")),
                    }
                }
                pad_text(text, width, flags)
            }
            _ => match number_as_i64(value) {
                Some(number) => {
                    let number = number as u64;
                    let mut text = match verb {
                        'x' => format!("{number:x}"),
                        'X' => format!("{number:X}"),
                        'o' => format!("{number:o}"),
                        _ => format!("{number:b}"),
                    };
                    if flags.contains('#') {
                        let prefix = match verb {
                            'x' => "0x",
                            'X' => "0X",
                            'o' => "0",
                            _ => "0b",
                        };
                        text.insert_str(0, prefix);
                    }
                    pad_text(text, width, flags)
                }
                None => fallback_verb(verb, Some(value)),
            },
        },
        'c' => match number_as_i64(value) {
            Some(number) => {
                let ch = char::from_u32(number as u32).unwrap_or('\u{fffd}');
                pad_text(ch.to_string(), width, flags)
            }
            None => fallback_verb(verb, Some(value)),
        },
        _ => fallback_verb(verb, Some(value)),
    }
}

const MAX_FORMAT_FIELD: usize = 16_384;
const MAX_FORMAT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_VM_BYTES: usize = 64 * 1024 * 1024;

fn format_limit() -> mlua::Error {
    mlua::Error::runtime("string.format size limit exceeded")
}

fn format_field(bytes: &[u8], index: &mut usize) -> mlua::Result<usize> {
    let mut field = 0;
    while let Some(&digit @ b'0'..=b'9') = bytes.get(*index) {
        field = field * 10 + usize::from(digit - b'0');
        if field > MAX_FORMAT_FIELD {
            return Err(format_limit());
        }
        *index += 1;
    }
    Ok(field)
}

fn format_lua(bytes: &[u8], values: &[Value]) -> mlua::Result<Vec<u8>> {
    if bytes.len() > MAX_FORMAT_BYTES {
        return Err(format_limit());
    }
    let mut out = Vec::new();
    // Explicit argument indices can reference the same large input many
    // times, even when a zero precision suppresses all output.
    let mut input_budget = MAX_FORMAT_BYTES;
    let mut index = 0;
    let mut next_arg = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        index += 1;
        if index >= bytes.len() {
            out.push(b'%');
            break;
        }
        if bytes[index] == b'%' {
            out.push(b'%');
            index += 1;
            continue;
        }
        let start = index;
        let mut flags = String::new();
        let mut width = None;
        let mut precision = None;
        let mut explicit_index = None;
        while index < bytes.len() {
            match bytes[index] {
                b'#' | b'0' | b'+' | b'-' | b' ' => {
                    flags.push(bytes[index] as char);
                    index += 1;
                }
                b'1'..=b'9' => {
                    width = Some(format_field(bytes, &mut index)?);
                }
                b'.' => {
                    index += 1;
                    precision = Some(format_field(bytes, &mut index)?);
                }
                b'[' => {
                    index += 1;
                    explicit_index = Some(format_field(bytes, &mut index)?);
                    if bytes.get(index) != Some(&b']') {
                        return Err(mlua::Error::runtime("invalid format index"));
                    }
                    index += 1;
                }
                _ => break,
            }
        }
        if index >= bytes.len() {
            out.push(b'%');
            out.extend_from_slice(&bytes[start..index]);
            continue;
        }
        let verb = char::from(bytes[index]);
        index += 1;
        let arg = if let Some(number) = explicit_index {
            next_arg = number;
            number.checked_sub(1).and_then(|index| values.get(index))
        } else {
            let value = values.get(next_arg);
            next_arg += 1;
            value
        };
        if let Some(Value::String(s)) = arg {
            let raw = s.as_bytes();
            input_budget = input_budget
                .checked_sub(raw.len())
                .ok_or_else(format_limit)?;
            if !matches!(verb, 's' | 'v' | 'q' | 'x' | 'X' | 'o' | 'b') {
                out.extend_from_slice(format!("%!{verb}(string=").as_bytes());
                out.extend_from_slice(&raw);
                out.push(b')');
                if out.len() > MAX_FORMAT_BYTES {
                    return Err(format_limit());
                }
                continue;
            }
            if verb == 's' || (verb == 'v' && !flags.contains('#')) {
                // Go pads by rune count, counting malformed bytes as individual
                // runes but preserving their original bytes.
                let mut end = 0;
                let mut runes = 0;
                for chunk in raw.utf8_chunks() {
                    for size in chunk
                        .valid()
                        .chars()
                        .map(char::len_utf8)
                        .chain(std::iter::repeat_n(1, chunk.invalid().len()))
                    {
                        if precision == Some(runes) {
                            break;
                        }
                        end += size;
                        runes += 1;
                    }
                    if precision == Some(runes) {
                        break;
                    }
                }
                let pad = width.unwrap_or_default().saturating_sub(runes);
                if out.len() + end + pad > MAX_FORMAT_BYTES {
                    return Err(format_limit());
                }
                if !flags.contains('-') {
                    out.resize(
                        out.len() + pad,
                        if flags.contains('0') { b'0' } else { b' ' },
                    );
                }
                out.extend_from_slice(&raw[..end]);
                if flags.contains('-') {
                    out.resize(out.len() + pad, b' ');
                }
                continue;
            }
        }
        let field = format_directive(verb, &flags, width, precision, arg);
        if out.len() + field.len() > MAX_FORMAT_BYTES {
            return Err(format_limit());
        }
        out.extend_from_slice(field.as_bytes());
    }
    if out.len() > MAX_FORMAT_BYTES {
        return Err(format_limit());
    }
    Ok(out)
}

pub(crate) fn new_lua(modules: Vec<Module>) -> Result<Lua, LuaError> {
    let lua = Lua::new_with(
        StdLib::NONE | StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS | StdLib::PACKAGE,
        LuaOptions::new(),
    )?;
    lua.set_memory_limit(MAX_VM_BYTES)?;
    let globals = lua.globals();
    // Keep the stock protected call private. Check *outside* its protected
    // frame, including before entering an xpcall error handler. Each enclosing
    // protected call must propagate an interruption to the host.
    let check = lua.create_function(|lua, ()| crate::program::check_interrupt(lua))?;
    let redact = lua.create_function(|lua, value: Value| {
        if let Value::String(s) = &value
            && let std::borrow::Cow::Owned(bytes) = crate::error::redact_bytes(&s.as_bytes())
        {
            return Ok(Value::String(lua.create_string(bytes)?));
        }
        Ok(value)
    })?;
    lua.load(
        r#"
        local check, redact = ...
        local protected, kind, raise = pcall, type, error
        local function finish(ok, ...)
            check()
            if ok then return true, ... end
            return false, redact((...))
        end
        function pcall(...)
            check()
            return finish(protected(...))
        end
        function xpcall(f, handler)
            check()
            if kind(f) ~= 'function' then raise('function expected') end
            if kind(handler) ~= 'function' then raise('error handler must be a function') end
            local function handle(ok, ...)
                check()
                if ok then return true, ... end
                local handled, message = protected(handler, redact((...)))
                check()
                if not handled then return false, 'error in error handling' end
                return false, redact(message)
            end
            return handle(protected(f))
        end
    "#,
    )
    .set_name("=xray.sandbox.protected")
    .call::<()>((check, redact))?;
    let builtins = SandboxBuiltins {
        select: globals.get::<Function>("select")?,
        unpack: globals.get::<Function>("unpack")?,
        error: globals.get::<Function>("error")?,
    };
    lua.set_app_data(builtins);

    // Build the fixed preload table. Standard global libraries are exposed by
    // name just as gopher-lua's sandbox does.
    let preload = lua.create_table()?;
    let globals_for_preload = globals.clone();
    preload.set(
        "_G",
        lua.create_function(move |_, ()| Ok(Value::Table(globals_for_preload.clone())))?,
    )?;
    for name in ["math", "string", "table", "os"] {
        if let Ok(table) = globals.get::<Table>(name) {
            let table_for_preload = table.clone();
            preload.set(
                name,
                lua.create_function(move |_, ()| Ok(Value::Table(table_for_preload.clone())))?,
            )?;
        }
    }

    for module in modules {
        let name = module.name.clone();
        let init = module.init;
        if globals
            .raw_get::<Value>(name.as_str())
            .map(|v| !v.is_nil())
            .unwrap_or(false)
        {
            return Err(LuaError::message(format!(
                "duplicate Lua module name: {name}"
            )));
        }
        preload.set(
            name.as_str(),
            lua.create_function(move |lua, ()| init(lua))?,
        )?;
    }

    let loaded = lua.create_table()?;
    let failed = lua.create_table()?;
    let require_raw = lua.create_function(move |_, name: Value| -> mlua::Result<Value> {
        let name = match name {
            Value::String(name) => name.to_str()?.to_owned(),
            _ => {
                return Err(mlua::Error::runtime(
                    "bad argument #1 to 'require' (string expected)",
                ));
            }
        };
        let cached: Value = loaded.raw_get(name.as_str())?;
        if !cached.is_nil() {
            return Ok(cached);
        }
        if failed.raw_get::<bool>(name.as_str()).unwrap_or(false) {
            return Err(mlua::Error::runtime(format!(
                "loop or previous error loading module '{name}'"
            )));
        }
        let init: Option<Function> = preload.raw_get(name.as_str())?;
        let Some(init) = init else {
            return Err(mlua::Error::runtime(format!("no preloaded module: {name}")));
        };
        failed.raw_set(name.as_str(), true)?;
        let value: Value = init.call(())?;
        failed.raw_set(name.as_str(), Value::Nil)?;
        loaded.raw_set(name.as_str(), value.clone())?;
        Ok(value)
    })?;
    let require = wrap_function(&lua, require_raw)?;
    globals.set("require", require)?;

    // Remove package and unsafe base/package/debug/io helpers.
    for name in [
        "package",
        "coroutine",
        "channel",
        "ch",
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "getmetatable",
        "setmetatable",
        "rawget",
        "rawset",
        "collectgarbage",
        "module",
        "newproxy",
        "print",
        "_printregs",
    ] {
        globals.set(name, Value::Nil)?;
    }

    if let Ok(string_lib) = globals.get::<Table>("string") {
        string_lib.set("dump", Value::Nil)?;
    }
    if let Ok(math_lib) = globals.get::<Table>("math") {
        math_lib.set("randomseed", Value::Nil)?;
    }
    if let Ok(os_lib) = globals.get::<Table>("os") {
        let mut remove = Vec::new();
        for pair in os_lib.clone().pairs::<Value, Value>() {
            let (key, _) = pair?;
            let keep = match &key {
                Value::String(key) => matches!(
                    key.to_str()?.as_ref(),
                    "clock" | "date" | "difftime" | "time"
                ),
                _ => false,
            };
            if !keep {
                remove.push(key);
            }
        }
        for key in remove {
            os_lib.raw_set(key, Value::Nil)?;
        }
    }

    // tostring hides addresses and table/function internals.
    let original_tostring: Function = globals.get("tostring")?;
    let tostring_copy = original_tostring.clone();
    let format_tostring = original_tostring;
    let tostring_raw = lua.create_function(move |lua, args: Variadic<Value>| {
        let Some(value) = args.first() else {
            return Err(mlua::Error::runtime(
                "bad argument #1 to 'tostring' (value expected)",
            ));
        };
        if let Value::String(s) = value {
            return Ok(s.clone());
        }
        lua.create_string(tostring_value(lua, &tostring_copy, value)?)
    })?;
    let tostring = wrap_function(&lua, tostring_raw)?;
    globals.set("tostring", tostring)?;

    if let Ok(string_lib) = globals.get::<Table>("string") {
        let format_raw = lua.create_function(move |lua, args: MultiValue| {
            let mut values: Vec<Value> = args.into_iter().collect();
            if values.is_empty() {
                return Err(mlua::Error::runtime(
                    "bad argument #1 to 'format' (string expected)",
                ));
            }
            let Value::String(format_string) = &values[0] else {
                return Err(mlua::Error::runtime(
                    "bad argument #1 to 'format' (string expected)",
                ));
            };
            let format_string = format_string.clone();
            for value in values.iter_mut().skip(1) {
                match value {
                    Value::Boolean(_) | Value::Integer(_) | Value::Number(_) | Value::String(_) => {
                    }
                    _ => {
                        let text = tostring_value(lua, &format_tostring, value)?;
                        *value = Value::String(lua.create_string(&text)?);
                    }
                }
            }
            let values = &values[1..];
            let formatted = format_lua(&format_string.as_bytes(), values)?;
            Ok(Value::String(lua.create_string(&formatted)?))
        })?;
        let format = wrap_function(&lua, format_raw)?;
        string_lib.set("format", format)?;
    }

    Ok(lua)
}
