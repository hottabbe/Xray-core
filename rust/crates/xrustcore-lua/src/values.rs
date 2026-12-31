use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use mlua::{AnyUserData, Lua, MetaMethod, MultiValue, UserData, UserDataMethods, Value, Variadic};

use crate::error::{NativeError, redact_memory_addresses};

/// Userdata wrapper for a Lua-visible IP address.
#[derive(Clone, Copy, Debug)]
pub struct LuaIp(pub IpAddr);

/// Userdata wrapper for a read-only slice of IP addresses.
#[derive(Clone, Debug)]
pub struct LuaIpList {
    pub ips: Arc<[IpAddr]>,
}

/// Userdata wrapper for a read-only slice of unsigned 32-bit match indices.
#[derive(Clone, Debug)]
pub struct LuaUIntList {
    pub values: Arc<[u32]>,
}

/// Userdata wrapper for a mutable byte buffer, used by IP `MarshalText`.
#[derive(Clone, Debug)]
pub struct LuaBytes {
    pub bytes: Vec<u8>,
}

/// Userdata wrapper for a native error.
#[derive(Clone, Debug)]
pub struct LuaNativeError(pub NativeError);

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    }
}

pub fn ip_string(ip: IpAddr) -> String {
    canonical_ip(ip).to_string()
}

fn parse_index_key(key: &Value, len: usize) -> mlua::Result<usize> {
    let index = match key {
        Value::Integer(index) => *index,
        Value::Number(number) if number.is_finite() && number.fract() == 0.0 => *number as i64,
        _ => return Err(mlua::Error::runtime("slice index must be an integer")),
    };
    if index < 1 || index as usize > len {
        return Err(mlua::Error::runtime("index out of range"));
    }
    Ok(index as usize - 1)
}

impl UserData for LuaIp {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("String", |_, this, ()| Ok(ip_string(this.0)));
        methods.add_method("string", |_, this, ()| Ok(ip_string(this.0)));
        methods.add_method("Equal", |_, this, other: AnyUserData| {
            let other = other.borrow::<LuaIp>()?;
            Ok(canonical_ip(this.0) == canonical_ip(other.0))
        });
        methods.add_method("equal", |_, this, other: AnyUserData| {
            let other = other.borrow::<LuaIp>()?;
            Ok(canonical_ip(this.0) == canonical_ip(other.0))
        });
        methods.add_method("To4", |lua, this, ()| {
            let canonical = canonical_ip(this.0);
            match canonical {
                IpAddr::V4(ip) => Ok(Value::UserData(lua.create_userdata(LuaIp(IpAddr::V4(ip)))?)),
                IpAddr::V6(_) => Ok(Value::Nil),
            }
        });
        methods.add_method("to4", |lua, this, ()| {
            let canonical = canonical_ip(this.0);
            match canonical {
                IpAddr::V4(ip) => Ok(Value::UserData(lua.create_userdata(LuaIp(IpAddr::V4(ip)))?)),
                IpAddr::V6(_) => Ok(Value::Nil),
            }
        });
        methods.add_method("To16", |lua, this, ()| {
            let value = match canonical_ip(this.0) {
                IpAddr::V4(ip) => IpAddr::V6(ip.to_ipv6_mapped()),
                IpAddr::V6(ip) => IpAddr::V6(ip),
            };
            Ok(Value::UserData(lua.create_userdata(LuaIp(value))?))
        });
        methods.add_method("to16", |lua, this, ()| {
            let value = match canonical_ip(this.0) {
                IpAddr::V4(ip) => IpAddr::V6(ip.to_ipv6_mapped()),
                IpAddr::V6(ip) => IpAddr::V6(ip),
            };
            Ok(Value::UserData(lua.create_userdata(LuaIp(value))?))
        });
        methods.add_method("DefaultMask", |lua, this, ()| {
            let mask = match canonical_ip(this.0) {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
            };
            Ok(Value::UserData(lua.create_userdata(LuaIp(mask))?))
        });
        methods.add_method("defaultMask", |lua, this, ()| {
            let mask = match canonical_ip(this.0) {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
            };
            Ok(Value::UserData(lua.create_userdata(LuaIp(mask))?))
        });
        methods.add_method("MarshalText", |lua, this, ()| {
            let bytes = ip_string(this.0).into_bytes();
            let text = lua.create_userdata(LuaBytes { bytes })?;
            Ok((Value::UserData(text), Value::Nil))
        });
        methods.add_method("marshalText", |lua, this, ()| {
            let bytes = ip_string(this.0).into_bytes();
            let text = lua.create_userdata(LuaBytes { bytes })?;
            Ok((Value::UserData(text), Value::Nil))
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(ip_string(this.0)));
        methods.add_meta_method(MetaMethod::Index, |_, _, _: Value| Ok(Value::Nil));
    }
}

impl UserData for LuaBytes {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.bytes.len() as i64));
        methods.add_meta_method(MetaMethod::Index, |_, this, key: Value| {
            let index = parse_index_key(&key, this.bytes.len())?;
            Ok(this.bytes[index])
        });
        methods.add_meta_method_mut(
            MetaMethod::NewIndex,
            |_, this, (key, value): (Value, Value)| {
                let index = parse_index_key(&key, this.bytes.len())?;
                let byte = value
                    .as_i64()
                    .ok_or_else(|| mlua::Error::runtime("byte value must be an integer"))?;
                if !(0..=255).contains(&byte) {
                    return Err(mlua::Error::runtime("byte value out of range"));
                }
                this.bytes[index] = byte as u8;
                Ok(())
            },
        );
    }
}

fn make_ip_iterator(lua: &Lua, ips: Arc<[IpAddr]>) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, args: Variadic<Value>| {
        let control = args.iter().rev().find_map(|value| {
            value.as_i64().or_else(|| {
                value
                    .as_f64()
                    .filter(|n| n.is_finite() && n.fract() == 0.0)
                    .map(|n| n as i64)
            })
        });
        let next = control.map_or(1, |index| index + 1);
        if next >= 1 && (next as usize) <= ips.len() {
            let ip = ips[next as usize - 1];
            let userdata = lua.create_userdata(LuaIp(ip))?;
            return Ok(MultiValue::from_vec(vec![
                Value::Integer(next),
                Value::UserData(userdata),
            ]));
        }
        Ok(MultiValue::from_vec(vec![Value::Nil]))
    })
}

impl UserData for LuaIpList {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.ips.len() as i64));
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            if matches!(key, Value::String(_)) {
                return Ok(Value::Nil);
            }
            let index = parse_index_key(&key, this.ips.len())?;
            Ok(Value::UserData(
                lua.create_userdata(LuaIp(this.ips[index]))?,
            ))
        });
        methods.add_meta_method(MetaMethod::NewIndex, |_, _, _: (Value, Value)| {
            Err::<(), _>(mlua::Error::runtime("slice is read-only"))
        });
        methods.add_meta_method(MetaMethod::Add, |_, _, _: (Value, Value)| {
            Err::<(), _>(mlua::Error::runtime("slice is read-only"))
        });
        methods.add_meta_method(MetaMethod::Call, |lua, this, ()| {
            make_ip_iterator(lua, this.ips.clone())
        });
    }
}

impl UserData for LuaUIntList {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.values.len() as i64));
        methods.add_meta_method(MetaMethod::Index, |_, this, key: Value| {
            if matches!(key, Value::String(_)) {
                return Ok(Value::Nil);
            }
            let index = parse_index_key(&key, this.values.len())?;
            Ok(Value::Integer(i64::from(this.values[index])))
        });
        methods.add_meta_method(MetaMethod::NewIndex, |_, _, _: (Value, Value)| {
            Err::<(), _>(mlua::Error::runtime("slice is read-only"))
        });
        methods.add_meta_method(MetaMethod::Add, |_, _, _: (Value, Value)| {
            Err::<(), _>(mlua::Error::runtime("slice is read-only"))
        });
    }
}

impl UserData for LuaNativeError {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(redact_memory_addresses(&this.0.to_string()))
        });
    }
}

/// Push a native error as nil or error userdata.
pub fn push_error(lua: &Lua, error: Option<NativeError>) -> mlua::Result<Value> {
    match error {
        None => Ok(Value::Nil),
        Some(error) => Ok(Value::UserData(lua.create_userdata(LuaNativeError(error))?)),
    }
}

pub fn push_ip(lua: &Lua, ip: IpAddr) -> mlua::Result<Value> {
    Ok(Value::UserData(lua.create_userdata(LuaIp(ip))?))
}

/// Push an IP list; a missing list becomes Lua nil, an empty list is an empty
/// userdata slice (matching Go's nil versus non-nil slice distinction).
pub fn push_ip_list(lua: &Lua, ips: Option<&[IpAddr]>) -> mlua::Result<Value> {
    match ips {
        None => Ok(Value::Nil),
        Some(ips) => Ok(Value::UserData(lua.create_userdata(LuaIpList {
            ips: ips.to_vec().into(),
        })?)),
    }
}

pub fn push_uint_list(lua: &Lua, values: Vec<u32>) -> mlua::Result<Value> {
    Ok(Value::UserData(lua.create_userdata(LuaUIntList {
        values: values.into(),
    })?))
}

pub(crate) fn read_ip(value: &Value, message: &str) -> Result<IpAddr, crate::LuaError> {
    match value {
        Value::UserData(userdata) => userdata
            .borrow::<LuaIp>()
            .map(|ip| ip.0)
            .map_err(|_| crate::LuaError::message(message)),
        _ => Err(crate::LuaError::message(message)),
    }
}

pub fn read_ip_option(value: &Value, message: &str) -> Result<Option<IpAddr>, crate::LuaError> {
    match value {
        Value::Nil => Ok(None),
        other => read_ip(other, message).map(Some),
    }
}

/// Read nil, native error userdata, or a Lua string error.
pub fn read_error(
    value: &Value,
    invalid_message: &str,
) -> Result<Option<NativeError>, crate::LuaError> {
    match value {
        Value::Nil => Ok(None),
        Value::String(message) => {
            let message = message
                .to_str()
                .map_err(|_| crate::LuaError::message(invalid_message))?
                .to_owned();
            Ok(Some(NativeError::message(message)))
        }
        Value::UserData(userdata) => match userdata.borrow::<LuaNativeError>() {
            Ok(error) => Ok(Some(error.0.clone())),
            Err(_) => Err(crate::LuaError::message(invalid_message)),
        },
        _ => Err(crate::LuaError::message(invalid_message)),
    }
}

/// Read an optional Lua string, where nil becomes an empty string.
pub fn read_optional_string(
    value: &Value,
    invalid_message: &str,
) -> Result<String, crate::LuaError> {
    match value {
        Value::Nil => Ok(String::new()),
        Value::String(string) => string
            .to_str()
            .map(|s| s.to_owned())
            .map_err(|_| crate::LuaError::message(invalid_message)),
        _ => Err(crate::LuaError::message(invalid_message)),
    }
}

/// Read an integral Lua number in the uint32 range.
pub fn read_uint32(value: &Value, invalid_message: &str) -> Result<u32, crate::LuaError> {
    let number = match value {
        Value::Integer(value) => {
            if *value < 0 || *value > i64::from(u32::MAX) {
                return Err(crate::LuaError::message(invalid_message));
            }
            *value as f64
        }
        Value::Number(number) => *number,
        _ => return Err(crate::LuaError::message(invalid_message)),
    };
    if !number.is_finite()
        || number < 0.0
        || number > f64::from(u32::MAX)
        || number.trunc() != number
    {
        return Err(crate::LuaError::message(invalid_message));
    }
    Ok(number as u32)
}

pub fn value_to_ips(_lua: &Lua, value: &Value, message: &str) -> mlua::Result<Vec<IpAddr>> {
    match value {
        Value::Nil => Ok(Vec::new()),
        Value::UserData(userdata) => {
            if let Ok(list) = userdata.borrow::<LuaIpList>() {
                return Ok(list.ips.to_vec());
            }
            Err(mlua::Error::runtime(message))
        }
        Value::Table(table) => {
            let len = table.raw_len();
            let mut ips = Vec::with_capacity(len);
            for index in 1..=len {
                let item: Value = table.raw_get(index)?;
                match item {
                    Value::UserData(userdata) => {
                        let ip = userdata
                            .borrow::<LuaIp>()
                            .map_err(|_| mlua::Error::runtime(message))?;
                        ips.push(ip.0);
                    }
                    _ => return Err(mlua::Error::runtime(message)),
                }
            }
            Ok(ips)
        }
        _ => Err(mlua::Error::runtime(message)),
    }
}

pub fn value_to_ip(value: &Value, message: &str) -> mlua::Result<Option<IpAddr>> {
    match value {
        Value::Nil => Ok(None),
        Value::UserData(userdata) => userdata
            .borrow::<LuaIp>()
            .map(|ip| Some(ip.0))
            .map_err(|_| mlua::Error::runtime(message)),
        _ => Err(mlua::Error::runtime(message)),
    }
}

/// Format a Lua value for logging: errors use their message, values with a
/// `__tostring` metamethod use it, and primitives use their Lua spelling.
pub fn lua_log_string(_lua: &Lua, value: &Value) -> mlua::Result<String> {
    if let Value::UserData(userdata) = value
        && let Ok(error) = userdata.borrow::<LuaNativeError>()
    {
        return Ok(error.0.to_string());
    }
    let metamethod = match value {
        Value::Table(table) => match table.metatable() {
            Some(meta) => meta.get::<Option<mlua::Function>>("__tostring")?,
            None => None,
        },
        Value::UserData(userdata) => userdata
            .metatable()?
            .get::<Option<mlua::Function>>("__tostring")?,
        _ => None,
    };
    if let Some(function) = metamethod {
        let result: Value = function.call(value.clone())?;
        if let Value::String(string) = result {
            return Ok(string.to_string_lossy().to_owned());
        }
        return Ok(display_value(&result));
    }
    Ok(display_value(value))
}

pub fn display_value(value: &Value) -> String {
    match value {
        Value::Nil => "nil".into(),
        Value::Boolean(value) => value.to_string(),
        Value::Integer(value) => value.to_string(),
        Value::Number(value) => {
            if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
                format!("{}", *value as i64)
            } else {
                value.to_string()
            }
        }
        Value::String(value) => value.to_string_lossy().to_owned(),
        Value::Table(_) => "table".into(),
        Value::Function(_) => "function".into(),
        Value::Thread(_) => "thread".into(),
        Value::UserData(_) => "userdata".into(),
        Value::LightUserData(_) => "userdata".into(),
        Value::Error(error) => error.to_string(),
        other => format!("{other:?}"),
    }
}
