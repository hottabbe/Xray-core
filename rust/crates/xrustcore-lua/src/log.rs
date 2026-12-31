use std::{path::Path, sync::Arc};

use mlua::{Lua, MultiValue, Table, Value};

use crate::{Module, sandbox::wrap_function, values::lua_log_string};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

impl LogLevel {
    pub fn name(self) -> &'static str {
        match self {
            Self::Debug => "Debug",
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }
}

/// Receives `xray.log` records. Implementations decide severity filtering.
pub trait LuaLogger: Send + Sync {
    fn enabled(&self, level: LogLevel) -> bool;
    fn log(&self, level: LogLevel, message: &str);
}

/// A logger that drops every record.
#[derive(Default)]
pub struct NoopLogger;

impl LuaLogger for NoopLogger {
    fn enabled(&self, _: LogLevel) -> bool {
        false
    }

    fn log(&self, _: LogLevel, _: &str) {}
}

fn caller_prefix(lua: &Lua) -> Option<String> {
    for level in 1..=6 {
        let found = lua
            .inspect_stack(level, |debug| {
                let source = debug.source();
                let raw = source
                    .short_src
                    .as_ref()
                    .map(|source| source.to_string())
                    .or_else(|| source.source.as_ref().map(|source| source.to_string()))?;
                let raw = raw.strip_prefix('@').unwrap_or(&raw);
                if raw == "[C]"
                    || raw == "xray.sandbox.wrapper"
                    || raw == "[string \"xray.sandbox.wrapper\"]"
                {
                    return None;
                }
                if raw.starts_with('[') || raw.starts_with('=') {
                    return Some("<string>: ".to_owned());
                }
                Path::new(raw)
                    .file_name()
                    .map(|name| format!("{}: ", name.to_string_lossy()))
            })
            .flatten();
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Create the `xray.log` module.
pub fn module(logger: Arc<dyn LuaLogger>) -> Module {
    Module::new("xray.log", move |lua| {
        let table = lua.create_table()?;
        for (name, level) in [
            ("Debug", LogLevel::Debug),
            ("Info", LogLevel::Info),
            ("Warning", LogLevel::Warning),
            ("Error", LogLevel::Error),
        ] {
            let logger = logger.clone();
            let function = wrap_function(
                lua,
                lua.create_function(move |lua, args: MultiValue| {
                    if !logger.enabled(level) {
                        return Ok(());
                    }
                    let mut content = String::new();
                    if let Some(prefix) = caller_prefix(lua) {
                        content.push_str(&prefix);
                    }
                    for value in args {
                        content.push_str(&lua_log_string(lua, &value)?);
                    }
                    logger.log(level, &content);
                    Ok(())
                })?,
            )?;
            table.set(name, function)?;
        }
        Ok(Value::Table(table))
    })
}

#[allow(dead_code)]
fn _table_type(_: Table) {}
