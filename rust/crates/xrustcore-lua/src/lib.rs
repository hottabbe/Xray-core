//! Safe, sandboxed Lua 5.1 scripting support shared by Xray's DNS, routing,
//! and FinalMask hooks.

mod error;
pub mod geodata;
pub mod log;
mod pool;
mod program;
mod sandbox;
mod values;

pub use error::{LuaError, NativeError};
pub use mlua;
pub use pool::{MAX_IDLE_STATES, Pool};
pub use program::{Program, RegisterFn, StateFactory, StateSetup, ValidateFn, resolve_lua_file};
pub use sandbox::{Module, ModuleInit, wrap_function};
pub use values::{
    LuaBytes, LuaIp, LuaIpList, LuaNativeError, LuaUIntList, display_value, ip_string,
    lua_log_string, push_error, push_ip, push_ip_list, push_uint_list, read_error, read_ip_option,
    read_optional_string, read_uint32, value_to_ip, value_to_ips,
};
