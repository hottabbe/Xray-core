use std::{error::Error as StdError, fmt, sync::Arc};

/// A native (host) error passed through Lua as userdata.
///
/// The wrapper keeps the original error value so host callers can recover it
/// after a script returns it, matching Xray's `PushError` / `ReadError` pair.
#[derive(Clone)]
pub struct NativeError(Arc<dyn StdError + Send + Sync>);

impl NativeError {
    pub fn new<E: StdError + Send + Sync + 'static>(error: E) -> Self {
        Self(Arc::new(error))
    }

    pub fn message(message: impl Into<String>) -> Self {
        #[derive(Debug)]
        struct MessageError(String);

        impl fmt::Display for MessageError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl StdError for MessageError {}

        Self(Arc::new(MessageError(message.into())))
    }

    pub fn downcast_ref<T: StdError + 'static>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }

    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NativeError")
            .field(&self.0.to_string())
            .finish()
    }
}

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl PartialEq for NativeError {
    fn eq(&self, other: &Self) -> bool {
        self.same(other)
    }
}

impl Eq for NativeError {}

/// Error returned by script compilation, execution, or Lua value validation.
#[derive(Debug, Clone)]
pub enum LuaError {
    /// A diagnostic from the compiler, Lua VM, or host validation.
    Message(String),
    /// A native error retained across the Lua boundary.
    Native(NativeError),
}

impl LuaError {
    pub fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

impl fmt::Display for LuaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message) => f.write_str(message),
            Self::Native(error) => error.fmt(f),
        }
    }
}

impl StdError for LuaError {}

impl From<mlua::Error> for LuaError {
    fn from(error: mlua::Error) -> Self {
        Self::Message(error.to_string())
    }
}

impl From<std::io::Error> for LuaError {
    fn from(error: std::io::Error) -> Self {
        Self::Message(error.to_string())
    }
}

/// Replace hexadecimal memory addresses in Lua-visible diagnostics, matching
/// the sandbox's address redaction.
pub(crate) fn redact_memory_addresses(message: &str) -> String {
    String::from_utf8_lossy(&redact_bytes(message.as_bytes())).into_owned()
}

/// Lua errors may contain arbitrary bytes, including malformed UTF-8.
pub(crate) fn redact_bytes(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let mut out = Vec::new();
    let mut index = 0;
    let mut start = 0;
    while index < bytes.len() {
        if bytes[index] == b'0'
            && index + 2 < bytes.len()
            && matches!(bytes[index + 1], b'x' | b'X')
            && bytes[index + 2].is_ascii_hexdigit()
        {
            let mut end = index + 2;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            out.extend_from_slice(&bytes[start..index]);
            out.extend_from_slice(b"<address>");
            start = end;
            index = end;
        } else {
            index += 1;
        }
    }
    if start == 0 {
        return bytes.into();
    }
    out.extend_from_slice(&bytes[start..]);
    out.into()
}
