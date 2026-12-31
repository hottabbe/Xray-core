use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use mlua::{HookTriggers, Lua, LuaOptions, StdLib, VmState};
use tokio_util::sync::CancellationToken;
use xrustcore_util::PlatformEnv;
use xrustcore_util::platform::executable_dir;

use crate::{
    error::LuaError,
    sandbox::{Module, new_lua},
};

pub type RegisterFn = Arc<dyn Fn(&Lua) -> Result<(), LuaError> + Send + Sync>;
pub type ValidateFn = Arc<dyn Fn(&Lua) -> Result<(), LuaError> + Send + Sync>;

/// Per-state setup shared by every state created from a compiled program.
#[derive(Clone, Default)]
pub struct StateSetup {
    modules: Vec<Module>,
    register: Option<RegisterFn>,
    validate: Option<ValidateFn>,
}

impl StateSetup {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn module(mut self, module: Module) -> Self {
        self.modules.push(module);
        self
    }

    pub fn modules(mut self, modules: impl IntoIterator<Item = Module>) -> Self {
        self.modules.extend(modules);
        self
    }

    pub fn register<F>(mut self, register: F) -> Self
    where
        F: Fn(&Lua) -> Result<(), LuaError> + Send + Sync + 'static,
    {
        self.register = Some(Arc::new(register));
        self
    }

    pub fn validate<F>(mut self, validate: F) -> Self
    where
        F: Fn(&Lua) -> Result<(), LuaError> + Send + Sync + 'static,
    {
        self.validate = Some(Arc::new(validate));
        self
    }
}

/// A compiled Lua source snapshot. Every state executes its own copy of the
/// top-level chunk while sharing the immutable source.
#[derive(Clone)]
pub struct Program {
    source: Arc<str>,
    name: Arc<str>,
}

impl std::fmt::Debug for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Program").field("name", &self.name).finish()
    }
}

impl Program {
    /// Resolve and read a Lua file script, then validate its syntax.
    pub fn compile(script: &str, env: &PlatformEnv) -> Result<Self, LuaError> {
        if script.starts_with("base64:") || script.starts_with("base64+gzip:") {
            return Err(LuaError::message("currently unavailable"));
        }
        let path = resolve_lua_file(script, env)?;
        let bytes = std::fs::read(&path)?;
        let source = String::from_utf8(bytes).map_err(|_| {
            LuaError::message(format!("Lua file {} is not valid UTF-8", path.display()))
        })?;
        let name = path.to_string_lossy().into_owned();
        validate_syntax(&source, &name)?;
        Ok(Self {
            source: source.into(),
            name: name.into(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Run a fresh state's initialization under a timeout and cancellation
    /// token, returning the state only if register/load/validate succeed.
    pub fn new_state(
        &self,
        init_timeout: Duration,
        setup: StateSetup,
        cancel: &CancellationToken,
    ) -> Result<Lua, LuaError> {
        let lua = new_lua(setup.modules)?;
        let deadline = Instant::now() + init_timeout;
        install_hook(&lua, deadline, vec![cancel.clone()])?;
        let result = (|| -> Result<(), LuaError> {
            if cancel.is_cancelled() {
                return Err(LuaError::message("context canceled"));
            }
            if let Some(register) = &setup.register {
                register(&lua)?;
            }
            let function = lua
                .load(self.source.as_ref())
                .set_name(format!("@{}", self.name))
                .into_function()?;
            function
                .call::<()>(())
                .map_err(|error| LuaError::message(error.to_string()))?;
            if let Some(validate) = &setup.validate {
                validate(&lua)?;
            }
            Ok(())
        })();
        lua.remove_hook();
        match result {
            Ok(()) => Ok(lua),
            Err(error) => Err(error),
        }
    }

    pub fn new_state_factory(&self, init_timeout: Duration, setup: StateSetup) -> StateFactory {
        let program = self.clone();
        StateFactory {
            inner: Arc::new(move |cancel: &CancellationToken| {
                program.new_state(init_timeout, setup.clone(), cancel)
            }),
        }
    }
}

type StateFactoryFn = dyn Fn(&CancellationToken) -> Result<Lua, LuaError> + Send + Sync;

/// Creates initialized states on demand for a [`crate::Pool`].
#[derive(Clone)]
pub struct StateFactory {
    inner: Arc<StateFactoryFn>,
}

impl StateFactory {
    pub fn create(&self, cancel: &CancellationToken) -> Result<Lua, LuaError> {
        (self.inner)(cancel)
    }

    pub fn from_fn<F>(factory: F) -> Self
    where
        F: Fn(&CancellationToken) -> Result<Lua, LuaError> + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(factory),
        }
    }
}

pub(crate) fn install_hook(
    lua: &Lua,
    deadline: Instant,
    tokens: Vec<CancellationToken>,
) -> mlua::Result<()> {
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(1000),
        move |_, _| {
            if tokens.iter().any(CancellationToken::is_cancelled) {
                return Err(mlua::Error::runtime("context canceled"));
            }
            if Instant::now() >= deadline {
                return Err(mlua::Error::runtime("context deadline exceeded"));
            }
            Ok(VmState::Continue)
        },
    )
}

fn validate_syntax(source: &str, name: &str) -> Result<(), LuaError> {
    let lua = Lua::new_with(StdLib::NONE, LuaOptions::new())?;
    lua.load(source)
        .set_name(format!("@{name}"))
        .into_function()
        .map_err(|error| LuaError::message(error.to_string()))?;
    Ok(())
}

/// Resolve a Lua script path using Xray's lookup order.
pub fn resolve_lua_file(script: &str, env: &PlatformEnv) -> Result<PathBuf, LuaError> {
    let path = Path::new(script);
    let lua_extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lua"));
    if !lua_extension {
        return Err(LuaError::message("Lua file extension must be .lua"));
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(conf_dir) = env
        .get_os("xray.location.confdir")
        .filter(|path| !path.is_empty())
    {
        dirs.push(PathBuf::from(conf_dir));
    }
    if let Some(config_dir) = env
        .get_os("xray.location.config")
        .filter(|path| !path.is_empty())
    {
        dirs.push(PathBuf::from(config_dir));
    }
    dirs.push(PathBuf::from("."));
    dirs.push(executable_dir());
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(path);
        match std::fs::metadata(&candidate) {
            Ok(_) => {
                return std::path::absolute(&candidate).map_err(LuaError::from);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(LuaError::from(error)),
        }
    }
    Err(LuaError::message("file does not exist"))
}
