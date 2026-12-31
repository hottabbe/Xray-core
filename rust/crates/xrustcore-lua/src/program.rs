use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use mlua::{ChunkMode, HookTriggers, Lua, LuaOptions, StdLib, VmState};
use tokio_util::sync::CancellationToken;
use xrustcore_util::PlatformEnv;
use xrustcore_util::input::{CONFIG_LIMIT, read_limited_file};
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
        let bytes = read_limited_file(&path, CONFIG_LIMIT)?;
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
        self.initialize(init_timeout, setup, cancel, None)
    }

    fn initialize(
        &self,
        init_timeout: Duration,
        setup: StateSetup,
        cancel: &CancellationToken,
        caller: Option<(&CancellationToken, Instant)>,
    ) -> Result<Lua, LuaError> {
        let lua = new_lua(setup.modules)?;
        let mut deadline = deadline_after(init_timeout)?;
        let mut tokens = vec![cancel.clone()];
        if let Some((token, limit)) = caller {
            deadline = deadline.min(limit);
            tokens.push(token.clone());
        }
        install_hook(&lua, deadline, tokens)?;
        let result = (|| -> Result<(), LuaError> {
            if cancel.is_cancelled() {
                return Err(LuaError::message("context canceled"));
            }
            if let Some(register) = &setup.register {
                register(&lua)?;
            }
            let function = lua
                .load(self.source.as_ref())
                .set_mode(ChunkMode::Text)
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
        finish_hook(&lua)?;
        match result {
            Ok(()) => Ok(lua),
            Err(error) => Err(error),
        }
    }

    pub fn new_state_factory(&self, init_timeout: Duration, setup: StateSetup) -> StateFactory {
        let program = self.clone();
        StateFactory {
            inner: Arc::new(move |cancel, caller| {
                program.initialize(init_timeout, setup.clone(), cancel, caller)
            }),
        }
    }
}

type StateFactoryFn = dyn Fn(&CancellationToken, Option<(&CancellationToken, Instant)>) -> Result<Lua, LuaError>
    + Send
    + Sync;

/// Creates initialized states on demand for a [`crate::Pool`].
#[derive(Clone)]
pub struct StateFactory {
    inner: Arc<StateFactoryFn>,
}

impl StateFactory {
    pub fn create(&self, cancel: &CancellationToken) -> Result<Lua, LuaError> {
        (self.inner)(cancel, None)
    }

    pub(crate) fn create_for(
        &self,
        cancel: &CancellationToken,
        caller: Option<(&CancellationToken, Instant)>,
    ) -> Result<Lua, LuaError> {
        (self.inner)(cancel, caller)
    }

    pub fn from_fn<F>(factory: F) -> Self
    where
        F: Fn(&CancellationToken) -> Result<Lua, LuaError> + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(move |cancel, _| factory(cancel)),
        }
    }
}

pub(crate) fn deadline_after(timeout: Duration) -> Result<Instant, LuaError> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| LuaError::message("invalid Lua timeout"))
}

struct Execution {
    deadline: Instant,
    tokens: Vec<CancellationToken>,
}

pub(crate) fn check_interrupt(lua: &Lua) -> mlua::Result<()> {
    if let Some(run) = lua.app_data_ref::<Execution>() {
        if run.tokens.iter().any(CancellationToken::is_cancelled) {
            return Err(mlua::Error::runtime("context canceled"));
        }
        if Instant::now() >= run.deadline {
            return Err(mlua::Error::runtime("context deadline exceeded"));
        }
    }
    Ok(())
}

pub(crate) fn finish_hook(lua: &Lua) -> mlua::Result<()> {
    lua.remove_hook();
    let result = check_interrupt(lua);
    lua.remove_app_data::<Execution>();
    result
}

pub(crate) fn install_hook(
    lua: &Lua,
    deadline: Instant,
    tokens: Vec<CancellationToken>,
) -> mlua::Result<()> {
    lua.set_app_data(Execution { deadline, tokens });
    check_interrupt(lua)?;
    lua.set_hook(HookTriggers::new().every_nth_instruction(1000), |lua, _| {
        check_interrupt(lua)?;
        Ok(VmState::Continue)
    })
}

fn validate_syntax(source: &str, name: &str) -> Result<(), LuaError> {
    let lua = Lua::new_with(StdLib::NONE, LuaOptions::new())?;
    lua.set_memory_limit(crate::sandbox::MAX_VM_BYTES)?;
    lua.load(source)
        .set_mode(ChunkMode::Text)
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
