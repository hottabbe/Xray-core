use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;

use crate::{
    error::LuaError,
    program::{StateFactory, deadline_after, finish_hook, install_hook},
};

pub const MAX_IDLE_STATES: usize = 16;

struct PoolInner {
    idle: Vec<mlua::Lua>,
    active: usize,
    closed: bool,
}

/// Bounded-idle pool of initialized Lua states with per-call execution
/// deadlines and cancellation.
pub struct Pool {
    timeout: Duration,
    factory: StateFactory,
    cancel: CancellationToken,
    inner: Mutex<PoolInner>,
    done: Condvar,
}

struct StateGuard<'a> {
    pool: &'a Pool,
    state: Option<mlua::Lua>,
    reusable: bool,
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.pool.release(state, self.reusable);
        }
    }
}

impl Pool {
    pub fn new(timeout: Duration, factory: StateFactory) -> Result<Self, LuaError> {
        let pool = Self::deferred(timeout, factory)?;
        pool.start()?;
        Ok(pool)
    }

    /// Prepare a cancellable pool without executing script initialization.
    pub fn deferred(timeout: Duration, factory: StateFactory) -> Result<Self, LuaError> {
        if timeout.is_zero() {
            return Err(LuaError::message("Lua pool timeout must be positive"));
        }
        Ok(Self {
            timeout,
            factory,
            cancel: CancellationToken::new(),
            inner: Mutex::new(PoolInner {
                idle: Vec::new(),
                active: 0,
                closed: false,
            }),
            done: Condvar::new(),
        })
    }

    /// Initialize and validate a first state at service startup.
    pub fn start(&self) -> Result<(), LuaError> {
        self.release(self.acquire()?, true);
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn pool_cancel(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Acquire an exclusive initialized state.
    pub fn acquire(&self) -> Result<mlua::Lua, LuaError> {
        self.acquire_for(None)
    }

    fn acquire_for(
        &self,
        caller: Option<(&CancellationToken, Instant)>,
    ) -> Result<mlua::Lua, LuaError> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(LuaError::message("Lua pool is closed"));
        }
        if self.cancel.is_cancelled() {
            return Err(LuaError::message("context canceled"));
        }
        if let Some(state) = inner.idle.pop() {
            inner.active += 1;
            return Ok(state);
        }
        inner.active += 1;
        drop(inner);

        match self.factory.create_for(&self.cancel, caller) {
            Ok(state) => {
                let mut inner = self.lock();
                if inner.closed || self.cancel.is_cancelled() {
                    inner.active -= 1;
                    self.done.notify_all();
                    drop(inner);
                    drop(state);
                    return Err(LuaError::message("Lua pool is closed"));
                }
                Ok(state)
            }
            Err(error) => {
                let mut inner = self.lock();
                inner.active -= 1;
                self.done.notify_all();
                Err(error)
            }
        }
    }

    /// Return a state for reuse or close it.
    pub fn release(&self, state: mlua::Lua, reusable: bool) {
        let mut maybe_state = Some(state);
        if reusable {
            let mut inner = self.lock();
            if !inner.closed
                && !self.cancel.is_cancelled()
                && inner.idle.len() < MAX_IDLE_STATES
                && let Some(state) = maybe_state.take()
            {
                inner.idle.push(state);
            }
        }
        drop(maybe_state);
        let mut inner = self.lock();
        inner.active = inner.active.saturating_sub(1);
        self.done.notify_all();
    }

    /// Run work on an exclusive state. The execution timeout includes
    /// acquisition; `timeout == None` uses the pool default. A state is reused
    /// only when work returns Ok.
    pub fn with_state<T>(
        &self,
        timeout: Option<Duration>,
        cancel: &CancellationToken,
        work: impl FnOnce(&mlua::Lua) -> Result<T, LuaError>,
    ) -> Result<T, LuaError> {
        if cancel.is_cancelled() {
            return Err(LuaError::message("context canceled"));
        }
        let deadline = deadline_after(timeout.unwrap_or(self.timeout))?;
        let state = self.acquire_for(Some((cancel, deadline)))?;
        let mut guard = StateGuard {
            pool: self,
            state: Some(state),
            reusable: false,
        };
        {
            let lua = guard.state.as_ref().expect("state present");
            install_hook(lua, deadline, vec![self.cancel.clone(), cancel.clone()])?;
        }
        let result = work(guard.state.as_ref().expect("state present"));
        if let Some(lua) = guard.state.as_ref() {
            finish_hook(lua)?;
        }
        if result.is_ok() {
            guard.reusable = true;
        }
        result
    }

    pub fn close(&self) {
        let idle = {
            let mut inner = self.lock();
            inner.closed = true;
            self.cancel.cancel();
            std::mem::take(&mut inner.idle)
        };
        drop(idle);
        let mut inner = self.lock();
        while inner.active > 0 {
            inner = self.done.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.close();
    }
}
