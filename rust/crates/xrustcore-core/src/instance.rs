use std::{
    error::Error,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use xrustcore_session::CancellationToken;

use crate::DuplicateName;

pub type ComponentResult = Result<(), Box<dyn Error + Send + Sync>>;

/// A managed application or service.
///
/// `start` owns partial initialization until it returns `Ok(())`: on error or
/// when its future is dropped, the component must release partial resources.
/// On teardown, `close` is called even if `shutdown` fails. Hooks must not
/// call lifecycle methods on their owning instance.
#[async_trait]
pub trait Component: Send + Sync {
    async fn start(&self) -> ComponentResult;

    /// Stops accepting work and drains or cancels existing work.
    async fn shutdown(&self) -> ComponentResult {
        Ok(())
    }

    /// Releases the component's resources.
    async fn close(&self) -> ComponentResult {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InstanceState {
    #[default]
    New,
    Starting,
    Running,
    Stopping,
    Stopped,
}

#[derive(Debug, thiserror::Error)]
#[error("component {name:?} failed to {operation}: {source}")]
pub struct ComponentError {
    pub name: Arc<str>,
    pub operation: &'static str,
    #[source]
    pub source: Box<dyn Error + Send + Sync>,
}

/// Failures from all attempted teardown hooks, in hook execution order.
#[derive(Clone, Debug, Default)]
pub struct ShutdownErrors(Arc<[ComponentError]>);

impl ShutdownErrors {
    pub fn failures(&self) -> &[ComponentError] {
        &self.0
    }
}

impl fmt::Display for ShutdownErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for error in self.failures() {
            write!(f, "; {error}")?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("cannot {operation} while the instance is {state:?}")]
    InvalidState {
        operation: &'static str,
        state: InstanceState,
    },
    #[error(transparent)]
    DuplicateName(#[from] DuplicateName),
    #[error("startup failed: {source}{rollback}")]
    Start {
        #[source]
        source: ComponentError,
        rollback: ShutdownErrors,
    },
    #[error("instance startup was cancelled{rollback}")]
    Cancelled { rollback: ShutdownErrors },
    #[error("instance shutdown failed{0}")]
    Shutdown(ShutdownErrors),
}

#[derive(Clone)]
struct Registration {
    name: Arc<str>,
    component: Arc<dyn Component>,
}

impl Registration {
    fn error(
        &self,
        operation: &'static str,
        source: Box<dyn Error + Send + Sync>,
    ) -> ComponentError {
        ComponentError {
            name: self.name.clone(),
            operation,
            source,
        }
    }

    async fn stop(self) -> Vec<ComponentError> {
        let mut errors = Vec::new();
        if let Err(source) = self.component.shutdown().await {
            errors.push(self.error("shutdown", source));
        }
        if let Err(source) = self.component.close().await {
            errors.push(self.error("close", source));
        }
        errors
    }
}

#[derive(Default)]
struct Catalog {
    state: InstanceState,
    registrations: Vec<Registration>,
}

type Teardown = Pin<Box<dyn Future<Output = Vec<ComponentError>> + Send>>;

#[derive(Default)]
struct Lifecycle {
    started: Vec<Registration>,
    // Keep ownership of pending hooks if a caller stops polling close.
    pending: Option<Teardown>,
    failures: Vec<ComponentError>,
    outcome: ShutdownErrors,
}

/// Owns the lifecycle and cancellation tree of one core instance.
///
/// Drive `close` to completion for asynchronous cleanup. Dropping the
/// instance or cancelling its parent signals descendants without spawning
/// background teardown. A close interrupted by its caller can be resumed.
pub struct Instance {
    token: CancellationToken,
    catalog: Mutex<Catalog>,
    lifecycle: AsyncMutex<Lifecycle>,
}

impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}

impl Instance {
    pub fn new() -> Self {
        Self::from_token(CancellationToken::new())
    }

    /// Joins the parent's cancellation tree without taking ownership of it.
    pub fn with_cancel(parent: &CancellationToken) -> Self {
        Self::from_token(parent.child_token())
    }

    fn from_token(token: CancellationToken) -> Self {
        Self {
            token,
            catalog: Mutex::default(),
            lifecycle: AsyncMutex::default(),
        }
    }

    /// Returns an independent child token for a component or session.
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }

    /// Waits until cancellation is signalled, independently of hook completion.
    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    pub fn state(&self) -> InstanceState {
        self.catalog.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    pub fn is_running(&self) -> bool {
        self.state() == InstanceState::Running && !self.token.is_cancelled()
    }

    /// Returns the registered names in startup order, even after shutdown.
    pub fn components(&self) -> Vec<Arc<str>> {
        let catalog = self.catalog.lock().unwrap_or_else(|e| e.into_inner());
        catalog
            .registrations
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    }

    /// Registers a uniquely named component before startup.
    pub fn register_component(
        &self,
        name: impl Into<Arc<str>>,
        component: Arc<dyn Component>,
    ) -> Result<(), CoreError> {
        let name = name.into();
        let mut catalog = self.catalog.lock().unwrap_or_else(|e| e.into_inner());
        if catalog.state != InstanceState::New {
            return Err(CoreError::InvalidState {
                operation: "register a component",
                state: catalog.state,
            });
        }
        if catalog.registrations.iter().any(|entry| entry.name == name) {
            return Err(DuplicateName(name.to_string()).into());
        }
        catalog.registrations.push(Registration { name, component });
        Ok(())
    }

    /// Starts components in registration order. A start attempt consumes the
    /// instance's ability to start, even on failure. If the caller drops this
    /// future after startup begins, it must drive `close` to release already
    /// started components; cancellation is signalled immediately.
    pub async fn start(&self) -> Result<(), CoreError> {
        let mut lifecycle = self.lifecycle.lock().await;
        let registrations = {
            let mut catalog = self.catalog.lock().unwrap_or_else(|e| e.into_inner());
            if catalog.state != InstanceState::New {
                return Err(CoreError::InvalidState {
                    operation: "start",
                    state: catalog.state,
                });
            }
            catalog.state = InstanceState::Starting;
            catalog.registrations.clone()
        };
        let cancel_on_drop = self.token.drop_guard_ref();
        for entry in registrations {
            let result = tokio::select! {
                biased;
                _ = self.token.cancelled() => break,
                result = entry.component.start() => result,
            };
            if let Err(source) = result {
                self.token.cancel();
                return Err(CoreError::Start {
                    source: entry.error("start", source),
                    rollback: self.stop(&mut lifecycle).await,
                });
            }
            lifecycle.started.push(entry);
        }
        if self.token.is_cancelled() {
            return Err(CoreError::Cancelled {
                rollback: self.stop(&mut lifecycle).await,
            });
        }
        self.set_state(InstanceState::Running);
        cancel_on_drop.disarm();
        Ok(())
    }

    /// Signals cancellation, then shuts down and closes successfully started
    /// components in reverse order. Repeated calls return the same teardown
    /// outcome. A never-started component receives no teardown hooks.
    pub async fn shutdown(&self) -> Result<(), CoreError> {
        self.token.cancel();
        let mut lifecycle = self.lifecycle.lock().await;
        let outcome = self.stop(&mut lifecycle).await;
        if outcome.failures().is_empty() {
            Ok(())
        } else {
            Err(CoreError::Shutdown(outcome))
        }
    }

    pub async fn close(&self) -> Result<(), CoreError> {
        self.shutdown().await
    }

    async fn stop(&self, lifecycle: &mut Lifecycle) -> ShutdownErrors {
        if self.state() != InstanceState::Stopped {
            self.set_state(InstanceState::Stopping);
            loop {
                if lifecycle.pending.is_none() {
                    lifecycle.pending = lifecycle
                        .started
                        .pop()
                        .map(|entry| Box::pin(entry.stop()) as Teardown);
                }
                let Some(teardown) = &mut lifecycle.pending else {
                    break;
                };
                lifecycle.failures.extend(teardown.await);
                lifecycle.pending = None;
            }
            lifecycle.outcome = ShutdownErrors(std::mem::take(&mut lifecycle.failures).into());
            self.set_state(InstanceState::Stopped);
        }
        lifecycle.outcome.clone()
    }

    fn set_state(&self, state: InstanceState) {
        self.catalog.lock().unwrap_or_else(|e| e.into_inner()).state = state;
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

#[cfg(test)]
mod tests;
