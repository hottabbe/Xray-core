//! One cache or resume-only budget per immutable profile + direct destination.
//! The TLS backend owns the opaque, memory-only state `T`.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{sync::OnceCell, time::Instant};

use super::{ClientPlan, Route12Config, route12::Direct};

/// Go's ordinary client session cache. Share across the data and control
/// sockets of one pool, never across profiles or verification policies.
pub struct SessionCache<T>(Mutex<VecDeque<(String, Arc<T>)>>);

/// Like uTLS, discard a ticket if its handshake fails (including cancellation).
/// A concurrent lane may already have published a replacement for the same SNI.
pub(super) struct SessionOffer<'a, T> {
    cache: &'a SessionCache<T>,
    pub(super) session: Arc<T>,
    pub(super) resumed: bool,
}

impl<T> Drop for SessionOffer<'_, T> {
    fn drop(&mut self) {
        if !self.resumed {
            self.cache
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|(_, session)| !Arc::ptr_eq(session, &self.session));
        }
    }
}

impl<T> SessionCache<T> {
    pub fn new(plan: &ClientPlan) -> Option<Self> {
        let resume_only = plan
            .config()
            .route12
            .as_ref()
            .is_some_and(|r| r.direct == Direct::ResumeOnly);
        (plan.resumption() && !resume_only).then(|| Self(Mutex::default()))
    }

    pub fn get(&self, name: &str) -> Option<Arc<T>> {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let index = entries.iter().position(|(key, _)| key == name)?;
        let entry = entries.remove(index)?;
        let session = entry.1.clone();
        entries.push_front(entry);
        Some(session)
    }

    pub(super) fn offer(&self, name: &str) -> Option<SessionOffer<'_, T>> {
        Some(SessionOffer {
            cache: self,
            session: self.get(name)?,
            resumed: false,
        })
    }

    /// `None` discards the session after a server invalidation.
    pub fn put(&self, name: String, session: Option<T>) {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|(key, _)| *key != name);
        if let Some(session) = session {
            if entries.len() == 8 {
                entries.pop_back();
            }
            entries.push_front((name, Arc::new(session)));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResumeError {
    #[error("TCP dial failed")]
    Dial,
    #[error("TLS authentication failed")]
    Authentication,
    #[error("no usable TLS 1.2 ticket")]
    NoSession,
    #[error("EOF before TLS handshake completion")]
    Eof,
    #[error("bootstrap did not issue a verified ticket")]
    Bootstrap,
    #[error("cancelled")]
    Cancelled,
}

impl ResumeError {
    pub fn no_retry(self) -> bool {
        self != Self::Dial
    }
}

struct Ticket<T> {
    state: Arc<T>,
    issued: Instant,
}

impl<T> Ticket<T> {
    fn new(state: T) -> Self {
        Self {
            state: Arc::new(state),
            issued: Instant::now(),
        }
    }
}

type Generation<T> = Arc<OnceCell<Result<Ticket<T>, ResumeError>>>;

struct Current<T> {
    ticket: Generation<T>,
    uses: u32,
}

impl<T> Default for Current<T> {
    fn default() -> Self {
        Self {
            ticket: Arc::default(),
            uses: 0,
        }
    }
}

pub struct TicketPool<T> {
    current: Mutex<Current<T>>,
    max_uses: u32,
    max_age: Option<Duration>,
}

impl<T> TicketPool<T> {
    pub fn new(route: &Route12Config) -> Option<Self> {
        (route.direct == Direct::ResumeOnly).then(|| Self {
            current: Mutex::default(),
            max_uses: route.ticket_max_uses,
            max_age: route.ticket_max_age,
        })
    }

    fn expired(&self, ticket: &Ticket<T>) -> bool {
        self.max_age
            .is_some_and(|age| ticket.issued.elapsed() >= age)
    }

    fn replace(&self, old: &Generation<T>, next: Option<T>) {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if Arc::ptr_eq(&current.ticket, old) {
            *current = Current::default();
            if let Some(state) = next {
                let _ = current.ticket.set(Ok(Ticket::new(state)));
            }
        }
    }

    async fn reserve<F: Future<Output = Result<T, ResumeError>>>(
        &self,
        fetch: &impl Fn() -> F,
    ) -> Result<Generation<T>, ResumeError> {
        loop {
            let slot = if self.max_uses == 1 {
                // Never publish a one-use ticket to waiters.
                Arc::default()
            } else {
                self.current
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .ticket
                    .clone()
            };
            // A dropped initializer releases the cell for an independent
            // waiter. A real failure is shared by the entire waiting cohort.
            let result = slot
                .get_or_try_init(|| async {
                    match fetch().await {
                        Err(ResumeError::Cancelled) => Err(ResumeError::Cancelled),
                        result => Ok(result.map(Ticket::new)),
                    }
                })
                .await?;
            let ticket = match result {
                Ok(ticket) => ticket,
                Err(error) => {
                    self.replace(&slot, None);
                    return Err(match error {
                        ResumeError::Dial | ResumeError::Cancelled => *error,
                        _ => ResumeError::Bootstrap,
                    });
                }
            };
            if self.max_uses == 1 {
                return Ok(slot);
            }
            let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            if !Arc::ptr_eq(&current.ticket, &slot) {
                continue;
            }
            if self.expired(ticket) || (self.max_uses != 0 && current.uses >= self.max_uses) {
                *current = Current::default();
                continue;
            }
            current.uses = current.uses.saturating_add(1);
            return Ok(slot);
        }
    }

    /// Fetch only verified, nonempty TLS 1.2/EMS bootstrap state. `handshake`
    /// uses a private staging cache, returning `Some` only for a *different*
    /// verified replacement ticket. Dropping this future cancels the caller
    /// and never refunds a reservation. No lock spans TCP or TLS I/O.
    pub async fn connect<R, C, F, D, H>(
        &self,
        fetch: impl Fn() -> F,
        dial: impl Fn() -> D,
        handshake: impl Fn(R, Arc<T>) -> H,
    ) -> Result<C, ResumeError>
    where
        F: Future<Output = Result<T, ResumeError>>,
        D: Future<Output = Result<R, ResumeError>>,
        H: Future<Output = Result<(C, Option<T>), ResumeError>>,
    {
        let mut refreshed = false;
        loop {
            let slot = self.reserve(&fetch).await?;
            let ticket = slot
                .get()
                .and_then(|r| r.as_ref().ok())
                .ok_or(ResumeError::NoSession)?;
            let raw = dial().await?;
            let result = if self.expired(ticket) {
                drop(raw);
                Err(ResumeError::NoSession)
            } else {
                handshake(raw, ticket.state.clone()).await
            };
            match result {
                Ok((conn, next)) => {
                    if next.is_some() {
                        self.replace(&slot, next);
                    }
                    return Ok(conn);
                }
                Err(error @ (ResumeError::Eof | ResumeError::NoSession)) => {
                    self.replace(&slot, None);
                    if refreshed {
                        return Err(error);
                    }
                    refreshed = true;
                }
                Err(error) => return Err(error),
            }
        }
    }
}
