use std::{future::pending, time::Duration};

use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

use crate::CancellationToken;

#[derive(Clone, Copy)]
struct State {
    timeout: Duration,
    deadline: Option<Instant>,
    expired: bool,
}

/// Cloneable handle for reporting activity from either direction of a connection.
#[derive(Clone)]
pub struct Activity {
    state: watch::Sender<State>,
    token: CancellationToken,
}

impl Activity {
    /// Restarts the current idle budget from now.
    /// Returns false after the deadline has elapsed or cancellation.
    pub fn touch(&self) -> bool {
        self.update(None)
    }

    /// Replaces the idle budget and restarts it from now.
    /// A zero timeout expires immediately; an overflowing deadline is unbounded.
    /// Returns false after the previous deadline has elapsed or cancellation.
    pub fn reset(&self, timeout: Duration) -> bool {
        self.update(Some(timeout))
    }

    fn update(&self, timeout: Option<Duration>) -> bool {
        self.state.send_if_modified(|state| {
            let now = Instant::now();
            if state.expired
                || state.deadline.is_some_and(|d| d <= now)
                || self.token.is_cancelled()
            {
                return false;
            }
            state.timeout = timeout.unwrap_or(state.timeout);
            state.deadline = now.checked_add(state.timeout);
            true
        })
    }

    /// Returns a child token cancelled when the timer expires, is dropped,
    /// or its associated cancellation token is cancelled.
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }

    /// Waits for cancellation, whether caused by expiry, drop, or external cancellation.
    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }
}

/// A driven inactivity deadline. At most one sleep is active, and no task or
/// periodic tick is spawned. Drive `expired` alongside connection I/O to
/// propagate expiration; dropping the driver always cancels its token.
pub struct ActivityTimer {
    activity: Activity,
    state: watch::Receiver<State>,
}

impl ActivityTimer {
    /// Starts a standalone timer with a new cancellation token.
    pub fn new(timeout: Duration) -> Self {
        Self::with_token(timeout, CancellationToken::new())
    }

    /// Starts a timer that cancels `token` when it expires or is dropped.
    /// Pass a child token to keep timeout local to a single operation.
    pub fn with_token(timeout: Duration, token: CancellationToken) -> Self {
        let (sender, state) = watch::channel(State {
            timeout,
            deadline: Instant::now().checked_add(timeout),
            expired: false,
        });
        Self {
            activity: Activity {
                state: sender,
                token,
            },
            state,
        }
    }

    /// Returns a handle for reporting activity while `expired` is being driven.
    pub fn activity(&self) -> Activity {
        self.activity.clone()
    }

    /// Restarts the current budget. See [`Activity::touch`].
    pub fn touch(&self) -> bool {
        self.activity.touch()
    }

    /// Replaces the budget. See [`Activity::reset`].
    pub fn reset(&self, timeout: Duration) -> bool {
        self.activity.reset(timeout)
    }

    /// Waits and cancels the token on expiration, returning true.
    /// Returns false if cancelled externally before expiration is recorded.
    /// Dropping just this future allows it to be restarted at the same deadline.
    pub async fn expired(&mut self) -> bool {
        let sleep = sleep_until(Instant::now());
        tokio::pin!(sleep);
        loop {
            let state = *self.state.borrow_and_update();
            if state.expired {
                return true;
            }
            if let Some(deadline) = state.deadline {
                sleep.as_mut().reset(deadline);
            }
            tokio::select! {
                biased;
                _ = self.activity.cancelled() => return false,
                _ = self.state.changed() => continue,
                () = async {
                    if state.deadline.is_some() {
                        sleep.as_mut().await;
                    } else {
                        pending().await
                    }
                } => {
                    let expired = self.activity.state.send_if_modified(|state| {
                        state.expired = state.deadline.is_some_and(|d| d <= Instant::now());
                        state.expired
                    });
                    if expired {
                        self.activity.token.cancel();
                        return true;
                    }
                }
            }
        }
    }
}

impl Drop for ActivityTimer {
    fn drop(&mut self) {
        self.activity.token.cancel();
    }
}
