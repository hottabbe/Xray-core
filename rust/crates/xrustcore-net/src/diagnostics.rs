//! Lightweight per-dial diagnostics observer.
//!
//! The network and transport crates never depend on a logger. Embedders can
//! attach an observer to [`crate::DialOptions`] / transport dial contexts and
//! route the structured events to their debug log. Events contain stage names,
//! outcomes and bounded error details only; callers must not put credentials
//! or configuration secrets into `detail`.

use std::{cell::RefCell, fmt, sync::Arc};

/// One structured dial event passed to a [`DialDiagnostics`] observer.
#[derive(Clone, Copy, Debug)]
pub struct DialEvent<'a> {
    /// Stable stage name, for example `resolve`, `protect`, `connect` or `tls`.
    pub stage: &'a str,
    /// Outcome such as `start`, `ok`, `failed` or `skipped`.
    pub status: &'a str,
    /// Optional bounded, non-secret detail.
    pub detail: &'a str,
}

type Sink = dyn for<'a> Fn(DialEvent<'a>) + Send + Sync;

/// Cloneable debug observer for dial stages.
#[derive(Clone)]
pub struct DialDiagnostics(Arc<Sink>);

impl DialDiagnostics {
    /// Creates an observer from a callback.
    pub fn new(observer: impl for<'a> Fn(DialEvent<'a>) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observer))
    }

    /// Reports one stage transition.
    pub fn emit(&self, stage: &str, status: &str, detail: &str) {
        (self.0)(DialEvent {
            stage,
            status,
            detail,
        });
    }
}

impl fmt::Debug for DialDiagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DialDiagnostics(..)")
    }
}

impl PartialEq for DialDiagnostics {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for DialDiagnostics {}

thread_local! {
    // JNI cannot change the embedder callback's bool signature. It records a
    // richer reason for a false result on the calling thread instead.
    static PROTECT_FAILURE: RefCell<Option<&'static str>> = const { RefCell::new(None) };
}

/// Marks the reason the current socket-protection callback returned `false`.
///
/// Embedders use stable reason tags such as `exception` or `jni_attach`.
pub fn note_socket_protect_failure(reason: &'static str) {
    PROTECT_FAILURE.with(|slot| *slot.borrow_mut() = Some(reason));
}

pub(crate) fn clear_socket_protect_failure() {
    PROTECT_FAILURE.with(|slot| *slot.borrow_mut() = None);
}

pub(crate) fn take_socket_protect_failure() -> Option<&'static str> {
    PROTECT_FAILURE.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_carry_stage_status_and_detail() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = log.clone();
        let diagnostics = DialDiagnostics::new(move |event| {
            sink.lock()
                .unwrap()
                .push(format!("{}:{}:{}", event.stage, event.status, event.detail));
        });
        diagnostics.emit("protect", "done", "result=true");
        assert_eq!(*log.lock().unwrap(), ["protect:done:result=true"]);
        assert_eq!(diagnostics, diagnostics.clone());
        assert_ne!(diagnostics, DialDiagnostics::new(|_| {}));
    }

    #[test]
    fn protect_failure_reason_is_per_thread_and_taken_once() {
        clear_socket_protect_failure();
        note_socket_protect_failure("exception");
        assert_eq!(take_socket_protect_failure(), Some("exception"));
        assert_eq!(take_socket_protect_failure(), None);
        note_socket_protect_failure("jni_attach");
        let other = std::thread::spawn(take_socket_protect_failure)
            .join()
            .unwrap();
        assert_eq!(other, None);
        assert_eq!(take_socket_protect_failure(), Some("jni_attach"));
    }
}
