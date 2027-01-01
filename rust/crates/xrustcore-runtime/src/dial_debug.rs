//! Bounded, structured debug diagnostics for proxy dials.
//!
//! Each dial runs under a task-local [`DialTrace`] shared by the network,
//! transport and VLESS layers. Stage completion lines go to the runtime debug
//! log; `start` events update the last-stage marker without logging on their
//! own, so a timeout can report where the dial was stuck without flooding the
//! log. Details are single-line, bounded and never include configuration
//! secrets or headers.

use std::{
    fmt::Write as _,
    future::Future,
    sync::{Arc, Mutex},
};

use xrustcore_apps::log::Level;
use xrustcore_net::{DialDiagnostics, DialEvent};

use crate::log::RuntimeLogger;

const MAX_DETAIL_CHARS: usize = 320;

tokio::task_local! {
    static CURRENT: DialTrace;
}

/// Shared last-stage state and debug logger for one logical dial attempt chain.
#[derive(Clone)]
pub(crate) struct DialTrace {
    logger: Arc<RuntimeLogger>,
    last: Arc<Mutex<String>>,
}

impl DialTrace {
    pub(crate) fn new(logger: Arc<RuntimeLogger>) -> Self {
        Self {
            logger,
            last: Arc::default(),
        }
    }

    /// Observer passed into network and transport dial contexts.
    pub(crate) fn diagnostics(&self) -> DialDiagnostics {
        let trace = self.clone();
        DialDiagnostics::new(move |event: DialEvent<'_>| {
            trace.record(event.stage, event.status, event.detail);
        })
    }

    fn record(&self, stage: &str, status: &str, detail: &str) {
        if !self.logger.debug_enabled() {
            return;
        }
        let detail = sanitize_detail(detail);
        let mut summary = String::with_capacity(stage.len() + status.len() + detail.len() + 24);
        let _ = write!(summary, "stage={stage} status={status}");
        if !detail.is_empty() {
            summary.push(' ');
            summary.push_str(&detail);
        }
        if let Ok(mut last) = self.last.lock() {
            *last = summary.clone();
        }
        if status != "start" {
            let _ = self
                .logger
                .log(Level::Debug, format_args!("dial {summary}"));
        }
    }

    pub(crate) fn last_summary(&self) -> String {
        self.last
            .lock()
            .map(|last| {
                if last.is_empty() {
                    "stage=unknown status=unknown".into()
                } else {
                    last.clone()
                }
            })
            .unwrap_or_else(|_| "stage=unknown status=unknown".into())
    }
}

/// Returns the active dial trace, if this task is already inside one.
pub(crate) fn current() -> Option<DialTrace> {
    CURRENT.try_with(Clone::clone).ok()
}

/// Returns the active trace or creates a fresh one for this dial.
pub(crate) fn current_or_new(logger: &Arc<RuntimeLogger>) -> DialTrace {
    current().unwrap_or_else(|| DialTrace::new(logger.clone()))
}

/// Creates a trace only when debug logging is enabled.
pub(crate) fn optional(logger: &Arc<RuntimeLogger>) -> Option<DialTrace> {
    logger
        .debug_enabled()
        .then(|| DialTrace::new(logger.clone()))
}

/// Runs a future under an explicit trace.
pub(crate) async fn scope_trace<F: Future>(trace: DialTrace, future: F) -> F::Output {
    CURRENT.scope(trace, future).await
}

/// Runs a future under a trace when debug logging is enabled.
pub(crate) async fn scope_optional<F: Future>(trace: Option<DialTrace>, future: F) -> F::Output {
    match trace {
        Some(trace) => scope_trace(trace, future).await,
        None => future.await,
    }
}

/// Emits a runtime-side dial event into the active trace or directly to the log.
pub(crate) fn emit(logger: &RuntimeLogger, stage: &str, status: &str, detail: &str) {
    if !logger.debug_enabled() {
        return;
    }
    if let Ok(trace) = CURRENT.try_with(Clone::clone) {
        trace.record(stage, status, detail);
    } else {
        let detail = sanitize_detail(detail);
        if detail.is_empty() {
            let _ = logger.log(
                Level::Debug,
                format_args!("dial stage={stage} status={status}"),
            );
        } else {
            let _ = logger.log(
                Level::Debug,
                format_args!("dial stage={stage} status={status} {detail}"),
            );
        }
    }
}

fn sanitize_detail(detail: &str) -> String {
    let mut sanitized = String::with_capacity(detail.len().min(MAX_DETAIL_CHARS));
    for ch in detail.chars().take(MAX_DETAIL_CHARS) {
        sanitized.push(if ch.is_control() { ' ' } else { ch });
    }
    sanitized.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::{fs, sync::Arc};

    use super::*;
    use crate::log::RuntimeLogger;
    use xrustcore_proto::xray::{
        app::log::{Config, LogType},
        common::log::Severity,
    };

    fn debug_logger() -> (tempfile::TempDir, Arc<RuntimeLogger>, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("debug.log");
        let logger = Arc::new(
            RuntimeLogger::new(Some(Config {
                error_log_level: Severity::Debug as i32,
                error_log_type: LogType::File as i32,
                error_log_path: path.to_string_lossy().into_owned(),
                ..Config::default()
            }))
            .unwrap(),
        );
        logger.start().unwrap();
        (dir, logger, path)
    }

    #[tokio::test]
    async fn records_last_start_stage_without_logging_it_and_bounds_detail() {
        let (_dir, logger, path) = debug_logger();
        let trace = DialTrace::new(logger.clone());
        scope_trace(trace.clone(), async {
            emit(&logger, "resolve", "start", "network=tcp");
            emit(&logger, "tls", "failed", "error=handshake\nfailed");
        })
        .await;
        assert!(trace.last_summary().contains("stage=tls status=failed"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("status=start"), "{text}");
        assert!(
            text.contains("[Debug] dial stage=tls status=failed error=handshake failed"),
            "{text}"
        );

        let long = format!("error={}\nsecret-line", "x".repeat(600));
        emit(&logger, "connect", "failed", &long);
        let text = fs::read_to_string(&path).unwrap();
        let line = text.lines().last().unwrap();
        assert!(
            line.contains("dial stage=connect status=failed error="),
            "{line}"
        );
        assert!(line.len() < 420, "detail must stay bounded: {}", line.len());
        assert!(!line.contains('\n'));
    }

    #[tokio::test]
    async fn diagnostics_observer_feeds_shared_trace() {
        let (_dir, logger, path) = debug_logger();
        let trace = DialTrace::new(logger.clone());
        let diagnostics = trace.diagnostics();
        scope_trace(trace.clone(), async {
            diagnostics.emit("protect", "done", "called=true result=true fd=7");
        })
        .await;
        assert_eq!(
            trace.last_summary(),
            "stage=protect status=done called=true result=true fd=7"
        );
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("dial stage=protect status=done called=true result=true fd=7"));
    }
}
