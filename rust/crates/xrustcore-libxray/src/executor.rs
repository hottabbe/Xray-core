//! Dedicated Tokio runtime for synchronous libXray calls.
//!
//! The Java/C API is synchronous while listeners, dialers, DNS and the
//! Chimera probe are asynchronous. All work is driven on one process-wide
//! runtime that outlives individual calls.

use std::{future::Future, sync::OnceLock};

use tokio::runtime::Runtime;
use xrustcore_runtime::tokio_runtime_builder;

fn runtime() -> Result<&'static Runtime, String> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    match RUNTIME.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|count| count.get().clamp(2, 8))
            .unwrap_or(2);
        tokio_runtime_builder()
            .worker_threads(workers)
            .thread_name("xrustcore-libxray")
            .build()
            .map_err(|error| format!("failed to start XRustCore runtime: {error}"))
    }) {
        Ok(runtime) => Ok(runtime),
        Err(error) => Err(error.clone()),
    }
}

/// Drives an async operation to completion on the shared runtime.
pub(crate) fn block_on<F: Future>(future: F) -> Result<F::Output, String> {
    Ok(runtime()?.block_on(future))
}
