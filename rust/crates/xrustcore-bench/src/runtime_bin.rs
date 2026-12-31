//! Minimal runtime process used by the loopback end-to-end benchmark harness.
//! It has the same startup/shutdown contract as `xray run -config` for the
//! minimal SOCKS/freedom profile: start listeners, wait for a signal, shut down.

use std::{process::ExitCode, time::Duration};

use xrustcore_config::{FormatArg, LoadOptions, load_file};
use xrustcore_runtime::Runtime;

fn usage() -> ! {
    eprintln!("usage: xrustcore-bench-runtime <config.json>");
    std::process::exit(2);
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run(config_path: String) -> Result<(), String> {
    let raw = load_file(&config_path, FormatArg::Auto, &LoadOptions::default())
        .map_err(|error| format!("load config: {error}"))?;
    let runtime = Runtime::from_config_value(&raw).map_err(|error| format!("build: {error}"))?;
    runtime
        .start()
        .await
        .map_err(|error| format!("start: {error}"))?;
    wait_for_stop().await;
    runtime
        .shutdown()
        .await
        .map_err(|error| format!("shutdown: {error}"))?;
    // Keep the runtime alive through shutdown, then give pending timer/IO
    // drivers a short bounded drain before exiting the process.
    let _ = tokio::time::timeout(Duration::from_millis(200), tokio::task::yield_now()).await;
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(config) = args.next() else {
        usage();
    };
    if args.next().is_some() {
        usage();
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("failed to create Tokio runtime");
        return ExitCode::FAILURE;
    };
    match rt.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xrustcore-bench-runtime: {error}");
            ExitCode::FAILURE
        }
    }
}
