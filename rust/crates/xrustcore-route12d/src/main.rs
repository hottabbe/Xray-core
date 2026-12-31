//! `route12d` command line compatible with Hray `tools/route12d/main.go`:
//! `route12d -config /path/to/config.json [-check]`.

use std::sync::Arc;

use xrustcore_route12d::{Dispatcher, bind, load_config, serve};

const USAGE: &str = "usage: route12d -config /path/to/config.json [-check]";

enum ArgError {
    Help,
    Invalid(String),
}

struct Args {
    config: String,
    check: bool,
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, ArgError> {
    let mut config = String::new();
    let mut check = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" || arg == "-help" {
            return Err(ArgError::Help);
        }
        if !arg.starts_with('-') || arg == "-" {
            // Go flag.Parse stops at the first non-flag argument.
            break;
        }
        let trimmed = arg.trim_start_matches('-');
        let (name, inline) = match trimmed.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (trimmed, None),
        };
        match name {
            "config" | "c" => {
                let value = match inline {
                    Some(v) => v.to_string(),
                    None => match iter.next() {
                        Some(v) => v,
                        None => {
                            return Err(ArgError::Invalid(format!(
                                "flag needs an argument: -{name}"
                            )));
                        }
                    },
                };
                config = value;
            }
            "check" => match inline {
                Some(v) => match parse_bool(v) {
                    Some(b) => check = b,
                    None => {
                        return Err(ArgError::Invalid(format!(
                            "invalid boolean value {v:?} for -check"
                        )));
                    }
                },
                None => check = true,
            },
            _ => {
                return Err(ArgError::Invalid(format!(
                    "flag provided but not defined: -{name}"
                )));
            }
        }
    }
    Ok(Args { config, check })
}

fn print_usage() {
    eprintln!("{USAGE}");
    eprintln!("  -config string");
    eprintln!("        path to route12d JSON config");
    eprintln!("  -check");
    eprintln!("        validate config and exit");
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run() -> i32 {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(ArgError::Help) => {
            print_usage();
            return 0;
        }
        Err(ArgError::Invalid(msg)) => {
            eprintln!("{msg}");
            print_usage();
            return 2;
        }
    };
    if args.config.is_empty() {
        eprintln!("{USAGE}");
        return 2;
    }
    let cfg = match load_config(&args.config) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            eprintln!("route12d config: {e}");
            return 1;
        }
    };
    if args.check {
        println!(
            "route12d config OK: {} route(s), listen {}",
            cfg.routes().len(),
            cfg.listen()
        );
        return 0;
    }
    let route_count = cfg.routes().len();
    let listen = cfg.listen().to_string();
    let listener = match bind(&listen).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("route12d listen: {e}");
            return 1;
        }
    };
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(listen);
    let dispatcher = Arc::new(Dispatcher::new(cfg));
    eprintln!("route12d listening on {addr} with {route_count} route(s)");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_signal().await;
        let _ = shutdown_tx.send(true);
    });
    let res = serve(listener, dispatcher, shutdown_rx).await;
    signal_task.abort();
    let _ = signal_task.await;
    if let Err(e) = res {
        eprintln!("route12d accept: {e}");
        return 1;
    }
    0
}

#[tokio::main]
async fn main() {
    let code = run().await;
    if code != 0 {
        std::process::exit(code);
    }
}
