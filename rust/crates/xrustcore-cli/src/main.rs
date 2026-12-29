//! XRustCore command-line entry point. M0 exposes only the core version.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--version" || arg == "version" => {
            println!("XRustCore {}", xrustcore_core::VERSION);
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: xrustcore --version | version");
            ExitCode::from(2)
        }
    }
}
