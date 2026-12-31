use std::{ffi::OsString, fs::File, io, sync::Arc, time::Duration};

use serde_json::json;
use xrustcore_config::{ConfigValue, build_config, parse_json};
use xrustcore_core::CancellationToken;
use xrustcore_net::{Destination, Network, Port};
use xrustcore_transport::{
    DialContext, MemoryStreamConfig,
    chimera::{ClientPlan, HttpClient},
};

use crate::{CliError, CliResult, file_error, read_error, read_limited, write_line};

const USAGE: &str = "Usage: xrustcore probe route12 <address> <port> <stream.json|->\n\
    Probe the Route12 outbound's streamSettings JSON (use - for stdin).\n\
    Prints true for a confirmed silent cutoff, false otherwise (20 s budget).";

pub(super) fn help(args: &[OsString]) -> CliResult {
    match args {
        [] => write_line(USAGE),
        [command] if command == "route12" => write_line(USAGE),
        _ => Err(CliError::Usage(USAGE.into())),
    }
}

pub(super) fn run(args: &[OsString]) -> CliResult {
    match args {
        [command, rest @ ..] if command == "help" => return help(rest),
        [flag] | [_, flag] if flag == "-h" || flag == "--help" => {
            return Err(CliError::Usage(USAGE.into()));
        }
        _ => {}
    }
    let [command, address, port, path] = args else {
        return Err(CliError::Usage(USAGE.into()));
    };
    if command != "route12" {
        return Err(CliError::Usage(USAGE.into()));
    }
    let (Some(address), Some(port)) = (address.to_str(), port.to_str()) else {
        return Err(CliError::Usage(USAGE.into()));
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| CliError::Usage("probe port must be in 1..=65535".into()))?;
    let address = address.trim_start_matches('[').trim_end_matches(']');
    if address.is_empty() {
        return Err(CliError::Usage("probe address must not be empty".into()));
    }
    let destination = Destination::new(
        Network::Tcp,
        address.parse().map_err(failure)?,
        Port::new(port),
    )
    .map_err(failure)?;
    let label = path.to_string_lossy();
    let input = if path == "-" {
        read_limited(io::stdin().lock(), 2 << 20)
    } else {
        let file =
            File::open(path).map_err(|error| CliError::Failure(file_error(&label, &error)))?;
        read_limited(file, 2 << 20)
    }
    .map_err(|error| CliError::Failure(read_error(&label, &error)))?;
    let settings = parse_json(&input, true).map_err(failure)?;
    // Build through the same streamSettings schema as a configured outbound.
    let config = build_config(&ConfigValue::Json(json!({
        "outbounds": [{"protocol": "freedom", "streamSettings": settings}]
    })))
    .map_err(failure)?;
    let memory: MemoryStreamConfig = config
        .outbound
        .into_iter()
        .next()
        .and_then(|outbound| outbound.sender_settings)
        .ok_or_else(|| failure("missing outbound sender settings"))?
        .unpack::<xrustcore_proto::xray::app::proxyman::SenderConfig>()
        .map_err(failure)?
        .stream_settings
        .ok_or_else(|| failure("missing streamSettings"))?
        .try_into()
        .map_err(failure)?;
    if memory.dialer_proxy().is_some_and(|tag| !tag.is_empty()) {
        return Err(failure(
            "probe requires a physical outbound without dialerProxy",
        ));
    }
    let plan = ClientPlan::new(&memory, &destination).map_err(failure)?;
    if plan.config().route12.is_none() {
        return Err(failure("probe requires chimeraSettings.route12"));
    }
    let ctx = DialContext::new(destination, Arc::new(memory), CancellationToken::new());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    let result = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let client = HttpClient::prepare(&ctx).await.map_err(failure)?;
            Ok(client.probe_route12(&ctx.cancel).await)
        })
        .await
        .unwrap_or(Ok(false))
    })?;
    runtime.shutdown_background();
    write_line(result)
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::Failure(format!("route12 probe: {error}"))
}
