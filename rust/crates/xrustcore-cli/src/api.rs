//! `xray api`: one plaintext channel and a single timeout budget per invocation.

use std::ffi::OsString;

use tokio::{
    runtime::Builder,
    time::{Instant, timeout_at},
};
use xrustcore_api::{
    ApiClient, ApiResult,
    handler::*,
    logger::RestartLoggerRequest,
    observatory::GetOutboundStatusRequest,
    routing::*,
    stats::*,
    tonic::{Code, Status},
};
use xrustcore_proto::{Name, TypedMessage};

use crate::{CliError, CliResult, reflect, write_line};

// Keep the generated clients' exact request/response types, including on
// batch commands where some RPC errors are printed and processing continues.
macro_rules! call {
    ($api:ident, $service:ident.$method:ident($input:expr)) => {{
        let request = $api.request($input);
        $api.$service
            .$method(request)
            .await
            .map(|response| response.into_inner())
    }};
}

mod changes;
mod flags;
use flags::Options;
pub(super) use flags::help;

pub(super) fn run(args: &[OsString]) -> CliResult {
    if let [cmd, rest @ ..] = args
        && cmd == "help"
    {
        return help(rest);
    }
    let opts = Options::parse(args)?;
    let inputs = changes::load(&opts)?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Failure(e.to_string()))?;
    runtime.block_on(async {
        let start = Instant::now();
        let mut api = ApiClient::connect(opts.server, opts.timeout)
            .await
            .map_err(|_| CliError::Failure(format!("failed to dial {}", opts.server)))?;
        // grpc-timeout bounds each server handler, but does not by itself
        // bound response bodies or multiple RPCs sharing the same context.
        timeout_at(start + opts.timeout, execute(&mut api, opts, inputs))
            .await
            .map_err(|_| {
                CliError::Failure(
                    "rpc error: code = DeadlineExceeded desc = context deadline exceeded".into(),
                )
            })?
    })
}

fn rpc_error(status: Status) -> String {
    let code = match status.code() {
        Code::Cancelled => "Canceled".into(),
        code => format!("{code:?}"),
    };
    format!("rpc error: code = {code} desc = {}", status.message())
}

fn failure(action: &str, status: Status) -> CliError {
    CliError::Failure(format!("failed to {action}: {}", rpc_error(status)))
}

fn json<T: Name>(action: &str, result: ApiResult<T>) -> CliResult {
    let response = result.map_err(|e| failure(action, e))?;
    reflect::print(
        &TypedMessage::pack(&response),
        true,
        false,
        "error encode json",
    )
}

async fn execute(api: &mut ApiClient, opts: Options<'_>, inputs: changes::Inputs) -> CliResult {
    match opts.command {
        "stats" => json(
            "get stats",
            call!(
                api,
                stats.get_stats(GetStatsRequest {
                    name: opts.name.into(),
                    reset: opts.reset,
                })
            ),
        ),
        "statsquery" => json(
            "query stats",
            call!(
                api,
                stats.query_stats(QueryStatsRequest {
                    pattern: opts.pattern.into(),
                    reset: opts.reset,
                })
            ),
        ),
        "statssys" => json(
            "get sys stats",
            call!(api, stats.get_sys_stats(SysStatsRequest {})),
        ),
        "statsgetallonlineusers" => json(
            "get stats",
            call!(api, stats.get_all_online_users(GetAllOnlineUsersRequest {})),
        ),
        "statsonlineiplist" if opts.all => json(
            "get stats",
            call!(
                api,
                stats.get_users_stats(GetUsersStatsRequest {
                    include_traffic: opts.traffic,
                    reset: opts.reset,
                })
            ),
        ),
        "statsonline" | "statsonlineiplist" => {
            let request = GetStatsRequest {
                name: format!("user>>>{}>>>online", opts.email),
                reset: false,
            };
            if opts.command == "statsonline" {
                json("get stats", call!(api, stats.get_stats_online(request)))
            } else {
                json(
                    "get stats",
                    call!(api, stats.get_stats_online_ip_list(request)),
                )
            }
        }
        "restartlogger" => json(
            "restart logger",
            call!(api, logger.restart_logger(RestartLoggerRequest {})),
        ),
        "observatory" => json(
            "get outbound status",
            call!(
                api,
                observatory.get_outbound_status(GetOutboundStatusRequest {})
            ),
        ),
        "lsi" => json(
            "list inbounds",
            call!(
                api,
                handler.list_inbounds(ListInboundsRequest {
                    is_only_tags: opts.only_tags
                })
            ),
        ),
        "lso" => json(
            "list outbounds",
            call!(api, handler.list_outbounds(ListOutboundsRequest {})),
        ),
        "inbounduser" | "inboundusercount" => {
            let request = GetInboundUserRequest {
                tag: opts.tag.into(),
                email: opts.email.into(),
            };
            if opts.command == "inbounduser" {
                json(
                    "get inbound user",
                    call!(api, handler.get_inbound_users(request)),
                )
            } else {
                json(
                    "get inbound user count",
                    call!(api, handler.get_inbound_users_count(request)),
                )
            }
        }
        "lsrules" => json(
            "list rules",
            call!(api, routing.list_rule(ListRuleRequest {})),
        ),
        "bi" => {
            for tag in opts.args {
                let result = call!(
                    api,
                    routing.get_balancer_info(GetBalancerInfoRequest { tag })
                );
                if opts.json {
                    json("get health information", result)?;
                } else {
                    let info = result.map_err(|e| failure("get health information", e))?;
                    balancer_info(info.balancer.unwrap_or_default())?;
                }
            }
            Ok(())
        }
        "bo" => {
            let target = if opts.remove {
                String::new()
            } else {
                opts.args.into_iter().next().unwrap_or_default()
            };
            let request = OverrideBalancerTargetRequest {
                balancer_tag: opts.balancer.into(),
                target,
            };
            call!(api, routing.override_balancer_target(request))
                .map_err(|e| failure("perform balancer health checks", e))?;
            Ok(())
        }
        _ => changes::execute(api, opts, inputs).await,
    }
}

fn balancer_info(info: BalancerMsg) -> CliResult {
    if let Some(selected) = info.r#override {
        write_line("  - Selecting Override:")?;
        write_line(format_args!("    {:<4}{:<14}", 1, selected.target))?;
    }
    write_line("  - Selects:")?;
    if let Some(targets) = info.principle_target {
        for (i, tag) in targets.tag.iter().enumerate() {
            write_line(format_args!("    {:<4}{tag:<14}", i + 1))?;
        }
    }
    Ok(())
}
