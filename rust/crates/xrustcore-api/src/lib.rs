//! Xray management gRPC, independent of the proxy runtime and tunnel transport.
//! Each module contains the original `xrustcore-proto` messages and both stubs.

mod client;
mod handlers;
mod routes;
mod routing_stats;
mod server;
mod statistics;

#[cfg(any(test, feature = "test-backend"))]
pub mod testing;
#[cfg(test)]
mod tests;

pub use client::ApiClient;
pub use handlers::HandlerBackend;
pub use routes::RoutingBackend;
pub use routing_stats::{RoutingStatsChannel, RoutingStatsConfig};
pub use server::{ApiServer, LoggerBackend, ObservatoryBackend, ServerError};
pub use statistics::{OnlineUsers, StatsBackend};
pub use tonic;

/// Backend errors are returned to the caller as-is. Use gRPC status codes
/// and avoid including credentials or raw configurations in errors.
pub type ApiResult<T> = Result<T, tonic::Status>;

fn proto_error(error: xrustcore_proto::TypedMessageError) -> &'static str {
    match error {
        xrustcore_proto::TypedMessageError::UnknownType(_) => "proto: not found",
        _ => "proto: cannot parse invalid wire-format data",
    }
}

pub mod handler {
    pub use xrustcore_proto::xray::app::proxyman::command::*;
    tonic::include_proto!("xray.app.proxyman.command");
}

pub mod stats {
    pub use xrustcore_proto::xray::app::stats::command::*;
    tonic::include_proto!("xray.app.stats.command");
}

pub mod routing {
    pub use xrustcore_proto::xray::app::router::command::*;
    tonic::include_proto!("xray.app.router.command");
}

pub mod logger {
    pub use xrustcore_proto::xray::app::log::command::*;
    tonic::include_proto!("xray.app.log.command");
}

pub mod observatory {
    pub use xrustcore_proto::xray::core::app::observatory::command::*;
    tonic::include_proto!("xray.core.app.observatory.command");
}
