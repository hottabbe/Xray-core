use std::time::Duration;

use tonic::{
    Request, Status,
    metadata::MetadataMap,
    transport::{Channel, Endpoint},
};

use crate::{
    ApiResult, handler::handler_service_client::HandlerServiceClient,
    logger::logger_service_client::LoggerServiceClient,
    observatory::observatory_service_client::ObservatoryServiceClient,
    routing::routing_service_client::RoutingServiceClient,
    stats::stats_service_client::StatsServiceClient,
};

/// All five clients share one HTTP/2 channel. Pass a `tonic::Request` directly
/// for per-call options or use `request` for the shared metadata and timeout.
///
/// ```
/// # use std::time::Duration;
/// # use xrustcore_api::{ApiClient, ApiResult, stats::QueryStatsRequest};
/// # async fn example() -> ApiResult<()> {
/// let mut api = ApiClient::connect("127.0.0.1:8080", Duration::from_secs(3)).await?;
/// api.metadata.insert("x-request-id", "demo".parse().unwrap());
/// let request = api.request(QueryStatsRequest::default());
/// let counters = api.stats.query_stats(request).await?.into_inner().stat;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct ApiClient {
    pub handler: HandlerServiceClient<Channel>,
    pub stats: StatsServiceClient<Channel>,
    pub routing: RoutingServiceClient<Channel>,
    pub logger: LoggerServiceClient<Channel>,
    pub observatory: ObservatoryServiceClient<Channel>,
    pub metadata: MetadataMap,
    timeout: Option<Duration>,
}

impl ApiClient {
    pub fn from_channel(channel: Channel) -> Self {
        Self {
            handler: HandlerServiceClient::new(channel.clone()),
            stats: StatsServiceClient::new(channel.clone()),
            routing: RoutingServiceClient::new(channel.clone()),
            logger: LoggerServiceClient::new(channel.clone()),
            observatory: ObservatoryServiceClient::new(channel),
            metadata: MetadataMap::new(),
            timeout: None,
        }
    }

    /// Connect to a plaintext `host:port`, `http://...` or `unix:...` endpoint.
    /// Bounds connection setup and the wait for each RPC's response headers.
    pub async fn connect(address: &str, timeout: Duration) -> ApiResult<Self> {
        // gRPC allows at most eight digits, with hours as the largest unit.
        if timeout > Duration::from_secs(99_999_999 * 3600) {
            return Err(Status::invalid_argument("gRPC timeout out of range"));
        }
        if timeout.is_zero() {
            return Err(Status::deadline_exceeded("connection deadline exceeded"));
        }
        let uri = if address.starts_with("http://") || address.starts_with("unix:") {
            address.to_owned()
        } else if address.contains("://") {
            return Err(Status::invalid_argument(
                "unsupported management endpoint scheme",
            ));
        } else {
            format!("http://{address}")
        };
        let endpoint = Endpoint::from_shared(uri)
            .map_err(|_| Status::invalid_argument("invalid management endpoint"))?
            .connect_timeout(timeout)
            .timeout(timeout);
        let channel = tokio::time::timeout(timeout, endpoint.connect())
            .await
            .map_err(|_| Status::deadline_exceeded("connection deadline exceeded"))?
            .map_err(|e| Status::unavailable(e.to_string()))?;
        let mut client = Self::from_channel(channel);
        client.timeout = Some(timeout);
        Ok(client)
    }

    pub fn request<T>(&self, message: T) -> Request<T> {
        let mut request = Request::new(message);
        *request.metadata_mut() = self.metadata.clone();
        if let Some(timeout) = self.timeout {
            request.set_timeout(timeout);
        }
        request
    }
}
