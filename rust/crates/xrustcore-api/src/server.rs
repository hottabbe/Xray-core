use std::{
    future::{Future, pending},
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use futures_util::StreamExt;
use http_body_util::{BodyStream, StreamBody};
use thiserror::Error;
use tokio::{net::TcpListener, sync::broadcast};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::{
    Request, Response, async_trait,
    body::Body,
    server::NamedService,
    service::{LayerExt, Routes},
    transport::Server,
};
use tonic_reflection::{pb, server as reflection};
use tower::{Service, util::MapRequestLayer};
use xrustcore_proto::{FILE_DESCRIPTOR_SET, xray::core::app::observatory::ObservationResult};

use crate::{
    ApiResult, HandlerBackend, RoutingBackend, StatsBackend,
    handler::handler_service_server::HandlerServiceServer,
    handlers::Handlers,
    logger::{
        logger_service_server::{LoggerService, LoggerServiceServer},
        *,
    },
    observatory::{
        observatory_service_server::{ObservatoryService, ObservatoryServiceServer},
        *,
    },
    routes,
    routing::{RoutingContext, routing_service_server::RoutingServiceServer},
    statistics::Statistics,
    stats::stats_service_server::StatsServiceServer,
};

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("building gRPC reflection: {0}")]
    Reflection(#[from] reflection::Error),
    #[error("serving management API: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// A runtime may pass an async callback, e.g. `Arc::new(|| async { Ok(()) })`.
#[async_trait]
pub trait LoggerBackend: Send + Sync {
    async fn restart_logger(&self) -> ApiResult<()>;
}

#[async_trait]
impl<F, Fut> LoggerBackend for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = ApiResult<()>> + Send,
{
    async fn restart_logger(&self) -> ApiResult<()> {
        self().await
    }
}

struct Logger(Arc<dyn LoggerBackend>);

#[async_trait]
impl LoggerService for Logger {
    async fn restart_logger(
        &self,
        _: Request<RestartLoggerRequest>,
    ) -> ApiResult<Response<RestartLoggerResponse>> {
        self.0.restart_logger().await?;
        Ok(Response::new(RestartLoggerResponse {}))
    }
}

#[async_trait]
pub trait ObservatoryBackend: Send + Sync {
    async fn outbound_status(&self) -> ApiResult<ObservationResult>;
}

#[async_trait]
impl<F, Fut> ObservatoryBackend for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = ApiResult<ObservationResult>> + Send,
{
    async fn outbound_status(&self) -> ApiResult<ObservationResult> {
        self().await
    }
}

struct Observatory(Arc<dyn ObservatoryBackend>);

#[async_trait]
impl ObservatoryService for Observatory {
    async fn get_outbound_status(
        &self,
        _: Request<GetOutboundStatusRequest>,
    ) -> ApiResult<Response<GetOutboundStatusResponse>> {
        let status = self.0.outbound_status().await?;
        Ok(Response::new(GetOutboundStatusResponse {
            status: Some(status),
        }))
    }
}

// Go registers four additional service names for older clients. tonic
// dispatches on the full path a second time inside each generated server.
#[derive(Clone)]
struct Legacy<S>(S);

impl NamedService for Legacy<HandlerServiceServer<Handlers>> {
    const NAME: &'static str = "v2ray.core.app.proxyman.command.HandlerService";
}
impl NamedService for Legacy<StatsServiceServer<Statistics>> {
    const NAME: &'static str = "v2ray.core.app.stats.command.StatsService";
}
impl NamedService for Legacy<RoutingServiceServer<routes::Routes>> {
    const NAME: &'static str = "v2ray.core.app.router.command.RoutingService";
}
impl NamedService for Legacy<LoggerServiceServer<Logger>> {
    const NAME: &'static str = "v2ray.core.app.log.command.LoggerService";
}

impl<S, B> Service<http::Request<B>> for Legacy<S>
where
    S: Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        if let Some(path) = req.uri().path().strip_prefix("/v2ray.core.")
            && let Ok(uri) = format!("/xray.{path}").parse()
        {
            *req.uri_mut() = uri;
        }
        self.0.call(req)
    }
}

/// Register just the services enabled by the instance. `None` leaves an RPC
/// unregistered (gRPC Unimplemented), including in the reflection service list.
///
/// ```
/// # use std::sync::Arc;
/// # use tokio::net::TcpListener;
/// # use xrustcore_apps::stats::StatsRegistry;
/// # use xrustcore_api::{ApiServer, ServerError};
/// # async fn run(listener: TcpListener, stop: impl Future<Output = ()>) -> Result<(), ServerError> {
/// let server = ApiServer {
///     stats: Some(Arc::new(StatsRegistry::new())),
///     logger: Some(Arc::new(|| async { Ok(()) })),
///     ..ApiServer::default()
/// };
/// server.serve_with_shutdown(listener, stop).await
/// # }
/// ```
#[derive(Clone)]
pub struct ApiServer {
    pub handlers: Option<Arc<dyn HandlerBackend>>,
    pub stats: Option<Arc<dyn StatsBackend>>,
    pub routing: Option<Arc<dyn RoutingBackend>>,
    /// Optional bounded channel shared with the dispatcher. Disabled by default,
    /// as in the Go commander. Subscribers are independent of TestRoute callers.
    pub routing_stats: Option<broadcast::Sender<RoutingContext>>,
    pub logger: Option<Arc<dyn LoggerBackend>>,
    pub observatory: Option<Arc<dyn ObservatoryBackend>>,
    /// Both v1 and v1alpha. Set from `ReflectionConfig` when wiring a commander.
    pub reflection: bool,
}

impl Default for ApiServer {
    fn default() -> Self {
        Self {
            handlers: None,
            stats: None,
            routing: None,
            routing_stats: None,
            logger: None,
            observatory: None,
            reflection: true,
        }
    }
}

impl ApiServer {
    /// Build routes for a custom tonic transport (e.g. Unix or tagged inbound).
    /// Cancel `shutdown` to drain routing subscriptions and reflection streams.
    pub fn routes(self, shutdown: CancellationToken) -> Result<Routes, ServerError> {
        let mut routes = Routes::builder();
        let mut names = Vec::new();
        // Stop reading request bodies during shutdown. This includes idle
        // bidirectional reflection streams and incomplete unary requests.
        let drain = {
            let shutdown = shutdown.clone();
            MapRequestLayer::new(move |req: http::Request<Body>| {
                req.map(|body| {
                    let frames =
                        BodyStream::new(body).take_until(shutdown.clone().cancelled_owned());
                    Body::new(StreamBody::new(frames))
                })
            })
        };
        fn name<S: NamedService>(_: &S) -> &'static str {
            S::NAME
        }
        macro_rules! register {
            (legacy, $service:expr) => {{
                let service = $service;
                register!(Legacy(service.clone()));
                register!(service);
            }};
            ($service:expr) => {{
                let service = $service;
                names.push(name(&service));
                routes.add_service(drain.clone().named_layer(service));
            }};
        }
        if let Some(backend) = self.handlers {
            register!(legacy, HandlerServiceServer::new(Handlers(backend)));
        }
        if let Some(backend) = self.stats {
            register!(
                legacy,
                StatsServiceServer::new(Statistics {
                    backend,
                    started: Instant::now()
                })
            );
        }
        if let Some(backend) = self.routing {
            register!(
                legacy,
                RoutingServiceServer::new(routes::Routes {
                    backend,
                    events: self.routing_stats,
                    shutdown: shutdown.clone()
                })
            );
        }
        if let Some(backend) = self.logger {
            register!(legacy, LoggerServiceServer::new(Logger(backend)));
        }
        if let Some(backend) = self.observatory {
            register!(ObservatoryServiceServer::new(Observatory(backend)));
        }
        if self.reflection {
            // The complete Xray descriptor set also describes the transport
            // tunnel. Advertise only RPCs actually mounted on this listener.
            let builder = || {
                let mut builder = reflection::Builder::configure()
                    .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
                    .include_reflection_service(false)
                    .register_encoded_file_descriptor_set(pb::v1::FILE_DESCRIPTOR_SET)
                    .register_encoded_file_descriptor_set(pb::v1alpha::FILE_DESCRIPTOR_SET)
                    .with_service_name("grpc.reflection.v1.ServerReflection")
                    .with_service_name("grpc.reflection.v1alpha.ServerReflection");
                for &name in &names {
                    builder = builder.with_service_name(name);
                }
                builder
            };
            routes.add_service(drain.clone().named_layer(builder().build_v1()?));
            routes.add_service(drain.named_layer(builder().build_v1alpha()?));
        }
        Ok(routes.routes())
    }

    pub async fn serve(self, listener: TcpListener) -> Result<(), ServerError> {
        self.serve_with_shutdown(listener, pending()).await
    }

    /// Stop accepting on `signal`, close subscriptions, and drain pending RPCs.
    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        signal: impl Future<Output = ()>,
    ) -> Result<(), ServerError> {
        let shutdown = CancellationToken::new();
        let routes = self.routes(shutdown.clone())?;
        Server::builder()
            .add_routes(routes)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                signal.await;
                shutdown.cancel();
            })
            .await?;
        Ok(())
    }
}
