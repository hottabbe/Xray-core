use std::{pin::Pin, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};
use tokio_stream::Stream;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status, async_trait};
use xrustcore_proto::{Name, xray::app::router};

use crate::{
    ApiResult, RoutingStatsChannel, proto_error, routing::routing_service_server::RoutingService,
    routing::*,
};

/// Operates on the runtime's routing table. Return the complete route from
/// `test_route`; publication and per-subscriber projections happen afterwards.
#[async_trait]
pub trait RoutingBackend: Send + Sync {
    async fn test_route(&self, _context: RoutingContext) -> ApiResult<RoutingContext> {
        Err(Status::unimplemented("TestRoute not enabled"))
    }

    /// `target_ips` indicates whether DNS-backed target addresses will be read
    /// from the result, independently of any lookups needed to match a rule.
    async fn test_route_with_projection(
        &self,
        context: RoutingContext,
        _target_ips: bool,
    ) -> ApiResult<RoutingContext> {
        self.test_route(context).await
    }

    async fn get_balancer_info(&self, _tag: &str) -> ApiResult<BalancerMsg> {
        Err(Status::unimplemented("GetBalancerInfo not enabled"))
    }

    /// An empty target clears the override.
    async fn override_balancer_target(&self, _tag: &str, _target: &str) -> ApiResult<()> {
        Err(Status::unimplemented("OverrideBalancerTarget not enabled"))
    }

    async fn add_rule(&self, _config: router::Config, _append: bool) -> ApiResult<()> {
        Err(Status::unimplemented("AddRule not enabled"))
    }

    async fn remove_rule(&self, _tag: &str) -> ApiResult<()> {
        Err(Status::unimplemented("RemoveRule not enabled"))
    }

    async fn list_rules(&self) -> ApiResult<Vec<ListRuleItem>> {
        Err(Status::unimplemented("ListRule not enabled"))
    }
}

pub(crate) struct Routes {
    pub backend: Arc<dyn RoutingBackend>,
    pub events: Option<Arc<RoutingStatsChannel>>,
    pub shutdown: CancellationToken,
}

// app/router/command/config.go matches prefixes, including "user" for
// user_level. Compile only once per subscription, without retaining its input.
fn projection(selectors: &[String]) -> impl Fn(RoutingContext) -> RoutingContext + use<> {
    macro_rules! fields {
        ($($field:ident => $name:literal),+ $(,)?) => {{
            $(let $field = selected(selectors, $name);)+
            move |mut route: RoutingContext| {
                $(if !$field { route.$field = Default::default(); })+
                // VlessRoute is an input field, absent from the Go output map.
                route.vless_route = 0;
                route
            }
        }};
    }
    fields! {
        inbound_tag => "inbound", network => "network",
        source_i_ps => "ip_source", target_i_ps => "ip_target", local_i_ps => "ip_local",
        source_port => "port_source", target_port => "port_target", local_port => "port_local",
        target_domain => "domain", protocol => "protocol", user => "user",
        user_level => "user_level", attributes => "attributes",
        outbound_group_tags => "outbound_group", outbound_tag => "outbound",
    }
}

fn selected(selectors: &[String], name: &str) -> bool {
    selectors.is_empty() || selectors.iter().any(|selector| name.starts_with(selector))
}

// tonic enforces grpc-timeout only up to the response headers. A subscription
// must also expire after the headers, even if it is actively delivering events.
fn stream_timeout(request: &Request<SubscribeRoutingStatsRequest>) -> Option<Duration> {
    let value = request.metadata().get("grpc-timeout")?.to_str().ok()?;
    let (unit, digits) = value.as_bytes().split_last()?;
    if digits.len() > 8 {
        return None;
    }
    let n: u64 = str::from_utf8(digits).ok()?.parse().ok()?;
    match unit {
        b'H' => Some(Duration::from_secs(n * 3600)),
        b'M' => Some(Duration::from_secs(n * 60)),
        b'S' => Some(Duration::from_secs(n)),
        b'm' => Some(Duration::from_millis(n)),
        b'u' => Some(Duration::from_micros(n)),
        b'n' => Some(Duration::from_nanos(n)),
        _ => None,
    }
}

#[async_trait]
impl RoutingService for Routes {
    type SubscribeRoutingStatsStream =
        Pin<Box<dyn Stream<Item = ApiResult<RoutingContext>> + Send>>;

    async fn subscribe_routing_stats(
        &self,
        request: Request<SubscribeRoutingStatsRequest>,
    ) -> ApiResult<Response<Self::SubscribeRoutingStatsStream>> {
        let events = self.events.as_ref().ok_or_else(|| {
            Status::unknown("app/router/command: Routing statistics not enabled.")
        })?;
        let select = projection(&request.get_ref().field_selectors);
        let routes = events.subscribe()?.map(move |route| Ok(select(route)));
        let stop = self.shutdown.clone().cancelled_owned();
        let stream: Self::SubscribeRoutingStatsStream = match stream_timeout(&request) {
            None => Box::pin(routes.take_until(stop)),
            Some(duration) => {
                let timer = tokio::time::sleep(duration);
                let deadline = stream::once(async move {
                    timer.await;
                    Err(Status::deadline_exceeded("context deadline exceeded"))
                });
                Box::pin(stream::select(routes, deadline).take_until(stop))
            }
        };
        Ok(Response::new(stream))
    }

    async fn test_route(
        &self,
        request: Request<TestRouteRequest>,
    ) -> ApiResult<Response<RoutingContext>> {
        let req = request.into_inner();
        let mut context = req
            .routing_context
            .ok_or_else(|| Status::unknown("app/router/command: Invalid routing request."))?;
        // Go casts these API fields to uint16 in AsRoutingContext. IP byte
        // strings survive projection even when they cannot match a CIDR.
        context.source_port = u32::from(context.source_port as u16);
        context.target_port = u32::from(context.target_port as u16);
        context.local_port = u32::from(context.local_port as u16);
        context.user_level = u32::from(context.user_level as u16);
        context.vless_route = u32::from(context.vless_route as u16);
        context.outbound_tag.clear();
        context.outbound_group_tags.clear();
        let target_ips = selected(&req.field_selectors, "ip_target")
            || req.publish_result && self.events.is_some();
        let route = self
            .backend
            .test_route_with_projection(context, target_ips)
            .await?;
        if req.publish_result
            && let Some(events) = &self.events
        {
            // Go's four-second publish context outlives the initiating RPC,
            // but a blocking channel delays the response until ingress accepts.
            let (events, published) = (events.clone(), route.clone());
            let _ = tokio::spawn(async move {
                events.publish(published, Duration::from_secs(4)).await;
            })
            .await;
        }
        Ok(Response::new(projection(&req.field_selectors)(route)))
    }

    async fn get_balancer_info(
        &self,
        request: Request<GetBalancerInfoRequest>,
    ) -> ApiResult<Response<GetBalancerInfoResponse>> {
        let balancer = self
            .backend
            .get_balancer_info(&request.get_ref().tag)
            .await?;
        Ok(Response::new(GetBalancerInfoResponse {
            balancer: Some(balancer),
        }))
    }

    async fn override_balancer_target(
        &self,
        request: Request<OverrideBalancerTargetRequest>,
    ) -> ApiResult<Response<OverrideBalancerTargetResponse>> {
        let req = request.into_inner();
        self.backend
            .override_balancer_target(&req.balancer_tag, &req.target)
            .await?;
        Ok(Response::new(OverrideBalancerTargetResponse {}))
    }

    async fn add_rule(
        &self,
        request: Request<AddRuleRequest>,
    ) -> ApiResult<Response<AddRuleResponse>> {
        let req = request.into_inner();
        let config = req
            .config
            .ok_or_else(|| Status::unknown("proto: not found"))?;
        if config.r#type != router::Config::full_name() {
            config
                .unpack_dynamic()
                .map_err(|error| Status::unknown(proto_error(error)))?;
            return Err(Status::unknown("app/router: AddRule: config type error"));
        }
        let config = config
            .unpack::<router::Config>()
            .map_err(|error| Status::unknown(proto_error(error)))?;
        self.backend.add_rule(config, req.should_append).await?;
        Ok(Response::new(AddRuleResponse {}))
    }

    async fn remove_rule(
        &self,
        request: Request<RemoveRuleRequest>,
    ) -> ApiResult<Response<RemoveRuleResponse>> {
        let tag = request.into_inner().rule_tag;
        self.backend.remove_rule(&tag).await?;
        Ok(Response::new(RemoveRuleResponse {}))
    }

    async fn list_rule(
        &self,
        _: Request<ListRuleRequest>,
    ) -> ApiResult<Response<ListRuleResponse>> {
        let rules = self.backend.list_rules().await?;
        Ok(Response::new(ListRuleResponse { rules }))
    }
}
