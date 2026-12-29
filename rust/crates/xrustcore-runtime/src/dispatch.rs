use std::{collections::HashMap, io, sync::Arc};

use xrustcore_apps::log::{AccessRecord, AccessStatus, Logger};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination, Port};
use xrustcore_proxy::{BoxStream, Connector, DirectConnector, ProxyError};
use xrustcore_router::{RouteContext, Router};
use xrustcore_session::Inbound;

use crate::stats::Traffic;

pub(crate) enum OutboundHandler {
    Freedom {
        address: Option<Address>,
        port: Port,
    },
    Blackhole,
}

pub(crate) struct Outbound {
    pub(crate) tag: String,
    pub(crate) handler: OutboundHandler,
    pub(crate) traffic: Traffic,
}

pub(crate) struct Dispatcher {
    outbounds: Vec<Outbound>,
    tags: HashMap<String, usize>,
    router: Option<Router>,
    direct: DirectConnector,
}

impl Dispatcher {
    pub(crate) fn new(
        outbounds: Vec<Outbound>,
        tags: HashMap<String, usize>,
        router: Option<Router>,
    ) -> Self {
        Self {
            outbounds,
            tags,
            router,
            direct: DirectConnector::default(),
        }
    }

    fn select(&self, context: &RouteContext<'_>) -> Option<&Outbound> {
        let route = self
            .router
            .as_ref()
            .map(|router| router.match_route(context));
        match route {
            Some(route) if !route.used_default => self
                .tags
                .get(route.outbound_tag)
                .and_then(|&index| self.outbounds.get(index)),
            _ => self.outbounds.first(),
        }
    }
}

pub(crate) struct RoutedConnector {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) inbound: Inbound,
    pub(crate) logger: Arc<Logger>,
}

#[async_trait]
impl Connector for RoutedConnector {
    async fn connect(&self, mut target: Destination) -> Result<BoxStream, ProxyError> {
        let context = RouteContext {
            inbound: Some(&self.inbound),
            ..RouteContext::default()
        }
        .with_target(&target);
        let outbound = self
            .dispatcher
            .select(&context)
            .ok_or_else(|| io::Error::other("no outbound selected"))?;
        let result = match &outbound.handler {
            OutboundHandler::Blackhole => {
                self.log(&target, outbound, AccessStatus::Rejected, Some("blackhole"));
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by blackhole outbound",
                )
                .into());
            }
            OutboundHandler::Freedom { address, port } => {
                self.log(&target, outbound, AccessStatus::Accepted, None);
                if let Some(address) = address {
                    target.address = address.clone();
                }
                if port.get() != 0 {
                    target.port = *port;
                }
                self.dispatcher.direct.connect(target).await?
            }
        };
        Ok(outbound.traffic.wrap(result))
    }
}

impl RoutedConnector {
    fn log(
        &self,
        target: &Destination,
        outbound: &Outbound,
        status: AccessStatus,
        reason: Option<&str>,
    ) {
        let from = self
            .inbound
            .source
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let _ = self.logger.access(&AccessRecord {
            from: &from,
            to: &target.to_string(),
            status,
            reason,
            detour: Some(&format!("{} -> {}", self.inbound.tag, outbound.tag)),
            email: None,
        });
    }
}
