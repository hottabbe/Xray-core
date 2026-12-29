use std::{collections::HashMap, io, sync::Arc};

use xrustcore_apps::log::{AccessRecord, AccessStatus, Logger};
use xrustcore_core::async_trait;
use xrustcore_dns::{DnsClient, DomainStrategy as Query};
use xrustcore_net::{Address, Destination, Port};
use xrustcore_proto::xray::{
    app::router::config::DomainStrategy as RoutingStrategy, transport::internet::DomainStrategy,
};
use xrustcore_proxy::{BoxStream, Connector, DirectConnector, ProxyError};
use xrustcore_router::{RouteContext, Router};
use xrustcore_session::Inbound;

use crate::stats::Traffic;

pub(crate) enum OutboundHandler {
    Freedom {
        address: Option<Address>,
        port: Port,
        strategy: DomainStrategy,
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
    router: Option<(Router, RoutingStrategy)>,
    dns: DnsClient,
    direct: DirectConnector,
}

impl Dispatcher {
    pub(crate) fn new(
        outbounds: Vec<Outbound>,
        tags: HashMap<String, usize>,
        router: Option<(Router, RoutingStrategy)>,
        dns: DnsClient,
    ) -> Self {
        Self {
            outbounds,
            tags,
            router,
            dns,
            direct: DirectConnector::default(),
        }
    }

    async fn select(&self, context: RouteContext<'_>) -> Option<&Outbound> {
        let Some((router, strategy)) = &self.router else {
            return self.outbounds.first();
        };
        let route = match (strategy, context.domain()) {
            (RoutingStrategy::IpOnDemand, Some(domain)) => {
                router
                    .match_route_on_demand(context, || async {
                        self.dns.resolve_ip(domain).await.ok()
                    })
                    .await
            }
            (RoutingStrategy::IpIfNonMatch, Some(domain)) => {
                let first = router.match_route(&context);
                if first.rule_index.is_some() {
                    first
                } else {
                    router
                        .match_route_on_demand(context, || async {
                            self.dns.resolve_ip(domain).await.ok()
                        })
                        .await
                }
            }
            _ => router.match_route(&context),
        };
        if route.used_default {
            self.outbounds.first()
        } else {
            self.tags
                .get(route.outbound_tag)
                .and_then(|&index| self.outbounds.get(index))
        }
    }

    async fn resolve_freedom(
        &self,
        target: &mut Destination,
        strategy: DomainStrategy,
    ) -> io::Result<()> {
        use DomainStrategy::*;
        let Address::Domain(name) = &target.address else {
            return Ok(());
        };
        let (preferred, fallback) = match strategy {
            AsIs => return Ok(()),
            UseIp | ForceIp => (Query::UseIP, None),
            UseIp4 | ForceIp4 => (Query::UseIPv4, None),
            UseIp6 | ForceIp6 => (Query::UseIPv6, None),
            UseIp46 | ForceIp46 => (Query::UseIPv4, Some(Query::UseIPv6)),
            UseIp64 | ForceIp64 => (Query::UseIPv6, Some(Query::UseIPv4)),
        };
        let mut result = self.dns.resolve_ip_restricted(name, preferred).await;
        if result.is_err()
            && let Some(fallback) = fallback
        {
            result = self.dns.resolve_ip_restricted(name, fallback).await;
        }
        match result {
            Ok(ips) => {
                if let Some(&ip) = ips.first() {
                    target.address = Address::from(ip);
                }
            }
            Err(error)
                if matches!(
                    strategy,
                    ForceIp | ForceIp4 | ForceIp6 | ForceIp46 | ForceIp64
                ) =>
            {
                return Err(io::Error::other(error));
            }
            Err(_) => {} // UseIP strategies fall back to the system dialer.
        }
        Ok(())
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
            .select(context)
            .await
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
            OutboundHandler::Freedom {
                address,
                port,
                strategy,
            } => {
                self.log(&target, outbound, AccessStatus::Accepted, None);
                if let Some(address) = address {
                    target.address = address.clone();
                }
                if port.get() != 0 {
                    target.port = *port;
                }
                self.dispatcher
                    .resolve_freedom(&mut target, *strategy)
                    .await?;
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
