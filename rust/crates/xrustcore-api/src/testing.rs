//! In-memory test fixture for gRPC and CLI tests (`test-backend` feature).
//! Never binds proxies. Users are those added via AlterInbound. Routing can
//! exercise inbound-tag selection and overrides, not evaluate live traffic.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

use tokio::sync::Mutex;
use tonic::{Status, async_trait};
use xrustcore_apps::stats::StatsRegistry;
use xrustcore_proto::xray::{
    app::router::{self, routing_rule::TargetTag},
    common::protocol::User,
    core::{InboundHandlerConfig, OutboundHandlerConfig},
};

use crate::{
    ApiResult, ApiServer, HandlerBackend, OnlineUsers, RoutingBackend, StatsBackend,
    routing::{BalancerMsg, ListRuleItem, OverrideInfo, PrincipleTargetInfo, RoutingContext},
};

#[derive(Default)]
struct Inbound {
    config: InboundHandlerConfig,
    users: BTreeMap<String, User>,
}

#[derive(Default)]
struct Table {
    rules: Vec<router::RoutingRule>,
    balancers: BTreeMap<String, BalancerMsg>,
}

#[derive(Default)]
pub struct MemoryBackend {
    pub counters: StatsRegistry,
    pub online: Mutex<OnlineUsers>,
    inbounds: Mutex<BTreeMap<String, Inbound>>,
    outbounds: Mutex<BTreeMap<String, OutboundHandlerConfig>>,
    routing: Mutex<Table>,
}

impl MemoryBackend {
    pub fn server(self: &Arc<Self>) -> ApiServer {
        ApiServer {
            handlers: Some(self.clone()),
            stats: Some(self.clone()),
            routing: Some(self.clone()),
            ..Default::default()
        }
    }
}

#[async_trait]
impl StatsBackend for MemoryBackend {
    fn counters(&self) -> &StatsRegistry {
        &self.counters
    }

    async fn online(&self, _: Option<&str>) -> ApiResult<OnlineUsers> {
        Ok(self.online.lock().await.clone())
    }
}

fn insert<T>(entry: Entry<'_, String, T>, value: T) -> ApiResult<()> {
    match entry {
        Entry::Occupied(_) => Err(Status::already_exists("duplicate tag or email")),
        Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
    }
}

fn missing() -> Status {
    Status::not_found("handler not found")
}

#[async_trait]
impl HandlerBackend for MemoryBackend {
    async fn add_inbound(&self, config: InboundHandlerConfig) -> ApiResult<()> {
        let mut inbounds = self.inbounds.lock().await;
        insert(
            inbounds.entry(config.tag.clone()),
            Inbound {
                config,
                ..Default::default()
            },
        )
    }

    async fn remove_inbound(&self, tag: &str) -> ApiResult<()> {
        self.inbounds
            .lock()
            .await
            .remove(tag)
            .map(drop)
            .ok_or_else(missing)
    }

    async fn list_inbounds(&self, _: bool) -> ApiResult<Vec<InboundHandlerConfig>> {
        Ok(self
            .inbounds
            .lock()
            .await
            .values()
            .map(|i| i.config.clone())
            .collect())
    }

    async fn add_user(&self, tag: &str, user: User) -> ApiResult<()> {
        let mut inbounds = self.inbounds.lock().await;
        let inbound = inbounds.get_mut(tag).ok_or_else(missing)?;
        insert(inbound.users.entry(user.email.clone()), user)
    }

    async fn remove_user(&self, tag: &str, email: &str) -> ApiResult<()> {
        let mut inbounds = self.inbounds.lock().await;
        let inbound = inbounds.get_mut(tag).ok_or_else(missing)?;
        inbound
            .users
            .remove(email)
            .map(drop)
            .ok_or_else(|| Status::not_found("user not found"))
    }

    async fn inbound_users(&self, tag: &str, email: &str) -> ApiResult<Vec<User>> {
        let inbounds = self.inbounds.lock().await;
        let inbound = inbounds.get(tag).ok_or_else(missing)?;
        if email.is_empty() {
            Ok(inbound.users.values().cloned().collect())
        } else {
            Ok(inbound.users.get(email).cloned().into_iter().collect())
        }
    }

    async fn add_outbound(&self, config: OutboundHandlerConfig) -> ApiResult<()> {
        insert(
            self.outbounds.lock().await.entry(config.tag.clone()),
            config,
        )
    }

    async fn remove_outbound(&self, tag: &str) -> ApiResult<()> {
        self.outbounds
            .lock()
            .await
            .remove(tag)
            .map(drop)
            .ok_or_else(missing)
    }

    async fn list_outbounds(&self) -> ApiResult<Vec<OutboundHandlerConfig>> {
        Ok(self.outbounds.lock().await.values().cloned().collect())
    }
}

#[async_trait]
impl RoutingBackend for MemoryBackend {
    async fn add_rule(&self, config: router::Config, append: bool) -> ApiResult<()> {
        let mut table = self.routing.lock().await;
        if !append {
            *table = Table::default();
        }
        table.rules.extend(config.rule);
        for rule in config.balancing_rule {
            table.balancers.insert(
                rule.tag,
                BalancerMsg {
                    r#override: Some(OverrideInfo::default()),
                    principle_target: Some(PrincipleTargetInfo {
                        tag: rule.outbound_selector,
                    }),
                },
            );
        }
        Ok(())
    }

    async fn remove_rule(&self, tag: &str) -> ApiResult<()> {
        if tag.is_empty() {
            return Err(Status::unknown("app/router: empty tag name!"));
        }
        self.routing
            .lock()
            .await
            .rules
            .retain(|rule| rule.rule_tag != tag);
        Ok(())
    }

    async fn list_rules(&self) -> ApiResult<Vec<ListRuleItem>> {
        Ok(self
            .routing
            .lock()
            .await
            .rules
            .iter()
            .map(|r| ListRuleItem {
                rule_tag: r.rule_tag.clone(),
                tag: match &r.target_tag {
                    Some(TargetTag::Tag(tag)) => tag.clone(),
                    _ => String::new(),
                },
            })
            .collect())
    }

    async fn test_route(&self, mut context: RoutingContext) -> ApiResult<RoutingContext> {
        let table = self.routing.lock().await;
        let target = table
            .rules
            .iter()
            .find(|r| r.inbound_tag.contains(&context.inbound_tag))
            .and_then(|r| r.target_tag.as_ref());
        match target {
            Some(TargetTag::Tag(tag)) => context.outbound_tag.clone_from(tag),
            Some(TargetTag::BalancingTag(tag)) => {
                context.outbound_group_tags.push(tag.clone());
                context.outbound_tag = table
                    .balancers
                    .get(tag)
                    .and_then(|b| b.r#override.as_ref())
                    .map(|o| o.target.clone())
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| Status::not_found("no override"))?;
            }
            None => return Err(Status::not_found("no matching route")),
        }
        Ok(context)
    }

    async fn get_balancer_info(&self, tag: &str) -> ApiResult<BalancerMsg> {
        self.routing
            .lock()
            .await
            .balancers
            .get(tag)
            .cloned()
            .ok_or_else(|| Status::unknown("app/router: cannot find tag"))
    }

    async fn override_balancer_target(&self, tag: &str, target: &str) -> ApiResult<()> {
        let mut table = self.routing.lock().await;
        let balancer = table
            .balancers
            .get_mut(tag)
            .ok_or_else(|| Status::unknown("app/router: cannot find tag"))?;
        balancer.r#override = Some(OverrideInfo {
            target: target.into(),
        });
        Ok(())
    }
}
