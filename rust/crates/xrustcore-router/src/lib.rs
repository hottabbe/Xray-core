//! Compile and evaluate ordered routing rules independently of the config schema.

mod balancer;
mod condition;
mod context;

use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::{borrow::Borrow, future::Future, net::IpAddr, sync::Arc};

use thiserror::Error;
use xrustcore_geodata::{DomainQuery, GeoData, OrderedDomains};

pub use balancer::{
    Balancer, BalancerConfig, HealthSnapshot, LeastLoadConfig, OutboundHealth, Strategy,
    StrategyCost,
};
pub use condition::{ConditionError, Conditions};
pub use context::RouteContext;

use condition::Condition;

#[derive(Clone, Debug, Default)]
pub struct RouterConfig {
    /// Known outbound tags in config order. The first is the implicit default.
    pub outbounds: Vec<String>,
    pub default_outbound: Option<String>,
    pub rules: Vec<RuleConfig>,
    pub balancers: Vec<BalancerConfig>,
}

#[derive(Clone, Debug, Default)]
pub struct RuleConfig {
    pub conditions: Conditions,
    pub outbound_tag: Option<String>,
    pub balancer_tag: Option<String>,
}

#[derive(Debug, Error)]
pub enum RouterError {
    #[error("router requires at least one outbound")]
    NoOutbounds,
    #[error("{0} tag must not be empty")]
    EmptyTag(&'static str),
    #[error("duplicate {kind} tag {tag:?}")]
    DuplicateTag { kind: &'static str, tag: String },
    #[error("unknown outbound tag {tag:?} referenced by {referenced_by}")]
    UnknownOutbound { tag: String, referenced_by: String },
    #[error("rule #{index} refers to unknown balancer {tag:?}")]
    UnknownBalancer { index: usize, tag: String },
    #[error("rule #{index} must specify exactly one of outboundTag or balancerTag")]
    RuleTarget { index: usize },
    #[error("could not compile rule #{index}: {source}")]
    RuleCondition {
        index: usize,
        #[source]
        source: ConditionError,
    },
    #[error("unknown balancing strategy {0:?}")]
    UnknownStrategy(String),
    #[error("invalid leastLoad cost pattern {pattern:?}: {source}")]
    InvalidCostPattern {
        pattern: String,
        source: regex::Error,
    },
}

/// Final route selected for dispatch. Tags are borrowed from the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteResult<'a> {
    pub outbound_tag: &'a str,
    /// Set if the winning rule used a balancer, even if it had no usable member.
    pub balancer_tag: Option<&'a str>,
    pub rule_index: Option<usize>,
    /// True if no rule matched, or the winning balancer did not return a tag.
    pub used_default: bool,
}

/// Shared, compiled routing table. Lookups only mutate round-robin cursors.
#[derive(Clone, Debug)]
pub struct Router {
    rules: Arc<[Rule]>,
    balancers: Arc<HashMap<String, Balancer>>,
    default_outbound: String,
    overrides: HashMap<String, String>,
}

#[derive(Debug)]
enum Rule {
    Single {
        index: usize,
        conditions: Vec<Condition>,
        target: Target,
    },
    Domains {
        index: usize,
        domains: Box<OrderedDomains>,
        targets: Vec<Target>,
    },
}

impl Rule {
    // Index contiguous literal-only runs. A DNS, live GeoSite, inverted or
    // mixed rule is always a boundary; its evaluation may have side effects.
    fn plan(compiled: Vec<(Vec<Condition>, Target)>) -> Vec<Self> {
        let mut input = compiled.into_iter();
        let mut result = Vec::new();
        let mut index = 0;
        while !input.as_slice().is_empty() {
            let literals = input.as_slice().iter().map_while(|(conditions, _)| {
                let [Condition::Domain(domains)] = conditions.as_slice() else {
                    return None;
                };
                domains.literals()
            });
            if literals.clone().take(4).count() == 4 {
                let mut count = 0;
                let mut domains = Box::<OrderedDomains>::default();
                for matcher in literals {
                    if !domains.push(matcher, count) {
                        break;
                    }
                    count += 1;
                }
                if count > 0 {
                    let targets = input
                        .by_ref()
                        .take(count)
                        .map(|(_, target)| target)
                        .collect();
                    result.push(Self::Domains {
                        index,
                        domains,
                        targets,
                    });
                    index += count;
                    continue;
                }
            }
            if let Some((conditions, target)) = input.next() {
                result.push(Self::Single {
                    index,
                    conditions,
                    target,
                });
                index += 1;
            }
        }
        result
    }

    /// Return the original index, remaining conditions and target. Indexed
    /// rules have already satisfied their sole condition at this point.
    fn candidate(&self, domain: &DomainQuery<'_>) -> Option<(usize, &[Condition], &Target)> {
        match self {
            Self::Single {
                index,
                conditions,
                target,
            } => Some((*index, conditions, target)),
            Self::Domains {
                index,
                domains,
                targets,
            } => {
                let offset = domains.first(domain)?;
                Some((index + offset, &[], &targets[offset]))
            }
        }
    }
}

#[derive(Debug)]
enum Target {
    Outbound(String),
    Balancer(String),
}

impl Router {
    pub fn new(config: RouterConfig, geo: Option<Arc<GeoData>>) -> Result<Self, RouterError> {
        let first = config.outbounds.first().ok_or(RouterError::NoOutbounds)?;
        let mut outbound_tags = HashSet::new();
        for tag in &config.outbounds {
            if tag.is_empty() {
                return Err(RouterError::EmptyTag("outbound"));
            }
            if !outbound_tags.insert(tag.as_str()) {
                return Err(RouterError::DuplicateTag {
                    kind: "outbound",
                    tag: tag.clone(),
                });
            }
        }
        let default_outbound = config.default_outbound.unwrap_or_else(|| first.clone());
        if !outbound_tags.contains(default_outbound.as_str()) {
            return Err(RouterError::UnknownOutbound {
                tag: default_outbound,
                referenced_by: "router default".into(),
            });
        }

        let mut balancers = HashMap::new();
        for config in config.balancers {
            if config.tag.is_empty() {
                return Err(RouterError::EmptyTag("balancer"));
            }
            match balancers.entry(config.tag.clone()) {
                Entry::Occupied(entry) => {
                    return Err(RouterError::DuplicateTag {
                        kind: "balancer",
                        tag: entry.key().clone(),
                    });
                }
                Entry::Vacant(entry) => entry.insert(Balancer::compile(config, &outbound_tags)?),
            };
        }

        let mut rules = Vec::with_capacity(config.rules.len());
        for (index, rule) in config.rules.into_iter().enumerate() {
            let target = match (rule.outbound_tag, rule.balancer_tag) {
                (Some(tag), None) if !tag.is_empty() => {
                    if !outbound_tags.contains(tag.as_str()) {
                        return Err(RouterError::UnknownOutbound {
                            tag,
                            referenced_by: format!("rule #{index}"),
                        });
                    }
                    Target::Outbound(tag)
                }
                (None, Some(tag)) if !tag.is_empty() => {
                    if !balancers.contains_key(&tag) {
                        return Err(RouterError::UnknownBalancer { index, tag });
                    }
                    Target::Balancer(tag)
                }
                _ => return Err(RouterError::RuleTarget { index }),
            };
            let conditions = rule
                .conditions
                .compile(geo.as_deref())
                .map_err(|source| RouterError::RuleCondition { index, source })?;
            rules.push((conditions, target));
        }

        Ok(Self {
            rules: Rule::plan(rules).into(),
            balancers: Arc::new(balancers),
            default_outbound,
            overrides: HashMap::new(),
        })
    }

    pub fn balancer(&self, tag: &str) -> Option<&Balancer> {
        self.balancers.get(tag)
    }

    /// Set an override before publishing a new routing snapshot.
    pub fn set_override(&mut self, tag: &str, target: String) {
        if target.is_empty() {
            self.overrides.remove(tag);
        } else if self.balancers.contains_key(tag) {
            self.overrides.insert(tag.to_owned(), target);
        }
    }

    pub fn override_target(&self, tag: &str) -> Option<&str> {
        self.overrides.get(tag).map(String::as_str)
    }

    pub fn match_route(&self, context: &RouteContext<'_>) -> RouteResult<'_> {
        self.match_route_with_health(context, None)
    }

    /// Evaluate rules in order, then use the health snapshot only for the
    /// matching rule's balancer. An unavailable balancer does not retry rules.
    pub fn match_route_with_health(
        &self,
        context: &RouteContext<'_>,
        health: Option<&HealthSnapshot>,
    ) -> RouteResult<'_> {
        self.match_route_with_health_provider(context, || health)
    }

    /// Fetch health only if the matching rule uses a balancer.
    pub fn match_route_with_health_provider<H: Borrow<HealthSnapshot>>(
        &self,
        context: &RouteContext<'_>,
        health: impl FnOnce() -> Option<H>,
    ) -> RouteResult<'_> {
        let domain = DomainQuery::new(context.domain().unwrap_or_default());
        for rule in self.rules.iter() {
            let Some((index, conditions, target)) = rule.candidate(&domain) else {
                continue;
            };
            if !conditions
                .iter()
                .all(|condition| condition.matches(context, &domain))
            {
                continue;
            }
            return self.select_rule(index, target, health);
        }
        self.default_route()
    }

    /// Resolve at most once, when an evaluated target-IP condition needs DNS.
    /// Return `None` from the resolver to retain the original addresses on error.
    pub async fn match_route_on_demand<F>(
        &self,
        context: RouteContext<'_>,
        resolve: impl FnOnce() -> F,
    ) -> RouteResult<'_>
    where
        F: Future<Output = Option<Vec<IpAddr>>>,
    {
        self.match_route_on_demand_with_health(context, resolve, || None::<&HealthSnapshot>)
            .await
    }

    /// Like [`Self::match_route_on_demand`], with health supplied to the
    /// matched rule's balancer.
    pub async fn match_route_on_demand_with_health<F, H: Borrow<HealthSnapshot>>(
        &self,
        context: RouteContext<'_>,
        resolve: impl FnOnce() -> F,
        health: impl FnOnce() -> Option<H>,
    ) -> RouteResult<'_>
    where
        F: Future<Output = Option<Vec<IpAddr>>>,
    {
        let mut resolve = Some(resolve);
        let mut resolved = None;
        // Resolving target IPs does not change the (possibly route-only) name.
        let domain = DomainQuery::new(context.domain().unwrap_or_default());
        'rules: for rule in self.rules.iter() {
            let Some((index, conditions, target)) = rule.candidate(&domain) else {
                continue;
            };
            for condition in conditions {
                if matches!(condition, Condition::TargetIp(_))
                    && context.resolved_target_ips.is_none()
                    && let Some(resolve) = resolve.take()
                {
                    resolved = resolve().await;
                }
                if !condition.matches(
                    &RouteContext {
                        resolved_target_ips: resolved.as_deref().or(context.resolved_target_ips),
                        ..context
                    },
                    &domain,
                ) {
                    continue 'rules;
                }
            }
            return self.select_rule(index, target, health);
        }
        self.default_route()
    }

    fn select_rule<'a, H: Borrow<HealthSnapshot>>(
        &'a self,
        index: usize,
        target: &'a Target,
        health: impl FnOnce() -> Option<H>,
    ) -> RouteResult<'a> {
        let (outbound, balancer_tag) = match target {
            Target::Outbound(tag) => (Some(tag.as_str()), None),
            Target::Balancer(tag) => (
                self.override_target(tag).or_else(|| {
                    self.balancer(tag)
                        .and_then(|balancer| balancer.pick(health().as_ref().map(Borrow::borrow)))
                }),
                Some(tag.as_str()),
            ),
        };
        RouteResult {
            outbound_tag: outbound.unwrap_or(&self.default_outbound),
            balancer_tag,
            rule_index: Some(index),
            used_default: outbound.is_none(),
        }
    }

    fn default_route(&self) -> RouteResult<'_> {
        RouteResult {
            outbound_tag: &self.default_outbound,
            balancer_tag: None,
            rule_index: None,
            used_default: true,
        }
    }
}
