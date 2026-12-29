//! Compile and evaluate ordered routing rules independently of the config schema.

mod balancer;
mod condition;
mod context;

use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::sync::Arc;

use thiserror::Error;
use xrustcore_geodata::GeoData;

pub use balancer::{Balancer, BalancerConfig, HealthSnapshot, OutboundHealth, Strategy};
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
#[derive(Debug)]
pub struct Router {
    rules: Vec<Rule>,
    balancers: HashMap<String, Balancer>,
    default_outbound: String,
}

#[derive(Debug)]
struct Rule {
    conditions: Vec<Condition>,
    target: Target,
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
            rules.push(Rule { conditions, target });
        }

        Ok(Self {
            rules,
            balancers,
            default_outbound,
        })
    }

    pub fn balancer(&self, tag: &str) -> Option<&Balancer> {
        self.balancers.get(tag)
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
        for (index, rule) in self.rules.iter().enumerate() {
            if !rule
                .conditions
                .iter()
                .all(|condition| condition.matches(context))
            {
                continue;
            }
            let (outbound, balancer_tag) = match &rule.target {
                Target::Outbound(tag) => (Some(tag.as_str()), None),
                Target::Balancer(tag) => (
                    self.balancer(tag)
                        .and_then(|balancer| balancer.pick(health)),
                    Some(tag.as_str()),
                ),
            };
            return RouteResult {
                outbound_tag: outbound.unwrap_or(&self.default_outbound),
                balancer_tag,
                rule_index: Some(index),
                used_default: outbound.is_none(),
            };
        }
        RouteResult {
            outbound_tag: &self.default_outbound,
            balancer_tag: None,
            rule_index: None,
            used_default: true,
        }
    }
}
