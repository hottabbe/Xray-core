use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use regex::Regex;

use crate::RouterError;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    #[default]
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

impl FromStr for Strategy {
    type Err = RouterError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_lowercase().as_str() {
            "" | "random" => Ok(Self::Random),
            "roundrobin" => Ok(Self::RoundRobin),
            "leastping" => Ok(Self::LeastPing),
            "leastload" => Ok(Self::LeastLoad),
            _ => Err(RouterError::UnknownStrategy(name.to_owned())),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BalancerConfig {
    pub tag: String,
    /// Exact outbound tags, in selection order. A repeated tag counts once.
    pub selector: Vec<String>,
    pub fallback_tag: Option<String>,
    pub strategy: Strategy,
    pub least_load: LeastLoadConfig,
}

#[derive(Clone, Debug, Default)]
pub struct LeastLoadConfig {
    pub costs: Vec<StrategyCost>,
    pub baselines: Vec<Duration>,
    pub expected: usize,
    pub max_rtt: Option<Duration>,
    pub tolerance: f64,
}

#[derive(Clone, Debug)]
pub struct StrategyCost {
    pub pattern: String,
    pub regexp: bool,
    pub value: f64,
}

/// Measurements supplied by the caller for one outbound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundHealth {
    pub alive: bool,
    pub rtt: Option<Duration>,
    pub deviation: Option<Duration>,
    pub failures: u64,
    pub samples: u64,
}

/// Latest available health observations, indexed by outbound tag.
pub type HealthSnapshot = HashMap<String, OutboundHealth>;

/// An outbound group compiled against the router's outbound registry.
#[derive(Debug)]
pub struct Balancer {
    candidates: Vec<String>,
    fallback: Option<String>,
    strategy: Strategy,
    least_load: LeastLoadConfig,
    cost_scales: Vec<f64>,
    next: Mutex<usize>,
}

impl Balancer {
    pub(crate) fn compile(
        mut config: BalancerConfig,
        outbounds: &HashSet<&str>,
    ) -> Result<Self, RouterError> {
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        for tag in config.selector {
            if !outbounds.contains(tag.as_str()) {
                return Err(RouterError::UnknownOutbound {
                    tag,
                    referenced_by: format!("balancer {:?}", config.tag),
                });
            }
            if seen.insert(tag.clone()) {
                candidates.push(tag);
            }
        }
        if let Some(tag) = &config.fallback_tag
            && !outbounds.contains(tag.as_str())
        {
            return Err(RouterError::UnknownOutbound {
                tag: tag.clone(),
                referenced_by: format!("fallback of balancer {:?}", config.tag),
            });
        }
        let cost_scales = if config.strategy == Strategy::LeastLoad {
            compile_costs(std::mem::take(&mut config.least_load.costs), &candidates)?
        } else {
            Vec::new()
        };
        Ok(Self {
            candidates,
            fallback: config.fallback_tag,
            strategy: config.strategy,
            least_load: config.least_load,
            cost_scales,
            next: Mutex::new(0),
        })
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    pub fn principle_targets(&self, health: Option<&HealthSnapshot>) -> Vec<String> {
        match self.strategy {
            Strategy::Random | Strategy::RoundRobin => self.candidates.clone(),
            Strategy::LeastPing => vec![
                health
                    .and_then(|h| self.pick_ping(h))
                    .unwrap_or_default()
                    .into(),
            ],
            Strategy::LeastLoad => health
                .into_iter()
                .flat_map(|h| self.load_targets(h))
                .map(str::to_owned)
                .collect(),
        }
    }

    /// Select a candidate or use the group's fallback. Without either,
    /// the router will use its default outbound.
    pub fn pick(&self, health: Option<&HealthSnapshot>) -> Option<&str> {
        let selected = match self.strategy {
            Strategy::Random | Strategy::RoundRobin => self.pick_unranked(health),
            Strategy::LeastPing => health.and_then(|health| self.pick_ping(health)),
            Strategy::LeastLoad => health.and_then(|health| self.pick_load(health)),
        };
        selected.or(self.fallback.as_deref())
    }

    fn pick_unranked(&self, health: Option<&HealthSnapshot>) -> Option<&str> {
        // Like Go, only enable health filtering for these strategies when a
        // fallback is configured. A candidate without an observation is eligible.
        let health = self.fallback.as_ref().and(health);
        let mut candidates = self.candidates.iter().filter(|tag| {
            health
                .and_then(|snapshot| snapshot.get(tag.as_str()))
                .is_none_or(|status| status.alive)
        });
        let count = if health.is_some() {
            candidates.clone().count()
        } else {
            self.candidates.len()
        };
        if count == 0 {
            return None;
        }
        let index = if self.strategy == Strategy::RoundRobin {
            let mut next = self.next.lock().unwrap_or_else(|error| error.into_inner());
            let index = *next % count;
            *next = (index + 1) % count;
            index
        } else {
            fastrand::usize(..count)
        };
        let selected = if health.is_some() {
            candidates.nth(index)
        } else {
            self.candidates.get(index)
        };
        selected.map(String::as_str)
    }

    fn pick_ping(&self, health: &HealthSnapshot) -> Option<&str> {
        self.candidates
            .iter()
            .filter_map(|tag| {
                let status = health.get(tag)?;
                let rtt = status.rtt.filter(|_| status.alive)?;
                Some((tag.as_str(), rtt))
            })
            .min_by_key(|(_, rtt)| *rtt)
            .map(|(tag, _)| tag)
    }

    fn pick_load(&self, health: &HealthSnapshot) -> Option<&str> {
        let targets = self.load_targets(health);
        (!targets.is_empty()).then(|| targets[fastrand::usize(..targets.len())])
    }

    fn load_targets(&self, health: &HealthSnapshot) -> Vec<&str> {
        let settings = &self.least_load;
        let mut nodes: Vec<_> = self
            .candidates
            .iter()
            .zip(&self.cost_scales)
            .filter_map(|(tag, scale)| {
                let status = health.get(tag)?;
                let rtt = status.rtt.filter(|_| status.alive)?;
                if settings
                    .max_rtt
                    .is_some_and(|max| rtt.as_millis() >= max.as_millis())
                    || (settings.tolerance > 0.0
                        && status.samples > 0
                        && status.failures as f64 / status.samples as f64 > settings.tolerance)
                {
                    return None;
                }
                let cost = (status.deviation.unwrap_or(rtt).as_nanos() as f64 * scale).trunc();
                Some((
                    tag.as_str(),
                    cost,
                    rtt,
                    status.failures,
                    Reverse(status.samples),
                ))
            })
            .collect();
        nodes.sort_by(|left, right| {
            left.1
                .total_cmp(&right.1)
                .then_with(|| (left.2, left.3, left.4).cmp(&(right.2, right.3, right.4)))
        });
        let expected = settings.expected.max(1);
        let mut count = nodes.len().min(expected);
        if !settings.baselines.is_empty() && settings.expected <= nodes.len() {
            count = 0;
            for baseline in &settings.baselines {
                count += nodes[count..].partition_point(|node| node.1 < baseline.as_nanos() as f64);
                if count >= expected {
                    break;
                }
            }
            if settings.expected > 0 {
                count = count.max(expected);
            }
        }
        nodes.into_iter().take(count).map(|node| node.0).collect()
    }
}

fn compile_costs(costs: Vec<StrategyCost>, tags: &[String]) -> Result<Vec<f64>, RouterError> {
    static NUMBER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[0-9]+(\.[0-9]+)?").expect("fixed decimal pattern"));
    let costs = costs
        .into_iter()
        .map(|cost| {
            let regex = cost
                .regexp
                .then(|| Regex::new(&cost.pattern))
                .transpose()
                .map_err(|source| RouterError::InvalidCostPattern {
                    pattern: cost.pattern.clone(),
                    source,
                })?;
            Ok((cost, regex))
        })
        .collect::<Result<Vec<_>, RouterError>>()?;
    Ok(tags
        .iter()
        .map(|tag| {
            let weight = costs.iter().find_map(|(cost, regex)| {
                let matched = match regex {
                    Some(regex) => regex.find(tag)?.as_str(),
                    None => tag
                        .contains(&cost.pattern)
                        .then_some(cost.pattern.as_str())?,
                };
                if matched.is_empty() {
                    return None;
                }
                if cost.value.is_finite() && cost.value > 0.0 {
                    return Some(cost.value);
                }
                Some(
                    NUMBER
                        .find(matched)
                        .and_then(|number| number.as_str().parse::<f64>().ok())
                        .filter(|number| number.is_finite())
                        .unwrap_or(1.0),
                )
            });
            weight.unwrap_or(1.0).sqrt()
        })
        .collect())
}
