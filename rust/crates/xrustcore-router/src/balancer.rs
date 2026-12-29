use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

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
}

/// Measurements supplied by the caller for one outbound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboundHealth {
    pub alive: bool,
    pub rtt: Option<Duration>,
    pub deviation: Option<Duration>,
    pub failures: u64,
}

/// Latest available health observations, indexed by outbound tag.
pub type HealthSnapshot = HashMap<String, OutboundHealth>;

/// An outbound group compiled against the router's outbound registry.
#[derive(Debug)]
pub struct Balancer {
    candidates: Vec<String>,
    fallback: Option<String>,
    strategy: Strategy,
    next: Mutex<usize>,
}

impl Balancer {
    pub(crate) fn compile(
        config: BalancerConfig,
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
        Ok(Self {
            candidates,
            fallback: config.fallback_tag,
            strategy: config.strategy,
            next: Mutex::new(0),
        })
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    /// Select a candidate or use the group's fallback. Without either,
    /// the router will use its default outbound.
    pub fn pick(&self, health: Option<&HealthSnapshot>) -> Option<&str> {
        let selected = match self.strategy {
            Strategy::Random | Strategy::RoundRobin => self.pick_unranked(health),
            Strategy::LeastPing | Strategy::LeastLoad => self.pick_ranked(health),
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

    fn pick_ranked(&self, health: Option<&HealthSnapshot>) -> Option<&str> {
        let health = health?;
        self.candidates
            .iter()
            .filter_map(|tag| {
                let status = health.get(tag)?;
                let rtt = status.rtt.filter(|_| status.alive)?;
                let key = if self.strategy == Strategy::LeastLoad {
                    (status.deviation.unwrap_or(rtt), rtt, status.failures)
                } else {
                    (rtt, Duration::ZERO, 0)
                };
                Some((tag.as_str(), key))
            })
            .min_by_key(|(_, key)| *key)
            .map(|(tag, _)| tag)
    }
}
