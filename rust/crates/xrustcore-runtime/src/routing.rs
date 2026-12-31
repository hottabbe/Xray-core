use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use xrustcore_api::tonic::Status;

use xrustcore_proto::xray::{
    app::router::{self, config::DomainStrategy, routing_rule::TargetTag},
    common::{
        geodata::{DomainRule, IpRule, domain::Type, domain_rule, ip_rule},
        net::{Network, PortList},
    },
    core::OutboundHandlerConfig,
};
use xrustcore_router::{
    BalancerConfig, Conditions, LeastLoadConfig, Router, RouterConfig, RuleConfig, Strategy,
    StrategyCost,
};
use xrustcore_util::PlatformEnv;

use crate::{
    RuntimeError, SettingsResult,
    config::parse_ip,
    dispatch::Outbound,
    geo::{GeoAssets, ip_file, site_file},
};

#[derive(Clone)]
pub(crate) struct RouteTable {
    pub(crate) config: Option<router::Config>,
    pub(crate) compiled: Option<(Router, DomainStrategy)>,
    pub(crate) outbounds: Vec<Arc<Outbound>>,
    pub(crate) configs: Vec<OutboundHandlerConfig>,
    pub(crate) default: Option<Arc<Outbound>>,
    tags: HashMap<String, Arc<Outbound>>,
    overrides: HashMap<String, String>,
}

impl RouteTable {
    pub(crate) fn tagged(&self, tag: &str) -> Option<&Arc<Outbound>> {
        self.tags.get(tag)
    }

    fn rebuild(&mut self, deferred: &[String], env: &PlatformEnv) -> Result<(), RuntimeError> {
        self.tags = self
            .outbounds
            .iter()
            .filter(|out| !out.tag.is_empty())
            .map(|out| (out.tag.clone(), out.clone()))
            .collect();
        self.recompile(self.tags.keys().cloned().collect(), deferred, env)
    }

    fn recompile(
        &mut self,
        tags: Vec<String>,
        deferred: &[String],
        env: &PlatformEnv,
    ) -> Result<(), RuntimeError> {
        self.compiled = match &self.config {
            Some(config) => compile(config.clone(), tags, deferred, GeoAssets::new(env))?,
            None => None,
        };
        self.apply_overrides();
        Ok(())
    }

    fn apply_overrides(&mut self) {
        if let Some((router, _)) = &mut self.compiled {
            for (tag, target) in &self.overrides {
                router.set_override(tag, target.clone());
            }
        }
    }

    fn edit(&self) -> Self {
        Self {
            config: self.config.clone(),
            outbounds: self.outbounds.clone(),
            configs: self.configs.clone(),
            default: self.default.clone(),
            overrides: self.overrides.clone(),
            tags: HashMap::new(),
            compiled: None,
        }
    }

    fn deferred_tags(&self) -> Vec<String> {
        self.config
            .iter()
            .flat_map(|config| {
                let rule_tags = config
                    .rule
                    .iter()
                    .filter_map(|rule| match &rule.target_tag {
                        Some(TargetTag::Tag(tag)) => Some(tag),
                        _ => None,
                    });
                let fallback_tags = config.balancing_rule.iter().map(|rule| &rule.fallback_tag);
                rule_tags.chain(fallback_tags)
            })
            .filter(|tag| !tag.is_empty() && !self.tags.contains_key(*tag))
            .cloned()
            .collect()
    }
}

pub(crate) struct RoutingState {
    current: RwLock<Arc<RouteTable>>,
    // Compilation may read geodata. Serialize updates without blocking
    // lookups, and publish config and matchers together only after success.
    updates: Mutex<()>,
    env: PlatformEnv,
}

impl RoutingState {
    pub(crate) fn new(
        config: Option<router::Config>,
        outbounds: Vec<Outbound>,
        configs: Vec<OutboundHandlerConfig>,
        env: &PlatformEnv,
    ) -> Result<Self, RuntimeError> {
        let outbounds: Vec<_> = outbounds.into_iter().map(Arc::new).collect();
        let mut table = RouteTable {
            config,
            default: outbounds.first().cloned(),
            outbounds,
            configs,
            tags: HashMap::new(),
            compiled: None,
            overrides: HashMap::new(),
        };
        table.rebuild(&[], env)?;
        Ok(Self {
            current: RwLock::new(Arc::new(table)),
            updates: Mutex::new(()),
            env: env.clone(),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<RouteTable> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn update_rules(
        &self,
        edit: impl FnOnce(&mut router::Config, &mut HashMap<String, String>),
    ) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let mut next = current.edit();
        let config = next
            .config
            .as_mut()
            .ok_or_else(|| Status::failed_precondition("routing app is not configured"))?;
        edit(config, &mut next.overrides);
        if next.config == current.config && next.overrides == current.overrides {
            return Ok(());
        }
        self.publish(next, &current.deferred_tags())?;
        Ok(())
    }

    pub(crate) fn set_override(&self, tag: &str, target: &str) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        if current.config.is_none() {
            return Err(Status::failed_precondition("routing app is not configured"));
        }
        let mut next = current.as_ref().clone();
        let Some((router, _)) = next
            .compiled
            .as_mut()
            .filter(|(router, _)| router.balancer(tag).is_some())
        else {
            return Err(Status::not_found("unknown balancer tag"));
        };
        router.set_override(tag, target.to_owned());
        if target.is_empty() {
            next.overrides.remove(tag);
        } else {
            next.overrides.insert(tag.to_owned(), target.to_owned());
        }
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub(crate) fn add_outbound(
        &self,
        config: OutboundHandlerConfig,
        build: impl FnOnce() -> Result<Outbound, Status>,
        init: impl FnOnce(&mut Outbound),
    ) -> Result<(), Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        if current.tagged(&config.tag).is_some() {
            return Err(Status::already_exists("outbound tag already exists"));
        }
        let mut next = current.edit();
        let mut outbound = build()?;
        let mut tags: Vec<_> = current.tags.keys().cloned().collect();
        tags.extend((!config.tag.is_empty()).then(|| config.tag.clone()));
        // Validate the new matcher before registering stats or exposing the handler.
        next.recompile(tags, &current.deferred_tags(), &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        init(&mut outbound);
        let outbound = Arc::new(outbound);
        next.tags = current.tags.clone();
        if !config.tag.is_empty() {
            next.tags.insert(config.tag.clone(), outbound.clone());
        }
        if next.default.is_none() {
            next.default = Some(outbound.clone());
        }
        next.outbounds.push(outbound);
        next.configs.push(config);
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub(crate) fn remove_outbound(
        &self,
        tag: &str,
        on_remove: impl FnOnce(),
    ) -> Result<Option<Arc<Outbound>>, Status> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let Some(outbound) = current.tagged(tag) else {
            return Ok(None);
        };
        if !current.configs.iter().any(|config| config.tag == tag) {
            return Err(Status::failed_precondition(
                "cannot remove an application-owned outbound",
            ));
        }
        if matches!(&outbound.handler, crate::dispatch::OutboundHandler::Vless(vless) if vless.reverse.is_some())
        {
            return Err(Status::failed_precondition(
                "cannot remove a VLESS reverse outbound",
            ));
        }
        let mut next = current.edit();
        next.outbounds.retain(|out| out.tag != tag);
        next.configs.retain(|config| config.tag != tag);
        if next.default.as_ref().is_some_and(|out| out.tag == tag) {
            next.default = None;
        }
        let mut deferred = current.deferred_tags();
        deferred.push(tag.to_owned());
        next.rebuild(&deferred, &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let mut active = self.current.write().unwrap_or_else(|e| e.into_inner());
        outbound.close_preconnects();
        on_remove();
        *active = Arc::new(next);
        Ok(Some(outbound.clone()))
    }

    pub(crate) fn if_current(&self, outbound: &Arc<Outbound>, action: impl FnOnce()) {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        if current
            .tagged(&outbound.tag)
            .is_some_and(|active| Arc::ptr_eq(active, outbound))
        {
            action();
        }
    }

    fn publish(&self, mut next: RouteTable, deferred: &[String]) -> Result<(), Status> {
        next.rebuild(deferred, &self.env)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }
}

fn compile(
    config: router::Config,
    mut tags: Vec<String>,
    deferred: &[String],
    mut geo: GeoAssets<'_>,
) -> Result<Option<(Router, DomainStrategy)>, RuntimeError> {
    let result = (|| -> SettingsResult<Option<(Router, DomainStrategy)>> {
        if !config.script.is_empty() {
            return Err("unsupported routing script".into());
        }
        let strategy = DomainStrategy::try_from(config.domain_strategy)?;
        if config.rule.is_empty() && config.balancing_rule.is_empty() {
            return Ok(None);
        }
        let mut rule_tags = std::collections::HashSet::new();
        for rule in &config.rule {
            if !rule.rule_tag.is_empty() && !rule_tags.insert(&rule.rule_tag) {
                return Err(format!("duplicate ruleTag {:?}", rule.rule_tag).into());
            }
        }
        let rules = config
            .rule
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                parse_rule(rule, &mut geo).map_err(|error| format!("rule #{index}: {error}"))
            })
            .collect::<Result<_, _>>()?;
        // Go expands the selector prefixes against tagged outbounds and sorts
        // the results before passing them to a strategy.
        tags.sort();
        let balancers = config
            .balancing_rule
            .into_iter()
            .map(|rule| -> SettingsResult<_> {
                let strategy = rule.strategy.parse()?;
                let least_load = match (strategy, rule.strategy_settings) {
                    (Strategy::LeastLoad, Some(settings)) => {
                        least_load_settings(settings.unpack()?)
                    }
                    (_, None) => LeastLoadConfig::default(),
                    (_, Some(_)) => {
                        return Err(format!(
                            "unsupported strategy settings for balancer {:?}",
                            rule.tag
                        )
                        .into());
                    }
                };
                let selectors = tags
                    .iter()
                    .filter(|tag| {
                        rule.outbound_selector
                            .iter()
                            .any(|prefix| tag.starts_with(prefix))
                    })
                    .cloned()
                    .collect();
                Ok(BalancerConfig {
                    tag: rule.tag,
                    selector: selectors,
                    strategy,
                    least_load,
                    fallback_tag: (!rule.fallback_tag.is_empty()).then_some(rule.fallback_tag),
                })
            })
            .collect::<SettingsResult<_>>()?;
        // A named rule may outlive its outbound. Its missing tag must still
        // be selected by that rule, never become a candidate or use the default.
        tags.extend(deferred.iter().cloned());
        tags.sort_unstable();
        tags.dedup();
        if tags.is_empty() {
            tags.push(String::from("\0default"));
        }
        Ok(Some((
            Router::new(
                RouterConfig {
                    outbounds: tags,
                    rules,
                    balancers,
                    ..RouterConfig::default()
                },
                Some(Arc::new(geo.data)),
            )?,
            strategy,
        )))
    })();
    result.map_err(|error| RuntimeError::Config(format!("routing: {error}")))
}

fn least_load_settings(config: router::StrategyLeastLoadConfig) -> LeastLoadConfig {
    LeastLoadConfig {
        costs: config
            .costs
            .into_iter()
            .map(|cost| StrategyCost {
                pattern: cost.r#match,
                regexp: cost.regexp,
                value: f64::from(cost.value),
            })
            .collect(),
        baselines: config
            .baselines
            .into_iter()
            .filter(|&value| value > 0)
            .map(|value| Duration::from_nanos(value as u64))
            .collect(),
        expected: config.expected.max(0) as usize,
        max_rtt: (config.max_rtt > 0).then(|| Duration::from_nanos(config.max_rtt as u64)),
        tolerance: f64::from(config.tolerance.clamp(0.0, 1.0)),
    }
}

fn parse_rule(rule: router::RoutingRule, geo: &mut GeoAssets<'_>) -> SettingsResult<RuleConfig> {
    if rule.webhook.is_some() {
        return Err("unsupported routing webhook".into());
    }
    let (outbound_tag, balancer_tag) = match rule
        .target_tag
        .ok_or("missing outboundTag or balancerTag")?
    {
        TargetTag::Tag(tag) => (Some(tag), None),
        TargetTag::BalancingTag(tag) => (None, Some(tag)),
    };
    let network = rule
        .networks
        .into_iter()
        .map(|network| match Network::try_from(network) {
            Ok(Network::Tcp) => Ok("tcp".to_owned()),
            Ok(Network::Udp) => Ok("udp".to_owned()),
            _ => Err(format!("unsupported routing network {network}")),
        })
        .collect::<Result<_, _>>()?;
    let user_level = rule
        .user_level_list
        .map(|list| ports(Some(list)))
        .transpose()?;
    let attrs = rule
        .attributes
        .into_iter()
        .map(|(key, value)| (key, vec![value]))
        .collect();
    Ok(RuleConfig {
        conditions: Conditions {
            inbound_tag: rule.inbound_tag,
            user: rule.user_email,
            vless_route: ports(rule.vless_route_list)?,
            protocol: rule.protocol,
            process: rule.process,
            domain: rule
                .domain
                .into_iter()
                .map(|rule| domain(rule, geo))
                .collect::<SettingsResult<_>>()?,
            ip: ip_rules(rule.ip, geo)?,
            port: ports(rule.port_list)?,
            network,
            source: ip_rules(rule.source_ip, geo)?,
            source_port: ports(rule.source_port_list)?,
            local_ip: ip_rules(rule.local_ip, geo)?,
            local_port: ports(rule.local_port_list)?,
            attrs,
            local_os: rule.local_os,
            user_level,
        },
        outbound_tag,
        balancer_tag,
    })
}

fn domain(rule: DomainRule, geo: &mut GeoAssets<'_>) -> SettingsResult<String> {
    match rule.value.ok_or("missing domain rule value")? {
        domain_rule::Value::Geosite(rule) => {
            geo.site(&rule)?;
            let code = if rule.attrs.is_empty() {
                rule.code.clone()
            } else {
                format!("{}@{}", rule.code, rule.attrs)
            };
            Ok(format!("ext:{}:{}", site_file(&rule), code))
        }
        domain_rule::Value::Custom(domain) => {
            let prefix = match Type::try_from(domain.r#type)? {
                Type::Substr => "keyword",
                Type::Regex => "regexp",
                Type::Domain => "domain",
                Type::Full => "full",
            };
            Ok(format!("{prefix}:{}", domain.value))
        }
    }
}

fn ip_rules(rules: Vec<IpRule>, geo: &mut GeoAssets<'_>) -> SettingsResult<Vec<String>> {
    rules
        .into_iter()
        .map(|rule| match rule.value.ok_or("missing IP rule value")? {
            ip_rule::Value::Geoip(rule) => {
                geo.ip(&rule)?;
                let invert = if rule.reverse_match { "!" } else { "" };
                Ok(format!("{invert}ext:{}:{}", ip_file(&rule), rule.code))
            }
            ip_rule::Value::Custom(rule) => {
                let cidr = rule.cidr.ok_or("missing CIDR in IP rule")?;
                let address = parse_ip(&cidr.ip)?;
                let invert = if rule.reverse_match { "!" } else { "" };
                Ok(format!("{invert}{address}/{}", cidr.prefix))
            }
        })
        .collect()
}

fn ports(ports: Option<PortList>) -> SettingsResult<Vec<String>> {
    let Some(ports) = ports else {
        return Ok(Vec::new());
    };
    // An empty Go port matcher cannot match. Dropping it would broaden a rule.
    if ports.range.is_empty() {
        return Err("unsupported empty routing port list".into());
    }
    Ok(ports
        .range
        .into_iter()
        .map(|range| format!("{}-{}", range.from, range.to))
        .collect())
}
