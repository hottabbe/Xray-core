use std::{
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use xrustcore_proto::xray::{
    app::router::{self, config::DomainStrategy, routing_rule::TargetTag},
    common::{
        geodata::{DomainRule, IpRule, domain::Type, domain_rule, ip_rule},
        net::{Network, PortList},
    },
};
use xrustcore_router::{
    BalancerConfig, Conditions, LeastLoadConfig, Router, RouterConfig, RuleConfig, Strategy,
    StrategyCost,
};
use xrustcore_util::PlatformEnv;

use crate::{
    RuntimeError, SettingsResult,
    config::parse_ip,
    geo::{GeoAssets, ip_file, site_file},
};

pub(crate) struct RouteTable {
    pub(crate) config: router::Config,
    pub(crate) compiled: Option<(Router, DomainStrategy)>,
}

pub(crate) struct RoutingState {
    current: RwLock<Arc<RouteTable>>,
    // Compilation may read geodata. Serialize updates without blocking
    // lookups, and publish config and matchers together only after success.
    updates: Mutex<()>,
    tags: Vec<String>,
    env: PlatformEnv,
}

impl RoutingState {
    pub(crate) fn new(
        config: router::Config,
        tags: Vec<String>,
        geo: GeoAssets<'_>,
        env: &PlatformEnv,
    ) -> Result<Self, RuntimeError> {
        let compiled = compile(config.clone(), tags.clone(), geo)?;
        Ok(Self {
            current: RwLock::new(Arc::new(RouteTable { config, compiled })),
            updates: Mutex::new(()),
            tags,
            env: env.clone(),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<RouteTable> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn update(
        &self,
        edit: impl FnOnce(&mut router::Config),
    ) -> Result<(), RuntimeError> {
        let _update = self.updates.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        let mut config = current.config.clone();
        edit(&mut config);
        if config == current.config {
            return Ok(());
        }
        let compiled = compile(config.clone(), self.tags.clone(), GeoAssets::new(&self.env))?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) =
            Arc::new(RouteTable { config, compiled });
        Ok(())
    }
}

fn compile(
    config: router::Config,
    mut tags: Vec<String>,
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
        // Dispatcher uses the first configured handler (which may be untagged)
        // whenever the router reports `used_default`.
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
    if !rule.attributes.is_empty()
        || !rule.process.is_empty()
        || rule.webhook.is_some()
        || !rule.local_os.is_empty()
        || rule.user_level_list.is_some()
    {
        return Err("unsupported rule condition or webhook".into());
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
    Ok(RuleConfig {
        conditions: Conditions {
            inbound_tag: rule.inbound_tag,
            user: rule.user_email,
            vless_route: ports(rule.vless_route_list)?,
            protocol: rule.protocol,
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
            ..Conditions::default()
        },
        outbound_tag,
        balancer_tag,
    })
}

fn domain(rule: DomainRule, geo: &mut GeoAssets<'_>) -> SettingsResult<String> {
    match rule.value.ok_or("missing domain rule value")? {
        domain_rule::Value::Geosite(rule) => {
            geo.site(&rule)?;
            Ok(format!("ext:{}:{}", site_file(&rule), rule.code))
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
