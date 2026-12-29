use xrustcore_proto::xray::{
    app::router::{self, routing_rule::TargetTag},
    common::{
        geodata::{DomainRule, IpRule, domain::Type, domain_rule, ip_rule},
        net::{Network, PortList},
    },
};
use xrustcore_router::{BalancerConfig, Conditions, Router, RouterConfig, RuleConfig, Strategy};

use crate::{RuntimeError, SettingsResult, config::parse_ip};

pub(crate) fn compile(
    config: router::Config,
    mut tags: Vec<String>,
) -> Result<Option<Router>, RuntimeError> {
    let result = (|| -> SettingsResult<Option<Router>> {
        if !config.script.is_empty() || config.domain_strategy != 0 {
            return Err(
                "unsupported routing script or DNS domainStrategy (only AsIs is supported)".into(),
            );
        }
        if config.rule.is_empty() && config.balancing_rule.is_empty() {
            return Ok(None);
        }
        let rules = config
            .rule
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                parse_rule(rule).map_err(|error| format!("rule #{index}: {error}"))
            })
            .collect::<Result<_, _>>()?;
        // Go expands the selector prefixes against tagged outbounds and sorts
        // the results before passing them to a strategy.
        tags.sort();
        let balancers = config
            .balancing_rule
            .into_iter()
            .map(|rule| {
                let strategy = match rule.strategy.to_ascii_lowercase().as_str() {
                    "" | "random" => Strategy::Random,
                    "roundrobin" => Strategy::RoundRobin,
                    _ => return Err(format!("unsupported balancer strategy {:?}", rule.strategy)),
                };
                if rule.strategy_settings.is_some() {
                    return Err(format!(
                        "unsupported strategy settings for balancer {:?}",
                        rule.tag
                    ));
                }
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
                    fallback_tag: (!rule.fallback_tag.is_empty()).then_some(rule.fallback_tag),
                })
            })
            .collect::<Result<_, _>>()?;
        // Dispatcher uses the first configured handler (which may be untagged)
        // whenever the router reports `used_default`.
        Ok(Some(Router::new(
            RouterConfig {
                outbounds: tags,
                rules,
                balancers,
                ..RouterConfig::default()
            },
            None,
        )?))
    })();
    result.map_err(|error| RuntimeError::Config(format!("routing: {error}")))
}

fn parse_rule(rule: router::RoutingRule) -> SettingsResult<RuleConfig> {
    if !rule.user_email.is_empty()
        || !rule.protocol.is_empty()
        || !rule.attributes.is_empty()
        || rule.vless_route_list.is_some()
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
            domain: rule
                .domain
                .into_iter()
                .map(domain)
                .collect::<SettingsResult<_>>()?,
            ip: ip_rules(rule.ip)?,
            port: ports(rule.port_list)?,
            network,
            source: ip_rules(rule.source_ip)?,
            source_port: ports(rule.source_port_list)?,
            local_ip: ip_rules(rule.local_ip)?,
            local_port: ports(rule.local_port_list)?,
            ..Conditions::default()
        },
        outbound_tag,
        balancer_tag,
    })
}

fn domain(rule: DomainRule) -> SettingsResult<String> {
    match rule.value.ok_or("missing domain rule value")? {
        domain_rule::Value::Geosite(_) => Err("unsupported GeoSite rule".into()),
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

fn ip_rules(rules: Vec<IpRule>) -> SettingsResult<Vec<String>> {
    rules
        .into_iter()
        .map(|rule| match rule.value.ok_or("missing IP rule value")? {
            ip_rule::Value::Geoip(_) => Err("unsupported GeoIP rule".into()),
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
