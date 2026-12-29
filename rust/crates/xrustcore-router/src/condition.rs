use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use regex::Regex;
use thiserror::Error;
use xrustcore_geodata::{
    Cidr, Domain, GeoData, GeoIpMatcher, GeoSiteMatcher, MatcherError, domain,
};
use xrustcore_net::{Destination, Network, Port};

use crate::RouteContext;
use crate::context::destination_ip;

/// Rule fields after lifting them out of the config schema. Empty lists omit
/// their field. Populated fields are ANDed, and list entries are ORed.
#[derive(Clone, Debug, Default)]
pub struct Conditions {
    pub inbound_tag: Vec<String>,
    pub domain: Vec<String>,
    pub ip: Vec<String>,
    /// Decimal ports, inclusive ranges, comma-separated lists, or `any`.
    pub port: Vec<String>,
    /// `tcp`, `udp`, or a comma-separated list (case-insensitive).
    pub network: Vec<String>,
    pub source: Vec<String>,
    pub source_port: Vec<String>,
    pub user: Vec<String>,
    pub protocol: Vec<String>,
    /// All configured keys must match; values for each key are alternative regexes.
    pub attrs: BTreeMap<String, Vec<String>>,
    pub vless_route: Vec<String>,
    pub local_ip: Vec<String>,
    pub local_port: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ConditionError {
    #[error("rule has no effective fields")]
    Empty,
    #[error("invalid {field} value {value:?}")]
    InvalidValue { field: &'static str, value: String },
    #[error("invalid {field} regex {pattern:?}: {source}")]
    Regex {
        field: &'static str,
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("invalid {field} matcher: {source}")]
    Matcher {
        field: &'static str,
        #[source]
        source: MatcherError,
    },
    #[error("{field} refers to unavailable {dataset} code {code:?}")]
    UnknownGeoCode {
        field: &'static str,
        dataset: &'static str,
        code: String,
    },
}

#[derive(Debug)]
pub(crate) enum Condition {
    InboundTag(Vec<String>),
    Domain(Domains),
    TargetIp(Ips),
    TargetPort(Ports),
    Network(Vec<Network>),
    SourceIp(Ips),
    SourcePort(Ports),
    User(Vec<UserPattern>),
    Protocol(Vec<String>),
    Attributes(Vec<(String, Vec<Regex>)>),
    VlessRoute(Ports),
    LocalIp(Ips),
    LocalPort(Ports),
}

impl Conditions {
    pub(crate) fn compile(self, geo: Option<&GeoData>) -> Result<Vec<Condition>, ConditionError> {
        let mut compiled = Vec::new();
        if !self.inbound_tag.is_empty() {
            compiled.push(Condition::InboundTag(self.inbound_tag));
        }
        if !self.network.is_empty() {
            let networks = tokens(&self.network)
                .map(|value| match value.to_ascii_lowercase().as_str() {
                    "tcp" => Ok(Network::Tcp),
                    "udp" => Ok(Network::Udp),
                    _ => Err(invalid("network", value)),
                })
                .collect::<Result<_, _>>()?;
            compiled.push(Condition::Network(networks));
        }
        if !self.protocol.is_empty() {
            compiled.push(Condition::Protocol(self.protocol));
        }
        for (field, values, constructor) in [
            (
                "port",
                self.port,
                Condition::TargetPort as fn(Ports) -> Condition,
            ),
            ("sourcePort", self.source_port, Condition::SourcePort),
            ("localPort", self.local_port, Condition::LocalPort),
            ("vlessRoute", self.vless_route, Condition::VlessRoute),
        ] {
            if !values.is_empty() {
                compiled.push(constructor(Ports::compile(field, &values)?));
            }
        }
        if !self.user.is_empty() {
            let users = self
                .user
                .into_iter()
                .map(UserPattern::compile)
                .collect::<Result<_, _>>()?;
            compiled.push(Condition::User(users));
        }
        if !self.attrs.is_empty() {
            let attrs = self
                .attrs
                .into_iter()
                .map(|(key, values)| {
                    if key.is_empty() {
                        return Err(invalid("attrs", &key));
                    }
                    let patterns = values
                        .iter()
                        .map(|value| compile_regex("attrs", value))
                        .collect::<Result<_, _>>()?;
                    Ok((key.to_ascii_lowercase(), patterns))
                })
                .collect::<Result<_, _>>()?;
            compiled.push(Condition::Attributes(attrs));
        }
        for (field, values, constructor) in [
            ("ip", self.ip, Condition::TargetIp as fn(Ips) -> Condition),
            ("source", self.source, Condition::SourceIp),
            ("localIP", self.local_ip, Condition::LocalIp),
        ] {
            if !values.is_empty() {
                compiled.push(constructor(Ips::compile(field, &values, geo)?));
            }
        }
        if !self.domain.is_empty() {
            compiled.push(Condition::Domain(Domains::compile(self.domain, geo)?));
        }
        if compiled.is_empty() {
            return Err(ConditionError::Empty);
        }
        Ok(compiled)
    }
}

impl Condition {
    pub(crate) fn matches(&self, context: &RouteContext<'_>) -> bool {
        let source = context.inbound.and_then(|inbound| inbound.source.as_ref());
        let local = context.inbound.and_then(|inbound| inbound.local.as_ref());
        match self {
            Self::InboundTag(tags) => context
                .inbound
                .is_some_and(|inbound| !inbound.tag.is_empty() && tags.contains(&inbound.tag)),
            Self::Domain(domains) => context.domain().is_some_and(|name| domains.matches(name)),
            Self::TargetIp(ips) => context.target_ips().any(|ip| ips.matches(ip)),
            Self::TargetPort(ports) => ports.matches(endpoint_port(context.dial_target())),
            Self::Network(networks) => context.network().is_some_and(|n| networks.contains(&n)),
            Self::SourceIp(ips) => source
                .and_then(destination_ip)
                .is_some_and(|ip| ips.matches(ip)),
            Self::SourcePort(ports) => ports.matches(endpoint_port(source)),
            Self::User(users) => context
                .user
                .filter(|email| !email.is_empty())
                .is_some_and(|email| users.iter().any(|pattern| pattern.matches(email))),
            Self::Protocol(protocols) => context.protocol().is_some_and(|protocol| {
                protocols
                    .iter()
                    .any(|p| !p.is_empty() && protocol.starts_with(p))
            }),
            Self::Attributes(attrs) => context.content.is_some_and(|content| {
                attrs.iter().all(|(key, patterns)| {
                    content
                        .attributes
                        .iter::<String>()
                        .any(|(actual_key, value)| {
                            actual_key.eq_ignore_ascii_case(key)
                                && patterns.iter().any(|pattern| pattern.is_match(value))
                        })
                })
            }),
            Self::VlessRoute(ports) => ports.matches(
                context
                    .inbound
                    .and_then(|inbound| inbound.vless_route)
                    .unwrap_or_default(),
            ),
            Self::LocalIp(ips) => local
                .and_then(destination_ip)
                .is_some_and(|ip| ips.matches(ip)),
            Self::LocalPort(ports) => ports.matches(endpoint_port(local)),
        }
    }
}

fn endpoint_port(destination: Option<&Destination>) -> Port {
    destination
        .map(|endpoint| endpoint.port)
        .unwrap_or_default()
}

#[derive(Debug)]
pub(crate) struct Domains {
    custom: GeoSiteMatcher,
    sites: Vec<(Arc<GeoSiteMatcher>, bool)>,
}

impl Domains {
    fn compile(values: Vec<String>, geo: Option<&GeoData>) -> Result<Self, ConditionError> {
        let mut custom = Vec::new();
        let mut sites = Vec::new();
        for value in values {
            let (rule, invert) = inversion(&value);
            if let Some((file, code)) = geo_reference(rule, "geosite:") {
                let (code, code_invert) = inversion(code);
                if code.is_empty() || code.contains([':', '@']) {
                    return Err(invalid("domain", &value));
                }
                let matcher = geo
                    .and_then(|geo| match file {
                        Some(file) => geo.shared_geosite_in(file, code),
                        None => geo.shared_geosite(code),
                    })
                    .ok_or_else(|| unknown_geo("domain", "GeoSite", rule))?;
                sites.push((matcher, invert ^ code_invert));
                continue;
            }

            use domain::Type;
            let (kind, pattern) = match value.split_once(':') {
                None => (Type::Substr, value),
                Some(("keyword", pattern)) => (Type::Substr, pattern.into()),
                Some(("domain", pattern)) => (Type::Domain, pattern.into()),
                Some(("full", pattern)) => (Type::Full, pattern.into()),
                Some(("regex" | "regexp", pattern)) => (Type::Regex, pattern.into()),
                Some(("dotless", pattern)) if !pattern.contains('.') => {
                    (Type::Regex, format!("^[^.]*{pattern}[^.]*$"))
                }
                _ => return Err(invalid("domain", &value)),
            };
            custom.push(Domain {
                r#type: kind as i32,
                value: pattern,
                attribute: Vec::new(),
            });
        }
        let custom = GeoSiteMatcher::new(custom).map_err(|source| ConditionError::Matcher {
            field: "domain",
            source,
        })?;
        Ok(Self { custom, sites })
    }

    fn matches(&self, name: &str) -> bool {
        self.custom.contains(name)
            || self
                .sites
                .iter()
                .any(|(matcher, invert)| matcher.contains_with_inversion(name, *invert))
    }
}

#[derive(Debug)]
pub(crate) struct Ips {
    custom: GeoIpMatcher,
    reversed_custom: Vec<GeoIpMatcher>,
    geoip: Vec<(Arc<GeoIpMatcher>, bool)>,
}

impl Ips {
    fn compile(
        field: &'static str,
        values: &[String],
        geo: Option<&GeoData>,
    ) -> Result<Self, ConditionError> {
        let mut custom = Vec::new();
        let mut reversed_custom = Vec::new();
        let mut geoip = Vec::new();
        let error = |source| ConditionError::Matcher { field, source };
        for value in values {
            let (rule, invert) = inversion(value);
            if let Some((file, code)) = geo_reference(rule, "geoip:") {
                let (code, code_invert) = inversion(code);
                if code.is_empty() || code.contains(':') {
                    return Err(invalid(field, value));
                }
                let matcher = geo
                    .and_then(|geo| match file {
                        Some(file) => geo.shared_geoip_in(file, code),
                        None => geo.shared_geoip(code),
                    })
                    .ok_or_else(|| unknown_geo(field, "GeoIP", rule))?;
                geoip.push((matcher, invert ^ code_invert));
            } else {
                let cidr = parse_cidr(rule).ok_or_else(|| invalid(field, value))?;
                if invert {
                    // NOT A OR NOT B is not equivalent to NOT (A OR B).
                    reversed_custom.push(GeoIpMatcher::new([cidr], true).map_err(error)?);
                } else {
                    custom.push(cidr);
                }
            }
        }
        let custom = GeoIpMatcher::new(custom, false).map_err(error)?;
        Ok(Self {
            custom,
            reversed_custom,
            geoip,
        })
    }

    fn matches(&self, address: IpAddr) -> bool {
        self.custom.contains(address)
            || self
                .reversed_custom
                .iter()
                .any(|matcher| matcher.contains(address))
            || self
                .geoip
                .iter()
                .any(|(matcher, invert)| matcher.contains_with_inversion(address, *invert))
    }
}

fn parse_cidr(value: &str) -> Option<Cidr> {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let address = address
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(address);
    let (ip, width) = match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => (ip.octets().to_vec(), 32),
        IpAddr::V6(ip) => (ip.octets().to_vec(), 128),
    };
    let prefix = match prefix {
        Some(prefix) if prefix.bytes().all(|b| b.is_ascii_digit()) => prefix.parse().ok()?,
        Some(_) => return None,
        None => width,
    };
    (prefix <= width).then_some(Cidr { ip, prefix })
}

fn geo_reference<'a>(rule: &'a str, prefix: &str) -> Option<(Option<&'a str>, &'a str)> {
    if let Some(code) = rule.strip_prefix(prefix) {
        Some((None, code))
    } else {
        let (file, code) = rule.strip_prefix("ext:")?.split_once(':')?;
        Some((Some(file), code))
    }
}

#[derive(Debug)]
pub(crate) struct Ports(Vec<RangeInclusive<u16>>);

impl Ports {
    fn compile(field: &'static str, values: &[String]) -> Result<Self, ConditionError> {
        let ranges = tokens(values)
            .map(|value| {
                if value.eq_ignore_ascii_case("any") {
                    return Ok(0..=u16::MAX);
                }
                let (first, last) = value.split_once('-').unwrap_or((value, value));
                let parse = |text: &str| {
                    text.trim()
                        .parse::<Port>()
                        .map(Port::get)
                        .map_err(|_| invalid(field, value))
                };
                let (first, last) = (parse(first)?, parse(last)?);
                if first > last {
                    return Err(invalid(field, value));
                }
                Ok(first..=last)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self(ranges))
    }

    fn matches(&self, port: Port) -> bool {
        self.0.iter().any(|range| range.contains(&port.get()))
    }
}

#[derive(Debug)]
pub(crate) enum UserPattern {
    Email(String),
    Regex(Regex),
}

impl UserPattern {
    fn compile(value: String) -> Result<Self, ConditionError> {
        if let Some(pattern) = value.strip_prefix("regexp:").filter(|p| !p.is_empty()) {
            return compile_regex("user", pattern).map(Self::Regex);
        }
        Ok(Self::Email(value))
    }

    fn matches(&self, email: &str) -> bool {
        match self {
            Self::Email(value) => value == email,
            Self::Regex(pattern) => pattern.is_match(email),
        }
    }
}

fn tokens(values: &[String]) -> impl Iterator<Item = &str> {
    values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
}

fn inversion(value: &str) -> (&str, bool) {
    let remainder = value.trim_start_matches('!');
    (remainder, (value.len() - remainder.len()) % 2 != 0)
}

fn invalid(field: &'static str, value: &str) -> ConditionError {
    ConditionError::InvalidValue {
        field,
        value: value.to_owned(),
    }
}

fn unknown_geo(field: &'static str, dataset: &'static str, code: &str) -> ConditionError {
    ConditionError::UnknownGeoCode {
        field,
        dataset,
        code: code.to_owned(),
    }
}

fn compile_regex(field: &'static str, pattern: &str) -> Result<Regex, ConditionError> {
    Regex::new(pattern).map_err(|source| ConditionError::Regex {
        field,
        pattern: pattern.to_owned(),
        source,
    })
}
