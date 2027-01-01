use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use regex::Regex;
use thiserror::Error;
use xrustcore_geodata::{
    Cidr, Domain, DomainQuery, GeoData, GeoIpMatcher, GeoSiteMatcher, MatcherError, domain,
};
use xrustcore_net::{Destination, Network, Port, ProcessInfo};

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
    pub process: Vec<String>,
    pub local_os: Vec<String>,
    /// `Some(empty)` matches everything like Go's empty `MemoryPortList`.
    pub user_level: Option<Vec<String>>,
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
    Process(ProcessMatcher),
    LocalOs(bool),
    UserLevel(Option<Ports>),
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
        if !self.process.is_empty() {
            compiled.push(Condition::Process(ProcessMatcher::compile(self.process)));
        }
        if !self.local_os.is_empty() {
            compiled.push(Condition::LocalOs(
                self.local_os
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(goos())),
            ));
        }
        if let Some(values) = self.user_level {
            let ports = if values.is_empty() {
                None
            } else {
                Some(Ports::compile("userLevel", &values)?)
            };
            compiled.push(Condition::UserLevel(ports));
        }
        if compiled.is_empty() {
            return Err(ConditionError::Empty);
        }
        Ok(compiled)
    }
}

impl Condition {
    pub(crate) fn matches(&self, context: &RouteContext<'_>, domain: &DomainQuery<'_>) -> bool {
        let source = context.inbound.and_then(|inbound| inbound.source.as_ref());
        let local = context.inbound.and_then(|inbound| inbound.local.as_ref());
        match self {
            Self::InboundTag(tags) => context
                .inbound
                .is_some_and(|inbound| !inbound.tag.is_empty() && tags.contains(&inbound.tag)),
            Self::Domain(domains) => domain.matches_any(&domains.entries),
            Self::TargetIp(ips) => context.target_ips().any(|ip| ips.matches(ip)),
            Self::TargetPort(ports) => ports.matches(endpoint_port(context.dial_target())),
            Self::Network(networks) => context.network().is_some_and(|n| networks.contains(&n)),
            Self::SourceIp(ips) => context.source_ips().any(|ip| ips.matches(ip)),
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
            Self::LocalIp(ips) => context.local_ips().any(|ip| ips.matches(ip)),
            Self::LocalPort(ports) => ports.matches(endpoint_port(local)),
            Self::Process(matcher) => matcher.matches(context),
            Self::LocalOs(matched) => *matched,
            Self::UserLevel(ports) => match ports {
                None => true,
                Some(ports) => {
                    ports.is_empty()
                        || ports.matches(Port::new(0))
                        || ports.matches(Port::new(context.user_level))
                }
            },
        }
    }
}

fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

#[derive(Debug, Default)]
pub(crate) struct ProcessMatcher {
    process_names: Vec<String>,
    abs_paths: Vec<String>,
    folders: Vec<String>,
    match_xray_self: bool,
}

impl ProcessMatcher {
    fn compile(names: Vec<String>) -> Self {
        let mut matcher = Self::default();
        for name in names {
            if name == "self/" {
                matcher.match_xray_self = true;
                continue;
            }
            let name = if name == "xray/" {
                let Ok(path) = std::env::current_exe() else {
                    continue;
                };
                path.to_string_lossy().into_owned()
            } else {
                name
            };
            let name = to_slash(&name);
            if name.is_empty() {
                continue;
            }
            if name.ends_with('/') {
                matcher.folders.push(name);
            } else if name.contains('/') {
                matcher.abs_paths.push(name);
            } else {
                let name = name.strip_suffix(".exe").unwrap_or(&name);
                if !name.is_empty() {
                    matcher.process_names.push(name.to_owned());
                }
            }
        }
        matcher
    }

    fn matches(&self, context: &RouteContext<'_>) -> bool {
        let Some(source) = context.inbound.and_then(|inbound| inbound.source.as_ref()) else {
            return false;
        };
        let Some(src_ip) = destination_ip(source) else {
            return false;
        };
        let network = match context.network() {
            Some(Network::Tcp) => "tcp",
            Some(Network::Udp) => "udp",
            _ => return false,
        };
        let destination = context
            .outbound
            .and_then(|outbound| outbound.original_target.as_ref())
            .or(context.target)
            .or_else(|| context.dial_target());
        let (dest_ip, dest_port) = destination
            .and_then(|destination| {
                destination_ip(destination).map(|ip| (ip_string(ip), destination.port.get()))
            })
            .unwrap_or_default();
        let Ok(info) = xrustcore_net::find_process(
            network,
            &ip_string(src_ip),
            source.port.get(),
            &dest_ip,
            dest_port,
        ) else {
            return false;
        };
        self.matches_info(&info)
    }

    fn matches_info(&self, info: &ProcessInfo) -> bool {
        if self.match_xray_self && info.pid == std::process::id() as i32 {
            return true;
        }
        if !info.name.is_empty() && self.process_names.iter().any(|name| name == &info.name) {
            return true;
        }
        if !info.path.is_empty()
            && (self.abs_paths.iter().any(|path| path == &info.path)
                || self
                    .folders
                    .iter()
                    .any(|folder| info.path.starts_with(folder.as_str())))
        {
            return true;
        }
        false
    }
}

fn to_slash(name: &str) -> String {
    #[cfg(windows)]
    {
        name.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        name.to_owned()
    }
}

fn ip_string(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |ip| ip.to_string()),
    }
}

fn endpoint_port(destination: Option<&Destination>) -> Port {
    destination
        .map(|endpoint| endpoint.port)
        .unwrap_or_default()
}

#[derive(Debug)]
pub(crate) struct Domains {
    entries: Vec<(Arc<GeoSiteMatcher>, bool)>,
    literals_only: bool,
}

impl Domains {
    pub(crate) fn literals(&self) -> Option<&GeoSiteMatcher> {
        self.literals_only.then(|| self.entries[0].0.as_ref())
    }

    fn compile(values: Vec<String>, geo: Option<&GeoData>) -> Result<Self, ConditionError> {
        let mut custom = Vec::new();
        let mut sites = Vec::new();
        for value in values {
            let (rule, invert) = inversion(&value);
            if let Some((file, code)) = geo_reference(rule, "geosite:") {
                let (code, code_invert) = inversion(code);
                let (code, attrs) = code.split_once('@').unwrap_or((code, ""));
                if code.is_empty()
                    || code.contains([':', '@'])
                    || attrs.starts_with('@')
                    || attrs.ends_with('@')
                    || attrs.contains("@@")
                {
                    return Err(invalid("domain", &value));
                }
                let matcher = geo
                    .and_then(|geo| match file {
                        Some(file) => geo.shared_geosite_in(file, code),
                        None => geo.shared_geosite(code),
                    })
                    .ok_or_else(|| unknown_geo("domain", "GeoSite", rule))?;
                let matcher =
                    if attrs.is_empty() {
                        matcher
                    } else {
                        Arc::new(matcher.filtered(attrs).map_err(|source| {
                            ConditionError::Matcher {
                                field: "domain",
                                source,
                            }
                        })?)
                    };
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
        let literals_only = sites.is_empty()
            && !custom.is_empty()
            && custom.iter().all(|pattern| {
                matches!(pattern.r#type(), domain::Type::Domain | domain::Type::Full)
            });
        if !custom.is_empty() {
            let custom = GeoSiteMatcher::new(custom).map_err(|source| ConditionError::Matcher {
                field: "domain",
                source,
            })?;
            sites.insert(0, (Arc::new(custom), false));
        }
        Ok(Self {
            entries: sites,
            literals_only,
        })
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
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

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

#[cfg(test)]
mod process_tests {
    use super::*;

    #[test]
    fn process_matcher_classifies_and_matches_like_go() {
        let matcher = ProcessMatcher::compile(vec![
            "self/".into(),
            "curl.exe".into(),
            "curl".into(),
            "/usr/bin/wget".into(),
            "/opt/bin/".into(),
            "".into(),
            ".exe".into(),
        ]);
        assert!(matcher.match_xray_self);
        assert_eq!(matcher.process_names, ["curl", "curl"]);
        assert_eq!(matcher.abs_paths, ["/usr/bin/wget"]);
        assert_eq!(matcher.folders, ["/opt/bin/"]);
        assert!(matcher.matches_info(&ProcessInfo {
            pid: std::process::id() as i32,
            name: String::new(),
            path: String::new(),
        }));
        assert!(!matcher.matches_info(&ProcessInfo {
            pid: std::process::id() as i32 + 1,
            name: "missing".into(),
            path: "/bin/missing".into(),
        }));
        assert!(matcher.matches_info(&ProcessInfo {
            pid: 1,
            name: "curl".into(),
            path: String::new(),
        }));
        assert!(matcher.matches_info(&ProcessInfo {
            pid: 1,
            name: "other".into(),
            path: "/usr/bin/wget".into(),
        }));
        assert!(matcher.matches_info(&ProcessInfo {
            pid: 1,
            name: "other".into(),
            path: "/opt/bin/other".into(),
        }));
        assert!(!matcher.matches_info(&ProcessInfo {
            pid: 1,
            name: String::new(),
            path: String::new(),
        }));
    }

    #[test]
    fn process_matcher_rewrites_xray_and_ignores_empty_entries() {
        let exe = std::env::current_exe().unwrap();
        let exe = to_slash(&exe.to_string_lossy());
        let matcher = ProcessMatcher::compile(vec!["xray/".into(), String::new()]);
        assert_eq!(matcher.abs_paths, [exe.as_str()]);
        assert!(matcher.matches_info(&ProcessInfo {
            pid: 1,
            name: "other".into(),
            path: exe,
        }));
        let empty = ProcessMatcher::compile(vec![String::new()]);
        assert!(!empty.matches_info(&ProcessInfo {
            pid: 1,
            name: String::new(),
            path: String::new(),
        }));
    }
}
