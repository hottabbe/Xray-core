use std::{sync::Arc, time::Duration};

use xrustcore_dns::{
    DnsClient, DnsClientConfig, DomainStrategy, FakeDnsHolder, HostMapping, HostValue, NameServer,
    wire::RCode,
};
use xrustcore_geodata::{GeoIpMatcher, GeoSiteMatcher, domain::Type};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    app::dns,
    common::{
        geodata::{DomainRule, IpRule, domain_rule, ip_rule},
        net::{self, ip_or_domain},
    },
};

use crate::{SettingsResult, config::parse_ip, geo::GeoAssets};

pub(crate) fn build(
    config: dns::Config,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
) -> SettingsResult<DnsClient> {
    if !config.script.is_empty() || !config.client_ip.is_empty() {
        return Err("unsupported DNS script or EDNS client subnet".into());
    }
    let strategy = query_strategy(config.query_strategy)?;
    let mut name_servers = config
        .name_server
        .into_iter()
        .enumerate()
        .map(|(index, server)| {
            nameserver(server, geo, fake_dns)
                .map_err(|error| format!("nameserver #{index}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if name_servers.is_empty() {
        name_servers.push(NameServer::system());
    }
    let host_mappings = config
        .static_hosts
        .into_iter()
        .map(|mapping| {
            let domain = domain(mapping.domain.ok_or("missing DNS hosts domain")?, geo)?;
            let value = if mapping.proxied_domain.is_empty() {
                HostValue::Addresses(
                    mapping
                        .ip
                        .iter()
                        .map(|ip| parse_ip(ip))
                        .collect::<SettingsResult<_>>()?,
                )
            } else if let Some(code) = mapping.proxied_domain.strip_prefix('#') {
                HostValue::ResponseCode(RCode(code.parse()?))
            } else {
                HostValue::Alias(mapping.proxied_domain.parse()?)
            };
            Ok(HostMapping { domain, value })
        })
        .collect::<SettingsResult<_>>()?;
    Ok(DnsClient::new(DnsClientConfig {
        name_servers,
        host_mappings,
        strategy,
        disable_cache: config.disable_cache,
        disable_fallback: config.disable_fallback,
        disable_fallback_if_match: config.disable_fallback_if_match,
        apply_server_selection: true,
        parallel_query: config.enable_parallel_query,
        ..DnsClientConfig::default()
    })?)
}

fn query_strategy(value: i32) -> SettingsResult<DomainStrategy> {
    Ok(match dns::QueryStrategy::try_from(value)? {
        dns::QueryStrategy::UseIp => DomainStrategy::UseIP,
        dns::QueryStrategy::UseIp4 => DomainStrategy::UseIPv4,
        dns::QueryStrategy::UseIp6 => DomainStrategy::UseIPv6,
        dns::QueryStrategy::UseSys => return Err("unsupported DNS UseSystem query strategy".into()),
    })
}

fn nameserver(
    config: dns::NameServer,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
) -> SettingsResult<NameServer> {
    if !config.client_ip.is_empty() {
        return Err("unsupported DNS EDNS client subnet".into());
    }
    let endpoint = config.address.ok_or("missing DNS endpoint")?;
    let address = endpoint
        .address
        .and_then(|address| address.address)
        .ok_or("missing DNS address")?;
    let mut network = match net::Network::try_from(endpoint.network)? {
        net::Network::Unknown | net::Network::Udp => Network::Udp,
        net::Network::Tcp => Network::Tcp,
        other => return Err(format!("unsupported DNS endpoint network {other:?}").into()),
    };
    let mut port = if endpoint.port == 0 {
        Port::new(53)
    } else {
        Port::try_from(endpoint.port)?
    };
    let mut server = match address {
        ip_or_domain::Address::Domain(host) if host.eq_ignore_ascii_case("localhost") => {
            NameServer::system()
        }
        ip_or_domain::Address::Domain(host) if host.eq_ignore_ascii_case("fakedns") => {
            NameServer::fake_dns(
                Destination::new(network, Address::parse_host(&host)?, port)?,
                fake_dns
                    .ok_or("fakedns nameserver requires a FakeDNS engine")?
                    .clone(),
            )
        }
        address => {
            let address = match address {
                ip_or_domain::Address::Ip(ip) => parse_ip(&ip)?.into(),
                ip_or_domain::Address::Domain(host) => {
                    if let Some((scheme, authority)) = host.split_once("://") {
                        network = match scheme.to_ascii_lowercase().as_str() {
                            "udp" | "udp+local" => Network::Udp,
                            "tcp" | "tcp+local" => Network::Tcp,
                            _ => {
                                return Err(format!(
                                    "unsupported DNS nameserver scheme {scheme:?}"
                                )
                                .into());
                            }
                        };
                        let (address, override_port) = authority_endpoint(authority)?;
                        if let Some(override_port) = override_port {
                            port = override_port;
                        }
                        address
                    } else {
                        Address::parse_host(&host)?
                    }
                }
            };
            NameServer::new(Destination::new(network, address, port)?)
        }
    };
    if config.timeout_ms != 0 {
        // Go stores milliseconds in a signed duration measured in nanoseconds.
        if config.timeout_ms > i64::MAX as u64 / 1_000_000 {
            return Err("DNS timeoutMs is too large".into());
        }
        server.timeout = Duration::from_millis(config.timeout_ms);
    }
    server.retries = 0;
    server.strategy = query_strategy(config.query_strategy)?;
    server.skip_fallback = config.skip_fallback;
    server.final_query = config.final_query;
    server.disable_cache = config.disable_cache;
    server.domains = config
        .domain
        .into_iter()
        .map(|rule| domain(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.expected_ips = config
        .expected_ip
        .into_iter()
        .map(|rule| ip(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.unexpected_ips = config
        .unexpected_ip
        .into_iter()
        .map(|rule| ip(rule, geo))
        .collect::<SettingsResult<_>>()?;
    server.prefer_expected_ips = config.act_prior;
    server.avoid_unexpected_ips = config.act_unprior;
    server.policy_id = config.policy_id;
    Ok(server)
}

fn authority_endpoint(authority: &str) -> SettingsResult<(Address, Option<Port>)> {
    if authority.contains(['/', '?', '#', '@']) {
        return Err("expected host[:port] in DNS nameserver URL".into());
    }
    if let Ok(socket) = authority.parse::<std::net::SocketAddr>() {
        return Ok((socket.ip().into(), Some(Port::new(socket.port()))));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        return Ok((Address::parse_host(host)?, Some(port.parse()?)));
    }
    Ok((Address::parse_host(authority)?, None))
}

pub(crate) fn domain(
    rule: DomainRule,
    geo: &mut GeoAssets<'_>,
) -> SettingsResult<(Arc<GeoSiteMatcher>, bool)> {
    match rule.value.ok_or("missing DNS domain rule value")? {
        domain_rule::Value::Geosite(rule) => geo.site(&rule),
        domain_rule::Value::Custom(mut domain) => {
            if matches!(Type::try_from(domain.r#type)?, Type::Full | Type::Domain) {
                domain
                    .value
                    .truncate(domain.value.trim_end_matches('.').len());
            }
            Ok((Arc::new(GeoSiteMatcher::new([domain])?), false))
        }
    }
}

fn ip(rule: IpRule, geo: &mut GeoAssets<'_>) -> SettingsResult<(Arc<GeoIpMatcher>, bool)> {
    match rule.value.ok_or("missing DNS IP rule value")? {
        ip_rule::Value::Geoip(rule) => Ok((geo.ip(&rule)?, rule.reverse_match)),
        ip_rule::Value::Custom(rule) => {
            let cidr = rule.cidr.ok_or("missing CIDR in DNS IP rule")?;
            Ok((
                Arc::new(GeoIpMatcher::new([cidr], false)?),
                rule.reverse_match,
            ))
        }
    }
}
