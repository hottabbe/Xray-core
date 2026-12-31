use std::{
    io,
    net::IpAddr,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};

use xrustcore_core::async_trait;
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsDatagram, DnsStream, DomainStrategy, FakeDnsHolder, HostMapping,
    HostValue, NameServer, UpstreamDispatcher, wire::RCode,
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
use xrustcore_proxy::udp::UdpSession;
use xrustcore_session::Inbound;

use crate::{
    SettingsResult,
    config::parse_ip,
    dispatch::{Dispatcher, RoutedConnector},
    geo::GeoAssets,
    log::RuntimeLogger,
};

tokio::task_local! {
    // This marker is internal session metadata; matching a configured tag
    // does not turn real inbound traffic into DNS upstream traffic.
    pub(crate) static UPSTREAM_QUERY: ();
}

pub(crate) fn is_upstream_query() -> bool {
    UPSTREAM_QUERY.try_with(|()| ()).is_ok()
}

#[derive(Default)]
pub(crate) struct DnsDispatch {
    runtime: OnceLock<(Weak<Dispatcher>, Arc<RuntimeLogger>)>,
}

impl DnsDispatch {
    pub(crate) fn bind(&self, dispatcher: &Arc<Dispatcher>, logger: Arc<RuntimeLogger>) {
        let _ = self.runtime.set((Arc::downgrade(dispatcher), logger));
    }

    fn connector(&self, tag: &str) -> io::Result<RoutedConnector> {
        let (dispatcher, logger) = self.runtime.get().ok_or(io::ErrorKind::NotConnected)?;
        let dispatcher = dispatcher.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        Ok(RoutedConnector {
            cancel: dispatcher.cancel.clone(),
            dispatcher,
            sniffing: Arc::default(),
            inbound: Inbound {
                tag: tag.to_owned(),
                name: "dns".to_owned(),
                ..Inbound::default()
            },
            original_destination: None,
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
            logger: logger.clone(),
        })
    }
}

#[async_trait]
impl UpstreamDispatcher for DnsDispatch {
    async fn tcp(
        &self,
        tag: &str,
        protocol: &str,
        target: Destination,
    ) -> io::Result<Box<dyn DnsStream>> {
        let connector = self.connector(tag)?;
        let stream = UPSTREAM_QUERY
            .scope((), connector.connect_routed(target, None, protocol))
            .await
            .map_err(io::Error::other)?;
        Ok(Box::new(stream))
    }

    async fn udp(&self, tag: &str, target: Destination) -> io::Result<Box<dyn DnsDatagram>> {
        let connector = self.connector(tag)?;
        let session = UPSTREAM_QUERY
            .scope(
                (),
                connector.connect_udp_routed(([0, 0, 0, 0], 0).into(), target, None),
            )
            .await
            .map_err(io::Error::other)?
            .ok_or(io::ErrorKind::PermissionDenied)?;
        Ok(Box::new(RoutedDatagram(session)))
    }
}

struct RoutedDatagram(Box<dyn UdpSession>);

#[async_trait]
impl DnsDatagram for RoutedDatagram {
    async fn send(&self, request: &[u8]) -> io::Result<()> {
        self.0.send(request).await.map_err(io::Error::other)
    }

    async fn recv(&self, response: &mut [u8]) -> io::Result<usize> {
        self.0
            .recv_from(response)
            .await
            .map(|(len, _)| len)
            .map_err(io::Error::other)
    }
}

pub(crate) fn build(
    config: dns::Config,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
    dispatcher: Arc<DnsDispatch>,
) -> SettingsResult<DnsClient> {
    let global_client_ip = parse_client_ip(&config.client_ip)?;
    let (strategy, use_system_routes) = query_strategy(config.query_strategy)?;
    if !config.script.is_empty() {
        return Err("unsupported DNS script".into());
    }
    let default_tag = if config.tag.is_empty() {
        format!("xray.system.{}", xrustcore_util::Uuid::new_v4()?)
    } else {
        config.tag
    };
    let mut name_servers = config
        .name_server
        .into_iter()
        .enumerate()
        .map(|(index, server)| {
            nameserver(server, geo, fake_dns, &default_tag, global_client_ip)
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
    Ok(DnsClient::with_upstream_dispatcher(
        DnsClientConfig {
            name_servers,
            host_mappings,
            strategy,
            use_system_routes,
            disable_cache: config.disable_cache,
            disable_fallback: config.disable_fallback,
            disable_fallback_if_match: config.disable_fallback_if_match,
            apply_server_selection: true,
            parallel_query: config.enable_parallel_query,
            ..DnsClientConfig::default()
        },
        dispatcher,
    )?)
}

fn query_strategy(value: i32) -> SettingsResult<(DomainStrategy, bool)> {
    Ok(match dns::QueryStrategy::try_from(value)? {
        dns::QueryStrategy::UseIp => (DomainStrategy::UseIP, false),
        dns::QueryStrategy::UseIp4 => (DomainStrategy::UseIPv4, false),
        dns::QueryStrategy::UseIp6 => (DomainStrategy::UseIPv6, false),
        dns::QueryStrategy::UseSys => (DomainStrategy::UseIP, true),
    })
}

fn parse_client_ip(bytes: &[u8]) -> SettingsResult<Option<IpAddr>> {
    match bytes.len() {
        0 => Ok(None),
        4 => {
            let mut octets = [0; 4];
            octets.copy_from_slice(bytes);
            Ok(Some(IpAddr::from(octets)))
        }
        16 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(bytes);
            Ok(Some(IpAddr::from(octets)))
        }
        len => Err(format!("unexpected client IP length {len}").into()),
    }
}

fn nameserver(
    config: dns::NameServer,
    geo: &mut GeoAssets<'_>,
    fake_dns: Option<&Arc<FakeDnsHolder>>,
    default_tag: &str,
    global_client_ip: Option<IpAddr>,
) -> SettingsResult<NameServer> {
    let client_ip = parse_client_ip(&config.client_ip)?.or(global_client_ip);
    let endpoint = config.address.ok_or("missing DNS endpoint")?;
    let address = endpoint
        .address
        .and_then(|address| address.address)
        .ok_or("missing DNS address")?;
    let network = match net::Network::try_from(endpoint.network)? {
        net::Network::Unknown | net::Network::Udp => Network::Udp,
        net::Network::Tcp => Network::Tcp,
        other => return Err(format!("unsupported DNS endpoint network {other:?}").into()),
    };
    let port = if endpoint.port == 0 {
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
            if let ip_or_domain::Address::Domain(host) = &address
                && host.contains("://")
            {
                NameServer::parse(host)?
            } else {
                let address = match address {
                    ip_or_domain::Address::Ip(ip) => parse_ip(&ip)?.into(),
                    ip_or_domain::Address::Domain(host) => Address::parse_host(&host)?,
                };
                NameServer::new(Destination::new(network, address, port)?)
            }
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
    let (strategy, use_system_routes) = query_strategy(config.query_strategy)?;
    server.strategy = strategy;
    server.use_system_routes = use_system_routes;
    server.client_ip = client_ip;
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
    Ok(server.with_tag(if config.tag.is_empty() {
        default_tag.to_owned()
    } else {
        config.tag
    }))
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
