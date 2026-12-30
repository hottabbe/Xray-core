use std::{net::IpAddr, sync::Arc};

use xrustcore_geodata::{GeoIpMatcher, GeoSiteMatcher};
use xrustcore_net::{Address, Destination};
use xrustcore_proto::xray::{
    app::proxyman::SniffingConfig,
    common::geodata::{domain_rule, ip_rule},
};
use xrustcore_session::SniffingRequest;

use super::Sniffed;
use crate::{SettingsResult, geo::GeoAssets};

#[derive(Default)]
pub(crate) struct Sniffing {
    pub(crate) request: SniffingRequest,
    domains: Vec<(Arc<GeoSiteMatcher>, bool)>,
    ips: Vec<Arc<GeoIpMatcher>>,
    inverse_cidrs: Option<GeoIpMatcher>,
    inverse_geoip: Vec<Arc<GeoIpMatcher>>,
}

impl Sniffing {
    pub(crate) fn build(config: SniffingConfig, geo: &mut GeoAssets<'_>) -> SettingsResult<Self> {
        let mut domains = Vec::new();
        let mut custom_domains = Vec::new();
        for rule in config.domains_excluded {
            match rule.value.ok_or("missing sniffing domain exclusion")? {
                domain_rule::Value::Geosite(rule) => domains.push(geo.site(&rule)?),
                domain_rule::Value::Custom(rule) => custom_domains.push(rule),
            }
        }
        if !custom_domains.is_empty() {
            domains.push((Arc::new(GeoSiteMatcher::new(custom_domains)?), false));
        }
        let mut ips = Vec::new();
        let mut cidrs = Vec::new();
        let mut inverse_cidrs = Vec::new();
        let mut inverse_geoip = Vec::new();
        for rule in config.ips_excluded {
            match rule.value.ok_or("missing sniffing IP exclusion")? {
                ip_rule::Value::Geoip(rule) if rule.reverse_match => {
                    inverse_geoip.push(geo.ip(&rule)?)
                }
                ip_rule::Value::Geoip(rule) => ips.push(geo.ip(&rule)?),
                ip_rule::Value::Custom(rule) => {
                    let cidr = rule.cidr.ok_or("missing sniffing exclusion CIDR")?;
                    if rule.reverse_match {
                        inverse_cidrs.push(cidr);
                    } else {
                        cidrs.push(cidr);
                    }
                }
            }
        }
        if !cidrs.is_empty() {
            ips.push(Arc::new(GeoIpMatcher::new(cidrs, false)?));
        }
        Ok(Self {
            request: SniffingRequest {
                enabled: config.enabled,
                metadata_only: config.metadata_only,
                route_only: config.route_only,
                override_destination_for_protocol: config.destination_override,
            },
            domains,
            ips,
            inverse_cidrs: if inverse_cidrs.is_empty() {
                None
            } else {
                Some(GeoIpMatcher::new(inverse_cidrs, true)?)
            },
            inverse_geoip,
        })
    }

    pub(crate) fn inspects_payload(&self) -> bool {
        self.request.enabled && !self.request.metadata_only
    }

    pub(crate) fn override_address(
        &self,
        sniffed: &Sniffed,
        original: &Destination,
        fake_target: bool,
    ) -> Option<Address> {
        let domain = sniffed.domain.as_deref()?;
        if !self
            .request
            .override_destination_for_protocol
            .iter()
            .any(|name| {
                !name.is_empty()
                    && (sniffed.protocol.starts_with(name) || name.starts_with(sniffed.protocol))
                    || (fake_target && matches!(name.as_str(), "fakedns" | "fakedns+others"))
            })
            || self
                .domains
                .iter()
                .any(|(matcher, invert)| matcher.contains_with_inversion(domain, *invert))
        {
            return None;
        }
        let ip = match original.address {
            Address::Ipv4(ip) => Some(IpAddr::from(ip)),
            Address::Ipv6(ip) => Some(IpAddr::from(ip)),
            Address::Domain(_) | Address::Unix(_) => None,
        };
        if ip.is_some_and(|ip| self.excludes_ip(ip)) {
            return None;
        }
        Address::parse_host(domain).ok()
    }

    fn excludes_ip(&self, ip: IpAddr) -> bool {
        self.ips.iter().any(|matcher| matcher.contains(ip))
            || self.inverse_cidrs.as_ref().is_some_and(|matcher| matcher.contains(ip))
            // Go inverts the union of the negative GeoIP sets. An address
            // family absent from all of those sets is never excluded.
            || (self.inverse_geoip.iter().any(|matcher| matcher.contains_with_inversion(ip, true))
                && !self.inverse_geoip.iter().any(|matcher| matcher.contains(ip)))
    }
}
