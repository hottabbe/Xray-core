use std::net::IpAddr;

use xrustcore_net::{Address, Destination, Network};
use xrustcore_session::{Content, Inbound, Outbound, SessionMetadata};

/// Borrowed, synchronous input to a route lookup.
#[derive(Clone, Copy, Debug, Default)]
pub struct RouteContext<'a> {
    pub inbound: Option<&'a Inbound>,
    pub outbound: Option<&'a Outbound>,
    pub content: Option<&'a Content>,
    /// Authenticated email supplied by the dispatcher (not stored in `Inbound` yet).
    pub user: Option<&'a str>,
    /// Explicit dial target, when it has not yet been written to the outbound hop.
    pub target: Option<&'a Destination>,
    /// Explicit lists from an API probe; live sessions use their inbound endpoints.
    pub source_ips: Option<&'a [IpAddr]>,
    pub local_ips: Option<&'a [IpAddr]>,
    /// Target IPs supplied by the caller, replacing the IP from the dial target.
    pub resolved_target_ips: Option<&'a [IpAddr]>,
    /// Authenticated user level (Go `Context.UserLevel`, truncated to u16).
    pub user_level: u16,
    /// Whether a session user is attached (Go `inbound.User != nil`).
    pub authenticated: bool,
}

impl<'a> RouteContext<'a> {
    /// Borrow the active outbound hop from a session metadata read guard or snapshot.
    pub fn from_metadata(metadata: &'a SessionMetadata) -> Self {
        Self {
            inbound: metadata.inbound.as_ref(),
            outbound: metadata.outbounds.last(),
            content: Some(&metadata.content),
            ..Self::default()
        }
    }

    pub fn with_target(mut self, target: &'a Destination) -> Self {
        self.target = Some(target);
        self
    }

    pub fn with_user(mut self, email: &'a str) -> Self {
        self.user = Some(email);
        self
    }

    pub fn with_resolved_target_ips(mut self, ips: &'a [IpAddr]) -> Self {
        self.resolved_target_ips = Some(ips);
        self
    }

    pub fn with_user_level(mut self, level: u16) -> Self {
        self.user_level = level;
        self
    }

    pub fn dial_target(&self) -> Option<&'a Destination> {
        self.target.or_else(|| {
            let outbound = self.outbound?;
            outbound
                .target
                .as_ref()
                .or(outbound.original_target.as_ref())
        })
    }

    pub fn network(&self) -> Option<Network> {
        self.dial_target().map(|target| target.network)
    }

    /// Prefer the route-only domain over the dial target's domain.
    pub fn domain(&self) -> Option<&'a str> {
        let target = self.dial_target()?;
        self.outbound
            .and_then(|outbound| outbound.route_target.as_ref())
            .and_then(destination_domain)
            .or_else(|| destination_domain(target))
    }

    /// Prefer the sniffed protocol over protocol metadata from the handler.
    pub fn protocol(&self) -> Option<&'a str> {
        let content = self.content?;
        Some(
            content
                .sniffed_protocol
                .as_deref()
                .unwrap_or(&content.protocol),
        )
        .filter(|protocol| !protocol.is_empty())
    }

    pub fn source_ips(&self) -> impl Iterator<Item = IpAddr> + use<'a> {
        endpoint_ips(
            self.source_ips,
            self.inbound.and_then(|inbound| inbound.source.as_ref()),
        )
    }

    pub fn local_ips(&self) -> impl Iterator<Item = IpAddr> + use<'a> {
        endpoint_ips(
            self.local_ips,
            self.inbound.and_then(|inbound| inbound.local.as_ref()),
        )
    }

    pub fn target_ips(&self) -> impl Iterator<Item = IpAddr> + use<'a> {
        endpoint_ips(self.resolved_target_ips, self.dial_target())
    }
}

fn endpoint_ips<'a>(
    explicit: Option<&'a [IpAddr]>,
    endpoint: Option<&Destination>,
) -> impl Iterator<Item = IpAddr> + use<'a> {
    let literal = explicit
        .is_none()
        .then(|| endpoint.and_then(destination_ip))
        .flatten();
    explicit.unwrap_or_default().iter().copied().chain(literal)
}

fn destination_domain(destination: &Destination) -> Option<&str> {
    match &destination.address {
        Address::Domain(name) if !name.is_empty() => Some(name),
        _ => None,
    }
}

pub(crate) fn destination_ip(destination: &Destination) -> Option<IpAddr> {
    match &destination.address {
        Address::Ipv4(ip) => Some((*ip).into()),
        Address::Ipv6(ip) => Some((*ip).into()),
        _ => None,
    }
}
