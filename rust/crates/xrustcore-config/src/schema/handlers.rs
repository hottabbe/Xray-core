use std::{collections::HashMap, net::IpAddr, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::{
    app::proxyman::{ReceiverConfig, SenderConfig, SniffingConfig},
    common::net::{IpOrDomain, ip_or_domain},
    core::{InboundHandlerConfig, OutboundHandlerConfig},
};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result, TypedMessage,
    common::{Ports, Strings, address, address_field, ip_bytes, parse_ip, strategy},
    invalid, proxy, removed, routing,
    stream::Stream,
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Sniffing {
    enabled: bool,
    dest_override: Option<Strings>,
    domains_excluded: Option<Strings>,
    ips_excluded: Option<Strings>,
    metadata_only: bool,
    route_only: bool,
}

impl Sniffing {
    pub(super) fn build(self, platform: &PlatformEnv) -> Result<SniffingConfig> {
        let mut destination_override = Vec::new();
        for protocol in self.dest_override.unwrap_or_default().0 {
            destination_override.push(
                match protocol.to_ascii_lowercase().as_str() {
                    "http" => "http",
                    "tls" | "ssl" | "https" => "tls",
                    "quic" => "quic",
                    "fakedns" | "fakedns+others" => "fakedns",
                    _ => return Err(invalid(format!("unknown protocol: {protocol}"))),
                }
                .into(),
            );
        }
        Ok(SniffingConfig {
            enabled: self.enabled,
            destination_override,
            domains_excluded: routing::domains(self.domains_excluded, platform)?,
            ips_excluded: routing::ips(self.ips_excluded, platform)?,
            metadata_only: self.metadata_only,
            route_only: self.route_only,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Inbound {
    protocol: String,
    port: Option<Ports>,
    #[serde(deserialize_with = "address_field")]
    listen: Option<String>,
    settings: Option<Value>,
    pub(super) tag: String,
    stream_settings: Option<Box<Stream>>,
    sniffing: Option<Sniffing>,
}

impl Inbound {
    pub(super) fn build(
        self,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
    ) -> Result<InboundHandlerConfig> {
        let protocol = self.protocol.to_ascii_lowercase();
        let mut receiver = ReceiverConfig::default();
        if protocol != "tun" {
            let listen = self.listen.unwrap_or_default();
            if !listen.is_empty() {
                receiver.listen = Some(address(&listen));
            }
            if listen.is_empty() || listen == "localhost" || parse_ip(&listen).is_some() {
                let port = self.port.ok_or_else(|| {
                    if listen.is_empty() {
                        invalid("Listen on AnyIP but no Port(s) set in InboundDetour.")
                    } else {
                        invalid("Listen on specific ip without port in InboundDetour.")
                    }
                })?;
                receiver.port_list = Some(port.0);
            } else if !Path::new(&listen).is_absolute() && !listen.starts_with('@') {
                return Err(invalid(format!(
                    "unable to listen on domain address: {listen}"
                )));
            }
        }
        receiver.stream_settings = self
            .stream_settings
            .map(|s| s.build(platform, env, 0))
            .transpose()?;
        receiver.sniffing_settings = self
            .sniffing
            .map(|s| s.build(platform))
            .transpose()
            .context("failed to build sniffing config")?;
        let proxy = proxy::inbound(&self.protocol, self.settings, env, platform, &mut receiver)?;
        let network = receiver
            .stream_settings
            .as_ref()
            .map(|s| s.protocol_name.as_str());
        if network == Some("masque") && protocol != "masque" {
            return Err(invalid(
                "the masque transport can only be used by the masque inbound",
            ));
        }
        if network == Some("xdrive") {
            if protocol != "vless" {
                return Err(invalid("the xdrive transport can only be used by VLESS"));
            }
            if let Some(ports) = &receiver.port_list
                && !matches!(ports.range.as_slice(), [p] if p.from == p.to)
            {
                return Err(invalid("the xdrive transport can only listen on one port"));
            }
        }
        Ok(InboundHandlerConfig {
            tag: self.tag,
            receiver_settings: Some(TypedMessage::pack(&receiver)),
            proxy_settings: Some(proxy),
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Outbound {
    protocol: String,
    send_through: Option<String>,
    pub(super) tag: String,
    settings: Option<Value>,
    stream_settings: Option<Box<Stream>>,
    proxy_settings: Option<Value>,
    mux: Option<Value>,
    target_strategy: Option<String>,
}

impl Outbound {
    pub(super) fn build(
        self,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
    ) -> Result<OutboundHandlerConfig> {
        if self.proxy_settings.is_some() {
            return Err(removed(
                "outbound \"proxySettings\"",
                "\"streamSettings.sockopt.dialerProxy\"",
            ));
        }
        let mut sender = SenderConfig {
            target_strategy: strategy(self.target_strategy.as_deref().unwrap_or_default(), true)?,
            ..Default::default()
        };
        if let Some(via) = self.send_through {
            let mut parts = via.split('/');
            let host = parts.next().unwrap_or_default();
            // Go strips brackets before trimming whitespace, even for domains.
            let host = host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(host)
                .trim();
            let via = IpOrDomain {
                address: Some(match host.parse::<IpAddr>() {
                    Ok(ip) => ip_or_domain::Address::Ip(ip_bytes(ip.to_canonical())),
                    Err(_) => ip_or_domain::Address::Domain(host.to_owned()),
                }),
            };
            if let Some(mask) = parts.next() {
                sender.via_cidr = mask.into();
            } else if let Some(ip_or_domain::Address::Domain(domain)) = &via.address
                && !matches!(domain.as_str(), "origin" | "srcip")
            {
                return Err(invalid(format!("unable to send through: {domain}")));
            }
            sender.via = Some(via);
        }
        sender.stream_settings = self
            .stream_settings
            .map(|s| s.build(platform, env, 0))
            .transpose()
            .context("failed to build stream settings for outbound detour")?;
        let protocol = self.protocol.to_ascii_lowercase();
        let proxy = proxy::outbound(&self.protocol, self.settings, env, platform, &mut sender)?;
        if let Some(stream) = &sender.stream_settings {
            if stream.protocol_name == "xdrive" && protocol != "vless" {
                return Err(invalid("the xdrive transport can only be used by VLESS"));
            }
            if stream.protocol_name == "masque" && protocol != "masque" {
                return Err(invalid(
                    "the masque transport can only be used by the masque outbound",
                ));
            }
        }
        if matches!(protocol.as_str(), "blackhole" | "block") {
            sender.stream_settings = None;
        }
        Ok(OutboundHandlerConfig {
            tag: self.tag,
            sender_settings: Some(TypedMessage::pack(&sender)),
            proxy_settings: Some(proxy),
            ..Default::default()
        })
    }
}

pub(super) fn private_address(host: &str) -> bool {
    match parse_ip(host) {
        Some(IpAddr::V4(ip)) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        Some(IpAddr::V6(ip)) => {
            ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback()
        }
        None => {
            let s = host.trim_end_matches('.').to_ascii_lowercase();
            (!s.contains('.')
                && s.len() <= 63
                && s.starts_with(|c: char| c.is_ascii_lowercase())
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !s.ends_with('-'))
                || [
                    "lan",
                    "localdomain",
                    "example",
                    "invalid",
                    "localhost",
                    "test",
                    "local",
                    "home.arpa",
                    "internal",
                ]
                .iter()
                .any(|suffix| {
                    s.strip_suffix(suffix)
                        .is_some_and(|p| p.is_empty() || p.ends_with('.'))
                })
        }
    }
}
