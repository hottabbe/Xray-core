use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::net::{IpOrDomain, ip_or_domain},
        transport::internet::{QuicParams, SocketConfig, raw},
    },
};
use xrustcore_util::PlatformEnv;

use crate::{SecurityType, TransportError, tls::TlsOptions};

pub use xrustcore_proto::xray::transport::internet::StreamConfig;

/// Canonical protocol name including the aliases accepted by Go's JSON builder.
pub fn unified_protocol_name(name: &str) -> &str {
    match name {
        "" | "tcp" => "raw",
        "ws" => "websocket",
        "splithttp" => "xhttp",
        "kcp" => "mkcp",
        other => other,
    }
}

#[derive(Clone, Debug)]
pub enum TransportSettings {
    Raw(raw::Config),
    /// Opaque settings for other transports, to be decoded by their implementation.
    Typed(TypedMessage),
}

/// FinalMask messages in configuration order, compiled when opening a socket.
#[derive(Clone, Debug, Default)]
pub struct FinalMask {
    pub tcp: Vec<TypedMessage>,
    pub udp: Vec<TypedMessage>,
    /// Environment for resolving GeoIP assets referenced by `filter` masks.
    /// `None` falls back to the current process environment when compiled.
    pub platform_env: Option<PlatformEnv>,
    /// Runtime-local, when scheduled GeoIP reload is enabled.
    pub geo_registry: Option<xrustcore_geodata::GeoRegistry>,
}

/// Effective settings for one transport. An explicit dial or bind endpoint is
/// supplied separately; callers can obtain the configured endpoint with
/// [`Self::destination`].
#[derive(Clone)]
pub struct MemoryStreamConfig {
    pub address: Option<Address>,
    pub port: Port,
    pub network: Network,
    pub protocol_name: String,
    pub transport_settings: Option<TransportSettings>,
    pub security_type: SecurityType,
    pub security_settings: Option<TypedMessage>,
    /// Local TLS policy and session cache, scoped to this configuration.
    pub tls: TlsOptions,
    pub sockopt: Option<SocketConfig>,
    pub finalmask: FinalMask,
    pub quic_params: Option<QuicParams>,
}

impl Default for MemoryStreamConfig {
    fn default() -> Self {
        Self {
            address: None,
            port: Port::default(),
            network: Network::Tcp,
            protocol_name: "raw".into(),
            transport_settings: None,
            security_type: SecurityType::None,
            security_settings: None,
            tls: TlsOptions::default(),
            sockopt: None,
            finalmask: FinalMask::default(),
            quic_params: None,
        }
    }
}

impl MemoryStreamConfig {
    pub fn destination(&self) -> Result<Option<Destination>, TransportError> {
        self.address
            .clone()
            .map(|address| Destination::new(self.network, address, self.port).map_err(Into::into))
            .transpose()
    }

    pub fn dialer_proxy(&self) -> Option<&str> {
        self.sockopt
            .as_ref()
            .map(|options| options.dialer_proxy.as_str())
            .filter(|tag| !tag.is_empty())
    }
}

impl TryFrom<StreamConfig> for MemoryStreamConfig {
    type Error = TransportError;

    fn try_from(config: StreamConfig) -> Result<Self, Self::Error> {
        let protocol = unified_protocol_name(&config.protocol_name);
        let transport_settings = config
            .transport_settings
            .into_iter()
            .find(|entry| unified_protocol_name(&entry.protocol_name) == protocol)
            .map(|entry| {
                let settings = entry.settings.ok_or(TransportError::InvalidConfig(
                    "selected transport has no settings payload",
                ))?;
                if protocol == "raw" {
                    Ok::<_, TransportError>(TransportSettings::Raw(settings.unpack()?))
                } else {
                    Ok(TransportSettings::Typed(settings))
                }
            })
            .transpose()?;

        let security_type: SecurityType = config.security_type.parse()?;
        if security_type == SecurityType::None && !config.security_settings.is_empty() {
            return Err(TransportError::InvalidConfig(
                "security settings are present without a security type",
            ));
        }
        let security_settings = config
            .security_settings
            .into_iter()
            .find(|settings| Some(settings.r#type.as_str()) == security_type.proto_name());

        Ok(Self {
            address: config.address.map(parse_address).transpose()?,
            port: Port::try_from(config.port)
                .map_err(|_| TransportError::InvalidConfig("port exceeds 65535"))?,
            // StreamConfig's IPOrDomain is a TCP destination in Go as well.
            network: Network::Tcp,
            protocol_name: protocol.to_owned(),
            transport_settings,
            security_type,
            security_settings,
            tls: TlsOptions::default(),
            sockopt: config.socket_settings,
            finalmask: FinalMask {
                tcp: config.tcpmasks,
                udp: config.udpmasks,
                platform_env: None,
                geo_registry: None,
            },
            quic_params: config.quic_params,
        })
    }
}

fn parse_address(address: IpOrDomain) -> Result<Address, TransportError> {
    match address.address {
        Some(ip_or_domain::Address::Ip(bytes)) => {
            if let Ok(octets) = <[u8; 4]>::try_from(bytes.as_slice()) {
                return Ok(Address::Ipv4(Ipv4Addr::from(octets)));
            }
            if let Ok(octets) = <[u8; 16]>::try_from(bytes.as_slice()) {
                return Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))));
            }
            Err(TransportError::InvalidConfig(
                "IP must contain 4 or 16 bytes",
            ))
        }
        Some(ip_or_domain::Address::Domain(domain)) => Ok(Address::parse_host(&domain)?),
        None => Err(TransportError::InvalidConfig("IPOrDomain has no address")),
    }
}
