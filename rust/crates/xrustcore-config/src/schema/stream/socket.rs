use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::{
    AddressPortStrategy, CustomSockopt, HappyEyeballsConfig, QuicParams, SocketConfig,
    StreamConfig,
    finalmask::{filter, proxyprotocol, salamander},
    socket_config::TProxyMode,
};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result, TypedMessage,
    common::{Range, decode, strategy, with_default},
    invalid, masks,
};
use crate::schema::routing::ip_rule;

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Socket {
    mark: i32,
    tcp_fast_open: Option<Value>,
    tproxy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive_original_dest_address: Option<bool>,
    accept_proxy_protocol: bool,
    domain_strategy: String,
    dialer_proxy: String,
    tcp_keep_alive_interval: i32,
    tcp_keep_alive_idle: i32,
    tcp_congestion: String,
    tcp_window_clamp: i32,
    tcp_max_seg: i32,
    penetrate: bool,
    tcp_user_timeout: i32,
    v6only: bool,
    interface: String,
    tcp_mptcp: bool,
    custom_sockopt: Option<Vec<Custom>>,
    address_port_strategy: String,
    happy_eyeballs: Option<Happy>,
    trusted_x_forwarded_for: Option<Vec<String>>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Custom {
    system: String,
    network: String,
    level: String,
    opt: String,
    value: String,
    r#type: String,
}

#[derive(Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Happy {
    #[serde(rename = "prioritizeIPv6")]
    prioritize_ipv6: bool,
    try_delay_ms: u64,
    interleave: u32,
    max_concurrent_try: u32,
}

impl Default for Happy {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            try_delay_ms: 0,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

impl Socket {
    pub(super) fn build(&self) -> Result<SocketConfig> {
        let tfo = match &self.tcp_fast_open {
            None => 0,
            Some(Value::Bool(true)) => 256,
            Some(Value::Bool(false)) => -1,
            Some(Value::Number(n)) => n.as_f64().unwrap_or_default() as i32,
            _ => {
                return Err(invalid(
                    "tcpFastOpen: only boolean and integer value is acceptable",
                ));
            }
        };
        let tproxy = match self.tproxy.to_ascii_lowercase().as_str() {
            "tproxy" => TProxyMode::TProxy,
            "redirect" => TProxyMode::Redirect,
            _ => TProxyMode::Off,
        };
        let address_port_strategy = match self.address_port_strategy.to_ascii_lowercase().as_str() {
            "" | "none" => AddressPortStrategy::None,
            "srvportonly" => AddressPortStrategy::SrvPortOnly,
            "srvaddressonly" => AddressPortStrategy::SrvAddressOnly,
            "srvportandaddress" => AddressPortStrategy::SrvPortAndAddress,
            "txtportonly" => AddressPortStrategy::TxtPortOnly,
            "txtaddressonly" => AddressPortStrategy::TxtAddressOnly,
            "txtportandaddress" => AddressPortStrategy::TxtPortAndAddress,
            _ => {
                return Err(invalid(format!(
                    "unsupported address and port strategy: {}",
                    self.address_port_strategy
                )));
            }
        };
        let default = Happy::default();
        let happy = self.happy_eyeballs.as_ref().unwrap_or(&default);
        Ok(SocketConfig {
            mark: self.mark,
            tfo,
            tproxy: tproxy.into(),
            receive_original_dest_address: self.receive_original_dest_address.unwrap_or_default(),
            domain_strategy: strategy(&self.domain_strategy, false)?,
            address_port_strategy: address_port_strategy.into(),
            accept_proxy_protocol: self.accept_proxy_protocol,
            dialer_proxy: self.dialer_proxy.clone(),
            tcp_keep_alive_interval: self.tcp_keep_alive_interval,
            tcp_keep_alive_idle: self.tcp_keep_alive_idle,
            tcp_congestion: self.tcp_congestion.clone(),
            tcp_window_clamp: self.tcp_window_clamp,
            tcp_max_seg: self.tcp_max_seg,
            penetrate: self.penetrate,
            tcp_user_timeout: self.tcp_user_timeout,
            v6only: self.v6only,
            interface: self.interface.clone(),
            tcp_mptcp: self.tcp_mptcp,
            custom_sockopt: self
                .custom_sockopt
                .iter()
                .flatten()
                .map(|s| CustomSockopt {
                    system: s.system.clone(),
                    network: s.network.clone(),
                    level: s.level.clone(),
                    opt: s.opt.clone(),
                    value: s.value.clone(),
                    r#type: s.r#type.clone(),
                })
                .collect(),
            happy_eyeballs: Some(HappyEyeballsConfig {
                prioritize_ipv6: happy.prioritize_ipv6,
                try_delay_ms: happy.try_delay_ms,
                interleave: happy.interleave,
                max_concurrent_try: happy.max_concurrent_try,
            }),
            trusted_x_forwarded_for: self.trusted_x_forwarded_for.clone().unwrap_or_default(),
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct FinalMask {
    tcp: Option<Vec<Mask>>,
    udp: Option<Vec<Mask>>,
    quic_params: Option<Quic>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Mask {
    r#type: String,
    settings: Option<Value>,
}

impl Mask {
    fn build(
        &self,
        tcp: bool,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
    ) -> Result<TypedMessage> {
        let empty = Value::Object(Default::default());
        let settings = self.settings.as_ref().unwrap_or(&empty);
        match (tcp, self.r#type.to_ascii_lowercase().as_str()) {
            (true, "fragment") => masks::fragment(settings),
            (true, "header-custom") => masks::custom::tcp(settings),
            (false, "header-custom") => masks::custom::udp(settings),
            (false, "noise") => masks::noise(settings, platform),
            (false, "mkcp-legacy") => masks::mkcp_legacy(settings),
            (false, "udphop") => masks::udp_hop(settings),
            (_, "sudoku") => masks::extra::sudoku(settings),
            (false, "turn") => masks::extra::turn(settings),
            (false, "realm") => masks::extra::realm(settings, platform),
            (false, "xdns") => masks::tunnels::xdns(settings, platform, env),
            (false, "xicmp") => masks::tunnels::xicmp(settings),
            (true, "xmc") => masks::xmc::build(settings),
            (true, "proxy-protocol") => {
                #[derive(Deserialize)]
                struct Proxy {
                    #[serde(default)]
                    version: u32,
                }
                let version = match decode::<Proxy>(settings)?.version {
                    0 | 2 => 2,
                    1 => 1,
                    _ => return Err(invalid("PROXY protocol version must be 1 or 2")),
                };
                Ok(TypedMessage::pack(&proxyprotocol::Config { version }))
            }
            (_, "filter") => {
                #[derive(Default, Deserialize)]
                #[serde(default)]
                struct Filter {
                    #[serde(rename = "blockedSourceIPs")]
                    blocked: Vec<String>,
                    #[serde(rename = "allowedSourceIPs")]
                    allowed: Vec<String>,
                }
                let f: Filter = decode(settings)?;
                let blocked_source_ips = f
                    .blocked
                    .iter()
                    .map(|s| ip_rule(s, platform))
                    .collect::<Result<_>>()
                    .context("invalid \"blockedSourceIPs\"")?;
                let allowed_source_ips = f
                    .allowed
                    .iter()
                    .map(|s| ip_rule(s, platform))
                    .collect::<Result<_>>()
                    .context("invalid \"allowedSourceIPs\"")?;
                Ok(TypedMessage::pack(&filter::Config {
                    blocked_source_ips,
                    allowed_source_ips,
                }))
            }
            (false, "salamander") => {
                #[derive(Default, Deserialize)]
                #[serde(default, rename_all = "camelCase")]
                struct Salamander {
                    password: String,
                    packet_size: Range,
                }
                let Salamander {
                    password,
                    packet_size,
                } = decode(settings)?;
                let (min_packet_size, max_packet_size) = packet_size.bounds();
                if max_packet_size <= 0 {
                    return Ok(TypedMessage::pack(&salamander::Config { password }));
                }
                if min_packet_size <= 0 || max_packet_size > 2048 {
                    return Err(invalid("gecko: invalid min/max packet size"));
                }
                Ok(TypedMessage::pack(&salamander::GeckoConfig {
                    password,
                    min_packet_size,
                    max_packet_size,
                }))
            }
            _ => Err(invalid("unsupported finalmask type for this network")),
        }
    }
}

impl FinalMask {
    pub(super) fn extend(&mut self, tcp: Vec<Mask>, udp: Vec<Mask>) {
        if !tcp.is_empty() {
            self.tcp.get_or_insert_with(Vec::new).extend(tcp);
        }
        if !udp.is_empty() {
            self.udp.get_or_insert_with(Vec::new).extend(udp);
        }
    }

    pub(super) fn has_non_noise_udp(&self) -> bool {
        self.udp
            .iter()
            .flatten()
            .any(|m| !m.r#type.eq_ignore_ascii_case("noise"))
    }

    pub(super) fn apply(
        self,
        stream: &mut StreamConfig,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
    ) -> Result<()> {
        for (masks, tcp, out) in [
            (self.tcp, true, &mut stream.tcpmasks),
            (self.udp, false, &mut stream.udpmasks),
        ] {
            for mask in masks.unwrap_or_default() {
                out.push(
                    mask.build(tcp, platform, env)
                        .context(format!("failed to build mask with type {}", mask.r#type))?,
                );
            }
        }
        stream.quic_params = self.quic_params.map(|q| q.build(env)).transpose()?;
        if stream.protocol_name == "xhttp"
            && stream
                .quic_params
                .as_ref()
                .is_some_and(|q| q.congestion == "brutal")
        {
            return Err(invalid(
                r#"XHTTP: "brutal" is for Hysteria, use "force-brutal", "bbr" or "reno""#,
            ));
        }
        Ok(())
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Quic {
    congestion: String,
    debug: bool,
    bbr_profile: String,
    brutal_up: String,
    brutal_down: String,
    brutal_disable_loss_compensation: bool,
    init_stream_receive_window: u64,
    max_stream_receive_window: u64,
    init_connection_receive_window: u64,
    max_connection_receive_window: u64,
    max_idle_timeout: i64,
    keep_alive_period: i64,
    #[serde(rename = "disablePathMTUDiscovery")]
    disable_path_mtu_discovery: bool,
    disable_chrome_parrot: bool,
    #[serde(rename = "disableGSO")]
    disable_gso: bool,
    max_incoming_streams: i64,
    disable_stateless_reset: bool,
}

fn bandwidth(s: &str) -> Result<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let i = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let value = s[..i].parse::<f64>().map_err(invalid)?;
    let multiplier = match s[i..].trim() {
        "" | "b" | "bps" => 1.,
        "k" | "kb" | "kbps" => 1e3,
        "m" | "mb" | "mbps" => 1e6,
        "g" | "gb" | "gbps" => 1e9,
        "t" | "tb" | "tbps" => 1e12,
        unit => return Err(invalid(format!("unsupported unit: {unit}"))),
    };
    Ok((value * multiplier) as u64 / 8)
}

impl Quic {
    pub(super) fn build(self, env: &mut HashMap<String, String>) -> Result<QuicParams> {
        let bbr_profile = with_default(&self.bbr_profile, "standard").to_ascii_lowercase();
        if !matches!(
            bbr_profile.as_str(),
            "standard" | "conservative" | "aggressive"
        ) {
            return Err(invalid("unknown bbr profile"));
        }
        let brutal_up = bandwidth(&self.brutal_up)?;
        let brutal_down = bandwidth(&self.brutal_down)?;
        for (name, bytes) in [("BrutalUp", brutal_up), ("BrutalDown", brutal_down)] {
            if (1..65536).contains(&bytes) {
                return Err(invalid(format!(
                    "{name} must be at least 65536 bytes per second"
                )));
            }
        }
        let congestion = self.congestion.to_ascii_lowercase();
        match congestion.as_str() {
            "force-brutal" if brutal_up == 0 => return Err(invalid("force-brutal requires up")),
            "" | "brutal" | "force-brutal" | "reno" | "bbr" => (),
            _ => return Err(invalid(format!("unknown congestion control: {congestion}"))),
        }
        if [
            self.init_stream_receive_window,
            self.max_stream_receive_window,
            self.init_connection_receive_window,
            self.max_connection_receive_window,
        ]
        .into_iter()
        .any(|n| (1..16384).contains(&n))
        {
            return Err(invalid("QUIC receive window must be at least 16384"));
        }
        if !matches!(self.max_idle_timeout, 0 | 4..=120)
            || !matches!(self.keep_alive_period, 0 | 2..=60)
            || !matches!(self.max_incoming_streams, 0 | 8..)
        {
            return Err(invalid(
                "invalid QUIC timeout, keepalive or incoming stream limit",
            ));
        }
        // Go sets both process flags and never clears them on debug:false.
        // Keep this side effect instance-wide, outside the wire protobuf.
        if self.debug {
            for name in ["HYSTERIA_BBR_DEBUG", "HYSTERIA_BRUTAL_DEBUG"] {
                env.insert(name.into(), "true".into());
            }
        }
        Ok(QuicParams {
            congestion,
            bbr_profile,
            brutal_up,
            brutal_down,
            brutal_disable_loss_compensation: self.brutal_disable_loss_compensation,
            init_stream_receive_window: self.init_stream_receive_window,
            max_stream_receive_window: self.max_stream_receive_window,
            init_conn_receive_window: self.init_connection_receive_window,
            max_conn_receive_window: self.max_connection_receive_window,
            max_idle_timeout: self.max_idle_timeout,
            keep_alive_period: self.keep_alive_period,
            disable_path_mtu_discovery: self.disable_path_mtu_discovery,
            disable_chrome_parrot: self.disable_chrome_parrot,
            disable_gso: self.disable_gso,
            max_incoming_streams: self.max_incoming_streams,
            disable_stateless_reset: self.disable_stateless_reset,
        })
    }
}
