//! Runtime Freedom firewall rules and legacy fragment/noise writers.
//!
//! The JSON schema already lowers `fragment`, `noises` and `finalRules` into
//! the `xray.proxy.freedom.Config` fields. This module implements the matching
//! and wire behavior that Go's `proxy/freedom` applies at dispatch time.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::Mutex,
    task::JoinHandle,
    time::Instant,
};
use xrustcore_apps::log::Level;
use xrustcore_core::async_trait;
use xrustcore_geodata::{Cidr, GeoIpMatcher};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::{
        geodata::{IpRule, ip_rule},
        log::Severity,
        net::Network as ProtoNetwork,
    },
    proxy::freedom::{FirewallConfig, Fragment, Noise, Range, Reply, RuleAction},
};
use xrustcore_proxy::{BoxStream, ProxyError};
use xrustcore_transport::{AsyncStream, StreamAddr, finalmask::PacketIo};
use xrustcore_util::{fill_random, random_bytes};

use crate::{SettingsResult, geo::GeoAssets, log::RuntimeLogger, stats::Traffic};

const HTTP_403_RESPONSE: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const REPLY_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug)]
struct BlockDelay {
    min: u64,
    max: u64,
}

#[derive(Clone, Debug)]
struct IpMatcher {
    groups: Vec<Arc<GeoIpMatcher>>,
}

impl IpMatcher {
    fn new(cidrs: Vec<Cidr>, reverse: bool) -> SettingsResult<Self> {
        Ok(Self {
            groups: vec![Arc::new(GeoIpMatcher::new(cidrs, reverse)?)],
        })
    }

    fn matches(&self, ip: IpAddr) -> bool {
        self.groups.iter().any(|group| group.contains(ip))
    }
}

#[derive(Clone)]
pub(crate) struct FirewallRule {
    action: Action,
    networks: [bool; 8],
    ports: Vec<(u16, u16)>,
    ip: Option<IpMatcher>,
    delay: Option<BlockDelay>,
    log_level: Option<i32>,
    reply: Vec<u8>,
}

impl FirewallRule {
    pub(crate) fn is_block(&self) -> bool {
        self.action == Action::Block
    }

    fn matches(&self, network: Network, address: &Address, port: Port) -> bool {
        let index = match network {
            Network::Tcp => ProtoNetwork::Tcp as usize,
            Network::Udp => ProtoNetwork::Udp as usize,
            Network::Unix => ProtoNetwork::Unix as usize,
        };
        if !self.networks[index] {
            return false;
        }
        let port = port.get();
        if !self.ports.is_empty()
            && !self
                .ports
                .iter()
                .any(|&(from, to)| from <= port && port <= to)
        {
            return false;
        }
        match &self.ip {
            None => true,
            Some(matcher) => match address {
                Address::Ipv4(ip) => matcher.matches(IpAddr::V4(*ip)),
                Address::Ipv6(ip) => matcher.matches(IpAddr::V6(*ip)),
                Address::Domain(_) | Address::Unix(_) => false,
            },
        }
    }

    fn unconditional_block(&self) -> bool {
        self.is_block() && self.networks == [true; 8] && self.ports.is_empty() && self.ip.is_none()
    }

    fn block_delay(&self) -> Duration {
        let (min, max) = self.delay.map_or((30, 90), |delay| (delay.min, delay.max));
        let span = if max >= min {
            max.saturating_sub(min)
        } else {
            min.saturating_sub(max)
        };
        let seconds = min.saturating_add(roll(span.saturating_add(1)));
        Duration::from_secs(seconds)
    }

    fn log_block(&self, logger: &RuntimeLogger, target: &Destination, delay: Duration) {
        let level = match self.log_level {
            None => Level::Info,
            Some(value) => match Severity::try_from(value) {
                Ok(Severity::Unknown) | Err(_) => return,
                Ok(Severity::Error) => Level::Error,
                Ok(Severity::Warning) => Level::Warning,
                Ok(Severity::Info) => Level::Info,
                Ok(Severity::Debug) => Level::Debug,
            },
        };
        let _ = logger.log(
            level,
            format_args!(
                "target blocked by a firewall rule: {target}, blackholing connection for {}s",
                delay.as_secs()
            ),
        );
    }

    pub(crate) fn blocked_stream(&self, logger: &RuntimeLogger, target: &Destination) -> BoxStream {
        let delay = self.block_delay();
        self.log_block(logger, target, delay);
        Box::new(BlockedStream::new(self.reply.clone(), delay))
    }

    pub(crate) fn blocked_udp(
        &self,
        logger: &RuntimeLogger,
        target: &Destination,
        reply_source: &Destination,
    ) -> Box<dyn xrustcore_proxy::udp::UdpSession> {
        let delay = self.block_delay();
        self.log_block(logger, target, delay);
        // Go's blackhole writes an unaddressed buffer. UDP inbounds use the
        // requested destination as its source, even if a resolved or
        // redirected address triggered the rule.
        Box::new(BlockedUdp::new(
            self.reply.clone(),
            reply_source.clone(),
            delay,
        ))
    }
}

#[derive(Clone)]
pub(crate) struct Firewall {
    rules: Vec<FirewallRule>,
    disabled: bool,
}

impl Firewall {
    pub(crate) fn parse(
        config: Vec<FirewallConfig>,
        geo: &mut GeoAssets<'_>,
        disabled: bool,
    ) -> SettingsResult<Self> {
        let mut rules = Vec::with_capacity(config.len());
        for rule in config {
            rules.push(parse_firewall_rule(rule, geo)?);
        }
        Ok(Self { rules, disabled })
    }

    pub(crate) fn default_rule(&self, inbound_name: &str) -> Option<&'static FirewallRule> {
        if self.disabled {
            None
        } else {
            default_rule_for_inbound(inbound_name)
        }
    }

    /// A VLESS reverse worker without any explicit firewall rules keeps the
    /// runtime's explicit allow requirement instead of waiting out the
    /// default blackhole delay.
    pub(crate) fn is_unconfigured(&self) -> bool {
        !self.disabled && self.rules.is_empty()
    }

    pub(crate) fn active(&self, default: Option<&FirewallRule>) -> bool {
        !self.disabled && (!self.rules.is_empty() || default.is_some())
    }

    pub(crate) fn unconditional_block(&self) -> Option<&FirewallRule> {
        if self.disabled {
            return None;
        }
        self.rules.first().filter(|rule| rule.unconditional_block())
    }

    pub(crate) fn match_rule<'a>(
        &'a self,
        network: Network,
        address: &Address,
        port: Port,
        default: Option<&'a FirewallRule>,
    ) -> Option<&'a FirewallRule> {
        if self.disabled {
            return None;
        }
        if let Some(rule) = self
            .rules
            .iter()
            .find(|rule| rule.matches(network, address, port))
        {
            return Some(rule);
        }
        default.filter(|rule| rule.matches(network, address, port))
    }
}

pub(crate) fn default_rule_for_inbound(name: &str) -> Option<&'static FirewallRule> {
    match name {
        "vless-reverse" => Some(&DEFAULT_BLOCK_ALL),
        "vless" | "vmess" | "trojan" | "hysteria" | "wireguard" | "masque" => {
            Some(&DEFAULT_BLOCK_PRIVATE)
        }
        name if name.starts_with("shadowsocks") => Some(&DEFAULT_BLOCK_PRIVATE),
        _ => None,
    }
}

static DEFAULT_BLOCK_PRIVATE: LazyLock<FirewallRule> = LazyLock::new(|| FirewallRule {
    action: Action::Block,
    networks: [true; 8],
    ports: Vec::new(),
    ip: Some(private_ip_matcher()),
    delay: None,
    log_level: Some(Severity::Warning as i32),
    reply: Vec::new(),
});

static DEFAULT_BLOCK_ALL: LazyLock<FirewallRule> = LazyLock::new(|| FirewallRule {
    action: Action::Block,
    networks: [true; 8],
    ports: Vec::new(),
    ip: None,
    delay: None,
    log_level: Some(Severity::Warning as i32),
    reply: Vec::new(),
});

const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "0.0.0.0/32",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/29",
    "192.0.0.8/32",
    "192.0.0.9/32",
    "192.0.0.10/32",
    "192.0.0.170/32",
    "192.0.0.171/32",
    "192.0.2.0/24",
    "192.52.193.0/24",
    "192.88.99.2/32",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "224.0.0.0/4",
    "::1/128",
    "::/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "100:0:0:1::/64",
    "2001::/32",
    "2001:1::1/128",
    "2001:1::2/128",
    "2001:1::3/128",
    "2001:2::/48",
    "2001:3::/32",
    "2001:20::/28",
    "2001:30::/28",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn private_ip_matcher() -> IpMatcher {
    let cidrs = PRIVATE_CIDRS
        .iter()
        .map(|text| parse_cidr_text(text))
        .collect();
    IpMatcher::new(cidrs, false).expect("static private CIDRs are valid")
}

fn parse_cidr_text(text: &str) -> Cidr {
    let (ip, prefix) = text.rsplit_once('/').expect("CIDR contains prefix");
    let ip: IpAddr = ip.parse().expect("CIDR address is valid");
    let bytes = match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Cidr {
        ip: bytes,
        prefix: prefix.parse().expect("CIDR prefix is valid"),
    }
}

fn parse_firewall_rule(
    config: FirewallConfig,
    geo: &mut GeoAssets<'_>,
) -> SettingsResult<FirewallRule> {
    let action = match RuleAction::try_from(config.action) {
        Ok(RuleAction::Allow) => Action::Allow,
        Ok(RuleAction::Block) => Action::Block,
        Err(_) => return Err(format!("unknown firewall action: {}", config.action).into()),
    };
    let reply = match config.reply {
        None => Vec::new(),
        Some(Reply {
            r#type,
            custom_response_data,
        }) => match r#type.as_str() {
            "" | "none" => Vec::new(),
            "http" => HTTP_403_RESPONSE.to_vec(),
            "custom" => custom_response_data,
            other => return Err(format!("unknown firewall reply: {other}").into()),
        },
    };
    let networks = if config.networks.is_empty() {
        [true; 8]
    } else {
        let mut networks = [false; 8];
        for network in config.networks {
            let index = usize::try_from(network)
                .ok()
                .filter(|index| *index < networks.len())
                .ok_or_else(|| format!("unknown firewall network: {network}"))?;
            networks[index] = true;
        }
        networks
    };
    let ports = config
        .port_list
        .map(|list| {
            list.range
                .into_iter()
                .map(|range| (range.from as u16, range.to as u16))
                .collect()
        })
        .unwrap_or_default();
    let ip = if config.ip.is_empty() {
        None
    } else {
        Some(parse_ip_matcher(config.ip, geo)?)
    };
    Ok(FirewallRule {
        action,
        networks,
        ports,
        ip,
        delay: config
            .delay
            .map(|Range { min, max }| BlockDelay { min, max }),
        log_level: config.log_level,
        reply,
    })
}

fn valid_cidr(cidr: &Cidr) -> bool {
    match cidr.ip.len() {
        4 => cidr.prefix <= 32,
        16 => cidr.prefix <= 128,
        _ => false,
    }
}

fn parse_ip_matcher(rules: Vec<IpRule>, geo: &mut GeoAssets<'_>) -> SettingsResult<IpMatcher> {
    let mut pos_custom = Vec::new();
    let mut neg_custom = Vec::new();
    let mut pos_geo = Vec::new();
    let mut neg_geo = Vec::new();
    let mut live = [Vec::new(), Vec::new()];
    for rule in rules {
        match rule
            .value
            .ok_or("missing IP rule value in Freedom firewall")?
        {
            ip_rule::Value::Custom(rule) => {
                let cidr = rule
                    .cidr
                    .ok_or("missing CIDR in Freedom firewall IP rule")?;
                if valid_cidr(&cidr) {
                    if rule.reverse_match {
                        neg_custom.push(cidr);
                    } else {
                        pos_custom.push(cidr);
                    }
                }
            }
            ip_rule::Value::Geoip(rule) => {
                if geo.registry.is_some() {
                    live[usize::from(rule.reverse_match)]
                        .push((crate::geo::ip_file(&rule).to_owned(), rule.code));
                    continue;
                }
                let cidrs = geo.firewall_ip_cidrs(&rule)?;
                let target = if rule.reverse_match {
                    &mut neg_geo
                } else {
                    &mut pos_geo
                };
                target.extend(cidrs.into_iter().filter(valid_cidr));
            }
        }
    }
    let mut groups = Vec::new();
    if let Some(registry) = &geo.registry {
        for (index, entries) in live.into_iter().enumerate() {
            if !entries.is_empty() {
                groups.push(Arc::new(registry.union(entries, index == 1, true)?));
            }
        }
    }
    for (cidrs, reverse) in [
        (pos_custom, false),
        (neg_custom, true),
        (pos_geo, false),
        (neg_geo, true),
    ] {
        if !cidrs.is_empty() {
            groups.push(Arc::new(GeoIpMatcher::new(cidrs, reverse)?));
        }
    }
    Ok(IpMatcher { groups })
}

#[derive(Clone, Copy, Debug)]
enum ApplyTo {
    Ip,
    Ipv4,
    Ipv6,
}

#[derive(Clone)]
pub(crate) struct NoiseSpec {
    apply_to: ApplyTo,
    packet: Option<Vec<u8>>,
    length_min: u64,
    length_max: u64,
    delay_min: u64,
    delay_max: u64,
}

pub(crate) fn parse_noises(noises: Vec<Noise>) -> SettingsResult<Arc<[NoiseSpec]>> {
    let mut parsed = Vec::with_capacity(noises.len());
    for noise in noises {
        let apply_to = match noise.apply_to.to_ascii_lowercase().as_str() {
            "" | "ip" | "all" => ApplyTo::Ip,
            "ipv4" => ApplyTo::Ipv4,
            "ipv6" => ApplyTo::Ipv6,
            _ => return Err("Invalid applyTo, only ip/ipv4/ipv6 are supported".into()),
        };
        let packet = if noise.packet.is_empty() {
            if noise.length_min.min(noise.length_max) == 0 {
                return Err("rand lengthMin or lengthMax cannot be 0".into());
            }
            None
        } else {
            Some(noise.packet)
        };
        parsed.push(NoiseSpec {
            apply_to,
            packet,
            length_min: noise.length_min,
            length_max: noise.length_max,
            delay_min: noise.delay_min,
            delay_max: noise.delay_max,
        });
    }
    Ok(parsed.into())
}

#[derive(Clone)]
pub(crate) struct FragmentConfig {
    packets_from: u64,
    packets_to: u64,
    length_min: u64,
    length_max: u64,
    interval_min: u64,
    interval_max: u64,
    max_split_min: u64,
    max_split_max: u64,
}

pub(crate) fn parse_fragment(fragment: Fragment) -> SettingsResult<Arc<FragmentConfig>> {
    if fragment.length_min.min(fragment.length_max) == 0 {
        return Err("LengthMin can't be 0".into());
    }
    Ok(Arc::new(FragmentConfig {
        packets_from: fragment.packets_from,
        packets_to: fragment.packets_to,
        length_min: fragment.length_min,
        length_max: fragment.length_max,
        interval_min: fragment.interval_min,
        interval_max: fragment.interval_max,
        max_split_min: fragment.max_split_min,
        max_split_max: fragment.max_split_max,
    }))
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if fill_random(&mut bytes).is_err() {
        return 0;
    }
    u64::from_le_bytes(bytes)
}

fn roll(upper: u64) -> u64 {
    if upper <= 1 { 0 } else { random_u64() % upper }
}

// Go's crypto.RandBetween is half-open, and returns its lower bound when the
// interval is empty or only one value wide after swapping reversed bounds.
fn rand_between(from: u64, to: u64) -> u64 {
    let (from, to) = if from <= to { (from, to) } else { (to, from) };
    match to - from {
        0 | 1 => from,
        span => from + roll(span),
    }
}

fn bounded_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

pub(crate) fn wrap_fragment(
    stream: BoxStream,
    fragment: Arc<FragmentConfig>,
) -> io::Result<BoxStream> {
    let peer = stream.peer_addr()?;
    let local = stream.local_addr()?;
    let (reader, writer) = tokio::io::split(stream);
    Ok(Box::new(FragmentStream {
        plan: fragment,
        count: 0,
        peer,
        local,
        reader,
        writer: FragmentWriterState::Idle(writer),
    }))
}

type Half = WriteHalf<BoxStream>;

enum FragmentWriterState {
    Idle(Half),
    Busy(JoinHandle<io::Result<Half>>),
    Failed,
}

struct FragmentStream {
    plan: Arc<FragmentConfig>,
    count: u64,
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
    reader: ReadHalf<BoxStream>,
    writer: FragmentWriterState,
}

impl Drop for FragmentStream {
    fn drop(&mut self) {
        if let FragmentWriterState::Busy(task) = &self.writer {
            task.abort();
        }
    }
}

impl FragmentStream {
    fn ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut Half>> {
        if let FragmentWriterState::Busy(task) = &mut self.writer {
            let result = std::task::ready!(Pin::new(task).poll(cx));
            self.writer = FragmentWriterState::Failed;
            let inner = result.map_err(io::Error::other)??;
            self.writer = FragmentWriterState::Idle(inner);
        }
        match &mut self.writer {
            FragmentWriterState::Idle(writer) => Poll::Ready(Ok(writer)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn hello(&self) -> bool {
        self.plan.packets_from == 0 && self.plan.packets_to == 1
    }

    fn selected(&self, count: u64, payload: &[u8]) -> bool {
        if self.hello() {
            return count == 1
                && payload.len() > 5
                && payload[0] == 22
                && record_len(payload) <= payload.len();
        }
        if self.plan.packets_from != 0
            && (count < self.plan.packets_from || count > self.plan.packets_to)
        {
            return false;
        }
        true
    }
}

fn record_len(payload: &[u8]) -> usize {
    5 + usize::from(u16::from_be_bytes([payload[3], payload[4]]))
}

async fn write_fragments(
    plan: &FragmentConfig,
    writer: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> io::Result<()> {
    if plan.packets_from == 0 && plan.packets_to == 1 {
        let record_len = record_len(payload);
        let data = &payload[5..record_len];
        let tail = &payload[record_len..];
        let max_split = rand_between(plan.max_split_min, plan.max_split_max);
        let merge = plan.interval_max == 0;
        let mut hello = Vec::new();
        let mut from = 0usize;
        let mut split = 0u64;
        loop {
            let step = bounded_usize(rand_between(plan.length_min, plan.length_max));
            let mut to = from.saturating_add(step);
            split += 1;
            if to > data.len() || (max_split > 0 && split >= max_split) {
                to = data.len();
            }
            let len = to.saturating_sub(from);
            let mut record = Vec::with_capacity(5 + len);
            record.extend_from_slice(&payload[..3]);
            record.extend_from_slice(&(len as u16).to_be_bytes());
            record.extend_from_slice(&data[from..to]);
            if merge {
                hello.extend_from_slice(&record);
            } else {
                writer.write_all(&record).await?;
                let milliseconds = rand_between(plan.interval_min, plan.interval_max);
                if milliseconds != 0 {
                    tokio::time::sleep(Duration::from_millis(milliseconds)).await;
                }
            }
            from = to;
            if from == data.len() {
                if !hello.is_empty() {
                    writer.write_all(&hello).await?;
                }
                if !tail.is_empty() {
                    writer.write_all(tail).await?;
                }
                return Ok(());
            }
        }
    }

    let max_split = rand_between(plan.max_split_min, plan.max_split_max);
    let mut from = 0usize;
    let mut split = 0u64;
    loop {
        let step = bounded_usize(rand_between(plan.length_min, plan.length_max));
        let mut to = from.saturating_add(step);
        split += 1;
        if to > payload.len() || (max_split > 0 && split >= max_split) {
            to = payload.len();
        }
        writer.write_all(&payload[from..to]).await?;
        from = to;
        let milliseconds = rand_between(plan.interval_min, plan.interval_max);
        if milliseconds != 0 {
            tokio::time::sleep(Duration::from_millis(milliseconds)).await;
        }
        if from >= payload.len() {
            return Ok(());
        }
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = this.count.saturating_add(1);
        let selected = this.selected(count, buf);
        let writer = std::task::ready!(this.ready(cx))?;
        if !selected {
            let written = std::task::ready!(Pin::new(writer).poll_write(cx, buf))?;
            this.count = count;
            return Poll::Ready(Ok(written));
        }
        let FragmentWriterState::Idle(mut writer) =
            std::mem::replace(&mut this.writer, FragmentWriterState::Failed)
        else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        this.count = count;
        let plan = this.plan.clone();
        let size = buf.len().min(128 * 1024);
        let data = buf[..size].to_vec();
        this.writer = FragmentWriterState::Busy(tokio::spawn(async move {
            write_fragments(&plan, &mut writer, &data).await?;
            Ok(writer)
        }));
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(std::task::ready!(self.ready(cx))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(std::task::ready!(self.ready(cx))?).poll_shutdown(cx)
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncStream for FragmentStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }
}

struct BlockedStream {
    reply: Vec<u8>,
    offset: usize,
    uplink_closed: bool,
    read_waker: Option<Waker>,
    grace: Option<Pin<Box<tokio::time::Sleep>>>,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

fn reply_grace(reply: &[u8]) -> Duration {
    if reply.is_empty() {
        Duration::ZERO
    } else {
        REPLY_GRACE
    }
}

impl BlockedStream {
    fn new(reply: Vec<u8>, delay: Duration) -> Self {
        let grace = reply_grace(&reply);
        Self {
            reply,
            offset: 0,
            uplink_closed: false,
            read_waker: None,
            grace: (grace != Duration::ZERO).then(|| Box::pin(tokio::time::sleep(grace))),
            deadline: Box::pin(tokio::time::sleep(grace.saturating_add(delay))),
        }
    }
}

impl AsyncRead for BlockedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.reply.len() {
            let remaining = &this.reply[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            return Poll::Ready(Ok(()));
        }
        if this.uplink_closed {
            return match &mut this.grace {
                Some(grace) => grace.as_mut().poll(cx).map(Ok),
                None => Poll::Ready(Ok(())),
            };
        }
        match this.deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Freedom TCP firewall blackhole expired",
            ))),
            Poll::Pending => {
                this.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for BlockedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if Instant::now() >= self.deadline.deadline() {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Freedom TCP firewall blackhole expired",
            )))
        } else {
            Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.uplink_closed = true;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for BlockedStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

pub(crate) struct NoiseState {
    noises: Arc<[NoiseSpec]>,
    first: Mutex<bool>,
    remote_is_v6: Option<bool>,
}

impl NoiseState {
    pub(crate) fn new(noises: Arc<[NoiseSpec]>, remote_is_v6: Option<bool>) -> Self {
        Self {
            noises,
            first: Mutex::new(true),
            remote_is_v6,
        }
    }

    pub(crate) async fn send(
        &self,
        socket: &PacketIo,
        traffic: &Traffic,
        payload: &[u8],
    ) -> Result<(), ProxyError> {
        let mut first = self.first.lock().await;
        if *first {
            *first = false;
            for noise in self.noises.iter() {
                match noise.apply_to {
                    ApplyTo::Ip => {}
                    ApplyTo::Ipv4 if self.remote_is_v6 == Some(true) => continue,
                    ApplyTo::Ipv6 if self.remote_is_v6 == Some(false) => continue,
                    ApplyTo::Ipv4 | ApplyTo::Ipv6 => {}
                }
                let packet = match &noise.packet {
                    Some(packet) => packet.clone(),
                    None => {
                        let length = rand_between(noise.length_min, noise.length_max);
                        if length > u16::MAX as u64 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "noise packet exceeds UDP payload limit",
                            )
                            .into());
                        }
                        random_bytes(length as usize)?
                    }
                };
                let written = socket.send(&packet).await?;
                traffic.written(written);
                if noise.delay_min != 0 || noise.delay_max != 0 {
                    tokio::time::sleep(Duration::from_millis(rand_between(
                        noise.delay_min,
                        noise.delay_max,
                    )))
                    .await;
                }
            }
        }
        let written = socket.send(payload).await?;
        traffic.written(written);
        Ok(())
    }
}

struct BlockedUdp {
    reply: Vec<u8>,
    source: Destination,
    sent: Mutex<bool>,
    deadline: Instant,
}

impl BlockedUdp {
    fn new(reply: Vec<u8>, source: Destination, delay: Duration) -> Self {
        let duration = reply_grace(&reply).saturating_add(delay);
        Self {
            reply,
            source,
            sent: Mutex::new(false),
            deadline: tokio::time::sleep(duration).deadline(),
        }
    }
}

#[async_trait]
impl xrustcore_proxy::udp::UdpSession for BlockedUdp {
    async fn send(&self, _: &[u8]) -> Result<(), ProxyError> {
        if Instant::now() >= self.deadline {
            Err(ProxyError::UdpBlackholeExpired)
        } else {
            Ok(())
        }
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.recv_from(buffer).await?;
        // Callers requiring a logical source use recv_from; do not resolve a
        // blocked domain just to supply metadata to socket-address consumers.
        let source = source
            .socket_addr()
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], source.port.get())));
        Ok((size, source))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let mut sent = self.sent.lock().await;
        if !*sent && !self.reply.is_empty() && Instant::now() < self.deadline {
            *sent = true;
            let size = self.reply.len().min(buffer.len());
            buffer[..size].copy_from_slice(&self.reply[..size]);
            return Ok((size, self.source.clone()));
        }
        drop(sent);
        tokio::time::sleep_until(self.deadline).await;
        Err(ProxyError::UdpBlackholeExpired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn default_rules_follow_go_inbound_names_and_private_ranges() {
        let private = [
            Address::from(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Address::from(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            Address::from(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))),
            Address::from(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            Address::from(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Address::from("fc00::1".parse::<IpAddr>().unwrap()),
            Address::from("2001:db8::1".parse::<IpAddr>().unwrap()),
        ];
        let public = [
            Address::from(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            Address::from(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Address::from("2606:4700::1111".parse::<IpAddr>().unwrap()),
            Address::Domain("example.com".into()),
        ];
        for name in [
            "vless",
            "vmess",
            "trojan",
            "hysteria",
            "wireguard",
            "masque",
            "shadowsocks",
            "shadowsocks-2022",
            "shadowsocks-2022-relay",
        ] {
            let rule = default_rule_for_inbound(name).expect(name);
            for address in &private {
                assert!(
                    rule.matches(Network::Tcp, address, Port::new(443)),
                    "{name}: {address:?}"
                );
            }
            for address in &public {
                assert!(
                    !rule.matches(Network::Tcp, address, Port::new(443)),
                    "{name}: {address:?}"
                );
            }
        }
        let reverse = default_rule_for_inbound("vless-reverse").unwrap();
        for address in private.iter().chain(public.iter()) {
            assert!(reverse.matches(Network::Tcp, address, Port::new(443)));
        }
        for name in ["socks", "http", "dokodemo-door", "tun"] {
            assert!(default_rule_for_inbound(name).is_none(), "{name}");
        }
    }

    #[test]
    fn rule_matches_network_ports_and_ip_families_like_go() {
        let mut networks = [false; 8];
        networks[ProtoNetwork::Udp as usize] = true;
        let rule = FirewallRule {
            action: Action::Block,
            networks,
            ports: vec![(53, 53)],
            ip: Some(IpMatcher::new(vec![parse_cidr_text("10.0.0.0/8")], false).unwrap()),
            delay: None,
            log_level: None,
            reply: Vec::new(),
        };
        let ipv4 = Address::from(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(rule.matches(Network::Udp, &ipv4, Port::new(53)));
        assert!(!rule.matches(Network::Tcp, &ipv4, Port::new(53)));
        assert!(!rule.matches(Network::Udp, &ipv4, Port::new(54)));
        assert!(!rule.matches(
            Network::Udp,
            &Address::from(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Port::new(53)
        ));
        assert!(!rule.matches(
            Network::Udp,
            &Address::Domain("10.0.0.1".into()),
            Port::new(53)
        ));

        let negative = IpMatcher::new(vec![parse_cidr_text("10.0.0.0/8")], true).unwrap();
        assert!(!negative.matches("10.1.2.3".parse().unwrap()));
        assert!(negative.matches("11.1.2.3".parse().unwrap()));
        assert!(!negative.matches("::1".parse().unwrap()));
    }
}
