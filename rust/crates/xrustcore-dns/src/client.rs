//! Direct DNS resolution with static hosts and a bounded positive cache.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesOrdered, FuturesUnordered, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{self, Instant};
use xrustcore_geodata::{GeoIpMatcher, GeoSiteMatcher};
use xrustcore_net::{Address, Destination, Network, SocketError, dial_tcp, dial_udp};
use xrustcore_util::fill_random;

use crate::wire::{
    MAX_MESSAGE_SIZE, Message, Name, RCode, RecordClass, RecordData, RecordType, matching_header,
};
use crate::{
    DnsError, FakeDnsHolder, TcpPoolConfig,
    fakedns::{FAKE_DNS_TTL_SECS, IpFamilies},
    tcp_pool::TcpPool,
};

const MAX_CNAME_HOPS: usize = 16;
const HOSTS_TTL: u32 = 10;
const SYSTEM_TTL: u32 = 300;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategy {
    /// Resolve both address families.
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
    /// No family restriction at this IP-only API. A caller that needs to keep
    /// the original domain (e.g. for dialing) should bypass DNS instead.
    AsIs,
}

impl DomainStrategy {
    fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::UseIP | Self::AsIs => true,
            Self::UseIPv4 => ip.is_ipv4(),
            Self::UseIPv6 => ip.is_ipv6(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NameServer {
    /// UDP (with TCP fallback) or TCP. Domain endpoints use the OS resolver.
    pub destination: Destination,
    /// Time budget per attempt, including dialing, TCP fallback and CNAMEs.
    pub timeout: Duration,
    /// Additional attempts after a failed exchange or SERVFAIL.
    pub retries: u8,
    /// Omit this server from fallback unless selected by a domain rule.
    pub skip_fallback: bool,
    /// Stop building the list of candidates after selecting this server.
    pub final_query: bool,
    pub domains: Vec<(Arc<GeoSiteMatcher>, bool)>,
    pub strategy: DomainStrategy,
    pub disable_cache: Option<bool>,
    pub expected_ips: Vec<(Arc<GeoIpMatcher>, bool)>,
    pub unexpected_ips: Vec<(Arc<GeoIpMatcher>, bool)>,
    pub prefer_expected_ips: bool,
    pub avoid_unexpected_ips: bool,
    /// Adjacent candidates with the same policy race during parallel lookup.
    pub policy_id: u32,
    system: bool,
    fake_dns: Option<Arc<FakeDnsHolder>>,
}

impl NameServer {
    pub fn new(destination: Destination) -> Self {
        Self {
            destination,
            timeout: Duration::from_secs(4),
            retries: 1,
            skip_fallback: false,
            final_query: false,
            domains: Vec::new(),
            strategy: DomainStrategy::default(),
            disable_cache: None,
            expected_ips: Vec::new(),
            unexpected_ips: Vec::new(),
            prefer_expected_ips: false,
            avoid_unexpected_ips: false,
            policy_id: 0,
            system: false,
            fake_dns: None,
        }
    }

    /// Delegate resolution to the system resolver, without a DNS wire cache.
    pub fn system() -> Self {
        Self {
            system: true,
            retries: 0,
            ..Self::new(Destination {
                network: Network::Udp,
                address: Address::from(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                port: xrustcore_net::Port::new(53),
            })
        }
    }

    /// Answer locally from a FakeDNS holder, without using the DNS cache.
    pub fn fake_dns(destination: Destination, holder: Arc<FakeDnsHolder>) -> Self {
        Self {
            fake_dns: Some(holder),
            ..Self::new(destination)
        }
    }

    fn matches_domain(&self, name: &Name) -> bool {
        self.domains
            .iter()
            .any(|(matcher, invert)| matcher.contains_with_inversion(domain_text(name), *invert))
    }

    fn filter_ips(&self, mut ips: Vec<IpAddr>) -> Result<Vec<IpAddr>, DnsError> {
        let expected = |ip| {
            self.expected_ips
                .iter()
                .any(|(m, invert)| m.contains_with_inversion(ip, *invert))
        };
        let unexpected = |ip| {
            self.unexpected_ips
                .iter()
                .any(|(m, invert)| m.contains_with_inversion(ip, *invert))
        };
        if !self.prefer_expected_ips && !self.expected_ips.is_empty() {
            ips.retain(|&ip| expected(ip));
        }
        if !self.avoid_unexpected_ips {
            ips.retain(|&ip| !unexpected(ip));
        }
        if self.prefer_expected_ips && ips.iter().copied().any(expected) {
            ips.retain(|&ip| expected(ip));
        }
        if self.avoid_unexpected_ips && ips.iter().any(|&ip| !unexpected(ip)) {
            ips.retain(|&ip| !unexpected(ip));
        }
        nonempty(ips)
    }

    fn validate(&self) -> Result<(), DnsError> {
        if self.destination.network == Network::Unix
            || matches!(self.destination.address, Address::Unix(_))
            || self.destination.port.get() == 0
        {
            return Err(DnsError::InvalidNameServer);
        }
        if let Address::Domain(host) = &self.destination.address
            && (!matches!(Address::parse_host(host), Ok(Address::Domain(_)))
                || !host.is_ascii()
                || host != host.trim()
                || host == "."
                || Name::new(host).is_err())
        {
            return Err(DnsError::InvalidNameServer);
        }
        Ok(())
    }

    async fn lookup(
        &self,
        name: &Name,
        qtype: RecordType,
        pool: &TcpPool,
    ) -> Result<CachedAddresses, DnsError> {
        let mut retries_left = self.retries;
        loop {
            let result = time::timeout(self.timeout, self.lookup_once(name, qtype, pool))
                .await
                .map_err(|_| DnsError::Timeout)
                .and_then(|result| result);
            let retry = matches!(
                result,
                Err(DnsError::Timeout
                    | DnsError::Io(_)
                    | DnsError::Socket(_)
                    | DnsError::Truncated
                    | DnsError::TruncatedTcpResponse
                    | DnsError::ResponseMismatch
                    | DnsError::ResponseCode(RCode::SERV_FAIL))
            );
            if !retry || retries_left == 0 {
                return result;
            }
            retries_left -= 1;
        }
    }

    async fn lookup_once(
        &self,
        name: &Name,
        qtype: RecordType,
        pool: &TcpPool,
    ) -> Result<CachedAddresses, DnsError> {
        let mut current = name.clone();
        let mut visited = HashSet::from([current.clone()]);
        let mut alias_expiry = None;
        loop {
            let response = self.exchange(current.clone(), qtype, pool).await?;
            let rcode = response.rcode();
            if rcode != RCode::NO_ERROR {
                return Err(DnsError::ResponseCode(rcode));
            }
            let received_at = Instant::now();
            let mut followed_alias = false;
            loop {
                let mut ips = Vec::new();
                let mut target = None;
                let mut ttl = u32::MAX;
                for record in response
                    .answers
                    .iter()
                    .filter(|record| record.name == current && record.class == RecordClass::IN)
                {
                    match &record.data {
                        RecordData::A(ip) if qtype == RecordType::A => ips.push(IpAddr::V4(*ip)),
                        RecordData::Aaaa(ip) if qtype == RecordType::AAAA => {
                            ips.push(IpAddr::V6(*ip))
                        }
                        RecordData::Cname(name) => {
                            if target.is_some_and(|target| target != name) {
                                return Err(DnsError::InvalidCnameChain);
                            }
                            target = Some(name);
                        }
                        _ => continue,
                    }
                    ttl = ttl.min(record.ttl);
                }

                let expires_at = expiry(received_at, ttl);
                if let Some(target) = target {
                    if !ips.is_empty()
                        || visited.len() > MAX_CNAME_HOPS
                        || !visited.insert(target.clone())
                    {
                        return Err(DnsError::InvalidCnameChain);
                    }
                    alias_expiry = Some(min_expiry(alias_expiry, expires_at));
                    current = target.clone();
                    followed_alias = true;
                } else if !ips.is_empty() {
                    let mut unique = HashSet::new();
                    ips.retain(|ip| unique.insert(*ip));
                    return Ok(CachedAddresses {
                        ips,
                        expires_at: min_expiry(alias_expiry, expires_at),
                    });
                } else if followed_alias {
                    // This reply ended with an alias: ask the same server for
                    // the target without extending the attempt's deadline.
                    break;
                } else {
                    return Err(DnsError::NoRecords);
                }
            }
        }
    }

    async fn exchange(
        &self,
        name: Name,
        qtype: RecordType,
        pool: &TcpPool,
    ) -> Result<Message, DnsError> {
        let mut id = [0; 2];
        fill_random(&mut id)?;
        let mut query = Message::query_name(name, qtype);
        query.header.id = u16::from_be_bytes(id);
        let request = query.to_bytes()?;

        let mut destination = self.destination.clone();
        if destination.network == Network::Udp {
            let socket = dial_udp(&self.destination).await?;
            if socket.send(&request).await? != request.len() {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            let mut bytes = vec![0; MAX_MESSAGE_SIZE];
            loop {
                let len = socket.recv(&mut bytes).await?;
                let bytes = &bytes[..len];
                if let Some(header) = matching_header(bytes, &query)? {
                    if header.is_truncated() {
                        destination.address = Address::from(socket.peer_addr()?.ip());
                        break;
                    }
                    return Message::parse(bytes);
                }
            }
        }

        destination.network = Network::Tcp;
        if let Some(mut stream) = pool.acquire(&destination) {
            // Only a failed exchange on a reused socket earns a fresh dial;
            // both exchanges are covered by the same outer attempt deadline.
            if let Ok(bytes) = exchange_tcp(&mut stream, &request).await {
                let response = parse_tcp_response(&bytes, &query)?;
                pool.release(destination, stream);
                return Ok(response);
            }
        }
        let mut stream = dial_tcp(&destination, self.timeout)
            .await
            .map_err(|err| match err {
                SocketError::TimedOut { .. } => DnsError::Timeout,
                other => DnsError::Socket(other),
            })?;
        let bytes = exchange_tcp(&mut stream, &request).await?;
        let response = parse_tcp_response(&bytes, &query)?;
        pool.release(destination, stream);
        Ok(response)
    }
}

async fn exchange_tcp(stream: &mut TcpStream, request: &[u8]) -> io::Result<Vec<u8>> {
    // to_bytes enforces the maximum length representable in TCP framing.
    stream.write_u16(request.len() as u16).await?;
    stream.write_all(request).await?;
    let len = stream.read_u16().await?;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty DNS over TCP response",
        ));
    }
    let mut bytes = vec![0; usize::from(len)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn parse_tcp_response(bytes: &[u8], query: &Message) -> Result<Message, DnsError> {
    let header = matching_header(bytes, query)?.ok_or(DnsError::ResponseMismatch)?;
    if header.is_truncated() {
        return Err(DnsError::TruncatedTcpResponse);
    }
    Message::parse(bytes)
}

/// Settings independent of application and protobuf configuration.
#[derive(Clone, Debug)]
pub struct DnsClientConfig {
    pub name_servers: Vec<NameServer>,
    /// Exact match, with case and a trailing dot normalized at construction.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub strategy: DomainStrategy,
    /// Maximum cached (name, address type) pairs. Zero disables caching.
    pub cache_capacity: usize,
    pub host_mappings: Vec<HostMapping>,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub disable_cache: bool,
    /// Honor Xray application domain, skipFallback and finalQuery selection.
    pub apply_server_selection: bool,
    pub parallel_query: bool,
}

#[derive(Clone, Debug)]
pub struct HostMapping {
    pub domain: (Arc<GeoSiteMatcher>, bool),
    pub value: HostValue,
}

#[derive(Clone, Debug)]
pub enum HostValue {
    Addresses(Vec<IpAddr>),
    Alias(Name),
    ResponseCode(RCode),
}

impl Default for DnsClientConfig {
    fn default() -> Self {
        Self {
            name_servers: Vec::new(),
            hosts: HashMap::new(),
            strategy: DomainStrategy::default(),
            cache_capacity: 1024,
            host_mappings: Vec::new(),
            disable_fallback: false,
            disable_fallback_if_match: false,
            disable_cache: false,
            apply_server_selection: false,
            parallel_query: false,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedAddresses {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

impl CachedAddresses {
    fn new(ips: Vec<IpAddr>, ttl: u32) -> Result<Self, DnsError> {
        Ok(Self {
            ips: nonempty(ips)?,
            expires_at: expiry(Instant::now(), ttl),
        })
    }

    fn remaining_ttl(&self) -> u32 {
        let remaining = self.expires_at.saturating_duration_since(Instant::now());
        (remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)) as u32
    }
}

fn expiry(received_at: Instant, ttl: u32) -> Instant {
    // RFC 2181: a TTL with the high bit set is treated as zero.
    let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
    received_at
        .checked_add(Duration::from_secs(u64::from(ttl)))
        .unwrap_or(received_at)
}

fn min_expiry(previous: Option<Instant>, current: Instant) -> Instant {
    previous.map_or(current, |previous| previous.min(current))
}

/// An asynchronous resolver. Share it to share its DNS cache and TCP pools.
/// Dropping the client closes its idle connections.
#[derive(Debug)]
pub struct DnsClient {
    name_servers: Vec<NameServer>,
    tcp_pools: Vec<TcpPool>,
    hosts: HashMap<Name, Vec<IpAddr>>,
    strategy: DomainStrategy,
    cache: Mutex<HashMap<CacheKey, CachedAddresses>>,
    cache_capacity: usize,
    host_mappings: Vec<HostMapping>,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    disable_cache: bool,
    apply_server_selection: bool,
    parallel_query: bool,
}

type CacheKey = (usize, Name, RecordType);

impl DnsClient {
    /// Validates destinations and host names. An empty nameserver list supports
    /// hosts-only resolution. Equivalent hosts keys are merged.
    pub fn new(config: DnsClientConfig) -> Result<Self, DnsError> {
        Self::with_tcp_pool_config(config, TcpPoolConfig::default())
    }

    /// Creates a client with custom idle TCP limits for each nameserver.
    pub fn with_tcp_pool_config(
        config: DnsClientConfig,
        tcp_pool: TcpPoolConfig,
    ) -> Result<Self, DnsError> {
        for server in &config.name_servers {
            server.validate()?;
        }
        let mut hosts: HashMap<Name, Vec<IpAddr>> = HashMap::new();
        // Stable ordering even when distinct config keys normalize to one name.
        let mut entries: Vec<_> = config.hosts.into_iter().collect();
        entries.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, ips) in entries {
            hosts.entry(Name::new(&name)?).or_default().extend(ips);
        }
        for ips in hosts.values_mut() {
            let mut unique = HashSet::new();
            ips.retain(|ip| unique.insert(*ip));
        }
        Ok(Self {
            tcp_pools: config
                .name_servers
                .iter()
                .map(|_| TcpPool::new(tcp_pool))
                .collect(),
            name_servers: config.name_servers,
            hosts,
            strategy: config.strategy,
            cache: Mutex::new(HashMap::new()),
            cache_capacity: config.cache_capacity,
            host_mappings: config.host_mappings,
            disable_fallback: config.disable_fallback,
            disable_fallback_if_match: config.disable_fallback_if_match,
            disable_cache: config.disable_cache,
            apply_server_selection: config.apply_server_selection,
            parallel_query: config.parallel_query,
        })
    }

    pub async fn resolve_ip(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_ip_with_strategy(name, self.strategy).await
    }

    /// Resolves an IP literal or a DNS name. Static entries are authoritative,
    /// including when strategy filtering leaves no addresses. DNS replies with
    /// both families enabled return IPv4 followed by IPv6 and accept partial success.
    pub async fn resolve_ip_with_strategy(
        &self,
        name: &str,
        strategy: DomainStrategy,
    ) -> Result<Vec<IpAddr>, DnsError> {
        Ok(self
            .resolve(name, |ip| strategy.allows(ip), false)
            .await?
            .ips)
    }

    /// Apply a caller's family restriction in addition to the configured strategy.
    pub async fn resolve_ip_restricted(
        &self,
        name: &str,
        strategy: DomainStrategy,
    ) -> Result<Vec<IpAddr>, DnsError> {
        Ok(self
            .resolve(
                name,
                |ip| strategy.allows(ip) && self.strategy.allows(ip),
                false,
            )
            .await?
            .ips)
    }

    /// Resolve one address family, respecting the configured query strategy,
    /// and return the remaining TTL in seconds for the address set. This
    /// DNS-facing method can return synthetic addresses from FakeDNS servers;
    /// the IP resolution methods used for routing and dialing skip them.
    pub async fn resolve_record(
        &self,
        name: &Name,
        qtype: RecordType,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        let strategy = match qtype {
            RecordType::A => DomainStrategy::UseIPv4,
            RecordType::AAAA => DomainStrategy::UseIPv6,
            _ => return Err(DnsError::NoRecords),
        };
        let records = self
            .resolve(
                name.as_str(),
                |ip| strategy.allows(ip) && self.strategy.allows(ip),
                true,
            )
            .await?;
        let ttl = records.remaining_ttl();
        Ok((records.ips, ttl))
    }

    async fn resolve(
        &self,
        name: &str,
        allows: impl Fn(IpAddr) -> bool + Copy,
        fake_enabled: bool,
    ) -> Result<CachedAddresses, DnsError> {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return CachedAddresses::new(
                vec![ip].into_iter().filter(|&ip| allows(ip)).collect(),
                0,
            );
        }
        let mut name = Name::new(name)?;
        for _ in 0..=MAX_CNAME_HOPS {
            if let Some(ips) = self.hosts.get(&name) {
                return CachedAddresses::new(
                    ips.iter().copied().filter(|&ip| allows(ip)).collect(),
                    HOSTS_TTL,
                );
            }
            let mut ips = Vec::new();
            let mut alias = None;
            let mut found = false;
            for mapping in &self.host_mappings {
                let (matcher, invert) = &mapping.domain;
                if matcher.contains_with_inversion(domain_text(&name), *invert) {
                    found = true;
                    match &mapping.value {
                        HostValue::Addresses(addrs) => ips.extend(addrs.iter().copied()),
                        HostValue::Alias(target) => alias = Some(target.clone()),
                        HostValue::ResponseCode(RCode::NO_ERROR) => {
                            return Err(DnsError::NoRecords);
                        }
                        HostValue::ResponseCode(code) => return Err(DnsError::ResponseCode(*code)),
                    }
                }
            }
            if let Some(target) = alias.filter(|_| ips.is_empty()) {
                name = target;
            } else if found {
                let mut unique = HashSet::new();
                ips.retain(|&ip| allows(ip) && unique.insert(ip));
                return CachedAddresses::new(ips, HOSTS_TTL);
            } else {
                return self.lookup(&name, allows, fake_enabled).await;
            }
        }
        Err(DnsError::InvalidCnameChain)
    }

    fn candidates(&self, name: &Name) -> Vec<usize> {
        if !self.apply_server_selection {
            return (0..self.name_servers.len()).collect();
        }
        let mut selected = Vec::new();
        let mut matched = vec![false; self.name_servers.len()];
        for (index, server) in self.name_servers.iter().enumerate() {
            if server.matches_domain(name) {
                selected.push(index);
                matched[index] = true;
                if server.final_query {
                    return selected;
                }
            }
        }
        if !(self.disable_fallback || self.disable_fallback_if_match && !selected.is_empty()) {
            for (index, server) in self.name_servers.iter().enumerate() {
                if !matched[index] && !server.skip_fallback {
                    selected.push(index);
                    if server.final_query {
                        break;
                    }
                }
            }
        }
        if selected.is_empty() && !self.name_servers.is_empty() {
            selected.push(0);
        }
        selected
    }

    async fn lookup(
        &self,
        name: &Name,
        allows: impl Fn(IpAddr) -> bool + Copy,
        fake_enabled: bool,
    ) -> Result<CachedAddresses, DnsError> {
        let mut candidates = self.candidates(name);
        let eligible = |index: &usize| fake_enabled || self.name_servers[*index].fake_dns.is_none();
        if !candidates.is_empty() && !candidates.iter().any(eligible) {
            return Err(DnsError::NoRecords);
        }
        let mut error = DnsError::NoNameServers;
        if self.parallel_query {
            let mut groups: FuturesOrdered<_> = candidates
                .chunk_by(|&a, &b| self.name_servers[a].policy_id == self.name_servers[b].policy_id)
                .filter_map(|group| {
                    let mut group = group.iter().copied().filter(eligible).peekable();
                    group.peek()?;
                    Some(self.race(group, name, allows))
                })
                .collect();
            while let Some(result) = groups.next().await {
                match result {
                    Ok(ips) => return Ok(ips),
                    Err(err) => error = err,
                }
            }
            return Err(error);
        }
        candidates.retain(eligible);
        if !self.apply_server_selection {
            let (ipv4, ipv6) = tokio::join!(
                self.serial(&candidates, name, |ip| allows(ip) && ip.is_ipv4()),
                self.serial(&candidates, name, |ip| allows(ip) && ip.is_ipv6()),
            );
            return merge_families(ipv4, ipv6);
        }
        self.serial(&candidates, name, allows).await
    }

    async fn serial(
        &self,
        candidates: &[usize],
        name: &Name,
        allows: impl Fn(IpAddr) -> bool + Copy,
    ) -> Result<CachedAddresses, DnsError> {
        let mut error = DnsError::NoNameServers;
        if !allows(std::net::Ipv4Addr::UNSPECIFIED.into())
            && !allows(std::net::Ipv6Addr::UNSPECIFIED.into())
        {
            return Err(DnsError::NoRecords);
        }
        for &index in candidates {
            match self.lookup_server(index, name, allows).await {
                Ok(ips) => return Ok(ips),
                Err(err) => error = err,
            }
        }
        Err(error)
    }

    async fn race(
        &self,
        group: impl Iterator<Item = usize>,
        name: &Name,
        allows: impl Fn(IpAddr) -> bool + Copy,
    ) -> Result<CachedAddresses, DnsError> {
        let mut queries: FuturesUnordered<_> = group
            .map(|index| self.lookup_server(index, name, allows))
            .collect();
        let mut error = DnsError::NoNameServers;
        while let Some(result) = queries.next().await {
            match result {
                Ok(ips) => return Ok(ips),
                Err(err) => error = err,
            }
        }
        Err(error)
    }

    async fn lookup_server(
        &self,
        index: usize,
        name: &Name,
        allows: impl Fn(IpAddr) -> bool,
    ) -> Result<CachedAddresses, DnsError> {
        let server = &self.name_servers[index];
        let allows = |ip| allows(ip) && server.strategy.allows(ip);
        let mut records = if let Some(holder) = &server.fake_dns {
            let families = IpFamilies {
                ipv4: allows(std::net::Ipv4Addr::UNSPECIFIED.into()),
                ipv6: allows(std::net::Ipv6Addr::UNSPECIFIED.into()),
            };
            CachedAddresses::new(
                holder.lookup_ip(name.as_str(), families)?,
                FAKE_DNS_TTL_SECS,
            )?
        } else if server.system {
            if !allows(std::net::Ipv4Addr::UNSPECIFIED.into())
                && !allows(std::net::Ipv6Addr::UNSPECIFIED.into())
            {
                return Err(DnsError::NoRecords);
            }
            let addresses = time::timeout(
                server.timeout,
                tokio::net::lookup_host((domain_text(name), 0)),
            )
            .await
            .map_err(|_| DnsError::Timeout)??;
            let mut unique = HashSet::new();
            CachedAddresses::new(
                addresses
                    .map(|addr| addr.ip())
                    .filter(|&ip| allows(ip) && unique.insert(ip))
                    .collect(),
                SYSTEM_TTL,
            )?
        } else {
            self.lookup_families(index, name, allows).await?
        };
        records.ips = server.filter_ips(records.ips)?;
        Ok(records)
    }

    async fn lookup_families(
        &self,
        index: usize,
        name: &Name,
        allows: impl Fn(IpAddr) -> bool,
    ) -> Result<CachedAddresses, DnsError> {
        match (
            allows(std::net::Ipv4Addr::UNSPECIFIED.into()),
            allows(std::net::Ipv6Addr::UNSPECIFIED.into()),
        ) {
            (true, false) => self.lookup_record(index, name, RecordType::A).await,
            (false, true) => self.lookup_record(index, name, RecordType::AAAA).await,
            (false, false) => Err(DnsError::NoRecords),
            (true, true) => {
                let (ipv4, ipv6) = tokio::join!(
                    self.lookup_record(index, name, RecordType::A),
                    self.lookup_record(index, name, RecordType::AAAA),
                );
                merge_families(ipv4, ipv6)
            }
        }
    }

    async fn lookup_record(
        &self,
        index: usize,
        name: &Name,
        qtype: RecordType,
    ) -> Result<CachedAddresses, DnsError> {
        let server = &self.name_servers[index];
        let cache_enabled =
            self.cache_capacity != 0 && !server.disable_cache.unwrap_or(self.disable_cache);
        let key = (index, name.clone(), qtype);
        if cache_enabled {
            let mut cache = self.cache.lock().await;
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.clone());
                }
                cache.remove(&key);
            }
        }

        let entry = server.lookup(name, qtype, &self.tcp_pools[index]).await?;
        if cache_enabled {
            self.cache_addresses(key, entry.clone()).await;
        }
        Ok(entry)
    }

    async fn cache_addresses(&self, key: CacheKey, entry: CachedAddresses) {
        let mut cache = self.cache.lock().await;
        if entry.expires_at <= Instant::now() {
            return;
        }
        if cache.len() >= self.cache_capacity
            && !cache.contains_key(&key)
            && let Some(evicted) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&evicted);
        }
        cache.insert(key, entry);
    }
}

fn nonempty(ips: Vec<IpAddr>) -> Result<Vec<IpAddr>, DnsError> {
    if ips.is_empty() {
        Err(DnsError::NoRecords)
    } else {
        Ok(ips)
    }
}

fn merge_families(
    ipv4: Result<CachedAddresses, DnsError>,
    ipv6: Result<CachedAddresses, DnsError>,
) -> Result<CachedAddresses, DnsError> {
    match (ipv4, ipv6) {
        (Ok(mut ipv4), Ok(ipv6)) => {
            ipv4.ips.extend(ipv6.ips);
            ipv4.expires_at = ipv4.expires_at.min(ipv6.expires_at);
            Ok(ipv4)
        }
        (Ok(ips), Err(_)) | (Err(_), Ok(ips)) => Ok(ips),
        (Err(DnsError::NoRecords), Err(other)) | (Err(other), Err(_)) => Err(other),
    }
}

fn domain_text(name: &Name) -> &str {
    name.as_str().trim_end_matches('.')
}
