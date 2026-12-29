//! Direct DNS resolution with static hosts and a bounded positive cache.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::{self, Instant};
use xrustcore_net::{Address, Destination, Network, SocketError, dial_tcp, dial_udp};
use xrustcore_util::fill_random;

use crate::DnsError;
use crate::wire::{
    MAX_MESSAGE_SIZE, Message, Name, RCode, RecordClass, RecordData, RecordType, matching_header,
};

const MAX_CNAME_HOPS: usize = 16;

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
    /// Reserved for nameserver selection policy.
    pub skip_fallback: bool,
    /// Reserved for nameserver selection policy.
    pub final_query: bool,
}

impl NameServer {
    pub fn new(destination: Destination) -> Self {
        Self {
            destination,
            timeout: Duration::from_secs(4),
            retries: 1,
            skip_fallback: false,
            final_query: false,
        }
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

    async fn lookup(&self, name: &Name, qtype: RecordType) -> Result<CachedAddresses, DnsError> {
        let mut retries_left = self.retries;
        loop {
            let result = time::timeout(self.timeout, self.lookup_once(name, qtype))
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
    ) -> Result<CachedAddresses, DnsError> {
        let mut current = name.clone();
        let mut visited = HashSet::from([current.clone()]);
        let mut alias_expiry = None;
        loop {
            let response = self.exchange(current.clone(), qtype).await?;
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

    async fn exchange(&self, name: Name, qtype: RecordType) -> Result<Message, DnsError> {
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
        let mut stream = dial_tcp(&destination, self.timeout)
            .await
            .map_err(|err| match err {
                SocketError::TimedOut { .. } => DnsError::Timeout,
                other => DnsError::Socket(other),
            })?;
        // to_bytes enforces the maximum length representable in TCP framing.
        stream.write_u16(request.len() as u16).await?;
        stream.write_all(&request).await?;
        let len = stream.read_u16().await?;
        let mut bytes = vec![0; usize::from(len)];
        stream.read_exact(&mut bytes).await?;
        let header = matching_header(&bytes, &query)?.ok_or(DnsError::ResponseMismatch)?;
        if header.is_truncated() {
            return Err(DnsError::TruncatedTcpResponse);
        }
        Message::parse(&bytes)
    }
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
}

impl Default for DnsClientConfig {
    fn default() -> Self {
        Self {
            name_servers: Vec::new(),
            hosts: HashMap::new(),
            strategy: DomainStrategy::default(),
            cache_capacity: 1024,
        }
    }
}

#[derive(Debug)]
struct CachedAddresses {
    ips: Vec<IpAddr>,
    expires_at: Instant,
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

/// An asynchronous resolver. Share it to share its DNS cache.
#[derive(Debug)]
pub struct DnsClient {
    name_servers: Vec<NameServer>,
    hosts: HashMap<Name, Vec<IpAddr>>,
    strategy: DomainStrategy,
    cache: Mutex<HashMap<(Name, RecordType), CachedAddresses>>,
    cache_capacity: usize,
}

impl DnsClient {
    /// Validates destinations and host names. An empty nameserver list supports
    /// hosts-only resolution. Equivalent hosts keys are merged.
    pub fn new(config: DnsClientConfig) -> Result<Self, DnsError> {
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
            name_servers: config.name_servers,
            hosts,
            strategy: config.strategy,
            cache: Mutex::new(HashMap::new()),
            cache_capacity: config.cache_capacity,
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
        if let Ok(ip) = name.parse::<IpAddr>() {
            return if strategy.allows(ip) {
                Ok(vec![ip])
            } else {
                Err(DnsError::NoRecords)
            };
        }
        let name = Name::new(name)?;
        if let Some(ips) = self.hosts.get(&name) {
            let ips: Vec<_> = ips
                .iter()
                .copied()
                .filter(|ip| strategy.allows(*ip))
                .collect();
            return if ips.is_empty() {
                Err(DnsError::NoRecords)
            } else {
                Ok(ips)
            };
        }

        match strategy {
            DomainStrategy::UseIPv4 => self.lookup(&name, RecordType::A).await,
            DomainStrategy::UseIPv6 => self.lookup(&name, RecordType::AAAA).await,
            DomainStrategy::UseIP | DomainStrategy::AsIs => {
                let (ipv4, ipv6) = tokio::join!(
                    self.lookup(&name, RecordType::A),
                    self.lookup(&name, RecordType::AAAA),
                );
                match (ipv4, ipv6) {
                    (Ok(mut ipv4), Ok(ipv6)) => {
                        ipv4.extend(ipv6);
                        Ok(ipv4)
                    }
                    (Ok(ips), Err(_)) | (Err(_), Ok(ips)) => Ok(ips),
                    (Err(DnsError::NoRecords), Err(other)) | (Err(other), Err(_)) => Err(other),
                }
            }
        }
    }

    async fn lookup(&self, name: &Name, qtype: RecordType) -> Result<Vec<IpAddr>, DnsError> {
        let key = (name.clone(), qtype);
        if self.cache_capacity != 0 {
            let mut cache = self.cache.lock().await;
            if let Some(entry) = cache.get(&key) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.ips.clone());
                }
                cache.remove(&key);
            }
        }

        let mut error = DnsError::NoNameServers;
        for server in &self.name_servers {
            match server.lookup(name, qtype).await {
                Ok(entry) => {
                    if self.cache_capacity == 0 {
                        return Ok(entry.ips);
                    }
                    let ips = entry.ips.clone();
                    self.cache_addresses(key, entry).await;
                    return Ok(ips);
                }
                Err(err) => error = err,
            }
        }
        Err(error)
    }

    async fn cache_addresses(&self, key: (Name, RecordType), entry: CachedAddresses) {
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
