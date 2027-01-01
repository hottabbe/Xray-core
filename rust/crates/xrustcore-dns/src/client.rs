//! Direct DNS resolution with static hosts and a bounded response cache.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use futures_util::stream::{FuturesOrdered, FuturesUnordered, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use tokio_rustls::TlsConnector;
use xrustcore_geodata::{GeoIpMatcher, GeoSiteMatcher};
use xrustcore_net::{Address, Destination, Network, Port, dial_udp};
use xrustcore_util::fill_random;

use crate::doh::{DohClient, DohUrl};
use crate::doq::QuicClient;
use crate::routes::{check_routes, family_allowed};
use crate::tls::TlsContext;
use crate::wire::{
    MAX_MESSAGE_SIZE, Message, Name, RCode, RecordClass, RecordData, RecordType, edns_options,
    matching_header,
};
use crate::{
    DnsError, DnsEvent, DnsEventSink, DnsStatus, FakeDnsHolder, TcpPoolConfig,
    fakedns::{FAKE_DNS_TTL_SECS, IpFamilies},
    tcp_pool::{PooledStream, TcpPool},
    upstream::{DnsDatagram, Upstream, UpstreamDispatcher},
};

const MAX_CNAME_HOPS: usize = 16;
const HOSTS_TTL: u32 = 10;
const DEFAULT_TTL: u32 = 300;
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);
// Independent of the response cache: cache-disabled servers share fetches too.
const MAX_PENDING_FETCHES: usize = 1024;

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
enum Transport {
    Udp,
    Tcp,
    Tls,
    Https(DohUrl),
    Quic,
}

#[derive(Clone, Debug)]
pub struct NameServer {
    /// UDP (with TCP fallback), TCP, or the socket endpoint of an encrypted
    /// transport. The OS resolver bootstraps domain endpoints dialed locally.
    pub destination: Destination,
    /// Application-mode waiter deadline, or standalone time budget per
    /// attempt (including dialing, TCP fallback and CNAMEs).
    pub timeout: Duration,
    /// Additional attempts after a failed exchange or SERVFAIL.
    pub retries: u8,
    /// Omit this server from fallback unless selected by a domain rule.
    pub skip_fallback: bool,
    /// Stop building the list of candidates after selecting this server.
    pub final_query: bool,
    pub domains: Vec<(Arc<GeoSiteMatcher>, bool)>,
    pub strategy: DomainStrategy,
    /// EDNS Client Subnet address included in DNS queries when set.
    pub client_ip: Option<IpAddr>,
    /// Restrict address families to routes reported by [`check_routes`].
    pub use_system_routes: bool,
    pub disable_cache: Option<bool>,
    /// Overrides the client's stale-answer policy when set.
    pub serve_stale: Option<bool>,
    /// Overrides the client's stale window in seconds; zero is unlimited.
    pub serve_expired_ttl: Option<u32>,
    pub expected_ips: Vec<(Arc<GeoIpMatcher>, bool)>,
    pub unexpected_ips: Vec<(Arc<GeoIpMatcher>, bool)>,
    pub prefer_expected_ips: bool,
    pub avoid_unexpected_ips: bool,
    /// Adjacent candidates with the same policy race during parallel lookup.
    pub policy_id: u32,
    /// Configured server ID exposed to Lua scripts.
    pub id: String,
    system: bool,
    fake_dns: Option<Arc<FakeDnsHolder>>,
    transport: Transport,
    local: bool,
    tag: String,
    quic_url: Option<String>,
    classic_url: bool,
}

impl NameServer {
    pub fn new(destination: Destination) -> Self {
        let transport = match destination.network {
            Network::Tcp => Transport::Tcp,
            _ => Transport::Udp,
        };
        Self {
            destination,
            timeout: Duration::from_secs(4),
            retries: 1,
            skip_fallback: false,
            final_query: false,
            domains: Vec::new(),
            strategy: DomainStrategy::default(),
            client_ip: None,
            use_system_routes: false,
            disable_cache: None,
            serve_stale: None,
            serve_expired_ttl: None,
            expected_ips: Vec::new(),
            unexpected_ips: Vec::new(),
            prefer_expected_ips: false,
            avoid_unexpected_ips: false,
            policy_id: 0,
            id: String::new(),
            system: false,
            fake_dns: None,
            transport,
            local: false,
            tag: String::new(),
            quic_url: None,
            classic_url: false,
        }
    }

    /// Sets the inbound routing tag for this server's dispatched requests.
    pub fn with_tag(mut self, tag: String) -> Self {
        self.tag = tag;
        self
    }

    fn is_routed(&self) -> bool {
        !self.local && !self.system && self.fake_dns.is_none()
    }

    fn log_name(&self) -> String {
        let endpoint = &self.destination;
        match &self.transport {
            _ if self.system => "localhost".to_owned(),
            Transport::Udp if !self.local => endpoint.to_string().to_ascii_uppercase(),
            Transport::Udp => format!("UDPL//{}:{}", endpoint.address, endpoint.port),
            Transport::Tcp if self.local => format!("TCPL//{}:{}", endpoint.address, endpoint.port),
            Transport::Tcp => format!("TCP//{}:{}", endpoint.address, endpoint.port),
            Transport::Tls => format!("TLS//{}:{}", endpoint.address, endpoint.port),
            Transport::Https(url) if self.local => format!("DOHL//{}", url.authority),
            Transport::Https(url) => format!("DOH//{}", url.authority),
            Transport::Quic => self
                .quic_url
                .clone()
                .unwrap_or_else(|| endpoint.to_string()),
        }
    }

    /// Parses a nameserver endpoint:
    /// `udp://`, `tcp://`, `https://` and `h2c://` (including `+local` variants),
    /// `quic+local://`, plain `host[:port]`, `localhost`, or `fakedns`.
    /// This low-level API also opts in to Rust's `tls://` and bare `quic://`
    /// transports; Go's application configuration does not dispatch them.
    /// `fakedns` requires a FakeDNS holder and must be built with
    /// [`NameServer::fake_dns`] instead.
    pub fn parse(endpoint: &str) -> Result<Self, DnsError> {
        if endpoint.is_empty() {
            return Err(DnsError::InvalidNameServerUrl(
                "empty DNS nameserver address",
            ));
        }
        if endpoint.trim() != endpoint
            || endpoint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(DnsError::InvalidNameServerUrl(
                "whitespace in DNS nameserver address",
            ));
        }
        if endpoint.eq_ignore_ascii_case("localhost") {
            return Ok(Self::system());
        }
        if endpoint.eq_ignore_ascii_case("fakedns") {
            return Err(DnsError::InvalidNameServerUrl(
                "fakedns requires a FakeDNS holder",
            ));
        }
        let server = if endpoint.contains("://") {
            parse_url(endpoint, false)?
        } else {
            parse_plain(endpoint)?
        };
        server.validate()?;
        Ok(server)
    }

    /// Dispatch an application DNS URL as Go does. For unrecognized schemes,
    /// the entire URL is the classic UDP host, and the protobuf endpoint's
    /// port is used rather than the port inside the URL.
    pub fn from_config_url(endpoint: Destination) -> Result<Self, DnsError> {
        let Address::Domain(url) = &endpoint.address else {
            return Err(DnsError::InvalidNameServer);
        };
        match parse_url(url, true) {
            Ok(server) => {
                server.validate()?;
                Ok(server)
            }
            Err(DnsError::UnsupportedNameServerScheme) if endpoint.network == Network::Udp => {
                xrustcore_util::http::parse_url(url)
                    .map_err(|_| DnsError::InvalidNameServerUrl("invalid classic DNS URL"))?;
                Ok(Self {
                    classic_url: true,
                    ..Self::new(endpoint)
                })
            }
            Err(error) => Err(error),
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
        if !self.classic_url
            && let Address::Domain(host) = &self.destination.address
            && (!matches!(Address::parse_host(host), Ok(Address::Domain(_)))
                || !host.is_ascii()
                || host != host.trim()
                || host == "."
                || Name::new(host).is_err())
        {
            return Err(DnsError::InvalidNameServer);
        }
        if matches!(
            self.transport,
            Transport::Tls | Transport::Https(_) | Transport::Quic
        ) {
            let _ = crate::tls::server_name(&self.destination.address)?;
        }
        Ok(())
    }

    async fn lookup(
        &self,
        name: &Name,
        qtype: RecordType,
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<WireRecord, DnsError> {
        let mut retries_left = self.retries;
        loop {
            let result = time::timeout(timeout, self.lookup_once(name, qtype, runtime, timeout))
                .await
                .map_err(|_| DnsError::Timeout)
                .and_then(|result| result);
            let retry = match &result {
                Err(
                    DnsError::Timeout
                    | DnsError::Io(_)
                    | DnsError::Socket(_)
                    | DnsError::Truncated
                    | DnsError::TruncatedTcpResponse
                    | DnsError::ResponseMismatch
                    | DnsError::Tls(_)
                    | DnsError::Quic(_),
                ) => true,
                Ok(record) => record.rcode == RCode::SERV_FAIL,
                Err(DnsError::HttpStatus(status)) => *status >= 500,
                _ => false,
            };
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
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<WireRecord, DnsError> {
        let mut current = name.clone();
        let mut visited = HashSet::from([current.clone()]);
        let mut alias_expiry = None;
        loop {
            let response = self
                .exchange(current.clone(), qtype, runtime, timeout)
                .await?;
            let rcode = response.rcode();
            if rcode != RCode::NO_ERROR {
                return Ok(WireRecord::negative(&response, alias_expiry));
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
                    ttl = ttl.min(wire_ttl(record.ttl));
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
                    let expires_at = min_expiry(alias_expiry, expires_at);
                    return Ok(WireRecord {
                        addresses: CachedAddresses {
                            ips,
                            expires_at,
                            response_ttl: (expires_at <= received_at).then_some(0),
                            fetched_ttl: None,
                        },
                        rcode,
                    });
                } else if followed_alias {
                    // This reply ended with an alias: ask the same server for
                    // the target without extending the attempt's deadline.
                    break;
                } else {
                    return Ok(WireRecord::negative(&response, alias_expiry));
                }
            }
        }
    }

    async fn exchange(
        &self,
        name: Name,
        qtype: RecordType,
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let mut query = Message::query_name(name, qtype);
        let padding = if matches!(self.transport, Transport::Https(_)) {
            doh_padding()?
        } else {
            0
        };
        if let Some(opt) = edns_options(self.client_ip, padding) {
            query.additionals.push(opt);
        }
        if matches!(self.transport, Transport::Https(_) | Transport::Quic) {
            // RFC 8484 and RFC 9250 use a zero DNS ID for cacheability, as Go does.
            query.header.id = 0;
        } else {
            let mut id = [0; 2];
            fill_random(&mut id)?;
            query.header.id = u16::from_be_bytes(id);
        }
        let request = query.to_bytes()?;

        // Boxing keeps encrypted transport futures out of the caller's state
        // machine, so runtime DNS futures do not grow the stack.
        match &self.transport {
            Transport::Https(_) => {
                Box::pin(self.exchange_doh(request, &query, runtime, timeout)).await
            }
            Transport::Quic => {
                Box::pin(self.exchange_quic(&request, &query, runtime, timeout)).await
            }
            Transport::Udp | Transport::Tcp | Transport::Tls => {
                Box::pin(self.exchange_stream(&query, &request, runtime, timeout)).await
            }
        }
    }

    async fn exchange_doh(
        &self,
        request: Vec<u8>,
        query: &Message,
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let client = runtime.doh.as_ref().ok_or(DnsError::InvalidNameServer)?;
        let bytes = client.post(request, timeout).await?;
        parse_secure_response(&bytes, query)
    }

    async fn exchange_quic(
        &self,
        request: &[u8],
        query: &Message,
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let client = runtime.doq.as_ref().ok_or(DnsError::InvalidNameServer)?;
        let bytes = client.query(request, timeout).await?;
        parse_secure_response(&bytes, query)
    }

    async fn exchange_stream(
        &self,
        query: &Message,
        request: &[u8],
        runtime: &ServerRuntime,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let mut destination = self.destination.clone();
        if matches!(self.transport, Transport::Udp) {
            let (response, peer) = self
                .exchange_udp(query, request, &runtime.upstream, timeout)
                .await?;
            if let Some(response) = response {
                return Ok(response);
            }
            if let Some(peer) = peer {
                destination.address = peer.into();
            }
        }

        destination.network = Network::Tcp;
        if let Some(mut stream) = runtime.pool.acquire(&destination) {
            // Only a failed exchange on a reused socket earns a fresh dial;
            // both exchanges are covered by the same outer attempt deadline.
            if let Ok(bytes) = exchange_tcp(&mut stream, request).await {
                let response = parse_tcp_response(&bytes, query)?;
                runtime.pool.release(destination, stream);
                return Ok(response);
            }
        }
        let tls = match self.transport {
            Transport::Tls => Some(runtime.dot.as_ref().ok_or(DnsError::InvalidNameServer)?),
            _ => None,
        };
        let tcp = runtime.upstream.tcp("dns", &destination, timeout).await?;
        let mut stream = if let Some(config) = tls {
            let name = crate::tls::server_name(&destination.address)?;
            let stream = TlsConnector::from(config.clone())
                .connect(name, tcp)
                .await
                .map_err(|error| DnsError::Tls(error.to_string()))?;
            PooledStream::Tls(stream)
        } else {
            PooledStream::Plain(tcp)
        };
        let bytes = exchange_tcp(&mut stream, request).await?;
        let response = parse_tcp_response(&bytes, query)?;
        runtime.pool.release(destination, stream);
        Ok(response)
    }

    async fn exchange_udp(
        &self,
        query: &Message,
        request: &[u8],
        upstream: &Upstream,
        timeout: Duration,
    ) -> Result<(Option<Message>, Option<IpAddr>), DnsError> {
        if let Some(dispatcher) = &upstream.dispatcher {
            let socket = dispatcher
                .udp(&upstream.tag, self.destination.clone())
                .await?;
            return Ok((read_udp(socket.as_ref(), query, request).await?, None));
        }
        let addresses = upstream.bootstrap.resolve(&self.destination).await?;
        let budget = timeout / u32::try_from(addresses.len()).unwrap_or(u32::MAX).max(1);
        let mut last = DnsError::NoRecords;
        for &peer in addresses.iter() {
            let mut target = self.destination.clone();
            target.address = peer.ip().into();
            let exchange = async {
                let socket = dial_udp(&target).await?;
                read_udp(&socket, query, request).await
            };
            match time::timeout(budget, exchange).await {
                Ok(Ok(response)) => return Ok((response, Some(peer.ip()))),
                Ok(Err(error)) => last = error,
                Err(_) => last = DnsError::Timeout,
            }
        }
        Err(last)
    }
}

// Go's crypto.RandBetween(100, 300) draws uniformly from [100, 300), using
// crypto/rand.Int with max = to - from = 200, so the upper bound is exclusive.
const DOH_PADDING_RANGE: u16 = 200;
const DOH_PADDING_MIN: usize = 100;

/// Draws the random DoH EDNS0 padding length with an unbiased CSPRNG.
fn doh_padding() -> Result<usize, DnsError> {
    // 200 * 327 = 65400; reject the remaining 136 values to avoid modulo bias.
    const LIMIT: u16 = 327 * DOH_PADDING_RANGE;
    let mut bytes = [0; 2];
    loop {
        fill_random(&mut bytes)?;
        let value = u16::from_be_bytes(bytes);
        if value < LIMIT {
            return Ok(DOH_PADDING_MIN + usize::from(value % DOH_PADDING_RANGE));
        }
    }
}

async fn read_udp(
    socket: &dyn DnsDatagram,
    query: &Message,
    request: &[u8],
) -> Result<Option<Message>, DnsError> {
    socket.send(request).await?;
    let mut buffer = vec![0; MAX_MESSAGE_SIZE];
    loop {
        let len = socket.recv(&mut buffer).await?;
        let bytes = buffer.get(..len).ok_or(DnsError::MessageTooLarge)?;
        if let Some(header) = matching_header(bytes, query)? {
            return if header.is_truncated() {
                Ok(None)
            } else {
                Message::parse(bytes).map(Some)
            };
        }
    }
}

fn parse_port(value: &str) -> Result<Port, DnsError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DnsError::InvalidNameServerUrl("invalid port"));
    }
    let port: Port = value
        .parse()
        .map_err(|_| DnsError::InvalidNameServerUrl("invalid port"))?;
    if port.get() == 0 {
        return Err(DnsError::InvalidNameServerUrl("port must be nonzero"));
    }
    Ok(port)
}

pub(crate) fn parse_authority(
    authority: &str,
    default_port: u16,
) -> Result<(Address, Port, String), DnsError> {
    if authority.is_empty() {
        return Err(DnsError::InvalidNameServerUrl("missing host"));
    }
    if authority.contains('@') {
        return Err(DnsError::InvalidNameServerUrl("userinfo is not supported"));
    }
    if authority
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\' || byte == b'#')
    {
        return Err(DnsError::InvalidNameServerUrl("invalid authority"));
    }
    let (host_part, port_part) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or(DnsError::InvalidNameServerUrl("unterminated IPv6 host"))?;
        let port = match tail {
            "" => None,
            tail => {
                let port = tail
                    .strip_prefix(':')
                    .ok_or(DnsError::InvalidNameServerUrl("invalid authority"))?;
                Some(parse_port(port)?)
            }
        };
        (format!("[{host}]"), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(DnsError::InvalidNameServerUrl(
                "IPv6 hosts must be bracketed",
            ));
        }
        if host.is_empty() {
            return Err(DnsError::InvalidNameServerUrl("missing host"));
        }
        (host.to_owned(), Some(parse_port(port)?))
    } else {
        (authority.to_owned(), None)
    };
    if host_part.trim() != host_part || host_part.is_empty() {
        return Err(DnsError::InvalidNameServerUrl("invalid host"));
    }
    let address = Address::parse_host(&host_part)
        .map_err(|_| DnsError::InvalidNameServerUrl("invalid host"))?;
    let port = port_part.unwrap_or(Port::new(default_port));
    let host_text = match &address {
        Address::Ipv4(ip) => ip.to_string(),
        Address::Ipv6(ip) => format!("[{ip}]"),
        Address::Domain(host) => host.clone(),
        Address::Unix(_) => return Err(DnsError::InvalidNameServerUrl("invalid host")),
    };
    let authority_text = if port_part.is_some() {
        format!("{host_text}:{}", port.get())
    } else {
        host_text
    };
    Ok((address, port, authority_text))
}

fn parse_url(endpoint: &str, production: bool) -> Result<NameServer, DnsError> {
    if endpoint.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(DnsError::InvalidNameServerUrl("invalid DNS nameserver URL"));
    }
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or(DnsError::InvalidNameServerUrl("missing scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "udp" | "udp+local" | "tcp" | "tcp+local" => 53,
        "tls" | "quic" if !production => 853,
        "https" | "https+local" | "h2c" | "h2c+local" => 443,
        "quic+local" => 853,
        _ => return Err(DnsError::UnsupportedNameServerScheme),
    };
    if rest.contains('#') {
        return Err(DnsError::InvalidNameServerUrl(
            "fragments are not supported",
        ));
    }
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(index) => {
            let (authority, tail) = rest.split_at(index);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_owned()
            };
            (authority, Some(path))
        }
        None => (rest, None),
    };
    let (address, port, authority_text) = parse_authority(authority, default_port)?;
    let h2c = matches!(scheme.as_str(), "h2c" | "h2c+local");
    let (network, transport) = match scheme.as_str() {
        "udp" | "udp+local" => (Network::Udp, Transport::Udp),
        "tcp" | "tcp+local" => (Network::Tcp, Transport::Tcp),
        "tls" => (Network::Tcp, Transport::Tls),
        "https" | "https+local" | "h2c" | "h2c+local" => {
            let path = path_and_query.unwrap_or_else(|| String::from("/"));
            (
                Network::Tcp,
                Transport::Https(DohUrl::new(authority_text, path, h2c)?),
            )
        }
        "quic" | "quic+local" => (Network::Udp, Transport::Quic),
        _ => return Err(DnsError::UnsupportedNameServerScheme),
    };
    let destination = Destination::new(network, address, port)
        .map_err(|_| DnsError::InvalidNameServerUrl("invalid destination"))?;
    let mut server = NameServer::new(destination);
    server.local =
        scheme.ends_with("+local") || matches!(transport, Transport::Tls | Transport::Quic);
    if matches!(transport, Transport::Quic) {
        server.quic_url = Some(format!("{scheme}://{rest}"));
    }
    server.transport = transport;
    Ok(server)
}

fn parse_plain(endpoint: &str) -> Result<NameServer, DnsError> {
    if endpoint.contains(['/', '?', '#']) {
        return Err(DnsError::InvalidNameServerUrl(
            "invalid characters in plain nameserver address",
        ));
    }
    let (address, port) = if let Ok(ip) = endpoint.parse::<Ipv6Addr>() {
        (Address::from(IpAddr::V6(ip)), Port::new(53))
    } else if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or(DnsError::InvalidNameServerUrl("unterminated IPv6 host"))?;
        let port = match tail {
            "" => None,
            tail => {
                let port = tail
                    .strip_prefix(':')
                    .ok_or(DnsError::InvalidNameServerUrl("invalid authority"))?;
                Some(parse_port(port)?)
            }
        };
        let address = Address::parse_host(&format!("[{host}]"))
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid host"))?;
        (address, port.unwrap_or(Port::new(53)))
    } else if let Some((host, port)) = endpoint.rsplit_once(':') {
        if host.contains(':') {
            return Err(DnsError::InvalidNameServerUrl(
                "IPv6 hosts must be bracketed",
            ));
        }
        if host.is_empty() {
            return Err(DnsError::InvalidNameServerUrl("missing host"));
        }
        let address = Address::parse_host(host)
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid host"))?;
        (address, parse_port(port)?)
    } else {
        let address = Address::parse_host(endpoint)
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid host"))?;
        (address, Port::new(53))
    };
    let destination = Destination::new(Network::Udp, address, port)
        .map_err(|_| DnsError::InvalidNameServerUrl("invalid destination"))?;
    Ok(NameServer::new(destination))
}

async fn exchange_tcp<S>(stream: &mut S, request: &[u8]) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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

fn parse_secure_response(bytes: &[u8], query: &Message) -> Result<Message, DnsError> {
    let header = matching_header(bytes, query)?.ok_or(DnsError::ResponseMismatch)?;
    if header.is_truncated() {
        return Err(DnsError::Truncated);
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
    /// Restrict address families globally to routes reported by [`check_routes`].
    pub use_system_routes: bool,
    /// Maximum cached (server, name, address type) entries. Zero disables caching.
    pub cache_capacity: usize,
    pub host_mappings: Vec<HostMapping>,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub disable_cache: bool,
    /// Return expired DNS responses while refreshing them.
    pub serve_stale: bool,
    /// Maximum age after expiry for a stale answer, in seconds. Zero is unlimited.
    pub serve_expired_ttl: u32,
    /// Honor Xray application domain, skipFallback and finalQuery selection.
    pub apply_server_selection: bool,
    pub parallel_query: bool,
    /// Additional DER-encoded root certificates for DoT, DoH and DoQ,
    /// appended to the platform roots (or the bundled Mozilla roots when the
    /// platform store is empty). Mostly useful for private CAs and tests.
    pub tls_roots: Vec<Vec<u8>>,
    pub event_sink: Option<DnsEventSink>,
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
            use_system_routes: false,
            cache_capacity: 1024,
            host_mappings: Vec::new(),
            disable_fallback: false,
            disable_fallback_if_match: false,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            apply_server_selection: false,
            parallel_query: false,
            tls_roots: Vec::new(),
            event_sink: None,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedAddresses {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    // Not stored in the wire cache. Script answers forward their uint32 TTL;
    // stale answers use a fixed TTL of one even when merging address families.
    response_ttl: Option<u32>,
    // Frozen at the end of a shared fetch, before individual waiters wake.
    fetched_ttl: Option<u32>,
}

impl CachedAddresses {
    fn new(ips: Vec<IpAddr>, ttl: u32) -> Result<Self, DnsError> {
        Ok(Self {
            ips: nonempty(ips)?,
            expires_at: expiry(Instant::now(), ttl),
            response_ttl: None,
            fetched_ttl: None,
        })
    }

    fn remaining_ttl(&self) -> u32 {
        if let Some(ttl) = self.response_ttl.or(self.fetched_ttl) {
            return ttl;
        }
        let remaining = self.expires_at.saturating_duration_since(Instant::now());
        (remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)) as u32
    }
}

#[derive(Clone, Debug)]
struct WireRecord {
    addresses: CachedAddresses,
    rcode: RCode,
}

impl WireRecord {
    fn negative(response: &Message, alias_expiry: Option<Instant>) -> Self {
        // Go's parseResponse uses the minimum answer TTL (including CNAMEs)
        // or DefaultTTL if there are no answers. It ignores authority SOAs.
        let ttl = response
            .answers
            .iter()
            .map(|record| wire_ttl(record.ttl))
            .min()
            .unwrap_or(DEFAULT_TTL);
        let now = Instant::now();
        let expires_at = min_expiry(alias_expiry, expiry(now, ttl));
        Self {
            addresses: CachedAddresses {
                ips: Vec::new(),
                expires_at,
                response_ttl: (expires_at <= now).then_some(0),
                fetched_ttl: None,
            },
            rcode: response.rcode(),
        }
    }

    fn into_result(self) -> Result<CachedAddresses, DnsError> {
        if self.rcode != RCode::NO_ERROR {
            return Err(DnsError::ResponseCode(self.rcode));
        }
        if self.addresses.ips.is_empty() {
            return Err(DnsError::NoRecords);
        }
        Ok(self.addresses)
    }
}

fn wire_ttl(ttl: u32) -> u32 {
    // RFC 2181: a TTL with the high bit set is treated as zero.
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

fn expiry(received_at: Instant, ttl: u32) -> Instant {
    received_at
        .checked_add(Duration::from_secs(u64::from(wire_ttl(ttl))))
        .unwrap_or(received_at)
}

fn min_expiry(previous: Option<Instant>, current: Instant) -> Instant {
    previous.map_or(current, |previous| previous.min(current))
}

struct ServerRuntime {
    upstream: Upstream,
    pool: TcpPool,
    dot: Option<Arc<rustls::ClientConfig>>,
    doh: Option<Arc<DohClient>>,
    doq: Option<Arc<QuicClient>>,
}

/// Query a system-configured recursive server for a DNS record type the IP
/// resolver cannot return. Uses the system `resolv.conf` and rejects malformed
/// replies using the same exchange path as ordinary DNS.
pub async fn lookup_system_records(name: &str, qtype: RecordType) -> Result<Message, DnsError> {
    let name = Name::new(name)?;
    let config = tokio::task::spawn_blocking(|| std::fs::read_to_string("/etc/resolv.conf"))
        .await
        .map_err(io::Error::other)??;
    let runtime = ServerRuntime {
        upstream: Upstream::default(),
        pool: TcpPool::new(TcpPoolConfig::default()),
        dot: None,
        doh: None,
        doq: None,
    };
    let mut last_error = DnsError::NoNameServers;
    let servers = config.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        if words.next()? != "nameserver" {
            return None;
        }
        words.next()?.parse::<IpAddr>().ok()
    });
    for ip in servers.take(3) {
        let mut server = NameServer::new(Destination {
            network: Network::Udp,
            address: ip.into(),
            port: Port::new(53),
        });
        server.timeout = Duration::from_secs(2);
        match time::timeout(
            server.timeout,
            server.exchange(name.clone(), qtype, &runtime, server.timeout),
        )
        .await
        {
            Ok(Ok(response)) if response.rcode() == RCode::NO_ERROR => return Ok(response),
            Ok(Ok(response)) if response.rcode() == RCode::NX_DOMAIN => {
                return Err(DnsError::ResponseCode(RCode::NX_DOMAIN));
            }
            Ok(Ok(response)) => last_error = DnsError::ResponseCode(response.rcode()),
            Ok(Err(error)) => last_error = error,
            Err(_) => last_error = DnsError::Timeout,
        }
    }
    Err(last_error)
}

impl fmt::Debug for ServerRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerRuntime")
            .field("pool", &self.pool)
            .field("dot", &self.dot.is_some())
            .field("doh", &self.doh)
            .field("doq", &self.doq)
            .finish()
    }
}

fn needs_tls(transport: &Transport) -> bool {
    match transport {
        Transport::Tls | Transport::Quic => true,
        Transport::Https(url) => !url.h2c,
        Transport::Udp | Transport::Tcp => false,
    }
}

/// Shared resolver state: nameservers, hosts, cache, and transports.
#[derive(Debug)]
pub struct DnsCore {
    name_servers: Vec<Arc<NameServer>>,
    runtimes: Vec<Arc<ServerRuntime>>,
    hosts: HashMap<Name, Vec<IpAddr>>,
    strategy: DomainStrategy,
    use_system_routes: bool,
    cache: Arc<QueryCache>,
    cache_capacity: usize,
    host_mappings: Vec<HostMapping>,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    disable_cache: bool,
    serve_stale: bool,
    serve_expired_ttl: u32,
    apply_server_selection: bool,
    parallel_query: bool,
    event_sink: Option<DnsEventSink>,
}

type CacheKey = (usize, Name, RecordType);
type FetchKey = (usize, Name, IpFamilies);
type FetchResult = Result<CachedAddresses, DnsError>;
type FetchReceiver = watch::Receiver<Option<FetchResult>>;
type FamilyResult = Result<WireRecord, DnsError>;

#[derive(Clone, Copy)]
struct LookupName<'a> {
    wire: &'a Name,
    spelling: &'a str,
}

#[derive(Debug, Default)]
struct QueryCache {
    state: Mutex<CacheState>,
    fetch_finished: Notify,
}

#[derive(Debug, Default)]
struct CacheState {
    records: HashMap<CacheKey, WireRecord>,
    pending: HashMap<FetchKey, PendingFetch>,
    generation: u64,
}

#[derive(Debug)]
struct PendingFetch {
    task: Option<JoinHandle<()>>,
    cancel: Option<oneshot::Sender<()>>,
    result: FetchReceiver,
    ipv4: Option<oneshot::Sender<FamilyResult>>,
    ipv6: Option<oneshot::Sender<FamilyResult>>,
}

impl Drop for PendingFetch {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl DnsCore {
    /// After callers stop issuing queries, cancel outstanding wire fetches and
    /// close pooled upstream connections, including shared HTTP/2 and QUIC.
    pub async fn close_connections(&self) {
        let mut pending = {
            let mut cache = self.cache.state.lock().unwrap();
            cache.generation = cache.generation.wrapping_add(1);
            std::mem::take(&mut cache.pending)
        };
        self.cache.fetch_finished.notify_waiters();
        for fetch in pending.values_mut() {
            // Wake the worker so it can report the shared cancellation before
            // closing its transports. Dropping the resolver itself aborts it.
            if let Some(cancel) = fetch.cancel.take() {
                let _ = cancel.send(());
            }
        }
        for (_, mut fetch) in pending {
            if let Some(task) = fetch.task.take() {
                let _ = task.await;
            }
        }
        for runtime in &self.runtimes {
            runtime.pool.clear();
            if let Some(client) = &runtime.doh {
                client.close_idle().await;
            }
            if let Some(client) = &runtime.doq {
                client.close_connection().await;
            }
        }
    }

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
        Self::build(config, tcp_pool, None)
    }

    /// Dispatches Go-compatible remote DNS schemes; `+local`, DoT and DoQ
    /// still use the system dialer. `new` keeps all upstreams local.
    pub fn with_upstream_dispatcher(
        config: DnsClientConfig,
        dispatcher: Arc<dyn UpstreamDispatcher>,
    ) -> Result<Self, DnsError> {
        Self::build(config, TcpPoolConfig::default(), Some(dispatcher))
    }

    fn build(
        config: DnsClientConfig,
        tcp_pool: TcpPoolConfig,
        dispatcher: Option<Arc<dyn UpstreamDispatcher>>,
    ) -> Result<Self, DnsError> {
        for server in &config.name_servers {
            server.validate()?;
        }
        let needs_tls_context = !config.tls_roots.is_empty()
            || config
                .name_servers
                .iter()
                .any(|server| needs_tls(&server.transport));
        let tls_context = if needs_tls_context {
            Some(Arc::new(TlsContext::new(&config.tls_roots)?))
        } else {
            None
        };
        let mut runtimes = Vec::with_capacity(config.name_servers.len());
        for server in &config.name_servers {
            let upstream = Upstream {
                dispatcher: dispatcher.clone().filter(|_| server.is_routed()),
                tag: server.tag.clone(),
                ..Upstream::default()
            };
            let dot = if matches!(server.transport, Transport::Tls) {
                Some(
                    tls_context
                        .as_ref()
                        .ok_or(DnsError::InvalidNameServer)?
                        .dot
                        .clone(),
                )
            } else {
                None
            };
            let doh = if let Transport::Https(url) = &server.transport {
                let tls = if url.h2c {
                    None
                } else {
                    Some(
                        tls_context
                            .as_ref()
                            .ok_or(DnsError::InvalidNameServer)?
                            .doh
                            .clone(),
                    )
                };
                Some(Arc::new(DohClient::new(
                    server.destination.clone(),
                    url.clone(),
                    tls,
                    upstream.clone(),
                )?))
            } else {
                None
            };
            let doq = if matches!(server.transport, Transport::Quic) {
                Some(Arc::new(QuicClient::new(
                    server.destination.clone(),
                    tls_context
                        .as_ref()
                        .ok_or(DnsError::InvalidNameServer)?
                        .doq
                        .clone(),
                    upstream.bootstrap.clone(),
                )?))
            } else {
                None
            };
            runtimes.push(Arc::new(ServerRuntime {
                upstream,
                pool: TcpPool::new(tcp_pool),
                dot,
                doh,
                doq,
            }));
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
            runtimes,
            name_servers: config.name_servers.into_iter().map(Arc::new).collect(),
            hosts,
            strategy: config.strategy,
            use_system_routes: config.use_system_routes,
            cache: Arc::default(),
            cache_capacity: config.cache_capacity,
            host_mappings: config.host_mappings,
            disable_fallback: config.disable_fallback,
            disable_fallback_if_match: config.disable_fallback_if_match,
            disable_cache: config.disable_cache,
            serve_stale: config.serve_stale,
            serve_expired_ttl: config.serve_expired_ttl,
            apply_server_selection: config.apply_server_selection,
            parallel_query: config.parallel_query,
            event_sink: config.event_sink,
        })
    }

    pub async fn resolve_ip_with_script(
        &self,
        name: &str,
        script: Option<&dyn DnsScript>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_ip_with_strategy_script(name, self.strategy, script)
            .await
    }

    /// Resolves an IP literal or a DNS name. Static entries are authoritative,
    /// including when strategy filtering leaves no addresses. DNS replies with
    /// both families enabled return IPv4 followed by IPv6. Standalone lookups can
    /// fall back independently by family.
    pub async fn resolve_ip_with_strategy_script(
        &self,
        name: &str,
        strategy: DomainStrategy,
        script: Option<&dyn DnsScript>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        Ok(self
            .resolve(name, |ip| strategy.allows(ip), false, script)
            .await?
            .ips)
    }

    /// Apply a caller's family restriction in addition to the configured strategy.
    pub async fn resolve_ip_restricted_script(
        &self,
        name: &str,
        strategy: DomainStrategy,
        script: Option<&dyn DnsScript>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        Ok(self
            .resolve(
                name,
                |ip| strategy.allows(ip) && self.strategy.allows(ip),
                false,
                script,
            )
            .await?
            .ips)
    }

    /// Lua/router-facing lookup: caller-selected address families and
    /// FakeDNS permission, returning the remaining TTL.
    pub async fn resolve_query_script(
        &self,
        name: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
        script: Option<&dyn DnsScript>,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        if !ipv4 && !ipv6 {
            return Err(DnsError::NoRecords);
        }
        let records = self
            .resolve(
                name,
                move |ip| {
                    let enabled = match ip {
                        IpAddr::V4(_) => ipv4,
                        IpAddr::V6(_) => ipv6,
                    };
                    enabled && self.strategy.allows(ip)
                },
                fake,
                script,
            )
            .await?;
        let ttl = records.remaining_ttl();
        Ok((records.ips, ttl))
    }

    /// Resolve one address family, respecting the configured query strategy,
    /// and return the remaining TTL in seconds for the address set. This
    /// DNS-facing method can return synthetic addresses from FakeDNS servers;
    /// the IP resolution methods used for routing and dialing skip them.
    pub async fn resolve_record_script(
        &self,
        name: &Name,
        qtype: RecordType,
        script: Option<&dyn DnsScript>,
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
                script,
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
        script: Option<&dyn DnsScript>,
    ) -> Result<CachedAddresses, DnsError> {
        let routes = if self.use_system_routes {
            check_routes()
        } else {
            (true, true)
        };
        let allows = move |ip: IpAddr| allows(ip) && family_allowed(ip, routes);
        if let Ok(ip) = name.parse::<IpAddr>() {
            return CachedAddresses::new(
                vec![ip].into_iter().filter(|&ip| allows(ip)).collect(),
                0,
            );
        }
        let mut spelling = Some(name);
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
                spelling = None;
            } else if found {
                let mut unique = HashSet::new();
                ips.retain(|&ip| allows(ip) && unique.insert(ip));
                return CachedAddresses::new(ips, HOSTS_TTL);
            } else {
                if let Some(script) = script {
                    let ipv4 = allows(std::net::Ipv4Addr::UNSPECIFIED.into());
                    let ipv6 = allows(std::net::Ipv6Addr::UNSPECIFIED.into());
                    if !ipv4 && !ipv6 {
                        return Err(DnsError::NoRecords);
                    }
                    let (ips, ttl) = script
                        .query(
                            name.as_str().trim_end_matches('.'),
                            ipv4,
                            ipv6,
                            fake_enabled,
                        )
                        .await?;
                    return Ok(CachedAddresses {
                        ips: nonempty(ips)?,
                        expires_at: Instant::now(),
                        response_ttl: Some(ttl),
                        fetched_ttl: None,
                    });
                }
                return self
                    .lookup(
                        LookupName {
                            wire: &name,
                            spelling: spelling.unwrap_or(name.as_str()),
                        },
                        allows,
                        fake_enabled,
                    )
                    .await;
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
        name: LookupName<'_>,
        allows: impl Fn(IpAddr) -> bool + Copy,
        fake_enabled: bool,
    ) -> Result<CachedAddresses, DnsError> {
        let mut candidates = self.candidates(name.wire);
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
        name: LookupName<'_>,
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
        name: LookupName<'_>,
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
        name: LookupName<'_>,
        allows: impl Fn(IpAddr) -> bool,
    ) -> Result<CachedAddresses, DnsError> {
        let server = &self.name_servers[index];
        let routes = if server.use_system_routes {
            check_routes()
        } else {
            (true, true)
        };
        let allows = |ip| allows(ip) && server.strategy.allows(ip) && family_allowed(ip, routes);
        let mut records = if let Some(holder) = &server.fake_dns {
            let families = IpFamilies {
                ipv4: allows(std::net::Ipv4Addr::UNSPECIFIED.into()),
                ipv6: allows(std::net::Ipv6Addr::UNSPECIFIED.into()),
            };
            CachedAddresses::new(
                holder.lookup_ip(name.wire.as_str(), families)?,
                FAKE_DNS_TTL_SECS,
            )?
        } else if server.system {
            if !allows(std::net::Ipv4Addr::UNSPECIFIED.into())
                && !allows(std::net::Ipv6Addr::UNSPECIFIED.into())
            {
                return Err(DnsError::NoRecords);
            }
            let start = Instant::now();
            let addresses = time::timeout(
                server.timeout,
                xrustcore_net::system_lookup(domain_text(name.wire), 0),
            )
            .await
            .map_err(|_| DnsError::Timeout)??;
            let mut unique = HashSet::new();
            let records = CachedAddresses::new(
                addresses
                    .into_iter()
                    .map(|addr| addr.ip())
                    .filter(|&ip| allows(ip) && unique.insert(ip))
                    .collect(),
                DEFAULT_TTL,
            );
            if records.is_ok() {
                report_dns(
                    self.event_sink.as_ref(),
                    server,
                    name.spelling,
                    DnsStatus::Queried,
                    start.elapsed(),
                    &records,
                );
            }
            records?
        } else {
            self.lookup_families(index, name, allows).await?
        };
        records.ips = server.filter_ips(records.ips)?;
        Ok(records)
    }

    async fn lookup_families(
        &self,
        index: usize,
        name: LookupName<'_>,
        allows: impl Fn(IpAddr) -> bool,
    ) -> Result<CachedAddresses, DnsError> {
        let families = IpFamilies {
            ipv4: allows(std::net::Ipv4Addr::UNSPECIFIED.into()),
            ipv6: allows(std::net::Ipv6Addr::UNSPECIFIED.into()),
        };
        if families == IpFamilies::NONE {
            return Err(DnsError::NoRecords);
        }
        let server = &self.name_servers[index];
        let lookup = WireLookup {
            server: server.clone(),
            runtime: self.runtimes[index].clone(),
            cache: Arc::downgrade(&self.cache),
            attempt_timeout: if self.apply_server_selection {
                FETCH_TIMEOUT
            } else {
                server.timeout
            },
            capacity: if server.disable_cache.unwrap_or(self.disable_cache) {
                0
            } else {
                self.cache_capacity
            },
            key: (index, name.wire.clone(), families),
            log: self
                .event_sink
                .clone()
                .map(|sink| (sink, name.spelling.to_owned())),
        };
        let serve_stale = server.serve_stale.unwrap_or(self.serve_stale);
        let stale_limit = u64::from(server.serve_expired_ttl.unwrap_or(self.serve_expired_ttl));
        let result = self.cached_lookup(lookup, serve_stale, stale_limit);
        if self.apply_server_selection {
            // Go's Client.QueryIP configures a per-caller deadline. Starting a
            // late waiter gives it a new deadline without extending the fetch.
            time::timeout(server.timeout, result)
                .await
                .map_err(|_| DnsError::Timeout)?
        } else {
            result.await
        }
    }

    async fn cached_lookup(
        &self,
        lookup: WireLookup,
        serve_stale: bool,
        stale_limit: u64,
    ) -> FetchResult {
        let mut generation = None;
        loop {
            // Register before checking the state so a completed fetch cannot
            // free capacity between that check and waiting for notification.
            let finished = self.cache.fetch_finished.notified();
            let (pending, launch, stale) = {
                let mut cache = self.cache.state.lock().unwrap();
                if *generation.get_or_insert(cache.generation) != cache.generation {
                    return Err(fetch_canceled());
                }
                let mut stale = None;
                if lookup.capacity > 0
                    && let Some(record) = cache.read_group(&lookup.key)
                {
                    let now = Instant::now();
                    if record.addresses.expires_at > now {
                        drop(cache);
                        return lookup.cached(record, DnsStatus::CacheHit);
                    }
                    // Go rounds remaining TTL up: once expired, the negated TTL
                    // is the age in whole seconds. The limit itself is excluded.
                    if serve_stale
                        && (stale_limit == 0
                            || now.duration_since(record.addresses.expires_at).as_secs()
                                < stale_limit)
                    {
                        stale = Some(record);
                    }
                }
                let (pending, launch) = cache.join_or_reserve(&lookup);
                (pending, launch, stale)
            };
            let start = launch.map(|launch| launch());
            if let Some(record) = stale {
                let result = lookup.cached(record, DnsStatus::Optimiste);
                // Report the stale result before starting the background fetch.
                drop(start);
                return result;
            }
            drop(start);
            if let Some(mut pending) = pending {
                // The worker is owned by the resolver, never by its waiters.
                let result = pending
                    .wait_for(Option::is_some)
                    .await
                    .map_err(|_| fetch_canceled())?;
                return match result.as_ref().ok_or_else(fetch_canceled)? {
                    Ok(records) => Ok(records.clone()),
                    Err(error) => Err(error.clone_shared()),
                };
            }
            finished.await;
        }
    }

    /// Resolve against one configured nameserver directly, for Lua
    /// `xray.dns.Servers[i]:Query`. Hosts, script hooks, and server selection
    /// are bypassed, mirroring Go's `Client.QueryIP`.
    pub async fn resolve_server(
        &self,
        index: usize,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        let server = self.name_servers.get(index).ok_or(DnsError::NoRecords)?;
        if server.fake_dns.is_some() && !fake {
            return Err(DnsError::NoRecords);
        }
        let routes = if server.use_system_routes {
            check_routes()
        } else {
            (true, true)
        };
        let allows = |ip: IpAddr| {
            let enabled = match ip {
                IpAddr::V4(_) => ipv4,
                IpAddr::V6(_) => ipv6,
            };
            enabled && server.strategy.allows(ip) && family_allowed(ip, routes)
        };
        let domain = domain.trim_end_matches('.');
        if let Ok(ip) = domain.parse::<IpAddr>() {
            let enabled = match ip {
                IpAddr::V4(_) => ipv4,
                IpAddr::V6(_) => ipv6,
            };
            if enabled
                && server.fake_dns.is_none()
                && !server.is_routed()
                && server.strategy.allows(ip)
                && family_allowed(ip, routes)
            {
                return Ok((vec![ip], 0));
            }
        }
        let name = Name::new(domain)?;
        let records = self
            .lookup_server(
                index,
                LookupName {
                    wire: &name,
                    spelling: domain,
                },
                allows,
            )
            .await?;
        let ttl = records.remaining_ttl();
        Ok((records.ips, ttl))
    }

    pub fn server_count(&self) -> usize {
        self.name_servers.len()
    }

    pub fn server_id(&self, index: usize) -> Option<&str> {
        self.name_servers
            .get(index)
            .map(|server| server.id.as_str())
    }

    pub fn server_is_fake_dns(&self, index: usize) -> bool {
        self.name_servers
            .get(index)
            .is_some_and(|server| server.fake_dns.is_some())
    }
}

impl CacheState {
    fn join_or_reserve(
        &mut self,
        lookup: &WireLookup,
    ) -> (
        Option<FetchReceiver>,
        Option<impl FnOnce() -> oneshot::Sender<()> + use<>>,
    ) {
        if let Some(fetch) = self.pending.get(&lookup.key) {
            return (Some(fetch.result.clone()), None);
        }
        if self.pending.len() >= MAX_PENDING_FETCHES {
            return (None, None);
        }
        let (fetch, launch) = lookup.clone().reserve(self.generation);
        let result = fetch.result.clone();
        self.pending.insert(lookup.key.clone(), fetch);
        (Some(result), Some(launch))
    }

    fn read_group(&self, (index, name, families): &FetchKey) -> Option<WireRecord> {
        match (families.ipv4, families.ipv6) {
            (true, true) => Some(merge_wire_records(
                self.records
                    .get(&(*index, name.clone(), RecordType::A))?
                    .clone(),
                self.records
                    .get(&(*index, name.clone(), RecordType::AAAA))?
                    .clone(),
            )),
            (true, false) => self
                .records
                .get(&(*index, name.clone(), RecordType::A))
                .cloned(),
            (false, true) => self
                .records
                .get(&(*index, name.clone(), RecordType::AAAA))
                .cloned(),
            (false, false) => None,
        }
    }

    fn store(&mut self, key: CacheKey, record: WireRecord, capacity: usize) {
        if record.addresses.expires_at <= Instant::now() {
            // A wire reply with an uncacheable TTL supersedes stale data.
            self.records.remove(&key);
            return;
        }
        if self.records.len() >= capacity
            && !self.records.contains_key(&key)
            && let Some(evicted) = self
                .records
                .iter()
                .min_by_key(|(_, record)| record.addresses.expires_at)
                .map(|(key, _)| key.clone())
        {
            self.records.remove(&evicted);
        }
        self.records.insert(key, record);
    }

    fn update_record(&mut self, key: CacheKey, record: WireRecord, capacity: usize) {
        self.publish(&key, &record);
        if capacity == 0 {
            return;
        }
        let sibling = match key.2 {
            RecordType::A => RecordType::AAAA,
            _ => RecordType::A,
        };
        let sibling_key = (key.0, key.1.clone(), sibling);
        let sibling = self.records.get(&sibling_key).cloned();
        self.store(key, record, capacity);
        // Republishing never extends the sibling's expiry, and includes
        // negative answers. Snapshot it before bounded eviction can remove it.
        if let Some(record) = sibling
            && record.addresses.expires_at > Instant::now()
        {
            self.publish(&sibling_key, &record);
        }
    }

    fn publish(&mut self, (index, name, qtype): &CacheKey, record: &WireRecord) {
        let family = match *qtype {
            RecordType::A => IpFamilies::IPV4,
            _ => IpFamilies::IPV6,
        };
        // At most two groups subscribe to an individual family. Each keeps
        // the first publication, even if it came from another group's query.
        for families in [family, IpFamilies::BOTH] {
            if let Some(fetch) = self.pending.get_mut(&(*index, name.clone(), families))
                && let Some(sender) = fetch.family_sender(*qtype).take()
            {
                let _ = sender.send(Ok(record.clone()));
            }
        }
    }
}

#[derive(Clone)]
struct WireLookup {
    server: Arc<NameServer>,
    runtime: Arc<ServerRuntime>,
    cache: Weak<QueryCache>,
    attempt_timeout: Duration,
    capacity: usize,
    key: FetchKey,
    log: Option<(DnsEventSink, String)>,
}

impl PendingFetch {
    fn family_sender(&mut self, qtype: RecordType) -> &mut Option<oneshot::Sender<FamilyResult>> {
        match qtype {
            RecordType::A => &mut self.ipv4,
            _ => &mut self.ipv6,
        }
    }
}

// Unregister even if an event sink or upstream dispatcher panics. The
// generation check prevents an old worker from removing a new fetch after close.
struct FetchRegistration {
    cache: Weak<QueryCache>,
    key: FetchKey,
    generation: u64,
    report: watch::Sender<Option<FetchResult>>,
    completed: Option<FetchResult>,
}

impl Drop for FetchRegistration {
    fn drop(&mut self) {
        if let Some(cache) = self.cache.upgrade() {
            let mut state = cache.state.lock().unwrap();
            if state.generation == self.generation
                && let Some(mut fetch) = state.pending.remove(&self.key)
            {
                fetch.task.take();
                cache.fetch_finished.notify_waiters();
            }
            if let Some(result) = self.completed.take() {
                self.report.send_replace(Some(result));
            }
        }
    }
}

impl WireLookup {
    fn cached(
        &self,
        mut record: WireRecord,
        status: DnsStatus,
    ) -> Result<CachedAddresses, DnsError> {
        if status == DnsStatus::Optimiste {
            record.addresses.response_ttl = Some(1);
        }
        let result = record.into_result();
        self.report(status, Duration::ZERO, &result);
        result
    }

    fn reserve(self, generation: u64) -> (PendingFetch, impl FnOnce() -> oneshot::Sender<()>) {
        let (start, go) = oneshot::channel();
        let (report, receiver) = watch::channel(None);
        let (cancel, canceled) = oneshot::channel();
        let (ipv4, recv4) = family_channel(self.key.2.ipv4);
        let (ipv6, recv6) = family_channel(self.key.2.ipv6);
        let registration = FetchRegistration {
            cache: self.cache.clone(),
            key: self.key.clone(),
            generation,
            report,
            completed: None,
        };
        let cache = self.cache.clone();
        let key = self.key.clone();
        let work = async move {
            let mut registration = registration;
            let mut started = Instant::now();
            let result = tokio::select! {
                biased;
                _ = canceled => Err(fetch_canceled()),
                result = async {
                    let _ = go.await;
                    started = Instant::now();
                    self.fetch(generation, recv4, recv6).await
                } => result,
            };
            self.report(DnsStatus::Queried, started.elapsed(), &result);
            registration.completed = Some(result);
        };
        let fetch = PendingFetch {
            task: None,
            cancel: Some(cancel),
            result: receiver,
            ipv4,
            ipv6,
        };
        let launch = move || {
            // Spawn outside the cache lock: a shutting-down runtime can drop
            // the worker immediately, running its registration cleanup inline.
            let task = tokio::spawn(work);
            if let Some(cache) = cache.upgrade() {
                let mut state = cache.state.lock().unwrap();
                if state.generation == generation
                    && let Some(fetch) = state.pending.get_mut(&key)
                {
                    fetch.task = Some(task);
                }
            }
            start
        };
        (fetch, launch)
    }

    async fn fetch(
        &self,
        generation: u64,
        recv4: Option<oneshot::Receiver<FamilyResult>>,
        recv6: Option<oneshot::Receiver<FamilyResult>>,
    ) -> FetchResult {
        let deadline = Instant::now() + FETCH_TIMEOUT;
        let replies = async { tokio::join!(family_reply(recv4), family_reply(recv6)) };
        let queries = async {
            tokio::join!(
                biased;
                self.query_family(self.key.2.ipv4, RecordType::A, deadline, generation),
                self.query_family(self.key.2.ipv6, RecordType::AAAA, deadline, generation),
            );
        };
        tokio::pin!(replies);
        let (ipv4, ipv6) = tokio::select! {
            biased;
            () = queries => replies.await,
            result = &mut replies => result,
        };
        // A negative reply is still a record. If one family never delivered
        // a record, Go's grouped merge returns record-not-found, not a
        // successful partial answer; keep the typed transport error in Rust.
        let record = match (ipv4?, ipv6?) {
            (Some(ipv4), Some(ipv6)) => merge_wire_records(ipv4, ipv6),
            (Some(record), None) | (None, Some(record)) => record,
            (None, None) => return Err(DnsError::NoRecords),
        };
        let mut records = record.into_result()?;
        // Freeze the TTL for all waiters at merge time. Go returns one second
        // if a fast record aged out while another family was pending; retain
        // an explicit uncacheable TTL of zero under RFC 2181.
        if records.response_ttl.is_none() {
            records.fetched_ttl = Some(records.remaining_ttl().max(1));
        }
        Ok(records)
    }

    async fn query_family(
        &self,
        enabled: bool,
        qtype: RecordType,
        deadline: Instant,
        generation: u64,
    ) {
        if !enabled {
            return;
        }
        let lookup = self
            .server
            .lookup(&self.key.1, qtype, &self.runtime, self.attempt_timeout);
        let reply = time::timeout_at(deadline, lookup)
            .await
            .unwrap_or(Err(DnsError::Timeout));
        let Some(cache) = self.cache.upgrade() else {
            return;
        };
        let mut state = cache.state.lock().unwrap();
        if state.generation != generation {
            return;
        }
        match reply {
            Ok(record) => state.update_record(
                (self.key.0, self.key.1.clone(), qtype),
                record,
                self.capacity,
            ),
            Err(error) => {
                if let Some(fetch) = state.pending.get_mut(&self.key)
                    && let Some(sender) = fetch.family_sender(qtype).take()
                {
                    let _ = sender.send(Err(error));
                }
            }
        }
    }

    fn report(
        &self,
        status: DnsStatus,
        elapsed: Duration,
        result: &Result<CachedAddresses, DnsError>,
    ) {
        if let Some((sink, spelling)) = &self.log {
            report_dns(Some(sink), &self.server, spelling, status, elapsed, result);
        }
    }
}

fn family_channel(
    enabled: bool,
) -> (
    Option<oneshot::Sender<FamilyResult>>,
    Option<oneshot::Receiver<FamilyResult>>,
) {
    if enabled {
        let (sender, receiver) = oneshot::channel();
        (Some(sender), Some(receiver))
    } else {
        (None, None)
    }
}

async fn family_reply(
    receiver: Option<oneshot::Receiver<FamilyResult>>,
) -> Result<Option<WireRecord>, DnsError> {
    match receiver {
        Some(reply) => reply.await.map_err(|_| fetch_canceled())?.map(Some),
        None => Ok(None),
    }
}

fn fetch_canceled() -> DnsError {
    io::Error::new(io::ErrorKind::Interrupted, "DNS fetch canceled").into()
}

fn merge_wire_records(mut ipv4: WireRecord, ipv6: WireRecord) -> WireRecord {
    ipv4.addresses.ips.extend(ipv6.addresses.ips);
    ipv4.addresses.expires_at = ipv4
        .addresses
        .expires_at
        .min(ipv6.addresses.expires_at)
        .min(expiry(Instant::now(), DEFAULT_TTL));
    ipv4.addresses.response_ttl = ipv4.addresses.response_ttl.or(ipv6.addresses.response_ttl);
    if !ipv4.addresses.ips.is_empty() {
        ipv4.rcode = RCode::NO_ERROR;
    } else if ipv4.rcode != ipv6.rcode {
        ipv4.rcode = RCode::SERV_FAIL;
    }
    ipv4
}

fn report_dns(
    sink: Option<&DnsEventSink>,
    server: &NameServer,
    name: &str,
    status: DnsStatus,
    elapsed: Duration,
    result: &Result<CachedAddresses, DnsError>,
) {
    if let Some(sink) = sink {
        let (ips, error) = match result {
            Ok(records) => (records.ips.clone(), None),
            Err(error) => {
                let error = match error {
                    DnsError::NoRecords => "app/dns/types: empty response".to_owned(),
                    DnsError::ResponseCode(code) => format!("rcode: {}", code.0),
                    // A transport failure produces no Go IPRecord.
                    _ => "app/dns: record not found".to_owned(),
                };
                (Vec::new(), Some(error))
            }
        };
        let domain = if server.system {
            name.strip_suffix('.').unwrap_or(name).to_owned()
        } else if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        };
        sink.send(DnsEvent {
            server: server.log_name(),
            tag: server.tag.clone(),
            domain,
            ips,
            status,
            elapsed,
            error,
        });
    }
}

/// Hook invoked by a scripted DNS client in place of nameserver selection.
#[async_trait::async_trait]
pub trait DnsScript: Send + Sync {
    async fn query(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32), DnsError>;

    fn start(&self) -> Result<(), String> {
        Ok(())
    }

    fn cancel(&self) {}
    fn close(&self) {}
}

/// An asynchronous resolver. Share it (or its [`DnsCore`]) to share cached
/// responses and connection pools. Dropping the client closes idle
/// connections.
pub struct DnsClient {
    core: Arc<DnsCore>,
    script: Option<Arc<dyn DnsScript>>,
}

impl fmt::Debug for DnsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClient")
            .field("core", &self.core)
            .field("script", &self.script.is_some())
            .finish()
    }
}

impl DnsClient {
    pub fn new(config: DnsClientConfig) -> Result<Self, DnsError> {
        Ok(Self {
            core: Arc::new(DnsCore::new(config)?),
            script: None,
        })
    }

    pub fn with_tcp_pool_config(
        config: DnsClientConfig,
        tcp_pool: TcpPoolConfig,
    ) -> Result<Self, DnsError> {
        Ok(Self {
            core: Arc::new(DnsCore::with_tcp_pool_config(config, tcp_pool)?),
            script: None,
        })
    }

    pub fn with_upstream_dispatcher(
        config: DnsClientConfig,
        dispatcher: Arc<dyn UpstreamDispatcher>,
    ) -> Result<Self, DnsError> {
        Ok(Self {
            core: Arc::new(DnsCore::with_upstream_dispatcher(config, dispatcher)?),
            script: None,
        })
    }

    pub fn core(&self) -> Arc<DnsCore> {
        self.core.clone()
    }

    pub fn set_script(&mut self, script: Arc<dyn DnsScript>) {
        self.script = Some(script);
    }

    pub fn start_script(&self) -> Result<(), DnsError> {
        self.script
            .as_ref()
            .map_or(Ok(()), |script| script.start().map_err(DnsError::Script))
    }

    pub fn has_script(&self) -> bool {
        self.script.is_some()
    }

    pub fn close_script(&self) {
        if let Some(script) = &self.script {
            script.close();
        }
    }

    pub fn cancel_script(&self) {
        if let Some(script) = &self.script {
            script.cancel();
        }
    }

    pub async fn close_connections(&self) {
        self.core.close_connections().await;
    }

    pub async fn resolve_ip(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.core
            .resolve_ip_with_script(name, self.script.as_deref())
            .await
    }

    pub async fn resolve_ip_with_strategy(
        &self,
        name: &str,
        strategy: DomainStrategy,
    ) -> Result<Vec<IpAddr>, DnsError> {
        self.core
            .resolve_ip_with_strategy_script(name, strategy, self.script.as_deref())
            .await
    }

    pub async fn resolve_ip_restricted(
        &self,
        name: &str,
        strategy: DomainStrategy,
    ) -> Result<Vec<IpAddr>, DnsError> {
        self.core
            .resolve_ip_restricted_script(name, strategy, self.script.as_deref())
            .await
    }

    pub async fn resolve_query(
        &self,
        name: &str,
        ipv4: bool,
        ipv6: bool,
        fake: bool,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        self.core
            .resolve_query_script(name, ipv4, ipv6, fake, self.script.as_deref())
            .await
    }

    pub async fn resolve_record(
        &self,
        name: &Name,
        qtype: RecordType,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        self.core
            .resolve_record_script(name, qtype, self.script.as_deref())
            .await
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
            ipv4.response_ttl = ipv4.response_ttl.or(ipv6.response_ttl);
            // Standalone mode merges two independent lookups here rather
            // than sharing a grouped fetch. Recompute from both expiries.
            if ipv4.fetched_ttl.take().is_some() || ipv6.fetched_ttl.is_some() {
                ipv4.fetched_ttl = Some(ipv4.remaining_ttl().max(1));
            }
            Ok(ipv4)
        }
        (Ok(ips), Err(_)) | (Err(_), Ok(ips)) => Ok(ips),
        (Err(DnsError::NoRecords), Err(other)) | (Err(other), Err(_)) => Err(other),
    }
}

fn domain_text(name: &Name) -> &str {
    name.as_str().trim_end_matches('.')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        net::Ipv4Addr,
        sync::OnceLock,
        task::{Context, Poll, Waker},
    };

    #[test]
    fn config_urls_dispatch_like_go_and_keep_classic_udp_targets_verbatim() {
        for (scheme, local, network) in [
            ("udp", false, Network::Udp),
            ("udp+local", true, Network::Udp),
            ("tcp", false, Network::Tcp),
            ("tcp+local", true, Network::Tcp),
            ("https", false, Network::Tcp),
            ("https+local", true, Network::Tcp),
            ("h2c", false, Network::Tcp),
            ("h2c+local", true, Network::Tcp),
            ("quic+local", true, Network::Udp),
        ] {
            let server = NameServer::from_config_url(Destination {
                address: Address::Domain(format!("{scheme}://resolver.test:8443/path")),
                network: Network::Udp,
                port: Port::new(9953),
            })
            .unwrap();
            assert_eq!(server.local, local, "{scheme}");
            assert_eq!(server.destination.network, network, "{scheme}");
            assert_eq!(
                server.destination.address,
                Address::Domain("resolver.test".into())
            );
            assert_eq!(server.destination.port.get(), 8443, "{scheme}");
        }
        for scheme in ["quic", "tls", "tls+local", "ftp"] {
            let endpoint = Destination {
                address: Address::Domain(format!("{scheme}://resolver.test:8443/path")),
                network: Network::Udp,
                port: Port::new(9953),
            };
            let server = NameServer::from_config_url(endpoint.clone()).unwrap();
            assert!(server.is_routed() && matches!(server.transport, Transport::Udp));
            assert_eq!(server.destination, endpoint);
        }
    }

    #[test]
    fn a_rejected_spawn_leaves_no_pending_fetch() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        drop(runtime);
        let _entered = handle.enter();
        let core = DnsCore::new(DnsClientConfig {
            name_servers: vec![NameServer::parse("udp+local://127.0.0.1").unwrap()],
            ..Default::default()
        })
        .unwrap();
        let name = Name::new("closed-runtime.test").unwrap();
        let mut query = std::pin::pin!(core.resolve_record_script(&name, RecordType::A, None));
        assert!(matches!(
            query.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(DnsError::Io(error))) if error.kind() == io::ErrorKind::Interrupted
        ));
        assert!(core.cache.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cache_status_hook_runs_outside_cache_lock() {
        let cache = Arc::new(OnceLock::<Weak<QueryCache>>::new());
        let core = DnsCore::new(DnsClientConfig {
            name_servers: vec![NameServer::parse("udp+local://127.0.0.1").unwrap()],
            serve_stale: true,
            event_sink: Some(DnsEventSink::new({
                let cache = cache.clone();
                move |_| {
                    let cache = cache.get().unwrap().upgrade().unwrap();
                    assert!(cache.state.try_lock().is_ok());
                }
            })),
            ..Default::default()
        })
        .unwrap();
        cache.set(Arc::downgrade(&core.cache)).unwrap();
        let name = Name::new("cache.test").unwrap();
        core.cache.state.lock().unwrap().store(
            (0, name.clone(), RecordType::A),
            WireRecord {
                addresses: CachedAddresses::new(vec![Ipv4Addr::LOCALHOST.into()], 1).unwrap(),
                rcode: RCode::NO_ERROR,
            },
            core.cache_capacity,
        );
        assert_eq!(
            core.resolve_record_script(&name, RecordType::A, None)
                .await
                .unwrap()
                .1,
            1
        );
        time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            core.resolve_record_script(&name, RecordType::A, None)
                .await
                .unwrap()
                .1,
            1
        );
        core.close_connections().await;
    }
}
