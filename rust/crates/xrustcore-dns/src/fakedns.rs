//! FakeDNS pools, domain/address mapping, and DNS response helpers.
//!
//! This ports the model from Go `app/dns/fakedns` and `infra/conf/fakedns.go`.
//! A [`FakeDnsPool`] owns one IPv4 or IPv6 CIDR and maps at most `capacity`
//! normalized domain names to fake addresses. Allocation uses Go's algorithm:
//! a time-derived starting offset (`unix milliseconds & host mask`) is linearly
//! probed until a free address is found, wrapping at the end of the prefix.
//! Mappings are kept in an LRU bounded by `capacity` (proto `lru_size`, JSON
//! `poolSize`), so both the domain map and the reverse address map are bounded.
//!
//! [`FakeDnsHolder`] (also exported as `FakeDns` and `FakeDnsMulti`) combines
//! several non-overlapping pools, matching Go's `HolderMulti`. It validates
//! overlapping pools, negative/zero capacities, and invalid CIDRs.
//!
//! Two extensions over Go are opt-in: per-pool mapping TTL expiry via an
//! injected [`Clock`], and explicit release/cleanup calls. Go mappings never
//! expire and are only evicted by the LRU; DNS answers use a TTL of 1 second
//! ([`FAKE_DNS_TTL_SECS`]). With no TTL configured (the default, including
//! every conversion from the protobuf config, which has no TTL field), expiry
//! is disabled and the mapping semantics match Go.
//!
//! Two validation choices are stricter/safer than Go: overlapping pools in a
//! holder are rejected, and a capacity equal to the address count (for example
//! `/32` or `/128` with capacity 1) is accepted; the LRU tail is evicted before
//! probing so such pools cannot loop forever looking for a free address. Go's
//! `log2(lruSize) >= rooms` check rejects that equality.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use xrustcore_proto::xray::app::dns::fakedns::{
    FakeDnsPool as ProtoFakeDnsPool, FakeDnsPoolMulti as ProtoFakeDnsPoolMulti,
};

use crate::wire::{
    Header, Message, Name, Question, RCode, Record, RecordClass, RecordData, RecordType,
};

/// Go default IPv4 fake pool (`dns.FakeIPv4Pool`).
pub const DEFAULT_IPV4_POOL: &str = "198.18.0.0/15";
/// Go default IPv6 fake pool (`dns.FakeIPv6Pool`).
pub const DEFAULT_IPV6_POOL: &str = "2001:2::/48";
/// LRU size used by Go `NewFakeDNSHolder` for the default IPv4 pool.
pub const DEFAULT_IPV4_LRU_SIZE: usize = 65535;
/// LRU size per pool used by Go FakeDNS post-processing for dual-stack `UseIP`.
pub const DEFAULT_DUAL_STACK_LRU_SIZE: usize = 32768;

/// TTL in seconds of fake address answers (Go `nameserver_fakedns.go`).
pub const FAKE_DNS_TTL_SECS: u32 = 1;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const QTYPE_ANY: u16 = 255;
const OPCODE_MASK: u16 = 0x7800;
const RECURSION_AVAILABLE: u16 = 0x0080;

/// Invalid FakeDNS configuration, domain, or allocation state.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum FakeDnsError {
    #[error("invalid FakeDNS IP pool CIDR: {0}")]
    InvalidCidr(String),
    #[error("FakeDNS pool capacity must be positive")]
    InvalidCapacity,
    #[error("FakeDNS pool capacity {capacity} exceeds the address count of {cidr}")]
    CapacityExceedsPool { capacity: u64, cidr: String },
    #[error("FakeDNS entry TTL must be at least 1ms and fit in u64 milliseconds")]
    InvalidTtl,
    #[error("invalid FakeDNS domain name: {0}")]
    InvalidDomain(String),
    #[error("FakeDNS address space is exhausted")]
    Exhausted,
    #[error("FakeDNS pools overlap: {first} and {second}")]
    OverlappingPools { first: String, second: String },
    #[error("FakeDNS configuration has no pools")]
    NoPools,
    #[error("invalid FakeDNS DNS query")]
    InvalidQuery,
}

/// Monotonic-enough time source for allocation seeds and TTL deadlines.
///
/// Values are milliseconds since the Unix epoch, matching Go's
/// `time.Now().UnixMilli()`. Tests inject a manual clock for determinism.
pub trait Clock: Send + Sync {
    fn unix_millis(&self) -> u64;
}

/// Wall-clock implementation backed by `SystemTime`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// A masked IPv4 or IPv6 CIDR prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpPool {
    network: IpAddr,
    prefix_len: u8,
}

impl IpPool {
    /// Parses a CIDR such as `198.18.0.0/15` or `2001:2::/48`.
    pub fn parse(text: &str) -> Result<Self, FakeDnsError> {
        text.parse()
    }

    /// Builds a pool from an address and prefix length, masking host bits.
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, FakeDnsError> {
        let bits = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > bits {
            return Err(FakeDnsError::InvalidCidr(format!("{address}/{prefix_len}")));
        }
        Ok(Self {
            network: mask_address(address, prefix_len),
            prefix_len,
        })
    }

    /// Masked network address.
    pub fn network(self) -> IpAddr {
        self.network
    }

    /// Prefix length in bits (0..=32 for IPv4, 0..=128 for IPv6).
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    pub fn is_ipv4(self) -> bool {
        self.network.is_ipv4()
    }

    pub fn is_ipv6(self) -> bool {
        self.network.is_ipv6()
    }

    /// Whether `ip` belongs to this prefix, allocated or not (Go `IsIPInIPPool`).
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (u32::from(ip) & v4_mask(self.prefix_len)) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                (u128::from(ip) & v6_mask(self.prefix_len)) == u128::from(network)
            }
            _ => false,
        }
    }

    /// Whether two CIDRs of the same family intersect.
    pub fn overlaps(self, other: Self) -> bool {
        match (self.network, other.network) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                self.contains(other.network) || other.contains(self.network)
            }
            _ => false,
        }
    }

    fn host_bits(self) -> u8 {
        match self.network {
            IpAddr::V4(_) => 32u8.saturating_sub(self.prefix_len),
            IpAddr::V6(_) => 128u8.saturating_sub(self.prefix_len),
        }
    }

    /// Number of addresses in the prefix, or `None` for IPv6 `/0` (2^128).
    fn address_limit(self) -> Option<u128> {
        let host_bits = self.host_bits();
        if host_bits >= 128 {
            None
        } else {
            Some(1u128 << host_bits)
        }
    }

    fn host_mask(self) -> u128 {
        let host_bits = self.host_bits();
        if host_bits == 0 {
            0
        } else if host_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        }
    }

    fn base_bits(self) -> u128 {
        match self.network {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        }
    }

    fn seed_offset(self, unix_millis: u64) -> u128 {
        u128::from(unix_millis) & self.host_mask()
    }

    fn ip_at(self, offset: u128) -> IpAddr {
        let bits = self.base_bits() | offset;
        match self.network {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(bits as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(bits)),
        }
    }

    fn validate_capacity(self, capacity: usize) -> Result<(), FakeDnsError> {
        if capacity == 0 {
            return Err(FakeDnsError::InvalidCapacity);
        }
        if let Some(limit) = self.address_limit()
            && capacity as u128 > limit
        {
            return Err(FakeDnsError::CapacityExceedsPool {
                capacity: u64::try_from(capacity).unwrap_or(u64::MAX),
                cidr: self.to_string(),
            });
        }
        Ok(())
    }
}

impl fmt::Display for IpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for IpPool {
    type Err = FakeDnsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || FakeDnsError::InvalidCidr(text.to_owned());
        let (address, prefix) = text.split_once('/').ok_or_else(invalid)?;
        if address.is_empty()
            || prefix.is_empty()
            || !prefix.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(invalid());
        }
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix_len: u8 = prefix.parse().map_err(|_| invalid())?;
        Self::new(address, prefix_len).map_err(|_| invalid())
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn mask_address(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip) & v4_mask(prefix_len))),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & v6_mask(prefix_len))),
    }
}

/// Address-family selection matching Go `GetFakeIPForDomain3(domain, ipv4, ipv6)`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct IpFamilies {
    pub ipv4: bool,
    pub ipv6: bool,
}

impl IpFamilies {
    pub const NONE: Self = Self {
        ipv4: false,
        ipv6: false,
    };
    pub const IPV4: Self = Self {
        ipv4: true,
        ipv6: false,
    };
    pub const IPV6: Self = Self {
        ipv4: false,
        ipv6: true,
    };
    pub const BOTH: Self = Self {
        ipv4: true,
        ipv6: true,
    };

    pub fn matches(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }
}

impl Default for IpFamilies {
    fn default() -> Self {
        Self::BOTH
    }
}

/// Lowercases ASCII and strips one trailing dot, validating DNS label limits.
/// Rejects empty names, empty labels, over-long labels/names, whitespace and
/// control characters.
pub fn normalize_domain(domain: &str) -> Result<String, FakeDnsError> {
    let stripped = domain.strip_suffix('.').unwrap_or(domain);
    if stripped.is_empty() || stripped.len() > MAX_DOMAIN_LEN {
        return Err(FakeDnsError::InvalidDomain(domain.to_owned()));
    }
    if stripped.split('.').any(|label| {
        label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || label
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    }) {
        return Err(FakeDnsError::InvalidDomain(domain.to_owned()));
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Settings for one fake IP pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeDnsPoolConfig {
    /// CIDR string from `FakeDnsPool.ip_pool`.
    pub ip_pool: String,
    /// Maximum number of domain mappings (protobuf `lru_size`, JSON `poolSize`).
    pub capacity: usize,
    /// Optional mapping lifetime. `None` (default) matches Go's non-expiring LRU.
    pub ttl: Option<Duration>,
}

impl FakeDnsPoolConfig {
    pub fn new(ip_pool: impl Into<String>, capacity: usize) -> Self {
        Self {
            ip_pool: ip_pool.into(),
            capacity,
            ttl: None,
        }
    }

    pub fn with_ttl(mut self, ttl: Option<Duration>) -> Self {
        self.ttl = ttl;
        self
    }

    /// Converts a protobuf `FakeDnsPool` with TTL expiry disabled.
    pub fn from_proto(pool: &ProtoFakeDnsPool) -> Result<Self, FakeDnsError> {
        Self::from_proto_with_ttl(pool, None)
    }

    /// Converts a protobuf `FakeDnsPool` and applies an optional TTL.
    pub fn from_proto_with_ttl(
        pool: &ProtoFakeDnsPool,
        ttl: Option<Duration>,
    ) -> Result<Self, FakeDnsError> {
        let capacity = usize::try_from(pool.lru_size)
            .ok()
            .filter(|&capacity| capacity > 0)
            .ok_or(FakeDnsError::InvalidCapacity)?;
        Ok(Self {
            ip_pool: pool.ip_pool.clone(),
            capacity,
            ttl,
        })
    }
}

impl TryFrom<&ProtoFakeDnsPool> for FakeDnsPoolConfig {
    type Error = FakeDnsError;

    fn try_from(pool: &ProtoFakeDnsPool) -> Result<Self, Self::Error> {
        Self::from_proto(pool)
    }
}

struct Entry {
    domain: Arc<str>,
    ip: IpAddr,
    prev: Option<usize>,
    next: Option<usize>,
    expires_at_ms: Option<u64>,
    id: u64,
}

#[derive(Default)]
struct PoolState {
    entries: Vec<Option<Entry>>,
    free: Vec<usize>,
    by_domain: HashMap<Arc<str>, usize>,
    by_ip: HashMap<IpAddr, usize>,
    expiry: BTreeMap<(u64, u64), usize>,
    head: Option<usize>,
    tail: Option<usize>,
    next_id: u64,
}

impl PoolState {
    fn ip_of(&self, index: usize) -> Option<IpAddr> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|entry| entry.ip)
    }

    fn domain_of(&self, index: usize) -> Option<Arc<str>> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|entry| Arc::clone(&entry.domain))
    }

    fn touch(&mut self, index: usize) {
        if self.head == Some(index) {
            return;
        }
        let Some(entry) = self.entries.get(index).and_then(Option::as_ref) else {
            return;
        };
        let prev = entry.prev;
        let next = entry.next;
        if let Some(prev) = prev
            && let Some(prev_entry) = self.entries.get_mut(prev).and_then(Option::as_mut)
        {
            prev_entry.next = next;
        }
        if let Some(next) = next
            && let Some(next_entry) = self.entries.get_mut(next).and_then(Option::as_mut)
        {
            next_entry.prev = prev;
        }
        if self.tail == Some(index) {
            self.tail = prev;
        }
        let old_head = self.head;
        if let Some(entry) = self.entries.get_mut(index).and_then(Option::as_mut) {
            entry.prev = None;
            entry.next = old_head;
        }
        if let Some(head) = old_head
            && let Some(head_entry) = self.entries.get_mut(head).and_then(Option::as_mut)
        {
            head_entry.prev = Some(index);
        }
        self.head = Some(index);
    }

    fn insert(&mut self, domain: String, ip: IpAddr, expires_at_ms: Option<u64>) -> usize {
        let domain: Arc<str> = Arc::from(domain);
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let old_head = self.head;
        let entry = Entry {
            domain: Arc::clone(&domain),
            ip,
            prev: None,
            next: old_head,
            expires_at_ms,
            id,
        };
        let index = match self.free.pop() {
            Some(index) if index < self.entries.len() => {
                if let Some(slot) = self.entries.get_mut(index) {
                    *slot = Some(entry);
                    index
                } else {
                    self.entries.push(Some(entry));
                    self.entries.len().saturating_sub(1)
                }
            }
            _ => {
                self.entries.push(Some(entry));
                self.entries.len().saturating_sub(1)
            }
        };
        if let Some(head) = old_head
            && let Some(head_entry) = self.entries.get_mut(head).and_then(Option::as_mut)
        {
            head_entry.prev = Some(index);
        }
        self.head = Some(index);
        if self.tail.is_none() {
            self.tail = Some(index);
        }
        self.by_domain.insert(Arc::clone(&domain), index);
        self.by_ip.insert(ip, index);
        if let Some(expires) = expires_at_ms {
            self.expiry.insert((expires, id), index);
        }
        index
    }

    fn remove(&mut self, index: usize) -> Option<(Arc<str>, IpAddr)> {
        let entry = self.entries.get_mut(index).and_then(Option::take)?;
        if let Some(prev) = entry.prev
            && let Some(prev_entry) = self.entries.get_mut(prev).and_then(Option::as_mut)
        {
            prev_entry.next = entry.next;
        }
        if let Some(next) = entry.next
            && let Some(next_entry) = self.entries.get_mut(next).and_then(Option::as_mut)
        {
            next_entry.prev = entry.prev;
        }
        if self.head == Some(index) {
            self.head = entry.next;
        }
        if self.tail == Some(index) {
            self.tail = entry.prev;
        }
        if let Some(expires) = entry.expires_at_ms {
            self.expiry.remove(&(expires, entry.id));
        }
        self.by_domain.remove(entry.domain.as_ref());
        self.by_ip.remove(&entry.ip);
        self.free.push(index);
        Some((entry.domain, entry.ip))
    }

    fn purge_expired(&mut self, now_ms: u64) -> usize {
        let mut removed = 0;
        while let Some((&(expires, id), &index)) = self.expiry.first_key_value() {
            if expires > now_ms {
                break;
            }
            self.expiry.pop_first();
            let matches = self
                .entries
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|entry| entry.id == id && entry.expires_at_ms == Some(expires));
            if matches && self.remove(index).is_some() {
                removed += 1;
            }
        }
        removed
    }
}

/// One IPv4 or IPv6 fake IP pool with LRU-bounded bidirectional mappings.
pub struct FakeDnsPool {
    cidr: IpPool,
    capacity: usize,
    ttl_ms: Option<u64>,
    clock: Arc<dyn Clock>,
    state: Mutex<PoolState>,
}

impl fmt::Debug for FakeDnsPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeDnsPool")
            .field("cidr", &self.cidr)
            .field("capacity", &self.capacity)
            .field("ttl_ms", &self.ttl_ms)
            .finish_non_exhaustive()
    }
}

impl FakeDnsPool {
    /// Creates a pool using the system clock.
    pub fn new(config: FakeDnsPoolConfig) -> Result<Self, FakeDnsError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Creates a pool with an explicit clock for allocation seeds and expiry.
    pub fn with_clock(
        config: FakeDnsPoolConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, FakeDnsError> {
        let cidr = IpPool::parse(&config.ip_pool)?;
        cidr.validate_capacity(config.capacity)?;
        let ttl_ms = validate_ttl(config.ttl)?;
        Ok(Self {
            cidr,
            capacity: config.capacity,
            ttl_ms,
            clock,
            state: Mutex::new(PoolState::default()),
        })
    }

    /// Builds a pool directly from a protobuf `FakeDnsPool` and optional TTL.
    pub fn from_proto(
        pool: &ProtoFakeDnsPool,
        ttl: Option<Duration>,
    ) -> Result<Self, FakeDnsError> {
        Self::new(FakeDnsPoolConfig::from_proto_with_ttl(pool, ttl)?)
    }

    pub fn cidr(&self) -> IpPool {
        self.cidr
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn ttl(&self) -> Option<Duration> {
        self.ttl_ms.map(Duration::from_millis)
    }

    pub fn len(&self) -> usize {
        self.lock().by_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `ip` is inside this pool's CIDR, regardless of allocation.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.cidr.contains(ip)
    }

    /// Allocates or reuses fake addresses for `domain`.
    ///
    /// Pools of a family not selected by `families` return an empty vector
    /// without allocating (matching Go `GetFakeIPForDomain3`).
    pub fn lookup_ip(
        &self,
        domain: &str,
        families: IpFamilies,
    ) -> Result<Vec<IpAddr>, FakeDnsError> {
        if !families.matches(self.cidr.network()) {
            return Ok(Vec::new());
        }
        let domain = normalize_domain(domain)?;
        let now_ms = self.clock.unix_millis();
        let mut state = self.lock();
        let ip = self.allocate_locked(&mut state, domain, now_ms)?;
        Ok(vec![ip])
    }

    /// Allocates or reuses this pool's address for a domain, ignoring filters.
    pub fn allocate(&self, domain: &str) -> Result<IpAddr, FakeDnsError> {
        let domain = normalize_domain(domain)?;
        let now_ms = self.clock.unix_millis();
        let mut state = self.lock();
        self.allocate_locked(&mut state, domain, now_ms)
    }

    /// Returns the domain mapped to `ip` and refreshes its LRU position.
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.cidr.contains(ip) {
            return None;
        }
        let now_ms = self.clock.unix_millis();
        let mut state = self.lock();
        state.purge_expired(now_ms);
        let index = *state.by_ip.get(&ip)?;
        state.touch(index);
        state.domain_of(index).map(|domain| domain.to_string())
    }

    /// Removes the mapping for `domain`, returning its address if present.
    pub fn release(&self, domain: &str) -> Result<Option<IpAddr>, FakeDnsError> {
        let domain = normalize_domain(domain)?;
        let now_ms = self.clock.unix_millis();
        let mut state = self.lock();
        state.purge_expired(now_ms);
        let Some(&index) = state.by_domain.get(domain.as_str()) else {
            return Ok(None);
        };
        Ok(state.remove(index).map(|(_, ip)| ip))
    }

    /// Removes the mapping for `ip`, returning its domain if present.
    pub fn release_ip(&self, ip: IpAddr) -> Option<String> {
        if !self.cidr.contains(ip) {
            return None;
        }
        let now_ms = self.clock.unix_millis();
        let mut state = self.lock();
        state.purge_expired(now_ms);
        let index = *state.by_ip.get(&ip)?;
        state.remove(index).map(|(domain, _)| domain.to_string())
    }

    /// Lazily drops expired mappings and returns how many were removed.
    pub fn purge_expired(&self) -> usize {
        let now_ms = self.clock.unix_millis();
        self.lock().purge_expired(now_ms)
    }

    /// Drops all mappings while keeping configuration and clock.
    pub fn clear(&self) {
        *self.lock() = PoolState::default();
    }

    fn supports(&self, families: IpFamilies) -> bool {
        families.matches(self.cidr.network())
    }

    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn allocate_locked(
        &self,
        state: &mut PoolState,
        domain: String,
        now_ms: u64,
    ) -> Result<IpAddr, FakeDnsError> {
        state.purge_expired(now_ms);
        if let Some(&index) = state.by_domain.get(domain.as_str()) {
            state.touch(index);
            return state.ip_of(index).ok_or(FakeDnsError::Exhausted);
        }
        if state.by_domain.len() >= self.capacity
            && let Some(tail) = state.tail
        {
            state.remove(tail);
        }
        if state.by_domain.len() >= self.capacity {
            return Err(FakeDnsError::Exhausted);
        }
        let mask = self.cidr.host_mask();
        let mut offset = self.cidr.seed_offset(now_ms);
        for _ in 0..self.capacity {
            let ip = self.cidr.ip_at(offset);
            if !state.by_ip.contains_key(&ip) {
                let expires_at_ms = self.ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
                state.insert(domain, ip, expires_at_ms);
                return Ok(ip);
            }
            offset = offset.wrapping_add(1) & mask;
        }
        Err(FakeDnsError::Exhausted)
    }
}

impl FakeDnsEngine for FakeDnsPool {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.cidr.contains(ip)
    }

    fn lookup_ip(&self, domain: &str, families: IpFamilies) -> Result<Vec<IpAddr>, FakeDnsError> {
        FakeDnsPool::lookup_ip(self, domain, families)
    }

    fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        FakeDnsPool::lookup_domain(self, ip)
    }

    fn purge_expired(&self) -> usize {
        FakeDnsPool::purge_expired(self)
    }
}

fn validate_ttl(ttl: Option<Duration>) -> Result<Option<u64>, FakeDnsError> {
    let Some(ttl) = ttl else {
        return Ok(None);
    };
    let millis = u64::try_from(ttl.as_millis()).map_err(|_| FakeDnsError::InvalidTtl)?;
    if millis == 0 {
        return Err(FakeDnsError::InvalidTtl);
    }
    Ok(Some(millis))
}

/// Shared FakeDNS engine interface for a single pool or a multi-pool holder.
pub trait FakeDnsEngine: Send + Sync {
    /// Range check matching Go `IsIPInIPPool` (not a mapping lookup).
    fn is_fake_ip(&self, ip: IpAddr) -> bool;

    /// Allocates/reuses fake addresses for `domain` in the selected families.
    fn lookup_ip(&self, domain: &str, families: IpFamilies) -> Result<Vec<IpAddr>, FakeDnsError>;

    /// Finds the original domain for a fake address.
    fn lookup_domain(&self, ip: IpAddr) -> Option<String>;

    /// Drops expired mappings and returns the number removed.
    fn purge_expired(&self) -> usize;
}

/// Multiple non-overlapping fake IP pools, matching Go `HolderMulti`.
///
/// The aliases [`FakeDns`] and [`FakeDnsMulti`] refer to this type.
#[derive(Clone, Debug)]
pub struct FakeDnsHolder {
    pools: Vec<Arc<FakeDnsPool>>,
}

/// Alias for a multi-pool FakeDNS engine.
pub type FakeDns = FakeDnsHolder;
/// Alias for a multi-pool FakeDNS engine.
pub type FakeDnsMulti = FakeDnsHolder;

impl FakeDnsHolder {
    /// Builds a holder from owned pools, rejecting overlap and an empty list.
    pub fn new(pools: Vec<FakeDnsPool>) -> Result<Self, FakeDnsError> {
        let pools = pools.into_iter().map(Arc::new).collect();
        Self::from_shared(pools)
    }

    /// Builds a holder from shared pools, rejecting overlap and an empty list.
    pub fn from_shared(pools: Vec<Arc<FakeDnsPool>>) -> Result<Self, FakeDnsError> {
        if pools.is_empty() {
            return Err(FakeDnsError::NoPools);
        }
        for (index, pool) in pools.iter().enumerate() {
            for other in pools.iter().skip(index + 1) {
                if pool.cidr.overlaps(other.cidr) {
                    return Err(FakeDnsError::OverlappingPools {
                        first: pool.cidr.to_string(),
                        second: other.cidr.to_string(),
                    });
                }
            }
        }
        Ok(Self { pools })
    }

    /// Builds a holder from pool configs using the system clock.
    pub fn from_configs(configs: Vec<FakeDnsPoolConfig>) -> Result<Self, FakeDnsError> {
        Self::from_configs_with_clock(configs, Arc::new(SystemClock))
    }

    /// Builds a holder from pool configs using an explicit clock.
    pub fn from_configs_with_clock(
        configs: Vec<FakeDnsPoolConfig>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, FakeDnsError> {
        if configs.is_empty() {
            return Err(FakeDnsError::NoPools);
        }
        let pools = configs
            .into_iter()
            .map(|config| FakeDnsPool::with_clock(config, Arc::clone(&clock)).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_shared(pools)
    }

    /// Builds a holder from protobuf `FakeDnsPoolMulti` (Go-compatible, no TTL).
    pub fn from_proto(config: &ProtoFakeDnsPoolMulti) -> Result<Self, FakeDnsError> {
        Self::from_proto_with_ttl(config, None)
    }

    /// Builds a holder from protobuf `FakeDnsPoolMulti` with an optional TTL.
    pub fn from_proto_with_ttl(
        config: &ProtoFakeDnsPoolMulti,
        ttl: Option<Duration>,
    ) -> Result<Self, FakeDnsError> {
        Self::from_proto_with_clock(config, ttl, Arc::new(SystemClock))
    }

    /// Builds a holder from protobuf config with explicit TTL and clock.
    pub fn from_proto_with_clock(
        config: &ProtoFakeDnsPoolMulti,
        ttl: Option<Duration>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, FakeDnsError> {
        let configs = config
            .pools
            .iter()
            .map(|pool| FakeDnsPoolConfig::from_proto_with_ttl(pool, ttl))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_configs_with_clock(configs, clock)
    }

    /// Go `NewFakeDNSHolder`: IPv4 `/15` with LRU 65535.
    pub fn default_ipv4() -> Result<Self, FakeDnsError> {
        Self::from_configs(vec![FakeDnsPoolConfig::new(
            DEFAULT_IPV4_POOL,
            DEFAULT_IPV4_LRU_SIZE,
        )])
    }

    /// Go dual-stack FakeDNS post-processing defaults (32768 entries each).
    pub fn default_dual_stack() -> Result<Self, FakeDnsError> {
        Self::from_configs(vec![
            FakeDnsPoolConfig::new(DEFAULT_IPV4_POOL, DEFAULT_DUAL_STACK_LRU_SIZE),
            FakeDnsPoolConfig::new(DEFAULT_IPV6_POOL, DEFAULT_DUAL_STACK_LRU_SIZE),
        ])
    }

    pub fn pools(&self) -> &[Arc<FakeDnsPool>] {
        &self.pools
    }

    /// Total number of live mappings across all pools.
    pub fn len(&self) -> usize {
        self.pools
            .iter()
            .fold(0usize, |total, pool| total.saturating_add(pool.len()))
    }

    pub fn is_empty(&self) -> bool {
        self.pools.iter().all(|pool| pool.is_empty())
    }

    /// Whether `ip` lies in any configured pool range.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.pools.iter().any(|pool| pool.is_fake_ip(ip))
    }

    /// Allocates or reuses addresses in every matching pool, in pool order.
    pub fn lookup_ip(
        &self,
        domain: &str,
        families: IpFamilies,
    ) -> Result<Vec<IpAddr>, FakeDnsError> {
        if !self.pools.iter().any(|pool| pool.supports(families)) {
            return Ok(Vec::new());
        }
        // Validate once before touching any pool.
        let _ = normalize_domain(domain)?;
        let mut addresses = Vec::new();
        for pool in &self.pools {
            if pool.supports(families) {
                addresses.extend(pool.lookup_ip(domain, families)?);
            }
        }
        Ok(addresses)
    }

    /// Maps a fake address back to its domain by searching pools in order.
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        self.pools.iter().find_map(|pool| pool.lookup_domain(ip))
    }

    /// Removes `domain` from all pools and returns the addresses released.
    pub fn release(&self, domain: &str) -> Result<Vec<IpAddr>, FakeDnsError> {
        let _ = normalize_domain(domain)?;
        let mut released = Vec::new();
        for pool in &self.pools {
            if let Some(ip) = pool.release(domain)? {
                released.push(ip);
            }
        }
        Ok(released)
    }

    /// Drops expired mappings in all pools and returns the total removed.
    pub fn purge_expired(&self) -> usize {
        self.pools.iter().fold(0usize, |total, pool| {
            total.saturating_add(pool.purge_expired())
        })
    }
}

impl FakeDnsEngine for FakeDnsHolder {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        FakeDnsHolder::is_fake_ip(self, ip)
    }

    fn lookup_ip(&self, domain: &str, families: IpFamilies) -> Result<Vec<IpAddr>, FakeDnsError> {
        FakeDnsHolder::lookup_ip(self, domain, families)
    }

    fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        FakeDnsHolder::lookup_domain(self, ip)
    }

    fn purge_expired(&self) -> usize {
        FakeDnsHolder::purge_expired(self)
    }
}

/// Builds a DNS response for one-question A, AAAA, ANY, or PTR queries.
///
/// A/AAAA/ANY queries allocate or reuse fake addresses and answer with TTL
/// [`FAKE_DNS_TTL_SECS`] (1 second, matching Go's FakeDNS nameserver). ANY
/// answers both address families. PTR queries accept `in-addr.arpa` and
/// `ip6.arpa` reverse names and return the mapped domain with the same TTL;
/// unknown reverse names yield NXDOMAIN. Other record types return NOERROR
/// with an empty answer section. Non-IN classes also return an empty answer.
pub fn build_response(
    engine: &dyn FakeDnsEngine,
    query: &Message,
) -> Result<Message, FakeDnsError> {
    if query.header.is_response() || query.questions.len() != 1 {
        return Err(FakeDnsError::InvalidQuery);
    }
    let question = query.questions.first().ok_or(FakeDnsError::InvalidQuery)?;
    let mut header = Header {
        id: query.header.id,
        flags: Header::RESPONSE
            | (query.header.flags & (OPCODE_MASK | Header::RECURSION_DESIRED))
            | RECURSION_AVAILABLE,
    };
    let mut response = Message {
        header,
        questions: query.questions.clone(),
        ..Message::default()
    };
    if question.class != RecordClass::IN {
        return Ok(response);
    }
    match question.qtype {
        RecordType::A => {
            let ips = engine.lookup_ip(question.name.as_str(), IpFamilies::IPV4)?;
            push_address_records(&mut response, question, ips);
        }
        RecordType::AAAA => {
            let ips = engine.lookup_ip(question.name.as_str(), IpFamilies::IPV6)?;
            push_address_records(&mut response, question, ips);
        }
        RecordType(qtype) if qtype == QTYPE_ANY => {
            let ips = engine.lookup_ip(question.name.as_str(), IpFamilies::BOTH)?;
            push_address_records(&mut response, question, ips);
        }
        RecordType::PTR => {
            let domain =
                ip_from_ptr_name(question.name.as_str()).and_then(|ip| engine.lookup_domain(ip));
            let Some(domain) = domain else {
                header.flags = (header.flags & !0x000f) | RCode::NX_DOMAIN.0;
                response.header = header;
                return Ok(response);
            };
            let target = Name::new(&domain).map_err(|_| FakeDnsError::InvalidDomain(domain))?;
            response.answers.push(Record {
                name: question.name.clone(),
                class: RecordClass::IN,
                ttl: FAKE_DNS_TTL_SECS,
                data: RecordData::Ptr(target),
            });
        }
        _ => {}
    }
    Ok(response)
}

fn push_address_records(response: &mut Message, question: &Question, ips: Vec<IpAddr>) {
    for ip in ips {
        let data = match ip {
            IpAddr::V4(ip) => RecordData::A(ip),
            IpAddr::V6(ip) => RecordData::Aaaa(ip),
        };
        response.answers.push(Record {
            name: question.name.clone(),
            class: RecordClass::IN,
            ttl: FAKE_DNS_TTL_SECS,
            data,
        });
    }
}

fn ip_from_ptr_name(name: &str) -> Option<IpAddr> {
    if let Some(prefix) = name.strip_suffix(".in-addr.arpa.") {
        let labels: Vec<&str> = prefix.split('.').collect();
        if labels.len() != 4 {
            return None;
        }
        let mut octets = [0u8; 4];
        for (octet, label) in octets.iter_mut().zip(labels.iter().rev()) {
            if label.is_empty() || !label.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            *octet = label.parse().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::new(
            octets[0], octets[1], octets[2], octets[3],
        )));
    }
    if let Some(prefix) = name.strip_suffix(".ip6.arpa.") {
        let labels: Vec<&str> = prefix.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut bits = 0u128;
        for label in labels.iter().rev() {
            let bytes = label.as_bytes();
            if bytes.len() != 1 {
                return None;
            }
            let nibble = char::from(bytes[0]).to_digit(16)?;
            bits = (bits << 4) | u128::from(nibble);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(bits)));
    }
    None
}
