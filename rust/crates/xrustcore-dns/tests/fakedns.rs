use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xrustcore_dns::fakedns::{
    Clock, DEFAULT_DUAL_STACK_LRU_SIZE, DEFAULT_IPV4_LRU_SIZE, DEFAULT_IPV4_POOL,
    DEFAULT_IPV6_POOL, FAKE_DNS_TTL_SECS, FakeDns, FakeDnsEngine, FakeDnsError, FakeDnsHolder,
    FakeDnsMulti, FakeDnsPool, FakeDnsPoolConfig, IpFamilies, IpPool, SystemClock, build_response,
    normalize_domain,
};
use xrustcore_dns::wire::{Header, Message, RCode, RecordClass, RecordData, RecordType};
use xrustcore_proto::xray::app::dns::fakedns::{
    FakeDnsPool as ProtoFakeDnsPool, FakeDnsPoolMulti as ProtoFakeDnsPoolMulti,
};

#[derive(Debug)]
struct ManualClock {
    millis: AtomicU64,
}

impl ManualClock {
    fn new(millis: u64) -> Arc<Self> {
        Arc::new(Self {
            millis: AtomicU64::new(millis),
        })
    }

    fn set(&self, millis: u64) {
        self.millis.store(millis, Ordering::SeqCst);
    }

    fn advance(&self, delta: u64) {
        self.millis.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix_millis(&self) -> u64 {
        self.millis.load(Ordering::SeqCst)
    }
}

fn pool_with(
    cidr: &str,
    capacity: usize,
    ttl: Option<Duration>,
    clock: Arc<ManualClock>,
) -> FakeDnsPool {
    FakeDnsPool::with_clock(FakeDnsPoolConfig::new(cidr, capacity).with_ttl(ttl), clock)
        .expect("valid pool config")
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[test]
fn cidr_parsing_masking_and_overlap() {
    let v4_pool = IpPool::parse("198.18.1.2/15").unwrap();
    assert_eq!(v4_pool.network(), v4(198, 18, 0, 0));
    assert_eq!(v4_pool.prefix_len(), 15);
    assert_eq!(v4_pool.to_string(), "198.18.0.0/15");
    assert!(v4_pool.is_ipv4());
    assert!(!v4_pool.is_ipv6());
    assert!(v4_pool.contains(v4(198, 18, 0, 0)));
    assert!(v4_pool.contains(v4(198, 19, 255, 255)));
    assert!(!v4_pool.contains(v4(198, 20, 0, 0)));
    assert!(!v4_pool.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let v6_pool = IpPool::parse("2001:db8:1234::1/48").unwrap();
    assert_eq!(
        v6_pool.network(),
        "2001:db8:1234::".parse::<IpAddr>().unwrap()
    );
    assert_eq!(v6_pool.prefix_len(), 48);
    assert!(v6_pool.is_ipv6());
    assert!(v6_pool.contains("2001:db8:1234:ffff::1".parse().unwrap()));
    assert!(!v6_pool.contains("2001:db8:1235::1".parse().unwrap()));

    let whole_v4 = IpPool::parse("0.0.0.0/0").unwrap();
    assert!(whole_v4.contains(v4(0, 0, 0, 0)));
    assert!(whole_v4.contains(v4(255, 255, 255, 255)));
    let whole_v6 = IpPool::parse("::/0").unwrap();
    assert!(whole_v6.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
    assert!(whole_v6.contains(IpAddr::V6(Ipv6Addr::from(0))));
    assert!(!whole_v6.contains(v4(0, 0, 0, 1)));

    assert_eq!(
        IpPool::new(v4(203, 0, 113, 9), 32).unwrap(),
        IpPool::parse("203.0.113.9/32").unwrap()
    );
    assert!(IpPool::new(v4(1, 2, 3, 4), 33).is_err());
    assert!(IpPool::new("::1".parse().unwrap(), 129).is_err());

    let broad = IpPool::parse("198.18.0.0/15").unwrap();
    let narrow = IpPool::parse("198.18.0.0/16").unwrap();
    let neighbor = IpPool::parse("198.20.0.0/16").unwrap();
    assert!(broad.overlaps(narrow));
    assert!(narrow.overlaps(broad));
    assert!(!broad.overlaps(neighbor));
    assert!(!broad.overlaps(v6_pool));
    assert!(broad.overlaps(broad));
}

#[test]
fn malformed_cidr_never_panics() {
    let invalid = [
        "",
        "/",
        "198.18.0.0",
        "198.18.0.0/",
        "/15",
        "198.18.0.0/33",
        "198.18.0.0/-1",
        "198.18.0.0/+15",
        "198.18.0.0/15/8",
        "198.18.0.0/ 15",
        " 198.18.0.0/15",
        "198.18.0.0/15 ",
        "01.02.03.04/24",
        "198.18.0.256/24",
        "198.18.0.0/999",
        "198.18.0.0/1e2",
        "::1",
        "::1/129",
        "::1/-1",
        "::gg/64",
        "::1%eth0/64",
        "::ffff:198.18.0.1/129",
        "1::2::3/64",
    ];
    for text in invalid {
        assert!(
            IpPool::parse(text).is_err(),
            "expected invalid CIDR: {text:?}"
        );
    }

    // Fuzz-like invalid UTF-8-safe text: parser either rejects or round-trips.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..2000 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = (state % 48) as usize;
        let mut bytes = Vec::with_capacity(len);
        let mut value = state;
        for _ in 0..len {
            value = value
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            bytes.push((value >> 32) as u8);
        }
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(parsed) = IpPool::parse(&text) {
            let reparsed = IpPool::parse(&parsed.to_string()).unwrap();
            assert_eq!(parsed, reparsed);
            assert!(parsed.contains(parsed.network()));
        }
    }
    for octet in 0u8..=255 {
        let text = format!("198.18.{octet}.0/15");
        assert!(IpPool::parse(&text).is_ok());
    }
}

#[test]
fn domain_normalization_and_validation() {
    assert_eq!(normalize_domain("Example.COM.").unwrap(), "example.com");
    assert_eq!(normalize_domain("example.com").unwrap(), "example.com");
    assert_eq!(
        normalize_domain("A_b-1.Example.test").unwrap(),
        "a_b-1.example.test"
    );

    let too_long_label = format!("{}.test", "a".repeat(64));
    let too_long_name = format!(
        "{}.{}.{}.{}.test",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let invalid = [
        "".to_owned(),
        ".".to_owned(),
        "..".to_owned(),
        "example.com..".to_owned(),
        "a..b".to_owned(),
        ".example.com".to_owned(),
        "exa mple.com".to_owned(),
        "example.com ".to_owned(),
        " example.com".to_owned(),
        "a\\b.example.com".to_owned(),
        "a\nb.example.com".to_owned(),
        too_long_label,
        too_long_name,
    ];
    for domain in invalid {
        assert_eq!(
            normalize_domain(&domain),
            Err(FakeDnsError::InvalidDomain(domain.clone())),
            "domain {domain:?}"
        );
    }

    // Fuzz-like arbitrary text must not panic.
    let mut state = 0x0123_4567_89ab_cdefu64;
    for _ in 0..2000 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = (state % 80) as usize;
        let mut bytes = Vec::with_capacity(len);
        let mut value = state;
        for _ in 0..len {
            value = value
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            bytes.push((value >> 24) as u8);
        }
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(normalized) = normalize_domain(&text) {
            assert_eq!(normalize_domain(&normalized).unwrap(), normalized);
        }
    }
}

#[test]
fn allocation_is_clock_seeded_with_linear_probe_and_wrap() {
    let clock = ManualClock::new(5);
    let pool = pool_with("198.18.0.0/24", 8, None, clock.clone());
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    clock.set(6);
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(a, v4(198, 18, 0, 5));
    assert_eq!(b, v4(198, 18, 0, 6));
    assert_eq!(c, v4(198, 18, 0, 7));
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    // Duplicate domain reuses the same address even after the clock moves.
    clock.set(200);
    assert_eq!(pool.allocate("A.TEST.").unwrap(), a);
    assert_eq!(pool.len(), 3);
    // Family filter does not allocate.
    assert!(
        pool.lookup_ip("other.test", IpFamilies::IPV6)
            .unwrap()
            .is_empty()
    );
    assert!(
        pool.lookup_ip("other.test", IpFamilies::NONE)
            .unwrap()
            .is_empty()
    );
    assert_eq!(pool.len(), 3);
    assert!(pool.lookup_ip("other.test", IpFamilies::IPV4).unwrap() == vec![v4(198, 18, 0, 200)]);

    // /15 seed is reduced modulo 2^17 host addresses.
    let clock = ManualClock::new(131_072);
    let pool = pool_with("198.18.0.0/15", 8, None, clock.clone());
    assert_eq!(pool.allocate("a.test").unwrap(), v4(198, 18, 0, 0));
    clock.set(131_073);
    assert_eq!(pool.allocate("b.test").unwrap(), v4(198, 18, 0, 1));

    // /30 wraps from the last address back to the base.
    let clock = ManualClock::new(3);
    let pool = pool_with("198.18.0.0/30", 2, None, clock.clone());
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_eq!(a, v4(198, 18, 0, 3));
    assert_eq!(b, v4(198, 18, 0, 0));
    clock.set(0);
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(c, v4(198, 18, 0, 1));
    assert_eq!(pool.lookup_domain(a), None);
    assert_eq!(pool.lookup_domain(b).as_deref(), Some("b.test"));
    assert_eq!(pool.lookup_domain(c).as_deref(), Some("c.test"));
}

#[test]
fn ipv6_allocation_and_family_checks() {
    let clock = ManualClock::new(5);
    let pool = pool_with("fddd:c5b4:ff5f:f4f0::/64", 8, None, clock.clone());
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_eq!(a, IpAddr::V6("fddd:c5b4:ff5f:f4f0::5".parse().unwrap()));
    assert_eq!(b, IpAddr::V6("fddd:c5b4:ff5f:f4f0::6".parse().unwrap()));
    assert!(pool.is_fake_ip(a));
    assert!(!pool.is_fake_ip("fcdd:c5b4:ff5f:f4f0::5".parse().unwrap()));
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    assert!(
        pool.lookup_ip("c.test", IpFamilies::IPV4)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        pool.lookup_ip("c.test", IpFamilies::IPV6).unwrap(),
        vec![IpAddr::V6("fddd:c5b4:ff5f:f4f0::7".parse().unwrap())]
    );

    // /48 has 80 host bits; the millisecond seed is not truncated.
    let clock = ManualClock::new(0x1234);
    let pool = pool_with("2001:2::/48", 8, None, clock);
    assert_eq!(
        pool.allocate("a.test").unwrap(),
        IpAddr::V6("2001:2::1234".parse().unwrap())
    );
}

#[test]
fn single_address_and_whole_space_boundaries() {
    let clock = ManualClock::new(999);
    let v4_single = pool_with("203.0.113.7/32", 1, None, clock.clone());
    assert_eq!(v4_single.allocate("a.test").unwrap(), v4(203, 0, 113, 7));
    assert_eq!(v4_single.allocate("b.test").unwrap(), v4(203, 0, 113, 7));
    assert_eq!(
        v4_single
            .lookup_domain(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
            .as_deref(),
        Some("b.test")
    );
    assert_eq!(v4_single.len(), 1);

    let v6_single = pool_with("2001:db8::1/128", 1, None, clock.clone());
    let v6_ip = IpAddr::V6("2001:db8::1".parse().unwrap());
    assert_eq!(v6_single.allocate("a.test").unwrap(), v6_ip);
    assert_eq!(v6_single.allocate("b.test").unwrap(), v6_ip);
    assert_eq!(v6_single.lookup_domain(v6_ip).as_deref(), Some("b.test"));

    // Prefixes /32 and /128 cannot hold more than one mapping.
    for (cidr, capacity) in [
        ("203.0.113.7/32", 2usize),
        ("2001:db8::1/128", 2),
        ("198.18.0.0/31", 3),
        ("198.18.0.0/30", 5),
    ] {
        let error = FakeDnsPool::new(FakeDnsPoolConfig::new(cidr, capacity)).unwrap_err();
        assert!(
            matches!(error, FakeDnsError::CapacityExceedsPool { .. }),
            "{cidr}: {error:?}"
        );
    }
    assert!(matches!(
        FakeDnsPool::new(FakeDnsPoolConfig::new("198.18.0.0/24", 0)),
        Err(FakeDnsError::InvalidCapacity)
    ));

    // IPv4 /0 at the very end of the address space wraps to 0.0.0.0.
    let clock = ManualClock::new(u64::from(u32::MAX));
    let v4_all = pool_with("0.0.0.0/0", 2, None, clock.clone());
    assert_eq!(v4_all.allocate("a.test").unwrap(), v4(255, 255, 255, 255));
    assert_eq!(v4_all.allocate("b.test").unwrap(), v4(0, 0, 0, 0));
    assert!(v4_all.is_fake_ip(v4(0, 0, 0, 0)));
    assert!(!v4_all.is_fake_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    // IPv6 /0 with the largest u64 seed and duplicate/lookup paths.
    let clock = ManualClock::new(u64::MAX);
    let v6_all = pool_with("::/0", 2, None, clock);
    let a = v6_all.allocate("a.test").unwrap();
    let expected = IpAddr::V6(Ipv6Addr::from(u128::from(u64::MAX)));
    assert_eq!(a, expected);
    let b = v6_all.allocate("b.test").unwrap();
    assert_eq!(b, IpAddr::V6(Ipv6Addr::from(u128::from(u64::MAX) + 1)));
    assert_eq!(v6_all.lookup_domain(a).as_deref(), Some("a.test"));
    assert_eq!(v6_all.lookup_domain(b).as_deref(), Some("b.test"));
}

#[test]
fn lru_eviction_refreshes_from_both_directions() {
    // IP->domain lookup refreshes the entry: b becomes the LRU victim and
    // its freed address is immediately reused by c.
    let clock = ManualClock::new(1);
    let pool = pool_with("198.18.0.0/24", 2, None, clock);
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_eq!(a, v4(198, 18, 0, 1));
    assert_eq!(b, v4(198, 18, 0, 2));
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(c, b);
    assert_eq!(pool.release("b.test"), Ok(None));
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    assert_eq!(pool.lookup_domain(c).as_deref(), Some("c.test"));
    assert_eq!(pool.len(), 2);

    // Duplicate domain lookup through lookup_ip also refreshes the LRU.
    let clock = ManualClock::new(1);
    let pool = pool_with("198.18.0.0/24", 2, None, clock);
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_eq!(a, v4(198, 18, 0, 1));
    assert_eq!(b, v4(198, 18, 0, 2));
    assert_eq!(pool.lookup_ip("a.test", IpFamilies::IPV4).unwrap(), vec![a]);
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(c, b);
    assert_eq!(pool.release("b.test"), Ok(None));
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    assert_eq!(pool.lookup_domain(c).as_deref(), Some("c.test"));
}

#[test]
fn release_removes_mappings_and_is_idempotent() {
    let clock = ManualClock::new(1);
    let pool = pool_with("198.18.0.0/24", 4, None, clock);
    let a = pool.allocate("A.TEST.").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_eq!(pool.release("a.test"), Ok(Some(a)));
    assert_eq!(pool.release("a.test"), Ok(None));
    assert_eq!(pool.lookup_domain(a), None);
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.release_ip(b).as_deref(), Some("b.test"));
    assert_eq!(pool.release_ip(b), None);
    assert!(pool.is_empty());
    assert_eq!(
        pool.release("").unwrap_err(),
        FakeDnsError::InvalidDomain(String::new())
    );
    assert_eq!(pool.release_ip(v4(203, 0, 113, 1)), None);
    assert_eq!(
        pool.lookup_ip("", IpFamilies::IPV4).unwrap_err(),
        FakeDnsError::InvalidDomain(String::new())
    );

    // Released address is available for the next allocation.
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(c, a);
    pool.clear();
    assert!(pool.is_empty());
    assert_eq!(pool.lookup_domain(c), None);
    assert_eq!(pool.capacity(), 4);
}

#[test]
fn ttl_expiry_is_lazy_and_deterministic() {
    let clock = ManualClock::new(1000);
    let pool = pool_with(
        "198.18.0.0/24",
        2,
        Some(Duration::from_millis(100)),
        clock.clone(),
    );
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    clock.set(1099);
    assert_eq!(pool.lookup_domain(a).as_deref(), Some("a.test"));
    // Reuse does not extend the fixed TTL deadline.
    assert_eq!(pool.allocate("a.test").unwrap(), a);
    clock.set(1100);
    assert_eq!(pool.lookup_domain(a), None);
    assert_eq!(pool.lookup_domain(b), None);
    assert_eq!(pool.len(), 0);
    // Expired entries free capacity for new domains.
    clock.set(1100);
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(pool.len(), 1);
    assert!(pool.lookup_domain(c).is_some());

    let clock = ManualClock::new(0);
    let pool = pool_with(
        "198.18.0.0/24",
        4,
        Some(Duration::from_millis(50)),
        clock.clone(),
    );
    let _ = pool.allocate("a.test").unwrap();
    let _ = pool.allocate("b.test").unwrap();
    clock.advance(60);
    assert_eq!(pool.purge_expired(), 2);
    assert_eq!(pool.purge_expired(), 0);
    assert_eq!(pool.len(), 0);
    assert!(pool.lookup_ip("c.test", IpFamilies::IPV4).is_ok());
    assert_eq!(pool.len(), 1);

    // LRU eviction drops the expiry index entry as well.
    let clock = ManualClock::new(0);
    let pool = pool_with(
        "198.18.0.0/24",
        2,
        Some(Duration::from_millis(100)),
        clock.clone(),
    );
    let _ = pool.allocate("a.test").unwrap();
    let _ = pool.allocate("b.test").unwrap();
    let _ = pool.allocate("c.test").unwrap();
    assert_eq!(pool.len(), 2);
    clock.advance(100);
    assert_eq!(pool.purge_expired(), 2);
    assert_eq!(pool.len(), 0);

    // Invalid TTLs are rejected.
    for ttl in [
        Duration::ZERO,
        Duration::from_nanos(1),
        Duration::from_secs(u64::MAX),
    ] {
        let error =
            FakeDnsPool::new(FakeDnsPoolConfig::new("198.18.0.0/24", 1).with_ttl(Some(ttl)))
                .unwrap_err();
        assert_eq!(error, FakeDnsError::InvalidTtl);
    }
    let pool = FakeDnsPool::new(
        FakeDnsPoolConfig::new("198.18.0.0/24", 1).with_ttl(Some(Duration::from_millis(250))),
    )
    .unwrap();
    assert_eq!(pool.ttl(), Some(Duration::from_millis(250)));
}

#[test]
fn capacity_equal_to_address_count_evicts_safely() {
    let clock = ManualClock::new(0);
    let pool = pool_with("198.18.0.0/31", 2, None, clock);
    let a = pool.allocate("a.test").unwrap();
    let b = pool.allocate("b.test").unwrap();
    assert_ne!(a, b);
    // All addresses are occupied, so allocating c evicts a and reuses a's IP.
    let c = pool.allocate("c.test").unwrap();
    assert_eq!(c, a);
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.release("a.test"), Ok(None));
    assert_eq!(pool.lookup_domain(b).as_deref(), Some("b.test"));
    assert_eq!(pool.lookup_domain(c).as_deref(), Some("c.test"));
    assert_ne!(b, c);
    // Both pool addresses are used and mapped.
    let mut used = HashSet::new();
    used.insert(c);
    used.insert(b);
    assert_eq!(used.len(), 2);
}

#[test]
fn go_rollover_anchors_survive_with_lru_refresh() {
    let clock = ManualClock::new(10_000);
    let pool = pool_with("198.18.0.0/15", 256, None, clock.clone());
    let a = pool.allocate("anchor1.example.com").unwrap();
    let b = pool.allocate("anchor2.example.com").unwrap();
    let mut seen = HashSet::new();
    for i in 0..4096u64 {
        clock.set(10_000 + i.wrapping_mul(7919));
        assert_eq!(
            pool.lookup_domain(a).as_deref(),
            Some("anchor1.example.com")
        );
        assert_eq!(
            pool.lookup_domain(b).as_deref(),
            Some("anchor2.example.com")
        );
        let domain = format!("rollover-{i}.example.com");
        let ip = pool.allocate(&domain).unwrap();
        assert!(pool.is_fake_ip(ip));
        assert_eq!(pool.lookup_domain(ip).as_deref(), Some(domain.as_str()));
        seen.insert(ip);
    }
    assert!(seen.len() > 256);
    assert!(pool.len() <= 256);
    assert_eq!(
        pool.lookup_domain(a).as_deref(),
        Some("anchor1.example.com")
    );
    assert_eq!(
        pool.lookup_domain(b).as_deref(),
        Some("anchor2.example.com")
    );
}

fn proto_pool(ip_pool: &str, lru_size: i64) -> ProtoFakeDnsPool {
    ProtoFakeDnsPool {
        ip_pool: ip_pool.to_owned(),
        lru_size,
    }
}

#[test]
fn multi_pool_matches_go_semantics() {
    let clock = ManualClock::new(5);
    let holder = FakeDnsHolder::from_configs_with_clock(
        vec![
            FakeDnsPoolConfig::new("240.0.0.0/12", 256),
            FakeDnsPoolConfig::new("fddd:c5b4:ff5f:f4f0::/64", 256),
        ],
        clock,
    )
    .unwrap();
    assert_eq!(holder.pools().len(), 2);
    assert!(holder.is_fake_ip(v4(240, 0, 0, 5)));
    assert!(holder.is_fake_ip("fddd:c5b4:ff5f:f4f0::5".parse().unwrap()));
    assert!(!holder.is_fake_ip(v4(241, 0, 0, 5)));
    assert!(!holder.is_fake_ip("fcdd:c5b4:ff5f:f4f0::5".parse().unwrap()));

    let both = holder
        .lookup_ip("fakednstest.example.com", IpFamilies::BOTH)
        .unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0], v4(240, 0, 0, 5));
    assert_eq!(
        both[1],
        IpAddr::V6("fddd:c5b4:ff5f:f4f0::5".parse().unwrap())
    );
    for &ip in &both {
        assert_eq!(
            holder.lookup_domain(ip).as_deref(),
            Some("fakednstest.example.com")
        );
    }

    let v4_only = holder
        .lookup_ip("fakednstestipv4.example.com", IpFamilies::IPV4)
        .unwrap();
    assert_eq!(v4_only.len(), 1);
    assert!(v4_only[0].is_ipv4());
    assert_eq!(
        holder.lookup_domain(v4_only[0]).as_deref(),
        Some("fakednstestipv4.example.com")
    );

    let v6_only = holder
        .lookup_ip("fakednstestipv6.example.com", IpFamilies::IPV6)
        .unwrap();
    assert_eq!(v6_only.len(), 1);
    assert!(v6_only[0].is_ipv6());
    assert_eq!(
        holder.lookup_domain(v6_only[0]).as_deref(),
        Some("fakednstestipv6.example.com")
    );
    assert!(
        holder
            .lookup_ip("fakednstest.example.com", IpFamilies::NONE)
            .unwrap()
            .is_empty()
    );

    // Repeated lookup returns the same addresses and does not grow mappings.
    assert_eq!(
        holder
            .lookup_ip("fakednstest.example.com", IpFamilies::BOTH)
            .unwrap(),
        both
    );
    assert_eq!(holder.len(), 4);
    assert_eq!(holder.release("fakednstest.example.com").unwrap(), both);
    assert!(holder.lookup_domain(both[0]).is_none());
    assert!(holder.lookup_domain(both[1]).is_none());
    assert_eq!(holder.len(), 2);

    // Both aliases are the same type and usable through the engine trait.
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<FakeDnsPool>();
    assert_send_sync::<FakeDnsHolder>();
    let engine: Arc<dyn FakeDnsEngine> = Arc::new(FakeDns::default_dual_stack().unwrap());
    let aliased: FakeDnsMulti = FakeDnsHolder::default_ipv4().unwrap();
    let _: &FakeDns = &aliased;
    assert!(aliased.is_fake_ip(v4(198, 18, 0, 1)));
    assert!(engine.is_fake_ip(v4(198, 18, 0, 1)));
    let ips = engine
        .lookup_ip("trait.example.com", IpFamilies::BOTH)
        .unwrap();
    assert_eq!(ips.len(), 2);
    assert_eq!(
        engine.lookup_domain(ips[0]).as_deref(),
        Some("trait.example.com")
    );
}

#[test]
fn holder_config_validation_and_proto_conversion() {
    let proto = ProtoFakeDnsPoolMulti {
        pools: vec![
            proto_pool("240.0.0.0/12", 256),
            proto_pool("fddd:c5b4:ff5f:f4f0::/64", 256),
        ],
    };
    let holder = FakeDnsHolder::from_proto(&proto).unwrap();
    assert_eq!(holder.pools().len(), 2);
    assert_eq!(holder.pools()[0].capacity(), 256);
    assert_eq!(holder.pools()[1].capacity(), 256);
    assert_eq!(holder.pools()[0].cidr().to_string(), "240.0.0.0/12");
    assert_eq!(
        holder.pools()[1].cidr().to_string(),
        "fddd:c5b4:ff5f:f4f0::/64"
    );
    assert_eq!(holder.pools()[0].ttl(), None);

    let clock = ManualClock::new(7);
    let with_ttl = FakeDnsHolder::from_proto_with_clock(
        &proto,
        Some(Duration::from_millis(25)),
        clock.clone(),
    )
    .unwrap();
    assert_eq!(with_ttl.pools()[0].ttl(), Some(Duration::from_millis(25)));
    let ips = with_ttl
        .lookup_ip("ttl.example.com", IpFamilies::BOTH)
        .unwrap();
    clock.advance(25);
    assert!(with_ttl.lookup_domain(ips[0]).is_none());
    assert!(with_ttl.lookup_domain(ips[1]).is_none());

    assert_eq!(
        FakeDnsHolder::from_proto(&ProtoFakeDnsPoolMulti { pools: vec![] }).unwrap_err(),
        FakeDnsError::NoPools
    );
    for lru_size in [0, -1, i64::MIN] {
        assert_eq!(
            FakeDnsPoolConfig::from_proto(&proto_pool("240.0.0.0/12", lru_size)).unwrap_err(),
            FakeDnsError::InvalidCapacity
        );
    }
    assert!(matches!(
        FakeDnsPool::from_proto(&proto_pool("240.0.0.0/12", i64::MAX), None),
        Err(FakeDnsError::CapacityExceedsPool { .. })
    ));
    assert!(matches!(
        FakeDnsPool::from_proto(&proto_pool("not-a-cidr", 10), None),
        Err(FakeDnsError::InvalidCidr(_))
    ));
    assert!(matches!(
        FakeDnsPoolConfig::try_from(&proto_pool("240.0.0.0/12", 10)),
        Ok(config) if config.capacity == 10
    ));

    // Overlapping pools of the same family are rejected.
    for pools in [
        vec![("198.18.0.0/15", 16), ("198.18.0.0/16", 16)],
        vec![("198.18.0.0/24", 16), ("198.18.0.0/24", 32)],
        vec![("2001:db8::/32", 16), ("2001:db8:1::/48", 16)],
    ] {
        let configs = pools
            .into_iter()
            .map(|(cidr, capacity)| FakeDnsPoolConfig::new(cidr, capacity))
            .collect();
        let error = FakeDnsHolder::from_configs(configs).unwrap_err();
        assert!(matches!(error, FakeDnsError::OverlappingPools { .. }));
    }
    // Adjacent and cross-family pools are allowed.
    let holder = FakeDnsHolder::from_configs(vec![
        FakeDnsPoolConfig::new("198.18.0.0/15", 16),
        FakeDnsPoolConfig::new("198.20.0.0/15", 16),
        FakeDnsPoolConfig::new("2001:db8::/48", 16),
    ])
    .unwrap();
    assert_eq!(holder.pools().len(), 3);
    assert!(matches!(
        FakeDnsHolder::from_configs(vec![]),
        Err(FakeDnsError::NoPools)
    ));
    // Duplicate shared pool also overlaps.
    let shared = Arc::new(FakeDnsPool::new(FakeDnsPoolConfig::new("198.18.0.0/24", 16)).unwrap());
    assert!(matches!(
        FakeDnsHolder::from_shared(vec![Arc::clone(&shared), shared]),
        Err(FakeDnsError::OverlappingPools { .. })
    ));

    let defaults = FakeDnsHolder::default_ipv4().unwrap();
    assert_eq!(defaults.pools().len(), 1);
    assert_eq!(defaults.pools()[0].cidr().to_string(), DEFAULT_IPV4_POOL);
    assert_eq!(defaults.pools()[0].capacity(), DEFAULT_IPV4_LRU_SIZE);
    let defaults = FakeDnsHolder::default_dual_stack().unwrap();
    assert_eq!(defaults.pools().len(), 2);
    assert_eq!(defaults.pools()[0].cidr().to_string(), DEFAULT_IPV4_POOL);
    assert_eq!(defaults.pools()[1].cidr().to_string(), DEFAULT_IPV6_POOL);
    assert_eq!(defaults.pools()[0].capacity(), DEFAULT_DUAL_STACK_LRU_SIZE);
    assert_eq!(defaults.pools()[1].capacity(), DEFAULT_DUAL_STACK_LRU_SIZE);
}

#[test]
fn multi_pool_ttl_and_purge() {
    let clock = ManualClock::new(100);
    let holder = FakeDnsHolder::from_configs_with_clock(
        vec![
            FakeDnsPoolConfig::new("198.18.0.0/24", 4).with_ttl(Some(Duration::from_millis(10))),
            FakeDnsPoolConfig::new("2001:db8::/64", 4).with_ttl(Some(Duration::from_millis(20))),
        ],
        clock.clone(),
    )
    .unwrap();
    let ips = holder.lookup_ip("a.test", IpFamilies::BOTH).unwrap();
    assert_eq!(ips.len(), 2);
    // TTLs are 10ms and 20ms from t=100, so only IPv4 expires at t=110.
    clock.set(110);
    assert_eq!(holder.lookup_domain(ips[0]), None);
    assert_eq!(holder.lookup_domain(ips[1]).as_deref(), Some("a.test"));
    assert_eq!(holder.purge_expired(), 0);
    // IPv6 reaches its deadline at t=120.
    clock.set(120);
    assert_eq!(holder.purge_expired(), 1);
    assert_eq!(holder.lookup_domain(ips[1]), None);
    assert_eq!(holder.len(), 0);
    // Fresh mappings work again after expiry.
    let ips = holder.lookup_ip("a.test", IpFamilies::BOTH).unwrap();
    assert_eq!(ips.len(), 2);
    clock.set(130);
    assert_eq!(holder.lookup_domain(ips[0]), None);
    assert_eq!(holder.lookup_domain(ips[1]).as_deref(), Some("a.test"));
    clock.set(140);
    assert_eq!(holder.purge_expired(), 1);
    assert_eq!(holder.lookup_domain(ips[1]), None);
}

#[test]
fn concurrency_stress_allocate_lookup_release() {
    let clock = ManualClock::new(4_000_000);
    let pool = Arc::new(pool_with("198.18.0.0/16", 10_000, None, clock.clone()));
    let all = Mutex::new(Vec::<(String, IpAddr)>::new());
    std::thread::scope(|scope| {
        for thread in 0..12u64 {
            let pool = Arc::clone(&pool);
            let all = &all;
            scope.spawn(move || {
                let mut local = Vec::with_capacity(200);
                for index in 0..200u64 {
                    let domain = format!("Thread{thread}-{index}.Example.COM.");
                    let normalized = format!("thread{thread}-{index}.example.com");
                    let ips = pool.lookup_ip(&domain, IpFamilies::BOTH).unwrap();
                    assert_eq!(ips.len(), 1);
                    let ip = ips[0];
                    assert!(pool.is_fake_ip(ip));
                    assert_eq!(pool.lookup_domain(ip).as_deref(), Some(normalized.as_str()));
                    local.push((normalized, ip));
                }
                all.lock().unwrap().extend(local);
            });
        }
    });
    let all = all.into_inner().unwrap();
    assert_eq!(all.len(), 2400);
    let unique: HashSet<IpAddr> = all.iter().map(|(_, ip)| *ip).collect();
    assert_eq!(unique.len(), all.len(), "duplicate fake IPs allocated");
    assert_eq!(pool.len(), all.len());
    for (domain, ip) in &all {
        assert_eq!(pool.lookup_domain(*ip).as_deref(), Some(domain.as_str()));
    }

    // Concurrent same-domain allocation returns one shared address.
    let shared_ip = pool.allocate("Shared.Example.COM.").unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let pool = Arc::clone(&pool);
            scope.spawn(move || {
                for _ in 0..100 {
                    assert_eq!(
                        pool.lookup_ip("shared.example.com", IpFamilies::IPV4)
                            .unwrap(),
                        vec![shared_ip]
                    );
                    assert_eq!(
                        pool.lookup_domain(shared_ip).as_deref(),
                        Some("shared.example.com")
                    );
                }
            });
        }
    });

    // Concurrent release and reallocation stay consistent and never panic.
    let domains: Vec<String> = all
        .iter()
        .take(400)
        .map(|(domain, _)| domain.clone())
        .collect();
    std::thread::scope(|scope| {
        for chunk in domains.chunks(100) {
            let pool = Arc::clone(&pool);
            scope.spawn(move || {
                for domain in chunk {
                    assert!(pool.release(domain).unwrap().is_some());
                }
            });
        }
        for thread in 0..4u64 {
            let pool = Arc::clone(&pool);
            scope.spawn(move || {
                for index in 0..100u64 {
                    let domain = format!("reuse-{thread}-{index}.example.com");
                    let ip = pool.allocate(&domain).unwrap();
                    assert_eq!(pool.lookup_domain(ip).as_deref(), Some(domain.as_str()));
                }
            });
        }
    });
    for domain in &domains {
        assert_eq!(pool.release(domain), Ok(None));
    }
    assert!(pool.len() <= pool.capacity());
}

#[test]
fn dns_response_adapter_a_aaaa_any_and_ptr() {
    let clock = ManualClock::new(7);
    let holder = FakeDnsHolder::from_configs_with_clock(
        vec![
            FakeDnsPoolConfig::new("240.0.0.0/12", 16),
            FakeDnsPoolConfig::new("fddd:c5b4:ff5f:f4f0::/64", 16),
        ],
        clock,
    )
    .unwrap();
    assert_eq!(FAKE_DNS_TTL_SECS, 1);

    let mut query = Message::query("Example.COM", RecordType::A).unwrap();
    query.header.id = 0x1234;
    let response = build_response(&holder, &query).unwrap();
    let bytes = response.to_bytes().unwrap();
    let parsed = Message::parse(&bytes).unwrap();
    assert_eq!(parsed.header.id, 0x1234);
    assert!(parsed.header.is_response());
    assert!(parsed.header.flags & Header::RECURSION_DESIRED != 0);
    assert_eq!(parsed.rcode(), RCode::NO_ERROR);
    assert_eq!(parsed.questions, query.questions);
    assert_eq!(parsed.answers.len(), 1);
    let answer = &parsed.answers[0];
    assert_eq!(answer.name.as_str(), "example.com.");
    assert_eq!(answer.class, RecordClass::IN);
    assert_eq!(answer.ttl, FAKE_DNS_TTL_SECS);
    let AddressAnswer::V4(v4_ip) = AddressAnswer::from(&answer.data) else {
        panic!("expected A answer");
    };
    assert_eq!(v4_ip, Ipv4Addr::new(240, 0, 0, 7));
    assert_eq!(
        holder.lookup_domain(IpAddr::V4(v4_ip)).as_deref(),
        Some("example.com")
    );

    // AAAA allocates the IPv6 pool for the same normalized domain.
    let aaaa_query = Message::query("example.com.", RecordType::AAAA).unwrap();
    let aaaa = build_response(&holder, &aaaa_query).unwrap();
    assert_eq!(aaaa.answers.len(), 1);
    assert_eq!(aaaa.answers[0].ttl, FAKE_DNS_TTL_SECS);
    let AddressAnswer::V6(v6_ip) = AddressAnswer::from(&aaaa.answers[0].data) else {
        panic!("expected AAAA answer");
    };
    assert_eq!(v6_ip, "fddd:c5b4:ff5f:f4f0::7".parse::<Ipv6Addr>().unwrap());
    // Re-querying A returns the same mapping.
    let again = build_response(&holder, &query).unwrap();
    let AddressAnswer::V4(again_ip) = AddressAnswer::from(&again.answers[0].data) else {
        panic!("expected A answer");
    };
    assert_eq!(again_ip, v4_ip);

    // ANY answers both families.
    let any_query = Message::query("example.com", RecordType(255)).unwrap();
    let any = build_response(&holder, &any_query).unwrap();
    assert_eq!(any.answers.len(), 2);
    assert!(matches!(any.answers[0].data, RecordData::A(_)));
    assert!(matches!(any.answers[1].data, RecordData::Aaaa(_)));

    // IPv4 PTR reverse lookup.
    let ptr_name = format!(
        "{}.{}.{}.{}.in-addr.arpa",
        v4_ip.octets()[3],
        v4_ip.octets()[2],
        v4_ip.octets()[1],
        v4_ip.octets()[0]
    );
    let ptr_query = Message::query(&ptr_name, RecordType::PTR).unwrap();
    let ptr = build_response(&holder, &ptr_query).unwrap();
    assert_eq!(ptr.rcode(), RCode::NO_ERROR);
    assert_eq!(ptr.answers.len(), 1);
    assert_eq!(ptr.answers[0].ttl, FAKE_DNS_TTL_SECS);
    let RecordData::Ptr(target) = &ptr.answers[0].data else {
        panic!("expected PTR answer");
    };
    assert_eq!(target.as_str(), "example.com.");

    // IPv6 PTR reverse lookup (32 reversed nibbles).
    let hex = format!("{:032x}", u128::from(v6_ip));
    let reverse: Vec<String> = hex.chars().rev().map(|ch| ch.to_string()).collect();
    let ptr6_name = format!("{}.ip6.arpa", reverse.join("."));
    let ptr6_query = Message::query(&ptr6_name, RecordType::PTR).unwrap();
    let ptr6 = build_response(&holder, &ptr6_query).unwrap();
    let RecordData::Ptr(target) = &ptr6.answers[0].data else {
        panic!("expected IPv6 PTR answer");
    };
    assert_eq!(target.as_str(), "example.com.");

    // Unknown reverse names yield NXDOMAIN.
    let unknown_ptr = build_response(
        &holder,
        &Message::query("1.2.3.4.in-addr.arpa", RecordType::PTR).unwrap(),
    )
    .unwrap();
    assert_eq!(unknown_ptr.rcode(), RCode::NX_DOMAIN);
    assert!(unknown_ptr.answers.is_empty());
    let bad_ptr = build_response(
        &holder,
        &Message::query("not-a-reverse.in-addr.arpa", RecordType::PTR).unwrap(),
    )
    .unwrap();
    assert_eq!(bad_ptr.rcode(), RCode::NX_DOMAIN);

    // Unsupported types and classes are NOERROR/NODATA.
    let txt = build_response(
        &holder,
        &Message::query("example.com", RecordType::TXT).unwrap(),
    )
    .unwrap();
    assert_eq!(txt.rcode(), RCode::NO_ERROR);
    assert!(txt.answers.is_empty());
    let mut chaos = Message::query("example.com", RecordType::A).unwrap();
    chaos.questions[0].class = RecordClass(3);
    let chaos_response = build_response(&holder, &chaos).unwrap();
    assert!(chaos_response.answers.is_empty());

    // Malformed queries are rejected without panicking.
    assert_eq!(
        build_response(&holder, &Message::default()).unwrap_err(),
        FakeDnsError::InvalidQuery
    );
    let mut two_questions = Message::query("example.com", RecordType::A).unwrap();
    let second = two_questions.questions[0].clone();
    two_questions.questions.push(second);
    assert_eq!(
        build_response(&holder, &two_questions).unwrap_err(),
        FakeDnsError::InvalidQuery
    );
    let mut response_as_query = Message::query("example.com", RecordType::A).unwrap();
    response_as_query.header.flags |= Header::RESPONSE;
    assert_eq!(
        build_response(&holder, &response_as_query).unwrap_err(),
        FakeDnsError::InvalidQuery
    );

    // IPv4-only / IPv6-only holders yield NODATA for the other family.
    let v4_only = FakeDnsHolder::default_ipv4().unwrap();
    let no_v6 = build_response(
        &v4_only,
        &Message::query("example.com", RecordType::AAAA).unwrap(),
    )
    .unwrap();
    assert_eq!(no_v6.rcode(), RCode::NO_ERROR);
    assert!(no_v6.answers.is_empty());
    // Sanity: default Go IPv4 pool allocates addresses in 198.18.0.0/15.
    let ip = v4_only
        .lookup_ip("fakednstest.example.com", IpFamilies::IPV4)
        .unwrap()[0];
    assert!(ip.to_string().starts_with("198.1"));
    assert!(SystemClock.unix_millis() > 0);
}

enum AddressAnswer {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl From<&RecordData> for AddressAnswer {
    fn from(data: &RecordData) -> Self {
        match data {
            RecordData::A(ip) => Self::V4(*ip),
            RecordData::Aaaa(ip) => Self::V6(*ip),
            _ => panic!("not an address record"),
        }
    }
}

#[test]
fn fuzz_like_operations_preserve_invariants() {
    let clock = ManualClock::new(10);
    let pool = pool_with(
        "198.18.0.0/28",
        8,
        Some(Duration::from_millis(40)),
        clock.clone(),
    );
    let mut state = 0xdead_beef_cafe_babeu64;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for step in 0..5000u64 {
        if step % 31 == 0 {
            clock.advance(next() % 25);
            if next() % 2 == 0 {
                let _ = pool.purge_expired();
            }
        }
        let raw = format!(
            "Host-{}.Example.COM{}",
            next() % 32,
            if next() % 2 == 0 { "." } else { "" }
        );
        let normalized = normalize_domain(&raw).unwrap();
        match next() % 7 {
            0..=3 => {
                let ip = pool
                    .lookup_ip(&raw, IpFamilies::BOTH)
                    .unwrap()
                    .into_iter()
                    .next()
                    .unwrap();
                assert!(pool.is_fake_ip(ip));
                assert_eq!(pool.lookup_domain(ip).as_deref(), Some(normalized.as_str()));
            }
            4 => {
                let _ = pool.lookup_domain(IpAddr::V4(Ipv4Addr::from(
                    0xc612_0000u32 | (next() as u32 & 0x0f),
                )));
            }
            5 => {
                let _ = pool.release(&raw);
            }
            _ => {
                let _ = pool.release_ip(IpAddr::V4(Ipv4Addr::from(
                    0xc612_0000u32 | (next() as u32 & 0x0f),
                )));
            }
        }
        assert!(pool.len() <= pool.capacity());
        assert!(pool.len() <= 8);
    }
    // Invalid domains on every entry point return errors, never panic.
    for domain in ["", ".", "a..b", "a b"] {
        assert!(matches!(
            pool.lookup_ip(domain, IpFamilies::BOTH),
            Err(FakeDnsError::InvalidDomain(_))
        ));
        assert!(matches!(
            pool.release(domain),
            Err(FakeDnsError::InvalidDomain(_))
        ));
    }
}
