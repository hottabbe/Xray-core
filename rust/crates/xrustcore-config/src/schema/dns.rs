use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize, Serializer, de::Error};
use serde_json::Value;
use xrustcore_proto::xray::{
    app::dns::{
        self, QueryStrategy,
        config::HostMapping,
        fakedns::{FakeDnsPool, FakeDnsPoolMulti},
    },
    common::{
        geodata::domain::Type,
        net::{Endpoint, Network},
    },
};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result,
    common::{Strings, address, address_field, decode, input_address, ip_bytes, parse_ip},
    invalid, routing,
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Dns {
    #[serde(deserialize_with = "servers")]
    servers: Option<Vec<Server>>,
    script: String,
    hosts: Option<Hosts>,
    #[serde(deserialize_with = "address_field")]
    client_ip: Option<String>,
    tag: String,
    query_strategy: String,
    disable_cache: bool,
    serve_stale: bool,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: u32,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    enable_parallel_query: bool,
    use_system_hosts: bool,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Server {
    id: String,
    #[serde(deserialize_with = "address_field")]
    address: Option<String>,
    #[serde(deserialize_with = "address_field")]
    client_ip: Option<String>,
    port: u16,
    skip_fallback: bool,
    domains: Option<Strings>,
    #[serde(rename = "expectedIPs")]
    expected_ips: Option<Strings>,
    #[serde(rename = "expectIPs")]
    expect_ips: Option<Strings>,
    query_strategy: String,
    tag: String,
    timeout_ms: u64,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: Option<u32>,
    final_query: bool,
    #[serde(rename = "unexpectedIPs")]
    unexpected_ips: Option<Strings>,
}

fn servers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<Server>>, D::Error> {
    Option::<Vec<Value>>::deserialize(d)?
        .map(|list| {
            list.into_iter()
                .map(|s| match s {
                    Value::String(address) => Ok(Server {
                        address: Some(input_address(&address)),
                        ..Default::default()
                    }),
                    raw => decode(&raw).map_err(D::Error::custom),
                })
                .collect()
        })
        .transpose()
}

fn query_strategy(text: &str) -> QueryStrategy {
    match text.to_ascii_lowercase().replace(['_', '-'], "").as_str() {
        "useip4" | "useipv4" => QueryStrategy::UseIp4,
        "useip6" | "useipv6" => QueryStrategy::UseIp6,
        "usesys" | "usesystem" => QueryStrategy::UseSys,
        _ => QueryStrategy::UseIp,
    }
}

fn client_ip(addr: Option<String>) -> Result<Vec<u8>> {
    match addr {
        None => Ok(Vec::new()),
        Some(s) => parse_ip(&s)
            .map(ip_bytes)
            .ok_or_else(|| invalid(format!("not an IP address:{s}"))),
    }
}

impl Dns {
    pub(super) fn default_fake_dns(&self) -> Option<FakeDns> {
        if !self.servers.iter().flatten().any(|s| {
            s.address
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("fakedns"))
        }) {
            return None;
        }
        let v4 = "198.18.0.0/15";
        let v6 = "2001:2::/48";
        let pool = |ip: &str, size| Pool {
            ip_pool: ip.into(),
            pool_size: size,
        };
        Some(match query_strategy(&self.query_strategy) {
            QueryStrategy::UseIp4 => FakeDns::Single(pool(v4, 65535)),
            QueryStrategy::UseIp6 => FakeDns::Single(pool(v6, 65535)),
            _ => FakeDns::Multi(vec![pool(v4, 32768), pool(v6, 32768)]),
        })
    }

    pub(super) fn build(self, platform: &PlatformEnv) -> Result<dns::Config> {
        let scripted = !self.script.is_empty();
        if scripted
            && (self.disable_fallback
                || self.disable_fallback_if_match
                || self.enable_parallel_query)
        {
            return Err(invalid(
                "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery",
            ));
        }
        let mut policies = HashMap::new();
        let mut name_server = Vec::new();
        for (i, server) in self.servers.unwrap_or_default().into_iter().enumerate() {
            if scripted
                && (server.skip_fallback
                    || server.final_query
                    || server.domains.as_ref().is_some_and(|d| !d.0.is_empty()))
            {
                return Err(invalid(format!(
                    "DNS script cannot be used with domains, skipFallback or finalQuery in server {i}"
                )));
            }
            let next = policies.len() as u32 + 1;
            let id = *policies.entry(server.policy_key()).or_insert(next);
            name_server.push(
                server
                    .build(id, platform)
                    .context("failed to build nameserver")?,
            );
        }
        let mut static_hosts = Vec::new();
        if let Some(hosts) = self.hosts {
            for (pattern, host) in hosts.0 {
                let addresses = match host {
                    Host::Single(addr) => vec![addr],
                    Host::List(list) => list,
                };
                let mut mapping = HostMapping {
                    domain: Some(routing::domain(&pattern, Type::Full, platform)?),
                    ..Default::default()
                };
                for addr in addresses {
                    let addr = input_address(&addr);
                    if let Some(ip) = parse_ip(&addr) {
                        mapping.ip.push(ip_bytes(ip));
                    } else {
                        mapping.ip.clear();
                        mapping.proxied_domain = addr;
                        break;
                    }
                }
                static_hosts.push(mapping);
            }
        }
        if self.use_system_hosts {
            let path = if cfg!(windows) {
                std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default())
                    .join("System32/drivers/etc/hosts")
            } else {
                "/etc/hosts".into()
            };
            let bytes = xrustcore_util::input::read_limited_file(path, 4 * 1024 * 1024)
                .context("failed to read system hosts")?;
            let text = String::from_utf8(bytes).context("invalid UTF-8 in system hosts")?;
            let mut hosts = BTreeMap::<String, Vec<Vec<u8>>>::new();
            for line in text.lines() {
                let mut words = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                if let Some(ip) = words.next().and_then(parse_ip) {
                    for name in words {
                        hosts
                            .entry(name.trim_end_matches('.').to_lowercase())
                            .or_default()
                            .push(ip_bytes(ip));
                    }
                }
            }
            for (name, ip) in hosts {
                static_hosts.push(HostMapping {
                    domain: Some(routing::domain(&name, Type::Full, platform)?),
                    ip,
                    ..Default::default()
                });
            }
        }
        Ok(dns::Config {
            name_server,
            client_ip: client_ip(self.client_ip)?,
            static_hosts,
            tag: self.tag,
            disable_cache: self.disable_cache,
            serve_stale: self.serve_stale,
            serve_expired_ttl: self.serve_expired_ttl,
            query_strategy: query_strategy(&self.query_strategy).into(),
            disable_fallback: self.disable_fallback,
            disable_fallback_if_match: self.disable_fallback_if_match,
            enable_parallel_query: self.enable_parallel_query,
            script: self.script,
        })
    }
}

impl Server {
    // Equal policy groups race in the DNS client; address and timeout are
    // intentionally absent from the key.
    fn policy_key(&self) -> Vec<Vec<String>> {
        let norm = |list: &Option<Strings>| {
            let mut values: Vec<_> = list
                .iter()
                .flat_map(|l| &l.0)
                .map(|s| s.trim().to_lowercase())
                .collect();
            values.sort();
            values
        };
        let expect = norm(&self.expect_ips);
        let mut expected = norm(&self.expected_ips);
        if expected.is_empty() {
            expected.clone_from(&expect);
        }
        vec![
            vec![
                self.client_ip.clone().unwrap_or_default(),
                self.skip_fallback.to_string(),
                self.query_strategy.trim().to_lowercase(),
                self.tag.trim().to_lowercase(),
            ],
            norm(&self.domains),
            expected,
            expect,
            norm(&self.unexpected_ips),
        ]
    }

    fn build(self, policy_id: u32, platform: &PlatformEnv) -> Result<dns::NameServer> {
        let addr = self
            .address
            .ok_or_else(|| invalid("nameserver address is not specified"))?;
        let mut expected = self
            .expected_ips
            .filter(|l| !l.0.is_empty())
            .or(self.expect_ips)
            .unwrap_or_default();
        let mut unexpected = self.unexpected_ips.unwrap_or_default();
        let strip_star = |list: &mut Strings| {
            let n = list.0.len();
            list.0.retain(|s| s != "*");
            list.0.len() != n
        };
        Ok(dns::NameServer {
            address: Some(Endpoint {
                address: Some(address(&addr)),
                port: self.port.into(),
                network: Network::Udp.into(),
            }),
            id: self.id,
            client_ip: client_ip(self.client_ip)?,
            skip_fallback: self.skip_fallback,
            domain: routing::domains(self.domains, platform)?,
            query_strategy: query_strategy(&self.query_strategy).into(),
            act_prior: strip_star(&mut expected),
            expected_ip: routing::ips(Some(expected), platform)?,
            act_unprior: strip_star(&mut unexpected),
            unexpected_ip: routing::ips(Some(unexpected), platform)?,
            tag: self.tag,
            timeout_ms: self.timeout_ms,
            disable_cache: self.disable_cache,
            serve_stale: self.serve_stale,
            serve_expired_ttl: self.serve_expired_ttl,
            final_query: self.final_query,
            policy_id,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Host {
    Single(String),
    List(Vec<String>),
}

#[derive(Deserialize)]
struct Hosts(BTreeMap<String, Host>);

// common/reflect traverses only exported Go fields, ignoring MarshalJSON
// on HostsWrapper, HostAddress and FakeDNSConfig.
impl Serialize for Hosts {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let hosts: BTreeMap<_, _> = self.0.keys().map(|k| (k, serde_json::Map::new())).collect();
        BTreeMap::from([("Hosts", hosts)]).serialize(s)
    }
}

pub(super) enum FakeDns {
    Multi(Vec<Pool>),
    Single(Pool),
}

impl<'de> Deserialize<'de> for FakeDns {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = Value::deserialize(d)?;
        if raw.is_array() {
            decode(&raw).map(Self::Multi).map_err(D::Error::custom)
        } else {
            decode(&raw).map(Self::Single).map_err(D::Error::custom)
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Pool {
    ip_pool: String,
    pool_size: i64,
}

impl Serialize for FakeDns {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_map(Some(0))
            .and_then(serde::ser::SerializeMap::end)
    }
}

impl FakeDns {
    pub(super) fn build(self) -> FakeDnsPoolMulti {
        let input = match self {
            Self::Multi(v) => v,
            Self::Single(p) => vec![p],
        };
        let pools = input
            .into_iter()
            .map(|p| FakeDnsPool {
                ip_pool: p.ip_pool,
                lru_size: p.pool_size,
            })
            .collect();
        FakeDnsPoolMulti { pools }
    }
}
