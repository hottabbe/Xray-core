use std::{
    cell::RefCell,
    collections::HashMap,
    io::{BufRead, BufReader, Seek},
    path::{Path, PathBuf},
    rc::Rc,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xrustcore_proto::xray::{
    app::router::{self, config::DomainStrategy, routing_rule::TargetTag},
    common::geodata::{self, DomainRule, IpRule, domain::Type, domain_rule, ip_rule},
};
use xrustcore_util::{PlatformEnv, input::open_geodata_file, platform::executable_dir};

use super::{
    Context, Result, TypedMessage,
    common::{Duration, Ports, Strings, decode, ip_bytes, parse_ip},
    invalid,
};

thread_local! {
    static CHECK_CACHE: RefCell<Vec<HashMap<PathBuf, Rc<HeaderIndex>>>> =
        const { RefCell::new(Vec::new()) };
}

/// Scoped, thread-local header cache for one schema build. Rules, DNS and
/// sniffing handlers in the same configuration often reference several codes
/// from one asset; each file framing/code prefix scan runs once.
pub(super) struct CheckCacheGuard;

impl CheckCacheGuard {
    pub(super) fn enter() -> Self {
        CHECK_CACHE.with(|cache| cache.borrow_mut().push(HashMap::new()));
        Self
    }
}

impl Drop for CheckCacheGuard {
    fn drop(&mut self) {
        CHECK_CACHE.with(|cache| {
            cache.borrow_mut().pop();
        });
    }
}

enum HeaderError {
    InvalidLength,
    Overflow,
    Io(String),
}

struct HeaderIndex {
    codes: Vec<Box<[u8]>>,
    error: Option<HeaderError>,
}

impl HeaderIndex {
    fn check(&self, file: &str, code: &str) -> Result<()> {
        if self
            .codes
            .iter()
            .any(|candidate| candidate.as_ref() == code.as_bytes())
        {
            return Ok(());
        }
        if let Some(error) = &self.error {
            return Err(match error {
                HeaderError::InvalidLength => invalid("invalid geodata entry length"),
                HeaderError::Overflow => invalid("geodata length overflow"),
                HeaderError::Io(message) => invalid(message),
            });
        }
        Err(invalid(format!(
            "failed to check code {code} from {file} > EOF"
        )))
    }
}

fn build_header_index(path: &Path, file: &str) -> Result<HeaderIndex> {
    let (mut asset, meta) =
        open_geodata_file(path).context(format_args!("failed to open {file}"))?;
    let start = asset.stream_position().map_err(invalid)?;
    let mut remaining = meta.len().saturating_sub(start);
    let mut reader = BufReader::with_capacity(64 * 1024, asset);
    let read_byte = |reader: &mut BufReader<_>, remaining: &mut u64| -> std::io::Result<u8> {
        if *remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        let byte = buf[0];
        reader.consume(1);
        *remaining -= 1;
        Ok(byte)
    };
    let read_exact =
        |reader: &mut BufReader<_>, remaining: &mut u64, out: &mut [u8]| -> std::io::Result<()> {
            let mut filled = 0;
            while filled < out.len() {
                if *remaining == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                let buf = reader.fill_buf()?;
                if buf.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                let take = (out.len() - filled).min(buf.len());
                out[filled..filled + take].copy_from_slice(&buf[..take]);
                reader.consume(take);
                filled += take;
                *remaining -= take as u64;
            }
            Ok(())
        };
    let skip =
        |reader: &mut BufReader<_>, remaining: &mut u64, mut count: u64| -> std::io::Result<()> {
            while count > 0 {
                if *remaining < count {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                let take = {
                    let buf = reader.fill_buf()?;
                    if buf.is_empty() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "failed to fill whole buffer",
                        ));
                    }
                    usize::try_from(count.min(buf.len() as u64)).unwrap_or(buf.len())
                };
                reader.consume(take);
                count -= take as u64;
                *remaining -= take as u64;
            }
            Ok(())
        };
    let mut codes = Vec::new();
    let mut error = None;
    let mut header = [0u8; 257];
    'scan: while remaining > 0 {
        let tag = match read_byte(&mut reader, &mut remaining) {
            Ok(byte) => byte,
            Err(err) => {
                error = Some(HeaderError::Io(err.to_string()));
                break;
            }
        };
        let mut size = 0u64;
        let mut complete = false;
        for shift in (0..64).step_by(7) {
            let byte = match read_byte(&mut reader, &mut remaining) {
                Ok(byte) => byte,
                Err(err) => {
                    error = Some(HeaderError::Io(err.to_string()));
                    break 'scan;
                }
            };
            if shift == 63 && byte > 1 {
                error = Some(HeaderError::Overflow);
                break 'scan;
            }
            size |= u64::from(byte & 127) << shift;
            if byte < 128 {
                complete = true;
                break;
            }
        }
        if !complete {
            error = Some(HeaderError::Io("failed to fill whole buffer".to_owned()));
            break;
        }
        if size == 0 || size > remaining {
            error = Some(HeaderError::InvalidLength);
            break;
        }
        let first = size.min(2) as usize;
        if let Err(err) = read_exact(&mut reader, &mut remaining, &mut header[..first]) {
            error = Some(HeaderError::Io(err.to_string()));
            break;
        }
        let mut n = first;
        if tag == 10 && n >= 1 && header[0] == 10 {
            if n < 2 && size >= 2 {
                if let Err(err) = read_exact(&mut reader, &mut remaining, &mut header[1..2]) {
                    error = Some(HeaderError::Io(err.to_string()));
                    break;
                }
                n = 2;
            }
            if n >= 2 {
                let code_len = usize::from(header[1]);
                let need = (2 + code_len).min(header.len()).min(size as usize);
                if need > n {
                    if let Err(err) = read_exact(&mut reader, &mut remaining, &mut header[n..need])
                    {
                        error = Some(HeaderError::Io(err.to_string()));
                        break;
                    }
                    n = need;
                }
                if need == 2 + code_len {
                    codes.push(header[2..need].to_vec().into_boxed_slice());
                }
            }
        }
        if let Err(err) = skip(&mut reader, &mut remaining, size.saturating_sub(n as u64)) {
            error = Some(HeaderError::Io(err.to_string()));
            break;
        }
    }
    Ok(HeaderIndex { codes, error })
}

// Like common/geodata.checkFile, only inspect the length-delimited entry
// headers and the code (field 1). Do not decode a whole geosite/geoip database
// at schema-build time or allocate an untrusted, file-supplied body length.
fn check_asset(platform: &PlatformEnv, file: &str, code: &str) -> Result<()> {
    let path = platform
        .asset_path(&executable_dir(), Path::new(file))
        .map_err(invalid)?;
    if let Some(found) = xrustcore_geodata::schema_header_contains(&path, code) {
        return if found {
            Ok(())
        } else {
            Err(invalid(format!(
                "failed to check code {code} from {file} > EOF"
            )))
        };
    }
    let cached = CHECK_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let map = cache.last_mut()?;
        if let Some(index) = map.get(&path) {
            return Some(index.check(file, code));
        }
        match build_header_index(&path, file) {
            Ok(index) => {
                let result = index.check(file, code);
                map.insert(path.clone(), Rc::new(index));
                Some(result)
            }
            Err(err) => Some(Err(err)),
        }
    });
    if let Some(result) = cached {
        return result;
    }
    build_header_index(&path, file)?.check(file, code)
}

pub(super) fn domain(input: &str, default: Type, platform: &PlatformEnv) -> Result<DomainRule> {
    let external = input
        .strip_prefix("geosite:")
        .map(|code| ("geosite.dat", code));
    let ext = ["ext:", "ext-site:", "ext-domain:"]
        .into_iter()
        .find_map(|p| input.strip_prefix(p));
    let value = if let Some((file, code)) = external.or_else(|| ext.and_then(|s| s.split_once(':')))
    {
        let (code, attrs) = code.split_once('@').unwrap_or((code, ""));
        if file.is_empty() || code.is_empty() || input.ends_with('@') || input.contains("@@") {
            return Err(invalid(format!("illegal domain rule: {input}")));
        }
        let code = code.to_uppercase();
        check_asset(platform, file, code.trim_start_matches('!'))
            .context(format_args!("illegal domain rule: {input}"))?;
        domain_rule::Value::Geosite(geodata::GeoSiteRule {
            file: file.into(),
            code,
            attrs: attrs.to_lowercase(),
        })
    } else {
        let (kind, value) = match input.split_once(':') {
            Some(("domain", s)) => (Type::Domain, s.into()),
            Some(("full", s)) => (Type::Full, s.into()),
            Some(("regexp", s)) => (Type::Regex, s.into()),
            Some(("keyword", s)) => (Type::Substr, s.into()),
            Some(("dotless", "")) => (Type::Regex, "^[^.]*$".into()),
            Some(("dotless", s)) if !s.contains('.') => (Type::Regex, format!("^[^.]*{s}[^.]*$")),
            Some(("dotless", _)) => {
                return Err(invalid("substr in dotless rule should not contain a dot"));
            }
            _ if ext.is_some() => return Err(invalid(format!("illegal domain rule: {input}"))),
            _ => (default, input.into()),
        };
        domain_rule::Value::Custom(geodata::Domain {
            r#type: kind.into(),
            value,
            attribute: vec![],
        })
    };
    Ok(DomainRule { value: Some(value) })
}

pub(super) fn domains(list: Option<Strings>, platform: &PlatformEnv) -> Result<Vec<DomainRule>> {
    list.unwrap_or_default()
        .0
        .iter()
        .map(|s| domain(s, Type::Substr, platform))
        .collect()
}

pub(super) fn cidr(text: &str) -> Result<geodata::Cidr> {
    let (host, bits) = text.split_once('/').unwrap_or((text, ""));
    let ip = parse_ip(host).ok_or_else(|| invalid(format!("invalid IP: {host}")))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if bits.is_empty() {
        max
    } else {
        if !bits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid(format!("invalid CIDR prefix length: {bits}")));
        }
        bits.parse::<u32>()
            .map_err(|_| invalid(format!("invalid CIDR prefix length: {bits}")))?
    };
    if prefix > max {
        return Err(invalid(format!(
            "CIDR prefix length {prefix} exceeds max {max}"
        )));
    }
    Ok(geodata::Cidr {
        ip: ip_bytes(ip),
        prefix,
    })
}

pub(super) fn ip_rule(input: &str, platform: &PlatformEnv) -> Result<IpRule> {
    parse_ip_rule(input, platform).context(format_args!("illegal ip rule: {input}"))
}

fn parse_ip_rule(input: &str, platform: &PlatformEnv) -> Result<IpRule> {
    let s = input.trim_start_matches('!');
    let mut reverse_match = (input.len() - s.len()) % 2 == 1;
    let geoip = if let Some(code) = s.strip_prefix("geoip:") {
        Some(("geoip.dat", code))
    } else if let Some(rest) = s.strip_prefix("ext:").or_else(|| s.strip_prefix("ext-ip:")) {
        Some(
            rest.split_once(':')
                .ok_or_else(|| invalid("syntax error"))?,
        )
    } else {
        None
    };
    let value = if let Some((file, code)) = geoip {
        if file.is_empty() {
            return Err(invalid("empty file"));
        }
        let plain = code.trim_start_matches('!');
        reverse_match ^= (code.len() - plain.len()) % 2 == 1;
        if plain.is_empty() {
            return Err(invalid("empty code"));
        }
        let code = plain.to_uppercase();
        check_asset(platform, file, &code)?;
        ip_rule::Value::Geoip(geodata::GeoIpRule {
            file: file.into(),
            code,
            reverse_match,
        })
    } else {
        ip_rule::Value::Custom(geodata::CidrRule {
            cidr: Some(cidr(s)?),
            reverse_match,
        })
    };
    Ok(IpRule { value: Some(value) })
}

pub(super) fn ips(list: Option<Strings>, platform: &PlatformEnv) -> Result<Vec<IpRule>> {
    list.unwrap_or_default()
        .0
        .iter()
        .map(|s| ip_rule(s, platform))
        .collect()
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Router {
    rules: Option<Vec<Value>>,
    domain_strategy: Option<String>,
    balancers: Option<Vec<Balancer>>,
    script: String,
}

impl Router {
    pub(super) fn build(self, platform: &PlatformEnv) -> Result<router::Config> {
        let rules = self.rules.unwrap_or_default();
        if !self.script.is_empty() && (self.domain_strategy.is_some() || !rules.is_empty()) {
            return Err(invalid(
                "routing script cannot be used with domainStrategy or rules",
            ));
        }
        let domain_strategy = match self
            .domain_strategy
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "ipifnonmatch" => DomainStrategy::IpIfNonMatch,
            "ipondemand" => DomainStrategy::IpOnDemand,
            _ => DomainStrategy::AsIs,
        };
        let mut rule = Vec::new();
        for raw in rules {
            rule.push(
                decode::<Rule>(&raw)?
                    .build(platform)
                    .context("invalid field rule")?,
            );
        }
        let balancing_rule = self
            .balancers
            .unwrap_or_default()
            .into_iter()
            .map(Balancer::build)
            .collect::<Result<_>>()?;
        Ok(router::Config {
            domain_strategy: domain_strategy.into(),
            script: self.script,
            rule,
            balancing_rule,
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Rule {
    rule_tag: String,
    outbound_tag: String,
    balancer_tag: String,
    domain: Option<Strings>,
    domains: Option<Strings>,
    ip: Option<Strings>,
    port: Option<Ports>,
    network: Strings,
    source_ip: Option<Strings>,
    source: Option<Strings>,
    source_port: Option<Ports>,
    user: Strings,
    vless_route: Option<Ports>,
    inbound_tag: Strings,
    protocol: Strings,
    attrs: HashMap<String, String>,
    local_ip: Option<Strings>,
    local_port: Option<Ports>,
    user_level: Option<Ports>,
    process: Strings,
    local_os: Strings,
    webhook: Option<Webhook>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Webhook {
    url: String,
    deduplication: u32,
    headers: HashMap<String, String>,
}

impl Rule {
    fn build(self, platform: &PlatformEnv) -> Result<router::RoutingRule> {
        let target = if !self.outbound_tag.is_empty() {
            TargetTag::Tag(self.outbound_tag)
        } else if !self.balancer_tag.is_empty() {
            TargetTag::BalancingTag(self.balancer_tag)
        } else {
            return Err(invalid(
                "neither outboundTag nor balancerTag is specified in routing rule",
            ));
        };
        Ok(router::RoutingRule {
            rule_tag: self.rule_tag,
            target_tag: Some(target),
            domain: domains(self.domains.or(self.domain), platform)?,
            ip: ips(self.ip, platform)?,
            port_list: self.port.map(|p| p.0),
            networks: self.network.networks(),
            source_ip: ips(self.source_ip.or(self.source), platform)?,
            source_port_list: self.source_port.map(|p| p.0),
            local_ip: ips(self.local_ip, platform)?,
            local_port_list: self.local_port.map(|p| p.0),
            vless_route_list: self.vless_route.map(|p| p.0),
            user_level_list: self.user_level.map(|p| p.0),
            user_email: self.user.0,
            inbound_tag: self.inbound_tag.0,
            protocol: self.protocol.0,
            attributes: self.attrs,
            process: self.process.0,
            local_os: self.local_os.0,
            webhook: self
                .webhook
                .filter(|w| !w.url.is_empty())
                .map(|w| router::WebhookConfig {
                    url: w.url,
                    deduplication: w.deduplication,
                    headers: w.headers,
                }),
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Balancer {
    tag: String,
    selector: Option<Strings>,
    strategy: Strategy,
    fallback_tag: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Strategy {
    r#type: String,
    settings: Option<Value>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LeastLoad {
    costs: Vec<Weight>,
    baselines: Vec<Duration>,
    expected: i32,
    #[serde(rename = "maxRTT")]
    max_rtt: Duration,
    tolerance: f32,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Weight {
    regexp: bool,
    r#match: String,
    value: f32,
}

impl Balancer {
    fn build(self) -> Result<router::BalancingRule> {
        if self.tag.is_empty() {
            return Err(invalid("empty balancer tag"));
        }
        let outbound_selector = self.selector.unwrap_or_default().0;
        if outbound_selector.is_empty() {
            return Err(invalid("empty selector list"));
        }
        let mut strategy = self.strategy.r#type.to_ascii_lowercase();
        if strategy.is_empty() {
            strategy = "random".into();
        }
        let strategy_settings = match strategy.as_str() {
            "leastload" => {
                let c = self
                    .strategy
                    .settings
                    .as_ref()
                    .map(decode::<LeastLoad>)
                    .transpose()?
                    .unwrap_or_default();
                Some(TypedMessage::pack(&router::StrategyLeastLoadConfig {
                    costs: c
                        .costs
                        .into_iter()
                        .map(|w| router::StrategyWeight {
                            regexp: w.regexp,
                            r#match: w.r#match,
                            value: w.value,
                        })
                        .collect(),
                    baselines: c
                        .baselines
                        .into_iter()
                        .map(|d| d.0)
                        .filter(|n| *n > 0)
                        .collect(),
                    expected: c.expected.max(0),
                    max_rtt: c.max_rtt.0.max(0),
                    tolerance: c.tolerance.clamp(0., 1.),
                }))
            }
            "random" | "roundrobin" | "leastping" => None,
            _ => return Err(invalid(format!("unknown balancing strategy: {strategy}"))),
        };
        Ok(router::BalancingRule {
            tag: self.tag,
            outbound_selector,
            strategy,
            strategy_settings,
            fallback_tag: self.fallback_tag,
        })
    }
}
