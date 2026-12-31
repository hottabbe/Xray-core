use std::{
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use mlua::{AnyUserData, Lua, MetaMethod, Table, UserData, UserDataMethods, Value, Variadic};
use xrustcore_geodata::{
    Cidr, Domain, GeoData, GeoIpMatcher, GeoRegistry, GeoSiteMatcher, domain::Type,
};
use xrustcore_util::PlatformEnv;
use xrustcore_util::platform::executable_dir;

use crate::{
    Module,
    sandbox::wrap_function,
    values::{LuaIp, LuaIpList, push_ip_list, push_uint_list, value_to_ip},
};

struct IpRule {
    matchers: Vec<Arc<GeoIpMatcher>>,
    reverse: AtomicBool,
}

struct DomainRule {
    matcher: Arc<GeoSiteMatcher>,
}

struct LuaIpMatcher {
    rules: Arc<[IpRule]>,
}

impl LuaIpMatcher {
    fn matches(&self, ip: IpAddr) -> bool {
        self.rules.iter().any(|rule| {
            let reverse = rule.reverse.load(Ordering::Relaxed);
            // Invert the union only for families present in the group.
            let mut family_present = false;
            for matcher in &rule.matchers {
                match matcher.raw_membership(ip) {
                    Some(true) => return !reverse,
                    Some(false) => family_present = true,
                    None => {}
                }
            }
            reverse && family_present
        })
    }
}

struct LuaDomainMatcher {
    rules: Arc<[DomainRule]>,
}

/// Shared geodata asset loader for `xray.geodata`.
pub struct GeodataService {
    env: PlatformEnv,
    executable_dir: std::path::PathBuf,
    data: Mutex<GeoData>,
    registry: Option<GeoRegistry>,
}

impl GeodataService {
    pub fn new(env: &PlatformEnv) -> Self {
        Self {
            env: env.clone(),
            executable_dir: executable_dir(),
            data: Mutex::new(GeoData::default()),
            registry: None,
        }
    }

    /// Keep matchers held by pooled Lua states live across scheduled reloads.
    pub fn with_registry(mut self, registry: Option<GeoRegistry>) -> Self {
        self.registry = registry;
        self
    }

    fn load_geoip(&self, file: &str, code: &str) -> Result<Arc<GeoIpMatcher>, String> {
        if file.is_empty() {
            return Err("geoip file is empty".into());
        }
        if code.is_empty() {
            return Err("geoip code is empty".into());
        }
        if let Some(registry) = &self.registry {
            return registry
                .ip(file, code)
                .map(Arc::new)
                .map_err(|e| e.to_string());
        }
        let path = self
            .env
            .asset_path(&self.executable_dir, Path::new(file))
            .map_err(|error| format!("{error}"))?;
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        data.load_geoip(file, &path)
            .map_err(|error| format!("{path:?}: {error}"))?;
        data.shared_geoip_in(file, code)
            .ok_or_else(|| format!("{path:?}: unknown GeoIP code {code:?}"))
    }

    fn load_geosite(
        &self,
        file: &str,
        code: &str,
        attrs: &str,
    ) -> Result<Arc<GeoSiteMatcher>, String> {
        if file.is_empty() {
            return Err("geosite file is empty".into());
        }
        if code.is_empty() {
            return Err("geosite code is empty".into());
        }
        let matcher = if let Some(registry) = &self.registry {
            Arc::new(registry.site(file, code).map_err(|e| e.to_string())?)
        } else {
            let path = self
                .env
                .asset_path(&self.executable_dir, Path::new(file))
                .map_err(|error| format!("{error}"))?;
            let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
            data.load_geosite(file, &path)
                .map_err(|error| format!("{path:?}: {error}"))?;
            data.shared_geosite_in(file, code)
                .ok_or_else(|| format!("{path:?}: unknown GeoSite code {code:?}"))?
        };
        if attrs.is_empty() {
            Ok(matcher)
        } else {
            matcher
                .filtered(&attrs.to_ascii_lowercase())
                .map(Arc::new)
                .map_err(|error| format!("{file:?}: invalid GeoSite entry {code:?}: {error}"))
        }
    }

    fn parse_ip_rules(&self, rules: Vec<String>) -> Result<Vec<IpRule>, String> {
        // Go unions each kind/polarity before inversion. Keep the four
        // groups distinct even when SetReverse later changes their sign.
        let mut groups: [Vec<Arc<GeoIpMatcher>>; 4] = Default::default();
        let mut custom: [Vec<Cidr>; 2] = Default::default();
        let mut assets = std::collections::HashSet::new();
        for original in rules {
            let mut rule = original.as_str();
            let mut invert = false;
            while let Some(rest) = rule.strip_prefix('!') {
                invert = !invert;
                rule = rest;
            }
            let owned;
            if let Some(code) = rule.strip_prefix("geoip:") {
                owned = format!("ext:geoip.dat:{code}");
                rule = &owned;
            }
            if let Some(rest) = rule
                .strip_prefix("ext:")
                .or_else(|| rule.strip_prefix("ext-ip:"))
            {
                let (file, code) = rest
                    .split_once(':')
                    .ok_or_else(|| format!("illegal ip rule: {original}: syntax error"))?;
                let (code, code_reverse) = if let Some(code) = code.strip_prefix('!') {
                    (code, true)
                } else {
                    (code, false)
                };
                invert ^= code_reverse;
                if code.is_empty() {
                    return Err(format!("illegal ip rule: {original}: empty code"));
                }
                let code = code.to_ascii_uppercase();
                if assets.insert((file.to_owned(), code.clone(), invert)) {
                    groups[2 + usize::from(invert)].push(
                        self.load_geoip(file, &code)
                            .map_err(|error| format!("illegal ip rule: {original}: {error}"))?,
                    );
                }
            } else {
                let (address, prefix) = match rule.split_once('/') {
                    Some((address, prefix)) => {
                        let prefix = prefix.parse::<u32>().map_err(|_| {
                            format!("illegal ip rule: {original}: invalid CIDR prefix")
                        })?;
                        (address, Some(prefix))
                    }
                    None => (rule, None),
                };
                let ip: IpAddr = address
                    .parse()
                    .map_err(|_| format!("illegal ip rule: {original}: unsupported address"))?;
                let (bytes, max_prefix) = match ip {
                    IpAddr::V4(ip) => (ip.octets().to_vec(), 32),
                    IpAddr::V6(ip) => (ip.octets().to_vec(), 128),
                };
                let prefix = prefix.unwrap_or(max_prefix);
                if prefix > max_prefix {
                    return Err(format!(
                        "illegal ip rule: {original}: CIDR prefix length {prefix} exceeds max {max_prefix}"
                    ));
                }
                custom[usize::from(invert)].push(Cidr { ip: bytes, prefix });
            }
        }
        for (index, cidrs) in custom.into_iter().enumerate() {
            if !cidrs.is_empty() {
                groups[index].push(Arc::new(
                    GeoIpMatcher::new(cidrs, false).map_err(|error| error.to_string())?,
                ));
            }
        }
        if groups.iter().all(Vec::is_empty) {
            return Err("no valid ip matcher".into());
        }
        groups
            .into_iter()
            .enumerate()
            .filter(|(_, group)| !group.is_empty())
            .map(|(index, group)| {
                Ok(IpRule {
                    matchers: group,
                    reverse: AtomicBool::new(index % 2 != 0),
                })
            })
            .collect()
    }

    fn parse_domain_rules(&self, rules: Vec<String>) -> Result<Vec<DomainRule>, String> {
        let mut parsed = Vec::with_capacity(rules.len());
        for original in rules {
            let mut rule = original.as_str();
            let owned;
            if let Some(code) = rule.strip_prefix("geosite:") {
                owned = format!("ext:geosite.dat:{code}");
                rule = &owned;
            }
            let matcher = if let Some(rest) = rule
                .strip_prefix("ext:")
                .or_else(|| rule.strip_prefix("ext-domain:"))
                .or_else(|| rule.strip_prefix("ext-site:"))
            {
                let (file, code_with_attrs) = rest
                    .split_once(':')
                    .ok_or_else(|| format!("illegal domain rule: {original}: syntax error"))?;
                if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
                    return Err(format!("illegal domain rule: {original}: empty attr"));
                }
                let (code, attrs) = match code_with_attrs.split_once('@') {
                    Some((code, attrs)) => (code, attrs),
                    None => (code_with_attrs, ""),
                };
                if code.is_empty() {
                    return Err(format!("illegal domain rule: {original}: empty code"));
                }
                self.load_geosite(file, &code.to_ascii_uppercase(), attrs)
                    .map_err(|error| format!("illegal domain rule: {original}: {error}"))?
            } else {
                let (kind, value) = if let Some(value) = rule.strip_prefix("regexp:") {
                    (Type::Regex, value.to_owned())
                } else if let Some(value) = rule.strip_prefix("domain:") {
                    (Type::Domain, value.to_owned())
                } else if let Some(value) = rule.strip_prefix("full:") {
                    (Type::Full, value.to_owned())
                } else if let Some(value) = rule.strip_prefix("keyword:") {
                    (Type::Substr, value.to_owned())
                } else if let Some(substr) = rule.strip_prefix("dotless:") {
                    let value = if substr.is_empty() {
                        "^[^.]*$".to_owned()
                    } else if !substr.contains('.') {
                        format!("^[^.]*{substr}[^.]*$")
                    } else {
                        return Err(format!(
                            "illegal domain rule: {original}: dotless rule must not contain a dot"
                        ));
                    };
                    (Type::Regex, value)
                } else {
                    (Type::Domain, rule.to_owned())
                };
                let domain = Domain {
                    r#type: kind as i32,
                    value,
                    attribute: Vec::new(),
                };
                Arc::new(
                    GeoSiteMatcher::new([domain])
                        .map_err(|error| format!("illegal domain rule: {original}: {error}"))?,
                )
            };
            parsed.push(DomainRule { matcher });
        }
        Ok(parsed)
    }
}

fn read_rules(args: &Variadic<Value>) -> mlua::Result<Vec<String>> {
    let mut rules = Vec::with_capacity(args.len());
    for value in args.iter() {
        match value {
            Value::String(value) => rules.push(value.to_str()?.to_owned()),
            _ => return Err(mlua::Error::runtime("geodata rules must be strings")),
        }
    }
    Ok(rules)
}

fn method_args(args: &Variadic<Value>, count: usize) -> mlua::Result<&[Value]> {
    if args.len() != count {
        return Err(mlua::Error::runtime(format!(
            "expected {count} argument(s), got {}",
            args.len()
        )));
    }
    Ok(args.as_slice())
}

fn ip_match(this: &LuaIpMatcher, value: &Value) -> mlua::Result<bool> {
    match value_to_ip(value, "invalid IP")? {
        Some(ip) => Ok(this.matches(ip)),
        None => Ok(false),
    }
}

fn ip_any_match(this: &LuaIpMatcher, value: &Value) -> mlua::Result<bool> {
    let ips = value_to_ips_any(value, "invalid IP list")?;
    Ok(ips.iter().any(|&ip| this.matches(ip)))
}

fn ip_matches(this: &LuaIpMatcher, value: &Value) -> mlua::Result<bool> {
    let ips = value_to_ips_any(value, "invalid IP list")?;
    Ok(!ips.is_empty() && ips.iter().all(|&ip| this.matches(ip)))
}

fn ip_filter(lua: &Lua, this: &LuaIpMatcher, value: &Value) -> mlua::Result<(Value, Value)> {
    let ips = value_to_ips_any(value, "invalid IP list")?;
    let mut matched = Vec::new();
    let mut unmatched = Vec::new();
    for ip in ips {
        if this.matches(ip) {
            matched.push(ip);
        } else {
            unmatched.push(ip);
        }
    }
    Ok((
        push_ip_list(lua, Some(&matched))?,
        push_ip_list(lua, Some(&unmatched))?,
    ))
}

fn value_to_ips_any(value: &Value, message: &str) -> mlua::Result<Vec<IpAddr>> {
    match value {
        Value::Nil => Ok(Vec::new()),
        Value::UserData(userdata) => {
            if let Ok(list) = userdata.borrow::<LuaIpList>() {
                return Ok(list.ips.to_vec());
            }
            if let Ok(ip) = userdata.borrow::<LuaIp>() {
                return Ok(vec![ip.0]);
            }
            Err(mlua::Error::runtime(message))
        }
        Value::Table(table) => {
            let len = table.raw_len();
            let mut ips = Vec::new();
            for index in 1..=len {
                let item: Value = table.raw_get(index)?;
                match item {
                    Value::UserData(userdata) => {
                        let ip = userdata
                            .borrow::<LuaIp>()
                            .map_err(|_| mlua::Error::runtime(message))?;
                        ips.push(ip.0);
                    }
                    _ => return Err(mlua::Error::runtime(message)),
                }
            }
            Ok(ips)
        }
        _ => Err(mlua::Error::runtime(message)),
    }
}

struct IpMatcherUserData {
    inner: Arc<LuaIpMatcher>,
    methods: Table,
}

impl UserData for IpMatcherUserData {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |_, this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            this.methods.raw_get::<Value>(key.to_str()?.as_ref())
        });
    }
}

struct DomainMatcherUserData {
    inner: Arc<LuaDomainMatcher>,
    methods: Table,
}

impl UserData for DomainMatcherUserData {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |_, this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            this.methods.raw_get::<Value>(key.to_str()?.as_ref())
        });
    }
}

fn ip_methods(lua: &Lua) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    let match_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let this = ud.borrow::<IpMatcherUserData>()?;
            ip_match(this.inner.as_ref(), &args[0])
        })?,
    )?;
    table.set("Match", match_fn.clone())?;
    table.set("match", match_fn)?;

    let any_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let this = ud.borrow::<IpMatcherUserData>()?;
            ip_any_match(this.inner.as_ref(), &args[0])
        })?,
    )?;
    table.set("AnyMatch", any_fn.clone())?;
    table.set("anyMatch", any_fn)?;

    let matches_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let this = ud.borrow::<IpMatcherUserData>()?;
            ip_matches(this.inner.as_ref(), &args[0])
        })?,
    )?;
    table.set("Matches", matches_fn.clone())?;
    table.set("matches", matches_fn)?;

    let filter_fn = wrap_function(
        lua,
        lua.create_function(|lua, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let this = ud.borrow::<IpMatcherUserData>()?;
            ip_filter(lua, this.inner.as_ref(), &args[0])
        })?,
    )?;
    table.set("FilterIPs", filter_fn.clone())?;
    table.set("filterIPs", filter_fn)?;

    let set_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let Value::Boolean(value) = args[0] else {
                return Err(mlua::Error::runtime("SetReverse requires a boolean"));
            };
            let this = ud.borrow::<IpMatcherUserData>()?;
            for rule in this.inner.rules.iter() {
                rule.reverse.store(value, Ordering::Relaxed);
            }
            Ok(())
        })?,
    )?;
    table.set("SetReverse", set_fn.clone())?;
    table.set("setReverse", set_fn)?;

    let toggle_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            method_args(&args, 0)?;
            let this = ud.borrow::<IpMatcherUserData>()?;
            for rule in this.inner.rules.iter() {
                rule.reverse.fetch_xor(true, Ordering::Relaxed);
            }
            Ok(())
        })?,
    )?;
    table.set("ToggleReverse", toggle_fn.clone())?;
    table.set("toggleReverse", toggle_fn)?;
    Ok(table)
}

fn domain_methods(lua: &Lua) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    let match_fn = wrap_function(
        lua,
        lua.create_function(|lua, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let Value::String(domain) = &args[0] else {
                return Err(mlua::Error::runtime("domain must be a string"));
            };
            let domain = domain.to_str()?;
            let this = ud.borrow::<DomainMatcherUserData>()?;
            let indices: Vec<u32> = this
                .inner
                .rules
                .iter()
                .enumerate()
                .filter_map(|(index, rule)| rule.matcher.contains(&domain).then_some(index as u32))
                .collect();
            push_uint_list(lua, indices)
        })?,
    )?;
    table.set("Match", match_fn.clone())?;
    table.set("match", match_fn)?;
    let any_fn = wrap_function(
        lua,
        lua.create_function(|_, (ud, args): (AnyUserData, Variadic<Value>)| {
            let args = method_args(&args, 1)?;
            let Value::String(domain) = &args[0] else {
                return Err(mlua::Error::runtime("domain must be a string"));
            };
            let domain = domain.to_str()?;
            let this = ud.borrow::<DomainMatcherUserData>()?;
            Ok(this
                .inner
                .rules
                .iter()
                .any(|rule| rule.matcher.contains(&domain)))
        })?,
    )?;
    table.set("MatchAny", any_fn.clone())?;
    table.set("matchAny", any_fn)?;
    Ok(table)
}

/// Create the `xray.geodata` module backed by service.
pub fn module(service: Arc<GeodataService>) -> Module {
    Module::new("xray.geodata", move |lua| {
        let module = lua.create_table()?;
        let ip_match_table = ip_methods(lua)?;
        let domain_match_table = domain_methods(lua)?;

        let service_ip = service.clone();
        let ip_table = ip_match_table.clone();
        let build_ip_raw = lua.create_function(move |lua, args: Variadic<Value>| {
            let rules = read_rules(&args)?;
            let parsed = service_ip
                .parse_ip_rules(rules)
                .map_err(mlua::Error::runtime)?;
            let userdata = IpMatcherUserData {
                inner: Arc::new(LuaIpMatcher {
                    rules: parsed.into(),
                }),
                methods: ip_table.clone(),
            };
            lua.create_userdata(userdata)
        })?;
        let build_ip = wrap_function(lua, build_ip_raw)?;
        module.set("BuildIPMatcher", build_ip)?;

        let domain_table = domain_match_table.clone();
        let service_domain = service.clone();
        let build_domain_raw = lua.create_function(move |lua, args: Variadic<Value>| {
            let rules = read_rules(&args)?;
            let parsed = service_domain
                .parse_domain_rules(rules)
                .map_err(mlua::Error::runtime)?;
            let userdata = DomainMatcherUserData {
                inner: Arc::new(LuaDomainMatcher {
                    rules: parsed.into(),
                }),
                methods: domain_table.clone(),
            };
            lua.create_userdata(userdata)
        })?;
        let build_domain = wrap_function(lua, build_domain_raw)?;
        module.set("BuildDomainMatcher", build_domain)?;
        Ok(Value::Table(module))
    })
}
