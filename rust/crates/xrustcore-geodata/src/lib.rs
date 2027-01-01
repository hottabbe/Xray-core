//! Load GeoIP and GeoSite protobuf assets into static or reloadable matchers.

mod ip;
mod registry;
mod site;
mod stream;

use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use prost::{
    Message,
    encoding::{DecodeContext, decode_key},
};
use thiserror::Error;

pub use ip::GeoIpMatcher;
pub use registry::{GeoRegistry, Reload};
pub use site::{DomainQuery, GeoSiteMatcher, OrderedDomains};
pub use stream::schema_header_contains;
pub use xrustcore_proto::xray::common::geodata::{
    Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain,
};

pub(crate) use stream::AssetIndex;
use stream::{
    ScanMode, decode_ip_entry_cidrs, decode_ip_entry_matcher, decode_site_entry, finish_scan,
    open_shared_asset_index, scan_bytes, scan_file,
};

/// Failure to load or compile a GeoIP or GeoSite database.
#[derive(Debug, Error)]
pub enum GeoDataError {
    #[error("could not read {dataset} file {path:?}: {source}")]
    Read {
        dataset: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not decode {dataset} protobuf: {source}")]
    Decode {
        dataset: &'static str,
        #[source]
        source: prost::DecodeError,
    },
    #[error("{dataset} entry #{index} has an empty code")]
    EmptyCode { dataset: &'static str, index: usize },
    #[error("duplicate {dataset} code {code:?}")]
    DuplicateCode { dataset: &'static str, code: String },
    #[error("unknown {dataset} code {code:?}")]
    UnknownCode { dataset: &'static str, code: String },
    #[error("could not compile {dataset} entry {code:?}: {source}")]
    InvalidEntry {
        dataset: &'static str,
        code: String,
        #[source]
        source: MatcherError,
    },
}

/// Invalid data in an individual matcher's input list. Indices are zero-based.
#[derive(Debug, Error)]
pub enum MatcherError {
    #[error("CIDR #{index} has {length} address bytes; expected 4 or 16")]
    IpLength { index: usize, length: usize },
    #[error("CIDR #{index} has prefix length {prefix}; maximum is {max}")]
    IpPrefix { index: usize, prefix: u32, max: u32 },
    #[error("domain pattern #{index} has unknown type {kind}")]
    DomainType { index: usize, kind: i32 },
    #[error("domain pattern #{index} is empty or invalid: {pattern:?}")]
    DomainPattern { index: usize, pattern: String },
    #[error("invalid regex in domain pattern #{index}: {source}")]
    Regex {
        index: usize,
        #[source]
        source: regex::Error,
    },
}

/// Named GeoIP matchers. Codes are compared case-insensitively in ASCII.
#[derive(Debug, Default)]
pub struct GeoIpDb {
    matchers: HashMap<String, Arc<GeoIpMatcher>>,
}

impl GeoIpDb {
    /// Decode and compile a protobuf GeoIPList. Empty bytes are a valid empty list.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GeoDataError> {
        Self::compile(decode_entries("GeoIP", bytes, |list: &mut GeoIpList| {
            list.entry.pop()
        }))
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GeoDataError> {
        Self::from_bytes(&read("GeoIP", path.as_ref())?)
    }

    pub fn from_list(list: GeoIpList) -> Result<Self, GeoDataError> {
        Self::compile(list.entry.into_iter().map(Ok))
    }

    /// Decode and compile only the requested entry of an encoded GeoIPList.
    pub fn matcher_from_bytes(bytes: &[u8], code: &str) -> Result<GeoIpMatcher, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: String::new(),
            });
        }
        let outcome = scan_bytes("GeoIP", bytes, code, ScanMode::Validate)?;
        finish_scan("GeoIP", code, outcome, decode_ip_entry_matcher)
    }

    /// Read a size-limited GeoIP asset and compile only the requested entry.
    pub fn matcher_from_file(
        path: impl AsRef<Path>,
        code: &str,
    ) -> Result<GeoIpMatcher, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: String::new(),
            });
        }
        let outcome = scan_file("GeoIP", path.as_ref(), code, ScanMode::Validate)?;
        finish_scan("GeoIP", code, outcome, decode_ip_entry_matcher)
    }

    fn compile(
        entries: impl Iterator<Item = Result<GeoIp, GeoDataError>>,
    ) -> Result<Self, GeoDataError> {
        let entries = entries.map(|entry| {
            let GeoIp {
                code,
                cidr,
                reverse_match,
            } = entry?;
            Ok((code, (cidr, reverse_match)))
        });
        let matchers = compile_entries("GeoIP", entries, |(cidrs, reverse)| {
            GeoIpMatcher::new(cidrs, reverse)
        })?;
        Ok(Self { matchers })
    }

    pub fn get(&self, code: &str) -> Option<&GeoIpMatcher> {
        self.matchers
            .get(normalize_ascii(code).as_ref())
            .map(Arc::as_ref)
    }

    /// Decode a protobuf GeoIPList and return the raw CIDRs of one code.
    ///
    /// The entry's own `reverse_match` flag is intentionally ignored, matching
    /// Go `loadIP` used by `IPReg.BuildIPMatcher` (for example by firewalls and
    /// finalmask filters), which only takes `GeoIP.Cidr`.
    pub fn cidrs_from_bytes(bytes: &[u8], code: &str) -> Result<Vec<Cidr>, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: String::new(),
            });
        }
        let outcome = scan_bytes("GeoIP", bytes, code, ScanMode::FirstMatch)?;
        finish_scan("GeoIP", code, outcome, decode_ip_entry_cidrs)
    }

    /// Like [`Self::cidrs_from_bytes`], reading a size-limited asset file.
    pub fn cidrs_from_file(path: impl AsRef<Path>, code: &str) -> Result<Vec<Cidr>, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: String::new(),
            });
        }
        let outcome = scan_file("GeoIP", path.as_ref(), code, ScanMode::FirstMatch)?;
        finish_scan("GeoIP", code, outcome, decode_ip_entry_cidrs)
    }

    pub fn cidrs_from_list(list: GeoIpList, code: &str) -> Result<Vec<Cidr>, GeoDataError> {
        let wanted = normalize_ascii(code);
        if wanted.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: code.to_owned(),
            });
        }
        list.entry
            .into_iter()
            .find(|entry| normalize_ascii(&entry.code) == wanted)
            .map(|entry| entry.cidr)
            .ok_or_else(|| GeoDataError::UnknownCode {
                dataset: "GeoIP",
                code: code.to_owned(),
            })
    }
}

/// Named GeoSite matchers. Codes are compared case-insensitively in ASCII.
#[derive(Debug, Default)]
pub struct GeoSiteDb {
    matchers: HashMap<String, Arc<GeoSiteMatcher>>,
}

impl GeoSiteDb {
    /// Decode and compile a protobuf GeoSiteList. Empty bytes are a valid empty list.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GeoDataError> {
        Self::compile(decode_entries(
            "GeoSite",
            bytes,
            |list: &mut GeoSiteList| list.entry.pop(),
        ))
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GeoDataError> {
        Self::from_bytes(&read("GeoSite", path.as_ref())?)
    }

    pub fn from_list(list: GeoSiteList) -> Result<Self, GeoDataError> {
        Self::compile(list.entry.into_iter().map(Ok))
    }

    fn compile(
        entries: impl Iterator<Item = Result<GeoSite, GeoDataError>>,
    ) -> Result<Self, GeoDataError> {
        let entries = entries.map(|entry| entry.map(|entry| (entry.code, entry.domain)));
        let matchers = compile_entries("GeoSite", entries, GeoSiteMatcher::new)?;
        Ok(Self { matchers })
    }

    /// Decode and compile only the requested entry of an encoded GeoSiteList.
    pub fn matcher_from_bytes(bytes: &[u8], code: &str) -> Result<GeoSiteMatcher, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoSite",
                code: String::new(),
            });
        }
        let outcome = scan_bytes("GeoSite", bytes, code, ScanMode::Validate)?;
        finish_scan("GeoSite", code, outcome, decode_site_entry)
    }

    /// Read a size-limited GeoSite asset and compile only the requested entry.
    pub fn matcher_from_file(
        path: impl AsRef<Path>,
        code: &str,
    ) -> Result<GeoSiteMatcher, GeoDataError> {
        if code.is_empty() {
            return Err(GeoDataError::UnknownCode {
                dataset: "GeoSite",
                code: String::new(),
            });
        }
        let outcome = scan_file("GeoSite", path.as_ref(), code, ScanMode::Validate)?;
        finish_scan("GeoSite", code, outcome, decode_site_entry)
    }

    pub fn get(&self, code: &str) -> Option<&GeoSiteMatcher> {
        self.matchers
            .get(normalize_ascii(code).as_ref())
            .map(Arc::as_ref)
    }
}

/// A snapshot of both databases, suitable for sharing between router threads.
///
/// Lookups take bare asset codes (e.g. `cn` or `private`). Config syntax
/// such as `geoip:`, `geosite:`, and `!` is interpreted by the caller.
#[derive(Debug, Default)]
pub struct GeoData {
    ip: GeoIpDb,
    site: GeoSiteDb,
    external_ip: HashMap<String, GeoIpDb>,
    external_site: HashMap<String, GeoSiteDb>,
    selective_ip: HashMap<(String, String), Arc<GeoIpMatcher>>,
    selective_site: HashMap<(String, String), Arc<GeoSiteMatcher>>,
    ip_indexes: HashMap<PathBuf, Arc<AssetIndex>>,
    site_indexes: HashMap<PathBuf, Arc<AssetIndex>>,
}

impl GeoData {
    /// Bind a live entry for consumers (e.g. the router) that look it up by name.
    pub fn bind_ip(&mut self, file: &str, code: &str, matcher: Arc<GeoIpMatcher>) {
        self.external_ip
            .entry(file.into())
            .or_default()
            .matchers
            .insert(code.to_ascii_lowercase(), matcher);
    }

    pub fn bind_site(&mut self, file: &str, code: &str, matcher: Arc<GeoSiteMatcher>) {
        self.external_site
            .entry(file.into())
            .or_default()
            .matchers
            .insert(code.to_ascii_lowercase(), matcher);
    }

    pub fn new(ip: GeoIpDb, site: GeoSiteDb) -> Self {
        Self {
            ip,
            site,
            ..Self::default()
        }
    }

    pub fn from_bytes(geoip: &[u8], geosite: &[u8]) -> Result<Self, GeoDataError> {
        Ok(Self::new(
            GeoIpDb::from_bytes(geoip)?,
            GeoSiteDb::from_bytes(geosite)?,
        ))
    }

    pub fn from_files(
        geoip: impl AsRef<Path>,
        geosite: impl AsRef<Path>,
    ) -> Result<Self, GeoDataError> {
        Ok(Self::new(
            GeoIpDb::from_file(geoip)?,
            GeoSiteDb::from_file(geosite)?,
        ))
    }

    pub fn geoip(&self, code: &str) -> Option<&GeoIpMatcher> {
        self.ip.get(code)
    }

    pub fn geosite(&self, code: &str) -> Option<&GeoSiteMatcher> {
        self.site.get(code)
    }

    /// Share a compiled entry without retaining the whole database.
    pub fn shared_geoip(&self, code: &str) -> Option<Arc<GeoIpMatcher>> {
        self.ip
            .matchers
            .get(normalize_ascii(code).as_ref())
            .cloned()
    }

    /// Share a compiled entry without retaining the whole database.
    pub fn shared_geosite(&self, code: &str) -> Option<Arc<GeoSiteMatcher>> {
        self.site
            .matchers
            .get(normalize_ascii(code).as_ref())
            .cloned()
    }

    pub fn load_geoip(&mut self, file: &str, path: &Path) -> Result<(), GeoDataError> {
        if let Entry::Vacant(entry) = self.external_ip.entry(file.to_owned()) {
            entry.insert(GeoIpDb::from_file(path)?);
        }
        Ok(())
    }

    pub fn load_geosite(&mut self, file: &str, path: &Path) -> Result<(), GeoDataError> {
        if let Entry::Vacant(entry) = self.external_site.entry(file.to_owned()) {
            entry.insert(GeoSiteDb::from_file(path)?);
        }
        Ok(())
    }

    /// Load a single GeoIP code from an asset file, caching the compiled
    /// matcher for later lookups through [`Self::shared_geoip_in`].
    pub fn load_geoip_code(
        &mut self,
        file: &str,
        path: &Path,
        code: &str,
    ) -> Result<Arc<GeoIpMatcher>, GeoDataError> {
        let normalized = normalize_ascii(code).into_owned();
        if let Some(matcher) = self
            .selective_ip
            .get(&(file.to_owned(), normalized.clone()))
        {
            return Ok(matcher.clone());
        }
        if let Some(matcher) = self
            .external_ip
            .get(file)
            .and_then(|db| db.matchers.get(normalized.as_str()))
        {
            return Ok(matcher.clone());
        }
        let index = match self.ip_indexes.get(path) {
            Some(index) => index.clone(),
            None => {
                let index = open_shared_asset_index("GeoIP", path)?;
                self.ip_indexes.insert(path.to_owned(), index.clone());
                index
            }
        };
        let outcome = index.select("GeoIP", path, code, ScanMode::Validate)?;
        let matcher = Arc::new(finish_scan(
            "GeoIP",
            code,
            outcome,
            decode_ip_entry_matcher,
        )?);
        self.selective_ip
            .insert((file.to_owned(), normalized), matcher.clone());
        Ok(matcher)
    }

    /// Load a single GeoSite code from an asset file, caching the compiled
    /// matcher for later lookups through [`Self::shared_geosite_in`].
    pub fn load_geosite_code(
        &mut self,
        file: &str,
        path: &Path,
        code: &str,
    ) -> Result<Arc<GeoSiteMatcher>, GeoDataError> {
        let normalized = normalize_ascii(code).into_owned();
        if let Some(matcher) = self
            .selective_site
            .get(&(file.to_owned(), normalized.clone()))
        {
            return Ok(matcher.clone());
        }
        if let Some(matcher) = self
            .external_site
            .get(file)
            .and_then(|db| db.matchers.get(normalized.as_str()))
        {
            return Ok(matcher.clone());
        }
        let index = match self.site_indexes.get(path) {
            Some(index) => index.clone(),
            None => {
                let index = open_shared_asset_index("GeoSite", path)?;
                self.site_indexes.insert(path.to_owned(), index.clone());
                index
            }
        };
        let outcome = index.select("GeoSite", path, code, ScanMode::Validate)?;
        let matcher = Arc::new(finish_scan("GeoSite", code, outcome, decode_site_entry)?);
        self.selective_site
            .insert((file.to_owned(), normalized), matcher.clone());
        Ok(matcher)
    }

    pub fn shared_geoip_in(&self, file: &str, code: &str) -> Option<Arc<GeoIpMatcher>> {
        let normalized = normalize_ascii(code);
        if let Some(matcher) = self
            .external_ip
            .get(file)
            .and_then(|db| db.matchers.get(normalized.as_ref()))
        {
            return Some(matcher.clone());
        }
        self.selective_ip
            .get(&(file.to_owned(), normalized.into_owned()))
            .cloned()
    }

    pub fn shared_geosite_in(&self, file: &str, code: &str) -> Option<Arc<GeoSiteMatcher>> {
        let normalized = normalize_ascii(code);
        if let Some(matcher) = self
            .external_site
            .get(file)
            .and_then(|db| db.matchers.get(normalized.as_ref()))
        {
            return Some(matcher.clone());
        }
        self.selective_site
            .get(&(file.to_owned(), normalized.into_owned()))
            .cloned()
    }

    pub fn contains_geoip(&self, code: &str, ip: IpAddr) -> bool {
        self.geoip(code).is_some_and(|matcher| matcher.contains(ip))
    }

    pub fn contains_geosite(&self, code: &str, domain: &str) -> bool {
        self.geosite(code)
            .is_some_and(|matcher| matcher.contains(domain))
    }
}

fn read(dataset: &'static str, path: &Path) -> Result<Vec<u8>, GeoDataError> {
    use xrustcore_util::input::{GEODATA_LIMIT, open_geodata_file, read_limited};
    open_geodata_file(path)
        .and_then(|(file, _)| read_limited(file, GEODATA_LIMIT))
        .map_err(|source| GeoDataError::Read {
            dataset,
            path: path.to_owned(),
            source,
        })
}

// Decode entries one at a time so the raw protobuf tree for the whole asset
// does not coexist with the compiled matchers. Use the generated decoder for
// each field to preserve protobuf limits, unknown fields and error context.
fn decode_entries<L: Message + Default, T>(
    dataset: &'static str,
    mut bytes: &[u8],
    pop_entry: impl Fn(&mut L) -> Option<T>,
) -> impl Iterator<Item = Result<T, GeoDataError>> {
    let mut list = L::default();
    let context = DecodeContext::default();
    std::iter::from_fn(move || {
        (!bytes.is_empty()).then(|| {
            let (tag, wire_type) = decode_key(&mut bytes)?;
            list.merge_field(tag, wire_type, &mut bytes, context.clone())?;
            Ok(pop_entry(&mut list))
        })
    })
    .filter_map(Result::transpose)
    .map(move |entry| entry.map_err(|source| GeoDataError::Decode { dataset, source }))
}

fn compile_entries<T, M>(
    dataset: &'static str,
    entries: impl Iterator<Item = Result<(String, T), GeoDataError>>,
    compile: impl Fn(T) -> Result<M, MatcherError>,
) -> Result<HashMap<String, Arc<M>>, GeoDataError> {
    let mut matchers = HashMap::new();
    let mut validation = Ok(());
    for (index, entry) in entries.enumerate() {
        // A malformed protobuf takes precedence over matcher validation,
        // even if its failing field occurs after the invalid entry.
        let (mut code, patterns) = entry?;
        validation = validation.and_then(|()| {
            if code.is_empty() {
                return Err(GeoDataError::EmptyCode { dataset, index });
            }
            code.make_ascii_lowercase();
            match matchers.entry(code) {
                Entry::Occupied(entry) => Err(GeoDataError::DuplicateCode {
                    dataset,
                    code: entry.key().clone(),
                }),
                Entry::Vacant(entry) => {
                    let matcher =
                        compile(patterns).map_err(|source| GeoDataError::InvalidEntry {
                            dataset,
                            code: entry.key().clone(),
                            source,
                        })?;
                    entry.insert(Arc::new(matcher));
                    Ok(())
                }
            }
        });
    }
    validation.map(|()| matchers)
}

fn normalize_ascii(input: &str) -> std::borrow::Cow<'_, str> {
    if input.bytes().any(|byte| byte.is_ascii_uppercase()) {
        input.to_ascii_lowercase().into()
    } else {
        input.into()
    }
}
