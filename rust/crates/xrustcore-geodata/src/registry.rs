//! A registry belongs to one runtime. Only scheduled instances pay for a
//! read lock and Arc clone per lookup. Parsing, sorting, regex compilation and
//! matching all happen outside the publication lock.
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use xrustcore_util::{PlatformEnv, platform::executable_dir};

use crate::{GeoData, GeoDataError, GeoIpDb, GeoIpMatcher, GeoSiteMatcher, MatcherError};

#[derive(Debug, Hash, Eq, PartialEq)]
enum IpKey {
    Entry(String, String),
    // Firewall/filter invert the entire union, ignoring entry inversion.
    Union {
        entries: Vec<(String, String)>,
        reverse: bool,
        skip_invalid: bool,
    },
}

#[derive(Debug, Hash, Eq, PartialEq)]
struct SiteKey {
    file: String,
    code: String,
    attrs: String,
}

#[derive(Debug, Default)]
struct Snapshot {
    ips: HashMap<Arc<IpKey>, Arc<GeoIpMatcher>>,
    sites: HashMap<Arc<SiteKey>, Arc<GeoSiteMatcher>>,
}

#[derive(Debug)]
struct Inner {
    env: PlatformEnv,
    // Serializes registration with reload. Cache whole databases only while
    // building a configuration; the published snapshot retains used codes.
    cache: Mutex<GeoData>,
    current: RwLock<Snapshot>,
}

#[derive(Clone, Debug)]
pub struct GeoRegistry(Arc<Inner>);

/// Excludes concurrent matcher registration across a file swap and rollback.
/// Existing matchers continue serving the last successful snapshot.
pub struct Reload<'a> {
    registry: &'a GeoRegistry,
    _guard: std::sync::MutexGuard<'a, GeoData>,
}

#[derive(Debug)]
pub(super) struct LiveIp(GeoRegistry, Arc<IpKey>);
#[derive(Clone, Debug)]
pub(super) struct LiveSite(GeoRegistry, Arc<SiteKey>);

impl LiveIp {
    pub(super) fn current(&self) -> Arc<GeoIpMatcher> {
        self.0.snapshot().ips[&self.1].clone()
    }
}

impl LiveSite {
    pub(super) fn current(&self) -> Arc<GeoSiteMatcher> {
        self.0.snapshot().sites[&self.1].clone()
    }

    pub(super) fn filtered(&self, attrs: &str) -> Result<GeoSiteMatcher, MatcherError> {
        let _update = self.0.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        let key = SiteKey {
            file: self.1.file.clone(),
            code: self.1.code.clone(),
            attrs: [self.1.attrs.as_str(), attrs]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("@"),
        };
        self.0
            .bind_site(key, |_| self.current().filtered(attrs).map(Arc::new))
    }
}

impl GeoRegistry {
    pub fn new(env: PlatformEnv) -> Self {
        Self(Arc::new(Inner {
            env,
            cache: Mutex::default(),
            current: RwLock::default(),
        }))
    }

    fn snapshot(&self) -> std::sync::RwLockReadGuard<'_, Snapshot> {
        self.0.current.read().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self, file: &str, dataset: &'static str) -> Result<PathBuf, GeoDataError> {
        self.0
            .env
            .asset_path(&executable_dir(), Path::new(file))
            .map_err(|source| GeoDataError::Read {
                dataset,
                path: file.into(),
                source,
            })
    }

    fn load_ip(&self, key: &IpKey, cache: &mut GeoData) -> Result<Arc<GeoIpMatcher>, GeoDataError> {
        match key {
            IpKey::Entry(file, code) => {
                cache.load_geoip(file, &self.path(file, "GeoIP")?)?;
                cache
                    .shared_geoip_in(file, code)
                    .ok_or_else(|| GeoDataError::UnknownCode {
                        dataset: "GeoIP",
                        code: code.clone(),
                    })
            }
            IpKey::Union {
                entries,
                reverse,
                skip_invalid,
            } => {
                let mut cidrs = Vec::new();
                for (file, code) in entries {
                    cidrs.extend(GeoIpDb::cidrs_from_file(self.path(file, "GeoIP")?, code)?);
                }
                if *skip_invalid {
                    cidrs.retain(|c| matches!((c.ip.len(), c.prefix), (4, 0..=32) | (16, 0..=128)));
                }
                GeoIpMatcher::new(cidrs, *reverse)
                    .map(Arc::new)
                    .map_err(|source| GeoDataError::InvalidEntry {
                        dataset: "GeoIP",
                        code: format!("{entries:?}"),
                        source,
                    })
            }
        }
    }

    fn load_site(
        &self,
        key: &SiteKey,
        cache: &mut GeoData,
    ) -> Result<Arc<GeoSiteMatcher>, GeoDataError> {
        cache.load_geosite(&key.file, &self.path(&key.file, "GeoSite")?)?;
        let base = cache
            .shared_geosite_in(&key.file, &key.code)
            .ok_or_else(|| GeoDataError::UnknownCode {
                dataset: "GeoSite",
                code: key.code.clone(),
            })?;
        if key.attrs.is_empty() {
            return Ok(base);
        }
        base.filtered(&key.attrs)
            .map(Arc::new)
            .map_err(|source| GeoDataError::InvalidEntry {
                dataset: "GeoSite",
                code: key.code.clone(),
                source,
            })
    }

    pub fn ip(&self, file: &str, code: &str) -> Result<GeoIpMatcher, GeoDataError> {
        self.bind_ip(IpKey::Entry(file.into(), code.into()))
    }

    pub fn union(
        &self,
        entries: Vec<(String, String)>,
        reverse: bool,
        skip_invalid: bool,
    ) -> Result<GeoIpMatcher, GeoDataError> {
        self.bind_ip(IpKey::Union {
            entries,
            reverse,
            skip_invalid,
        })
    }

    fn bind_ip(&self, key: IpKey) -> Result<GeoIpMatcher, GeoDataError> {
        let mut cache = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        let existing = self
            .snapshot()
            .ips
            .get_key_value(&key)
            .map(|(key, _)| key.clone());
        let key = match existing {
            Some(key) => key,
            None => {
                let compiled = self.load_ip(&key, &mut cache)?;
                let key = Arc::new(key);
                self.0
                    .current
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .ips
                    .insert(key.clone(), compiled);
                key
            }
        };
        let mut matcher = GeoIpMatcher::default();
        matcher.live = Some(LiveIp(self.clone(), key));
        Ok(matcher)
    }

    pub fn site(&self, file: &str, code: &str) -> Result<GeoSiteMatcher, GeoDataError> {
        let mut cache = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        let key = SiteKey {
            file: file.into(),
            code: code.into(),
            attrs: String::new(),
        };
        self.bind_site(key, |key| self.load_site(key, &mut cache))
    }

    fn bind_site<E>(
        &self,
        key: SiteKey,
        compile: impl FnOnce(&SiteKey) -> Result<Arc<GeoSiteMatcher>, E>,
    ) -> Result<GeoSiteMatcher, E> {
        let existing = self
            .snapshot()
            .sites
            .get_key_value(&key)
            .map(|(key, _)| key.clone());
        let key = match existing {
            Some(key) => key,
            None => {
                let compiled = compile(&key)?;
                let key = Arc::new(key);
                self.0
                    .current
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .sites
                    .insert(key.clone(), compiled);
                key
            }
        };
        let mut matcher = GeoSiteMatcher::default();
        matcher.live = Some(LiveSite(self.clone(), key));
        Ok(matcher)
    }

    pub fn clear_cache(&self) {
        *self.0.cache.lock().unwrap_or_else(|e| e.into_inner()) = GeoData::default();
    }

    pub fn begin_reload(&self) -> Reload<'_> {
        let mut guard = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        *guard = GeoData::default();
        Reload {
            registry: self,
            _guard: guard,
        }
    }

    pub fn reload(&self) -> Result<(), GeoDataError> {
        self.begin_reload().publish()
    }
}

impl Reload<'_> {
    pub fn publish(&mut self) -> Result<(), GeoDataError> {
        // The map owns one reference to each key. Additional references
        // belong to live matchers, including dynamically added handlers.
        let (ips, sites) = {
            let current = self.registry.snapshot();
            (
                current
                    .ips
                    .keys()
                    .filter(|k| Arc::strong_count(k) > 1)
                    .cloned()
                    .collect::<Vec<_>>(),
                current
                    .sites
                    .keys()
                    .filter(|k| Arc::strong_count(k) > 1)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        let mut cache = GeoData::default();
        let mut next = Snapshot::default();
        for key in ips {
            let matcher = self.registry.load_ip(&key, &mut cache)?;
            next.ips.insert(key, matcher);
        }
        for key in sites {
            let matcher = self.registry.load_site(&key, &mut cache)?;
            next.sites.insert(key, matcher);
        }
        let old = std::mem::replace(
            &mut *self
                .registry
                .0
                .current
                .write()
                .unwrap_or_else(|e| e.into_inner()),
            next,
        );
        drop(old);
        Ok(())
    }
}
