use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use xrustcore_geodata::{Cidr, GeoData, GeoIpDb, GeoIpMatcher, GeoRegistry, GeoSiteMatcher};
use xrustcore_proto::xray::common::geodata::{GeoIpRule, GeoSiteRule};
use xrustcore_util::{PlatformEnv, platform::executable_dir};

use crate::SettingsResult;

pub(crate) struct GeoAssets<'a> {
    env: &'a PlatformEnv,
    executable_dir: PathBuf,
    pub(crate) data: GeoData,
    pub(crate) registry: Option<GeoRegistry>,
    raw_ip: std::collections::HashMap<(String, String), Vec<Cidr>>,
}

impl<'a> GeoAssets<'a> {
    pub(crate) fn new(env: &'a PlatformEnv) -> Self {
        Self {
            env,
            executable_dir: executable_dir(),
            data: GeoData::default(),
            registry: None,
            raw_ip: std::collections::HashMap::new(),
        }
    }

    pub(crate) fn with_registry(mut self, registry: Option<GeoRegistry>) -> Self {
        self.registry = registry;
        self
    }

    pub(crate) fn ip(&mut self, rule: &GeoIpRule) -> SettingsResult<Arc<GeoIpMatcher>> {
        let file = ip_file(rule);
        if let Some(registry) = &self.registry {
            let matcher = Arc::new(registry.ip(file, &rule.code)?);
            self.data.bind_ip(file, &rule.code, matcher.clone());
            return Ok(matcher);
        }
        let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
        self.data
            .load_geoip_code(file, &path, &rule.code)
            .map_err(|error| format!("{path:?}: {error}").into())
    }

    /// Go's Freedom firewall compiles IP rules by unioning raw GeoIP CIDRs
    /// and ignoring the dataset entry's own reverse flag.
    pub(crate) fn firewall_ip_cidrs(&mut self, rule: &GeoIpRule) -> SettingsResult<Vec<Cidr>> {
        let file = ip_file(rule);
        let key = (file.to_owned(), rule.code.to_ascii_lowercase());
        if let Some(cidrs) = self.raw_ip.get(&key) {
            return Ok(cidrs.clone());
        }
        let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
        let cidrs = GeoIpDb::cidrs_from_file(&path, &rule.code)
            .map_err(|error| format!("{path:?}: {error}"))?;
        self.raw_ip.insert(key, cidrs.clone());
        Ok(cidrs)
    }

    pub(crate) fn site(
        &mut self,
        rule: &GeoSiteRule,
    ) -> SettingsResult<(Arc<GeoSiteMatcher>, bool)> {
        let file = site_file(rule);
        let code = rule.code.trim_start_matches('!');
        let reversed = (rule.code.len() - code.len()) % 2 == 1;
        let matcher = if let Some(registry) = &self.registry {
            let matcher = Arc::new(registry.site(file, code)?);
            self.data.bind_site(file, code, matcher.clone());
            matcher
        } else {
            let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
            self.data
                .load_geosite_code(file, &path, code)
                .map_err(|error| format!("{path:?}: {error}"))?
        };
        let matcher =
            if rule.attrs.is_empty() {
                matcher
            } else {
                Arc::new(matcher.filtered(&rule.attrs).map_err(|error| {
                    format!("{file:?}: invalid GeoSite entry {code:?}: {error}")
                })?)
            };
        Ok((matcher, reversed))
    }
}

pub(crate) fn ip_file(rule: &GeoIpRule) -> &str {
    if rule.file.is_empty() {
        "geoip.dat"
    } else {
        &rule.file
    }
}

pub(crate) fn site_file(rule: &GeoSiteRule) -> &str {
    if rule.file.is_empty() {
        "geosite.dat"
    } else {
        &rule.file
    }
}
