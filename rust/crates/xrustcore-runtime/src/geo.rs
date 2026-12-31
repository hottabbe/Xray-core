use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use xrustcore_geodata::{Cidr, GeoData, GeoIpList, GeoIpMatcher, GeoSiteMatcher};
use xrustcore_proto::{
    Message,
    xray::common::geodata::{GeoIpRule, GeoSiteRule},
};
use xrustcore_util::{
    PlatformEnv,
    input::{GEODATA_LIMIT, read_limited_file},
    platform::executable_dir,
};

use crate::SettingsResult;

pub(crate) struct GeoAssets<'a> {
    env: &'a PlatformEnv,
    executable_dir: PathBuf,
    pub(crate) data: GeoData,
}

impl<'a> GeoAssets<'a> {
    pub(crate) fn new(env: &'a PlatformEnv) -> Self {
        Self {
            env,
            executable_dir: executable_dir(),
            data: GeoData::default(),
        }
    }

    pub(crate) fn ip(&mut self, rule: &GeoIpRule) -> SettingsResult<Arc<GeoIpMatcher>> {
        let file = ip_file(rule);
        let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
        self.data
            .load_geoip(file, &path)
            .map_err(|error| format!("{path:?}: {error}"))?;
        self.data
            .shared_geoip_in(file, &rule.code)
            .ok_or_else(|| format!("{path:?}: unknown GeoIP code {:?}", rule.code).into())
    }

    /// Go's Freedom firewall compiles IP rules by unioning raw GeoIP CIDRs
    /// and ignoring the dataset entry's own reverse flag.
    pub(crate) fn firewall_ip_cidrs(&self, rule: &GeoIpRule) -> SettingsResult<Vec<Cidr>> {
        let file = ip_file(rule);
        let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
        let bytes = read_limited_file(&path, GEODATA_LIMIT)
            .map_err(|error| format!("{path:?}: {error}"))?;
        let list =
            GeoIpList::decode(bytes.as_slice()).map_err(|error| format!("{path:?}: {error}"))?;
        let entry = list
            .entry
            .into_iter()
            .find(|entry| entry.code.eq_ignore_ascii_case(&rule.code))
            .ok_or_else(|| format!("{path:?}: unknown GeoIP code {:?}", rule.code))?;
        Ok(entry.cidr)
    }

    pub(crate) fn site(
        &mut self,
        rule: &GeoSiteRule,
    ) -> SettingsResult<(Arc<GeoSiteMatcher>, bool)> {
        let file = site_file(rule);
        let code = rule.code.trim_start_matches('!');
        let reversed = (rule.code.len() - code.len()) % 2 == 1;
        let path = self.env.asset_path(&self.executable_dir, Path::new(file))?;
        self.data
            .load_geosite(file, &path)
            .map_err(|error| format!("{path:?}: {error}"))?;
        let matcher = self
            .data
            .shared_geosite_in(file, code)
            .ok_or_else(|| format!("{path:?}: unknown GeoSite code {code:?}"))?;
        let matcher =
            if rule.attrs.is_empty() {
                matcher
            } else {
                Arc::new(matcher.filtered(&rule.attrs).map_err(|error| {
                    format!("{path:?}: invalid GeoSite entry {code:?}: {error}")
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
