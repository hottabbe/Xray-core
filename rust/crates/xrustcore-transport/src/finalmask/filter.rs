use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

use xrustcore_geodata::{Cidr, GeoIpDb, GeoIpMatcher, GeoRegistry};
use xrustcore_proto::xray::common::geodata::{GeoIpRule, IpRule, ip_rule::Value};
use xrustcore_util::{PlatformEnv, platform::executable_dir};

use super::{InvalidMask, TransportError, proto::filter::Config};

pub(super) struct Filter {
    blocked: Vec<GeoIpMatcher>,
    allowed: Vec<GeoIpMatcher>,
}

impl Filter {
    #[cfg(test)]
    fn new(config: Config, env: &PlatformEnv) -> Result<Self, TransportError> {
        Self::with_registry(config, env, None)
    }

    pub(super) fn with_registry(
        config: Config,
        env: &PlatformEnv,
        registry: Option<&GeoRegistry>,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            blocked: compile(config.blocked_source_ips, env, registry)?,
            allowed: compile(config.allowed_source_ips, env, registry)?,
        })
    }

    pub(super) fn allows(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return self.allowed.is_empty();
        };
        !self.blocked.iter().any(|m| m.contains(ip))
            && (self.allowed.is_empty() || self.allowed.iter().any(|m| m.contains(ip)))
    }
}

// Go's buildOptimizedIPMatcher creates one matcher per non-empty rule group:
// positive custom, negative custom, positive GeoIP and negative GeoIP, then
// ORs their matches. Keeping the types separate matters for negative unions:
// ORing two inverted sets is not the same as inverting their union. A group
// that only matched empty inputs still exists and therefore preserves an
// allowlist's "present but matches nothing" behavior.
fn compile(
    rules: Vec<IpRule>,
    env: &PlatformEnv,
    registry: Option<&GeoRegistry>,
) -> Result<Vec<GeoIpMatcher>, TransportError> {
    let mut groups: [Option<Vec<Cidr>>; 4] = [None, None, None, None];
    let mut live = [Vec::new(), Vec::new()];
    let executable_dir = executable_dir();
    for rule in rules {
        match rule.value {
            Some(Value::Custom(c)) => {
                let cidr = c.cidr.ok_or(InvalidMask("missing filter CIDR"))?;
                groups[usize::from(c.reverse_match)]
                    .get_or_insert_with(Vec::new)
                    .push(cidr);
            }
            Some(Value::Geoip(g)) => {
                if registry.is_some() && !g.file.is_empty() && !g.code.is_empty() {
                    live[usize::from(g.reverse_match)].push((g.file, g.code));
                    continue;
                }
                let cidrs = load_geoip(&g, env, &executable_dir)?;
                groups[2 + usize::from(g.reverse_match)]
                    .get_or_insert_with(Vec::new)
                    .extend(cidrs);
            }
            None => return Err(InvalidMask("missing filter rule")),
        }
    }
    let mut matchers = Vec::new();
    for (index, cidrs) in groups.into_iter().enumerate() {
        if let Some(cidrs) = cidrs {
            matchers.push(
                GeoIpMatcher::new(cidrs, index % 2 == 1)
                    .map_err(|_| InvalidMask("invalid filter CIDR"))?,
            );
        }
    }
    if let Some(registry) = registry {
        for (index, entries) in live.into_iter().enumerate() {
            if !entries.is_empty() {
                matchers.push(
                    registry
                        .union(entries, index == 1, false)
                        .map_err(|error| TransportError::GeoIpAsset(error.to_string()))?,
                );
            }
        }
    }
    Ok(matchers)
}

fn load_geoip(
    rule: &GeoIpRule,
    env: &PlatformEnv,
    executable_dir: &Path,
) -> Result<Vec<Cidr>, TransportError> {
    if rule.file.is_empty() {
        return Err(TransportError::GeoIpAsset(
            "missing filter GeoIP file".into(),
        ));
    }
    if rule.code.is_empty() {
        return Err(TransportError::GeoIpAsset(
            "missing filter GeoIP code".into(),
        ));
    }
    let path: PathBuf = env
        .asset_path(executable_dir, Path::new(&rule.file))
        .map_err(|error| {
            TransportError::GeoIpAsset(format!("invalid asset {:?}: {error}", rule.file))
        })?;
    GeoIpDb::cidrs_from_file(&path, &rule.code)
        .map_err(|error| TransportError::GeoIpAsset(format!("{:?}: {error}", rule.file)))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use prost::Message as _;
    use xrustcore_geodata::{GeoIp, GeoIpList};
    use xrustcore_proto::xray::common::geodata::{CidrRule, GeoIpRule};

    use super::*;

    fn cidr(ip: &str, prefix: u32) -> Cidr {
        let ip = match ip.parse().unwrap() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        Cidr { ip, prefix }
    }

    fn rule(ip: &str, prefix: u32, reverse_match: bool) -> IpRule {
        IpRule {
            value: Some(Value::Custom(CidrRule {
                cidr: Some(cidr(ip, prefix)),
                reverse_match,
            })),
        }
    }

    fn geoip_rule(file: &str, code: &str, reverse_match: bool) -> IpRule {
        IpRule {
            value: Some(Value::Geoip(GeoIpRule {
                file: file.into(),
                code: code.into(),
                reverse_match,
            })),
        }
    }

    fn entry(code: &str, cidrs: &[(&str, u32)], reverse_match: bool) -> GeoIp {
        GeoIp {
            code: code.into(),
            cidr: cidrs.iter().map(|&(ip, prefix)| cidr(ip, prefix)).collect(),
            reverse_match,
        }
    }

    fn write_geoip(dir: &Path, name: &str, entries: Vec<GeoIp>) {
        std::fs::write(dir.join(name), GeoIpList { entry: entries }.encode_to_vec()).unwrap();
    }

    fn asset_env(dir: &Path) -> PlatformEnv {
        PlatformEnv::from_iter([("xray.location.asset", dir)])
    }

    fn allows(filter: &Filter, ip: &str) -> bool {
        filter.allows(Some(ip.parse().unwrap()))
    }

    #[test]
    fn existing_filter_tracks_reloaded_union() {
        let dir = tempfile::tempdir().unwrap();
        let write = |ip| write_geoip(dir.path(), "a.dat", vec![entry("A", &[(ip, 32)], true)]);
        write("192.0.2.1");
        let env = asset_env(dir.path());
        let registry = GeoRegistry::new(env.clone());
        let filter = Filter::with_registry(
            Config {
                blocked_source_ips: vec![geoip_rule("a.dat", "A", false)],
                ..Default::default()
            },
            &env,
            Some(&registry),
        )
        .unwrap();
        assert!(!allows(&filter, "192.0.2.1"));
        write("192.0.2.2");
        registry.reload().unwrap();
        assert!(allows(&filter, "192.0.2.1"));
        assert!(!allows(&filter, "192.0.2.2"));
    }

    #[test]
    fn block_precedes_allow_mapped_and_unknown_sources() {
        let filter = Filter::new(
            Config {
                blocked_source_ips: vec![
                    rule("::ffff:192.0.2.1", 128, false),
                    rule("2001:db8:1::", 48, false),
                ],
                allowed_source_ips: vec![
                    rule("192.0.2.0", 24, false),
                    rule("2001:db8::", 32, false),
                ],
            },
            &PlatformEnv::default(),
        )
        .unwrap();
        assert!(!filter.allows(None));
        for ip in [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "192.0.3.2",
            "2001:db8:1::42",
            "::1",
        ] {
            assert!(!filter.allows(Some(ip.parse().unwrap())));
        }
        for ip in ["192.0.2.42", "::ffff:192.0.2.42", "2001:db8:2::1"] {
            assert!(filter.allows(Some(ip.parse().unwrap())));
        }
    }

    #[test]
    fn reversed_union_and_invalid_cidrs() {
        let env = PlatformEnv::default();
        let filter = Filter::new(
            Config {
                blocked_source_ips: vec![rule("10.0.0.0", 8, true), rule("127.0.0.0", 8, true)],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        for ip in ["127.0.0.1", "10.3.2.1", "::1"] {
            assert!(filter.allows(Some(ip.parse().unwrap())));
        }
        assert!(filter.allows(None));
        assert!(!filter.allows(Some("192.0.2.1".parse().unwrap())));
        for r in [
            IpRule::default(),
            rule("127.0.0.1", 33, false),
            rule("::", 129, true),
        ] {
            assert!(compile(vec![r], &env, None).is_err());
        }
    }

    #[test]
    fn mixed_custom_and_geoip_rules_ignore_asset_reverse_flag() {
        let dir = tempfile::tempdir().unwrap();
        // The entry's own reverse flag is ignored by Go IPReg.BuildIPMatcher.
        write_geoip(
            dir.path(),
            "geoip.dat",
            vec![entry(
                "BLOCK",
                &[("192.0.2.0", 24), ("2001:db8:1::", 48)],
                true,
            )],
        );
        write_geoip(
            dir.path(),
            "office.dat",
            vec![entry(
                "CUSTOM",
                &[("203.0.113.0", 24), ("2001:db8:2::", 48)],
                false,
            )],
        );
        let env = asset_env(dir.path());
        let blocked = Filter::new(
            Config {
                blocked_source_ips: vec![
                    rule("198.51.100.0", 24, false),
                    geoip_rule("geoip.dat", "block", false),
                    geoip_rule("office.dat", "custom", false),
                ],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        for ip in [
            "198.51.100.7",
            "192.0.2.9",
            "::ffff:192.0.2.9",
            "203.0.113.9",
            "2001:db8:1::9",
            "2001:db8:2::9",
        ] {
            assert!(!allows(&blocked, ip), "{ip}");
        }
        for ip in ["192.0.3.1", "2001:db8:3::1", "::ffff:198.51.101.1"] {
            assert!(allows(&blocked, ip), "{ip}");
        }

        let allowed = Filter::new(
            Config {
                blocked_source_ips: vec![rule("192.0.2.1", 32, false)],
                allowed_source_ips: vec![
                    rule("192.0.2.0", 24, false),
                    geoip_rule("office.dat", "CUSTOM", false),
                ],
            },
            &env,
        )
        .unwrap();
        assert!(!allowed.allows(None));
        for ip in ["192.0.2.2", "203.0.113.42", "2001:db8:2::1"] {
            assert!(allows(&allowed, ip), "{ip}");
        }
        for ip in ["192.0.2.1", "198.51.100.1", "2001:db8:1::1", "::1"] {
            assert!(!allows(&allowed, ip), "{ip}");
        }
    }

    #[test]
    fn reverse_geoip_families_and_separate_negative_groups() {
        let dir = tempfile::tempdir().unwrap();
        write_geoip(
            dir.path(),
            "geoip.dat",
            vec![
                entry("BOTH", &[("192.0.2.0", 24), ("2001:db8:1::", 48)], false),
                entry("V4", &[("192.0.2.0", 24)], false),
                entry("TEN", &[("10.1.0.0", 16)], false),
            ],
        );
        let env = asset_env(dir.path());
        let reversed = Filter::new(
            Config {
                blocked_source_ips: vec![geoip_rule("geoip.dat", "BOTH", true)],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        for ip in ["192.0.2.1", "::ffff:192.0.2.1", "2001:db8:1::1"] {
            assert!(allows(&reversed, ip), "{ip}");
        }
        for ip in ["10.0.0.1", "198.51.100.1", "2001:db8:2::1"] {
            assert!(!allows(&reversed, ip), "{ip}");
        }

        let v4_only = Filter::new(
            Config {
                blocked_source_ips: vec![geoip_rule("geoip.dat", "V4", true)],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        assert!(allows(&v4_only, "192.0.2.1"));
        assert!(!allows(&v4_only, "10.0.0.1"));
        // A family absent from a negative dataset never matches.
        assert!(allows(&v4_only, "2001:db8::1"));

        // Go ORs the inverted custom and GeoIP groups; it does not invert
        // their union. 10.1.2.3 is in both sets, so neither inverted group
        // matches; 10.2.3.4 is only in the custom set, so the inverted GeoIP
        // group still matches it.
        let separate = Filter::new(
            Config {
                blocked_source_ips: vec![
                    rule("10.0.0.0", 8, true),
                    geoip_rule("geoip.dat", "TEN", true),
                ],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        assert!(allows(&separate, "10.1.2.3"));
        assert!(!allows(&separate, "10.2.3.4"));
        assert!(!allows(&separate, "192.0.2.1"));
        assert!(allows(&separate, "2001:db8::1"));
    }

    #[test]
    fn allowlist_with_empty_geoip_entry_still_rejects_unknown_sources() {
        let dir = tempfile::tempdir().unwrap();
        write_geoip(dir.path(), "geoip.dat", vec![entry("EMPTY", &[], false)]);
        let env = asset_env(dir.path());
        let empty = Filter::new(Config::default(), &env).unwrap();
        assert!(empty.allows(None));
        let allowed = Filter::new(
            Config {
                allowed_source_ips: vec![geoip_rule("geoip.dat", "EMPTY", false)],
                ..Default::default()
            },
            &env,
        )
        .unwrap();
        assert!(!allowed.allows(None));
        assert!(!allows(&allowed, "192.0.2.1"));
        assert!(!allows(&allowed, "2001:db8::1"));
    }

    #[test]
    fn geoip_assets_resolve_env_and_report_errors() {
        let dir = tempfile::tempdir().unwrap();
        write_geoip(
            dir.path(),
            "geoip.dat",
            vec![entry("MATCH", &[("192.0.2.0", 24)], false)],
        );
        for env in [
            PlatformEnv::from_iter([("xray.location.asset", dir.path())]),
            PlatformEnv::from_iter([("XRAY_LOCATION_ASSET", dir.path())]),
        ] {
            let filter = Filter::new(
                Config {
                    blocked_source_ips: vec![geoip_rule("geoip.dat", "match", false)],
                    ..Default::default()
                },
                &env,
            )
            .unwrap();
            assert!(!allows(&filter, "192.0.2.1"));
            assert!(allows(&filter, "192.0.3.1"));
        }

        let env = asset_env(dir.path());
        let errors = [
            (geoip_rule("missing.dat", "MATCH", false), "missing.dat"),
            (
                geoip_rule("geoip.dat", "MISSING", false),
                "unknown GeoIP code \"MISSING\"",
            ),
            (geoip_rule("", "MATCH", false), "missing filter GeoIP file"),
            (
                geoip_rule("geoip.dat", "", false),
                "missing filter GeoIP code",
            ),
            (
                geoip_rule("../geoip.dat", "MATCH", false),
                "asset path must stay in asset directory",
            ),
        ];
        for (rule, expected) in errors {
            let error = Filter::new(
                Config {
                    blocked_source_ips: vec![rule],
                    ..Default::default()
                },
                &env,
            )
            .err()
            .expect("invalid GeoIP asset must fail")
            .to_string();
            assert!(error.contains(expected), "{expected:?}: {error}");
        }

        // With no configured location, assets resolve next to the executable.
        let executable = executable_dir();
        let name = format!(
            "xrustcore-filter-asset-{}-{}.dat",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = executable.join(&name);
        std::fs::write(
            &path,
            GeoIpList {
                entry: vec![entry("EXE", &[("192.0.2.0", 24)], false)],
            }
            .encode_to_vec(),
        )
        .unwrap();
        let result = Filter::new(
            Config {
                blocked_source_ips: vec![geoip_rule(&name, "EXE", false)],
                ..Default::default()
            },
            &PlatformEnv::default(),
        );
        let _ = std::fs::remove_file(&path);
        let filter = result.unwrap();
        assert!(!allows(&filter, "192.0.2.1"));
    }
}
