use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use xrustcore_proto::xray::{
    app::{self, commander, geodata, log, metrics, policy, proxyman},
    common::log::Severity,
    core::app::observatory::{self, burst},
};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result, TextConfig, TypedMessage,
    common::{Duration, duration_ns, with_default},
    dns::FakeDns,
    invalid, removed,
};

impl TextConfig {
    pub(super) fn build_apps(&mut self, platform: &PlatformEnv) -> Result<Vec<TypedMessage>> {
        let mut apps = vec![
            TypedMessage::pack(&app::dispatcher::Config::default()),
            TypedMessage::pack(&proxyman::OutboundConfig {}),
        ];
        if let Some(api) = self.api.take() {
            apps.push(TypedMessage::pack(
                &api.build().context("failed to build API configuration")?,
            ));
        }
        if let Some(metrics) = self.metrics.take() {
            apps.push(TypedMessage::pack(
                &metrics
                    .build()
                    .context("failed to build metrics configuration")?,
            ));
        }
        if self.stats.is_some() {
            apps.push(TypedMessage::pack(&app::stats::Config {}));
        }
        apps.insert(0, TypedMessage::pack(&Log::build(self.log.take())));
        if let Some(router) = self.routing.take() {
            apps.push(TypedMessage::pack(
                &router
                    .build(platform)
                    .context("failed to build routing configuration")?,
            ));
        }
        let mut fake = self.fake_dns.take();
        if let Some(dns) = self.dns.take() {
            fake = fake.or_else(|| dns.default_fake_dns());
            apps.push(TypedMessage::pack(
                &dns.build(platform)
                    .context("failed to build DNS configuration")?,
            ));
        }
        if let Some(policy) = self.policy.take() {
            apps.push(TypedMessage::pack(&policy.build()));
        }
        if self.reverse.is_some() {
            return Err(removed("\"legacy reverse\"", "\"VLESS Reverse Proxy\""));
        }
        // Config.Build prepends FakeDNS *after* prepending the logger.
        if let Some(pools) = fake.map(FakeDns::build) {
            apps.insert(0, TypedMessage::pack(&pools));
        }
        if let Some(o) = self.observatory.take() {
            apps.push(TypedMessage::pack(&observatory::Config {
                subject_selector: o.subject_selector.unwrap_or_default(),
                probe_url: o.probe_url,
                probe_interval: o.probe_interval.0,
                enable_concurrency: o.enable_concurrency,
            }));
        }
        if let Some(o) = self.burst_observatory.take() {
            apps.push(TypedMessage::pack(
                &o.build()
                    .context("failed to build burst observatory configuration")?,
            ));
        }
        if let Some(version) = self.version.take() {
            apps.push(TypedMessage::pack(&app::version::Config {
                core_version: xrustcore_core::COMPAT_XRAY_VERSION.into(),
                min_version: version.min,
                max_version: version.max,
            }));
        }
        if let Some(geo) = self.geodata.take() {
            apps.push(TypedMessage::pack(
                &geo.build()
                    .context("failed to build geodata configuration")?,
            ));
        }
        apps.push(TypedMessage::pack(&proxyman::InboundConfig {}));
        Ok(apps)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Log {
    access: String,
    error: String,
    log_level: String,
    dns_log: bool,
    mask_address: String,
}

impl Log {
    fn build(value: Option<Self>) -> log::Config {
        use log::LogType;
        fn output(path: String) -> (i32, String) {
            match path.as_str() {
                "" => (LogType::Console.into(), String::new()),
                "none" => (LogType::None.into(), String::new()),
                _ => (LogType::File.into(), path),
            }
        }
        // An explicitly empty log object enables console access logging.
        let c = value.unwrap_or_else(|| Self {
            access: "none".into(),
            ..Default::default()
        });
        let (mut access_log_type, access_log_path) = output(c.access);
        let (mut error_log_type, error_log_path) = output(c.error);
        let level = match c.log_level.to_ascii_lowercase().as_str() {
            "debug" => Severity::Debug,
            "info" => Severity::Info,
            "error" => Severity::Error,
            "none" => {
                access_log_type = LogType::None.into();
                error_log_type = LogType::None.into();
                Severity::Unknown
            }
            _ => Severity::Warning,
        };
        log::Config {
            access_log_type,
            access_log_path,
            error_log_type,
            error_log_path,
            error_log_level: level.into(),
            enable_dns_log: c.dns_log,
            mask_address: c.mask_address,
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Api {
    tag: String,
    listen: String,
    services: Option<Vec<String>>,
}

impl Api {
    fn build(self) -> Result<commander::Config> {
        if self.tag.is_empty() {
            return Err(invalid("API tag can't be empty."));
        }
        let service = self
            .services
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| {
                Some(match s.to_ascii_lowercase().as_str() {
                    "reflectionservice" => TypedMessage::pack(&commander::ReflectionConfig {}),
                    "handlerservice" => TypedMessage::pack(&proxyman::command::Config {}),
                    "loggerservice" => TypedMessage::pack(&log::command::Config {}),
                    "statsservice" => TypedMessage::pack(&app::stats::command::Config {}),
                    "observatoryservice" => TypedMessage::pack(&observatory::command::Config {}),
                    "routingservice" => TypedMessage::pack(&app::router::command::Config {}),
                    _ => return None,
                })
            })
            .collect();
        Ok(commander::Config {
            tag: self.tag,
            listen: self.listen,
            service,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Metrics {
    tag: String,
    listen: String,
}

impl Metrics {
    fn build(self) -> Result<metrics::Config> {
        if self.tag.is_empty() && self.listen.is_empty() {
            return Err(invalid("Metrics must have a tag or listen address."));
        }
        Ok(metrics::Config {
            tag: with_default(&self.tag, "Metrics"),
            listen: self.listen,
        })
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Stats {}

#[derive(Deserialize, Serialize)]
pub(super) struct Policy {
    levels: Option<BTreeMap<u32, Option<Level>>>,
    system: Option<System>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Level {
    handshake: Option<u32>,
    conn_idle: Option<u32>,
    uplink_only: Option<u32>,
    downlink_only: Option<u32>,
    stats_user_uplink: bool,
    stats_user_downlink: bool,
    stats_user_online: bool,
    buffer_size: Option<i32>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct System {
    stats_inbound_uplink: bool,
    stats_inbound_downlink: bool,
    stats_outbound_uplink: bool,
    stats_outbound_downlink: bool,
}

impl Policy {
    fn build(self) -> policy::Config {
        let second = |value| policy::Second { value };
        let level = self
            .levels
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, p)| {
                let p = p?;
                Some((
                    id,
                    policy::Policy {
                        timeout: Some(policy::policy::Timeout {
                            handshake: p.handshake.map(second),
                            connection_idle: p.conn_idle.map(second),
                            uplink_only: p.uplink_only.map(second),
                            downlink_only: p.downlink_only.map(second),
                        }),
                        stats: Some(policy::policy::Stats {
                            user_uplink: p.stats_user_uplink,
                            user_downlink: p.stats_user_downlink,
                            user_online: p.stats_user_online,
                        }),
                        buffer: p.buffer_size.map(|size| policy::policy::Buffer {
                            connection: if size < 0 {
                                -1
                            } else {
                                size.wrapping_mul(1024)
                            },
                        }),
                    },
                ))
            })
            .collect();
        let system = self.system.map(|s| policy::SystemPolicy {
            stats: Some(policy::system_policy::Stats {
                inbound_uplink: s.stats_inbound_uplink,
                inbound_downlink: s.stats_inbound_downlink,
                outbound_uplink: s.stats_outbound_uplink,
                outbound_downlink: s.stats_outbound_downlink,
            }),
        });
        policy::Config { level, system }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Observatory {
    subject_selector: Option<Vec<String>>,
    #[serde(rename = "probeURL")]
    probe_url: String,
    probe_interval: Duration,
    enable_concurrency: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Burst {
    subject_selector: Option<Vec<String>>,
    ping_config: Option<Ping>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Ping {
    destination: String,
    connectivity: String,
    interval: Duration,
    sampling: i32,
    timeout: Duration,
    http_method: String,
}

impl Burst {
    fn build(self) -> Result<burst::Config> {
        let p = self
            .ping_config
            .ok_or_else(|| invalid("BurstObservatory requires a valid pingConfig"))?;
        Ok(burst::Config {
            subject_selector: self.subject_selector.unwrap_or_default(),
            ping_config: Some(burst::HealthPingConfig {
                destination: p.destination,
                connectivity: p.connectivity,
                interval: p.interval.0,
                sampling_count: p.sampling,
                timeout: p.timeout.0,
                http_method: with_default(&p.http_method, "HEAD").trim().into(),
            }),
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Version {
    min: String,
    max: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Geodata {
    cron: Option<String>,
    outbound: String,
    assets: Option<Vec<Asset>>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Asset {
    url: String,
    file: String,
}

// Standard five-field cron (robfig/cron.ParseStandard) and its descriptors.
fn standard_cron(text: &str) -> bool {
    if let Some(duration) = text.strip_prefix("@every ") {
        return duration_ns(duration).is_some();
    }
    if matches!(
        text,
        "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly"
    ) {
        return true;
    }
    let mut fields = text.split_whitespace();
    for (low, high, names) in [
        (0, 59, ""),
        (0, 23, ""),
        (1, 31, ""),
        (1, 12, "jan feb mar apr may jun jul aug sep oct nov dec"),
        (0, 6, "sun mon tue wed thu fri sat"),
    ] {
        let Some(field) = fields.next() else {
            return false;
        };
        let parse = |s: &str| {
            s.parse::<usize>()
                .ok()
                .or_else(|| {
                    names
                        .split_whitespace()
                        .position(|k| k.eq_ignore_ascii_case(s))
                        .map(|n| n + low)
                })
                .filter(|&n| (low..=high).contains(&n))
        };
        for item in field.split(',') {
            let (range, step) = item.split_once('/').unwrap_or((item, "1"));
            if !step.parse::<u32>().is_ok_and(|s| s > 0) {
                return false;
            }
            if matches!(range, "*" | "?") {
                continue;
            }
            let (left, right) = range.split_once('-').unwrap_or((range, range));
            if !matches!((parse(left),parse(right)), (Some(a),Some(b)) if a<=b) {
                return false;
            }
        }
    }
    fields.next().is_none()
}

impl Geodata {
    fn build(self) -> Result<geodata::Config> {
        if let Some(cron) = &self.cron
            && !standard_cron(cron)
        {
            return Err(invalid("invalid geodata cron"));
        }
        let mut assets = Vec::new();
        for Asset { mut url, file } in self.assets.unwrap_or_default() {
            let lower = url.to_ascii_lowercase();
            if !lower
                .strip_prefix("https://")
                .is_some_and(|s| !s.is_empty() && !s.starts_with(['/', '?', '#']))
                || url.contains(char::is_whitespace)
            {
                return Err(invalid(format!("invalid geodata asset url: {url}")));
            }
            if lower.ends_with(".dat")
                && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
                    || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
            {
                url.push_str(".gz");
            }
            assets.push(geodata::Asset { url, file });
        }
        Ok(geodata::Config {
            cron: self.cron.unwrap_or_default(),
            outbound: self.outbound,
            assets,
        })
    }
}
