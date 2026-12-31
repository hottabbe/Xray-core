//! Shared text and protobuf geodata validation (robfig/cron v3 ParseStandard).
use std::time::{Duration, SystemTime};

use jiff::{
    Timestamp,
    tz::{AmbiguousOffset, TimeZone},
};
use url::Url;

use super::common::duration_ns;

pub fn https_url(text: &str) -> Option<Url> {
    // URL's browser parser repairs missing slashes, empty hosts and whitespace.
    // Go's ParseRequestURI requires an actual authority.
    let (scheme, rest) = text.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https")
        || rest.starts_with(['/', '?', '#'])
        || text.contains('\\')
        || text.contains(|c: char| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    // net/url rejects malformed percent escapes before the raw query.
    let path = rest.split_once('?').map_or(rest, |(path, _)| path);
    if path.split('%').skip(1).any(|s| {
        !s.as_bytes()
            .get(..2)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    }) {
        return None;
    }
    let url = Url::parse(text).ok()?;
    (url.scheme() == "https" && url.has_host()).then_some(url)
}

const STAR: u64 = 1 << 63;

fn field(text: &str, min: usize, max: usize, names: &str) -> Option<u64> {
    let number = |s: &str| {
        s.parse::<usize>().ok().or_else(|| {
            names
                .split_whitespace()
                .position(|name| s.eq_ignore_ascii_case(name))
                .map(|n| n + min)
        })
    };
    let mut bits = 0;
    for item in text.split(',').filter(|item| !item.is_empty()) {
        let (range, step) = item.split_once('/').unwrap_or((item, "1"));
        let step = step.parse::<usize>().ok()?;
        if step == 0 || step > isize::MAX as usize {
            return None;
        }
        let (start, end) = if matches!(range, "*" | "?") {
            if step == 1 {
                bits |= STAR;
            }
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (number(a)?, number(b)?)
        } else {
            let n = number(range)?;
            (n, if item.contains('/') { max } else { n })
        };
        if start < min || end > max || start > end {
            return None;
        }
        for n in (start..=end).step_by(step) {
            bits |= 1 << n;
        }
    }
    Some(bits)
}

#[derive(Clone, Debug)]
pub enum Schedule {
    Every(Duration),
    Calendar { fields: [u64; 5], zone: TimeZone },
}

impl Schedule {
    pub fn parse(text: &str) -> Option<Self> {
        let (zone, text) = match text
            .strip_prefix("TZ=")
            .or_else(|| text.strip_prefix("CRON_TZ="))
        {
            Some(rest) => {
                let (name, spec) = rest.split_once(' ')?;
                let zone = match name {
                    "" | "UTC" => TimeZone::UTC,
                    "Local" => TimeZone::system(),
                    _ => TimeZone::get(name).ok()?,
                };
                (zone, spec.trim())
            }
            None => (TimeZone::system(), text),
        };
        if let Some(duration) = text.strip_prefix("@every ") {
            let seconds = (duration_ns(duration)? / 1_000_000_000).max(1);
            return Some(Self::Every(Duration::from_secs(seconds as u64)));
        }
        let spec = match text {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            _ => text,
        };
        let mut parts = spec.split_whitespace();
        let fields = [
            field(parts.next()?, 0, 59, "")?,
            field(parts.next()?, 0, 23, "")?,
            field(parts.next()?, 1, 31, "")?,
            field(
                parts.next()?,
                1,
                12,
                "jan feb mar apr may jun jul aug sep oct nov dec",
            )?,
            field(parts.next()?, 0, 6, "sun mon tue wed thu fri sat")?,
        ];
        parts
            .next()
            .is_none()
            .then_some(Self::Calendar { fields, zone })
    }

    /// Strictly after `now`, to whole seconds. A calendar with no possible
    /// occurrence in robfig's five-year search window stays dormant.
    pub fn next(&self, now: SystemTime) -> Option<SystemTime> {
        let now = Timestamp::try_from(now).ok()?;
        let ([minute, hour, dom, month, dow], zone) = match self {
            Self::Every(delay) => {
                return SystemTime::from(Timestamp::from_second(now.as_second()).ok()?)
                    .checked_add(*delay);
            }
            Self::Calendar { fields, zone } => (*fields, zone),
        };
        let mut date = zone.to_datetime(now).date();
        let limit = date.year() + 5;
        while date.year() <= limit {
            let md = dom & (1 << date.day()) != 0;
            let wd = dow & (1 << date.weekday().to_sunday_zero_offset()) != 0;
            let day = if (dom | dow) & STAR != 0 {
                md && wd
            } else {
                md || wd
            };
            if day && month & (1 << date.month()) != 0 {
                // A missing wall minute never runs. In a fall-back fold, both
                // occurrences run, in timestamp rather than wall-clock order.
                let mut next = None;
                for h in (0..24).filter(|h| hour & (1 << h) != 0) {
                    for m in (0..60).filter(|m| minute & (1 << m) != 0) {
                        let time = zone.to_ambiguous_timestamp(date.at(h, m, 0, 0));
                        if matches!(time.offset(), AmbiguousOffset::Gap { .. }) {
                            continue;
                        }
                        for t in [time.earlier().ok()?, time.later().ok()?] {
                            if t > now && next.is_none_or(|old| t < old) {
                                next = Some(t);
                            }
                        }
                    }
                }
                if let Some(t) = next {
                    return Some(t.into());
                }
            }
            date = date.tomorrow().ok()?;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfigValue, build_config};
    use serde_json::json;
    use xrustcore_proto::xray::app::geodata::Config;

    fn at(s: &str) -> SystemTime {
        SystemTime::from(s.parse::<Timestamp>().unwrap())
    }

    #[test]
    fn standard_cron() {
        let now = at("2024-01-01T10:03:11.111Z");
        for (spec, expected) in [
            ("@every 1m.5s", "2024-01-01T10:04:11Z"),
            ("@hourly", "2024-01-01T11:00:00Z"),
            ("@midnight", "2024-01-02T00:00:00Z"),
            ("@weekly", "2024-01-07T00:00:00Z"),
            ("@monthly", "2024-02-01T00:00:00Z"),
            ("@annually", "2025-01-01T00:00:00Z"),
            ("4/15 8-17 ? jan,Feb Mon-FRI", "2024-01-01T10:04:00Z"),
            ("*/15 11 31 * mon", "2024-01-01T11:00:00Z"),
            ("0 12 * * tue", "2024-01-02T12:00:00Z"),
            ("0 0 29 feb *", "2024-02-29T00:00:00Z"),
        ] {
            let schedule = Schedule::parse(&format!("CRON_TZ=UTC {spec}")).unwrap();
            assert_eq!(schedule.next(now), Some(at(expected)), "{spec}");
        }
        assert!(Schedule::parse("0 0 31 2 *").unwrap().next(now).is_none());
        for spec in [
            "",
            "invalid",
            "0 0 * * * *",
            "0/0 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 * Foo *",
            "0 0 * * 7",
            "0 0 * * fri-mon",
            "@every 1d",
            "@every ",
            "TZ=Missing/Zone @daily",
        ] {
            assert!(Schedule::parse(spec).is_none(), "{spec}");
        }
    }

    #[test]
    fn time_zone_gap_and_fold() {
        if TimeZone::get("America/New_York").is_err() {
            return;
        }
        let gap = Schedule::parse("TZ=America/New_York 30 2 * * *").unwrap();
        assert_eq!(
            gap.next(at("2024-03-10T00:00Z")),
            Some(at("2024-03-11T06:30Z"))
        );
        let fold = Schedule::parse("TZ=America/New_York 30 1 * * *").unwrap();
        assert_eq!(
            fold.next(at("2024-11-03T05:30Z")),
            Some(at("2024-11-03T06:30Z"))
        );
    }

    #[test]
    fn json_validation_and_url_migration() {
        let build = |cron: &str, url: &str| {
            build_config(&ConfigValue::Json(json!({
                "geodata":{"cron":cron,"assets":[{"file":"sample.dat","url":url}]}
            })))
        };
        for url in [
            "http://example.test",
            "https:///file",
            "https://?a",
            "https://a b",
            "https://[bad",
            "https://a:bad",
            "https://example.test/invalid%2",
            "https:invalid://example.test",
        ] {
            assert!(
                build("@daily", url)
                    .unwrap_err()
                    .to_string()
                    .contains("invalid geodata asset url")
            );
        }
        for cron in ["", "@now", "*/0 * * * *"] {
            assert!(
                build(cron, "https://a")
                    .unwrap_err()
                    .to_string()
                    .contains("invalid geodata cron")
            );
        }
        for (url, suffix) in [
            ("https://GitHub.com/XTLS/Xray-rules-dat/file.DAT", ".gz"),
            (
                "https://raw.githubusercontent.com/xtls/xray-rules-dat/main/a.dat",
                ".gz",
            ),
            ("https://github.com/xtls/xray-rules-dat/a.dat?b", ""),
            ("https://example.test/file.dat", ""),
        ] {
            let config = build("@every 59s", url).unwrap();
            let app = config
                .app
                .iter()
                .find_map(|m| m.unpack::<Config>().ok())
                .unwrap();
            assert_eq!(app.assets[0].url, format!("{url}{suffix}"));
        }
    }
}
