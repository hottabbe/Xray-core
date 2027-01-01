//! Go `common/utils/browser.go`: coherent browser metadata and default HTTP
//! headers.
//!
//! Go seeds one PRNG at process startup from CPU information and anchors the
//! browser versions for the lifetime of the process. We similarly sample the
//! rollout lag once per process, using OS randomness instead of CPU details.

use std::{
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::fill_random;

const CHROME_VERSION: usize = 153;
const CHROME_RELEASE_DAY: i64 = 20_704; // 2026-09-08 UTC
const FIREFOX_VERSION: usize = 155;
const FIREFOX_RELEASE_DAY: i64 = 20_697; // 2026-09-01 UTC
const SAFARI_RELEASE_DAY: i64 = 20_788; // 2026-12-01 UTC
const CURL_RELEASE_DAY: i64 = 19_436; // 2023-03-20 UTC
const SECONDS_PER_DAY: i64 = 86_400;
const SAFARI_MINOR_MAP: [usize; 25] = [
    0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderVariant {
    Nav,
    WebSocket,
    Fetch,
}

/// Minimal header view needed by Go's `TryDefaultHeadersWith`. Implementations
/// decide whether names are case-insensitive and how duplicate values are
/// replaced.
pub trait HeaderTarget {
    fn header(&self, name: &str) -> Option<&str>;
    fn has_header(&self, name: &str) -> bool;
    fn set_header(&mut self, name: &str, value: &str);
    fn remove_header(&mut self, name: &str);

    fn set_header_if_empty(&mut self, name: &str, value: &str) {
        if self.header(name).is_none_or(str::is_empty) {
            self.set_header(name, value);
        }
    }
}

impl HeaderTarget for http::HeaderMap {
    fn header(&self, name: &str) -> Option<&str> {
        self.get(name)?.to_str().ok()
    }

    fn has_header(&self, name: &str) -> bool {
        self.contains_key(name)
    }

    fn set_header(&mut self, name: &str, value: &str) {
        self.insert(
            name.parse::<http::HeaderName>()
                .expect("browser header name"),
            value.parse().expect("browser header value"),
        );
    }

    fn remove_header(&mut self, name: &str) {
        self.remove(name);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Browser {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Golang,
    Curl,
}

struct BrowserIdentity {
    chrome_major: usize,
    chrome_user_agent: String,
    chrome_client_hints: String,
    edge_user_agent: String,
    edge_client_hints: String,
    firefox_user_agent: String,
    safari_user_agent: String,
    curl_user_agent: String,
}

/// Applies Go `utils.TryDefaultHeadersWith(header, variant)`.
pub fn try_default_headers<H: HeaderTarget + ?Sized>(headers: &mut H, variant: HeaderVariant) {
    let browser = if !headers.has_header("User-Agent") {
        Browser::Chrome
    } else {
        match headers.header("User-Agent") {
            Some("chrome") => Browser::Chrome,
            Some("edge") => Browser::Edge,
            Some("firefox") => Browser::Firefox,
            Some("safari") => Browser::Safari,
            Some("golang") => Browser::Golang,
            Some("curl") => Browser::Curl,
            _ => return,
        }
    };
    apply_masqueraded_headers(headers, browser, variant);
}

fn apply_masqueraded_headers<H: HeaderTarget + ?Sized>(
    headers: &mut H,
    browser: Browser,
    variant: HeaderVariant,
) {
    match browser {
        Browser::Chrome | Browser::Edge => {
            let edge = browser == Browser::Edge;
            headers.set_header(
                "Sec-CH-UA",
                if edge {
                    edge_client_hints()
                } else {
                    chrome_client_hints()
                },
            );
            headers.set_header("Sec-CH-UA-Mobile", "?0");
            headers.set_header("Sec-CH-UA-Platform", "\"Windows\"");
            headers.set_header("DNT", "1");
            headers.set_header(
                "User-Agent",
                if edge {
                    edge_user_agent()
                } else {
                    chrome_user_agent()
                },
            );
            headers.set_header("Accept-Language", "en-US,en;q=0.9");
        }
        Browser::Firefox => {
            headers.set_header("User-Agent", firefox_user_agent());
            headers.set_header("Accept-Language", "en-US,en;q=0.9");
        }
        Browser::Safari => {
            headers.set_header("User-Agent", safari_user_agent());
            headers.set_header("Accept-Language", "en-US,en;q=0.9");
        }
        Browser::Golang => {
            headers.remove_header("User-Agent");
            return;
        }
        Browser::Curl => {
            headers.set_header("User-Agent", curl_user_agent());
            return;
        }
    }

    let chromium = matches!(browser, Browser::Chrome | Browser::Edge);
    let safari = browser == Browser::Safari;
    match variant {
        HeaderVariant::Nav => {
            if chromium {
                headers.set_header_if_empty("Cache-Control", "max-age=0");
            }
            if headers.header("Accept").is_none_or(str::is_empty) {
                match browser {
                    Browser::Chrome | Browser::Edge => headers.set_header(
                        "Accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                    ),
                    Browser::Firefox | Browser::Safari => headers.set_header(
                        "Accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    ),
                    Browser::Golang | Browser::Curl => {}
                }
            }
            headers.set_header("Sec-Fetch-Site", "none");
            headers.set_header("Sec-Fetch-Mode", "navigate");
            if !safari {
                headers.set_header("Sec-Fetch-User", "?1");
                headers.set_header("Upgrade-Insecure-Requests", "1");
            }
            headers.set_header("Sec-Fetch-Dest", "document");
            headers.set_header("Priority", "u=0, i");
        }
        HeaderVariant::WebSocket => {
            headers.set_header("Sec-Fetch-Mode", "websocket");
            headers.set_header("Sec-Fetch-Dest", if safari { "websocket" } else { "empty" });
            headers.set_header("Sec-Fetch-Site", "same-origin");
            headers.set_header_if_empty("Cache-Control", "no-cache");
            headers.set_header_if_empty("Pragma", "no-cache");
            headers.set_header_if_empty("Accept", "*/*");
        }
        HeaderVariant::Fetch => {
            headers.set_header("Sec-Fetch-Mode", "cors");
            headers.set_header("Sec-Fetch-Dest", "empty");
            headers.set_header("Sec-Fetch-Site", "same-origin");
            if headers.header("Priority").is_none_or(str::is_empty) {
                match browser {
                    Browser::Chrome | Browser::Edge => {
                        headers.set_header("Priority", "u=1, i");
                    }
                    Browser::Safari => headers.set_header("Priority", "u=3, i"),
                    Browser::Firefox | Browser::Golang | Browser::Curl => {}
                }
            }
            headers.set_header_if_empty("Cache-Control", "no-cache");
            headers.set_header_if_empty("Pragma", "no-cache");
            headers.set_header_if_empty("Accept", "*/*");
        }
    }
}

/// Returns Go `utils.ChromeUA`.
pub fn chrome_user_agent() -> &'static str {
    &identity().chrome_user_agent
}

/// Returns Go `utils.ChromeUACH`.
pub fn chrome_client_hints() -> &'static str {
    &identity().chrome_client_hints
}

/// Returns Go `utils.MSEdgeUA`.
pub fn edge_user_agent() -> &'static str {
    &identity().edge_user_agent
}

/// Returns Go `utils.MSEdgeUACH`.
pub fn edge_client_hints() -> &'static str {
    &identity().edge_client_hints
}

/// Returns Go `utils.FirefoxUA`.
pub fn firefox_user_agent() -> &'static str {
    &identity().firefox_user_agent
}

/// Returns Go `utils.SafariUA`.
pub fn safari_user_agent() -> &'static str {
    &identity().safari_user_agent
}

/// Returns Go `utils.CurlUA`.
pub fn curl_user_agent() -> &'static str {
    &identity().curl_user_agent
}

/// Returns Go `utils.AnchoredChromeVersion`.
pub fn chrome_version() -> usize {
    identity().chrome_major
}

/// Expands the browser aliases accepted by `applyMasqueradedHeaders`.
pub fn masquerade_user_agent(browser: &str) -> Option<&'static str> {
    match browser {
        "chrome" => Some(chrome_user_agent()),
        "edge" => Some(edge_user_agent()),
        "firefox" => Some(firefox_user_agent()),
        "safari" => Some(safari_user_agent()),
        "curl" => Some(curl_user_agent()),
        _ => None,
    }
}

fn identity() -> &'static BrowserIdentity {
    static IDENTITY: OnceLock<BrowserIdentity> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let now = unix_seconds(SystemTime::now());
        // Go initializes CurlUA, FirefoxUA, SafariUA and ChromeUA in that
        // order, consuming one global PRNG value for each.
        let curl_user_agent = format!("curl/{}", curl_version(now, random_unit()));
        let firefox_major = firefox_version(now, random_unit());
        let firefox_user_agent = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox_major}.0) Gecko/20100101 Firefox/{firefox_major}.0"
        );
        let safari_version = safari_version(now, random_unit());
        let safari_user_agent = format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{safari_version} Safari/605.1.15"
        );
        let chrome_major = chrome_version_at(now, random_unit());
        let chrome_user_agent = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_major}.0.0.0 Safari/537.36"
        );
        let edge_user_agent = format!("{chrome_user_agent} Edg/{chrome_major}.0.0.0");
        let chrome_client_hints = greased_ch_ua(chrome_major, false);
        let edge_client_hints = greased_ch_ua(chrome_major, true);
        BrowserIdentity {
            chrome_major,
            chrome_user_agent,
            chrome_client_hints,
            edge_user_agent,
            edge_client_hints,
            firefox_user_agent,
            safari_user_agent,
            curl_user_agent,
        }
    })
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    }
}

fn random_unit() -> f64 {
    let mut bytes = [0u8; 8];
    let _ = fill_random(&mut bytes);
    let bits = u64::from_le_bytes(bytes) >> 11;
    bits as f64 / (1u64 << 53) as f64
}

fn chrome_version_at(now_secs: i64, late: f64) -> usize {
    two_week_version(CHROME_VERSION, CHROME_RELEASE_DAY, now_secs, late)
}

fn firefox_version(now_secs: i64, late: f64) -> usize {
    two_week_version(FIREFOX_VERSION, FIREFOX_RELEASE_DAY, now_secs, late)
}

fn two_week_version(version: usize, released_day: i64, now_secs: i64, late: f64) -> usize {
    let elapsed_days = now_secs.saturating_sub(released_day * SECONDS_PER_DAY) / SECONDS_PER_DAY;
    let delay = (late * late * 42.0) as i64;
    let days = (elapsed_days - 7 - delay).max(0);
    version + (days as usize) / 16
}

fn curl_version(now_secs: i64, late: f64) -> String {
    let current_day = now_secs / SECONDS_PER_DAY;
    let delay = (late * late * 165.0).floor() as i64;
    let days = (current_day - CURL_RELEASE_DAY - 60) - delay;
    format!("8.{}.0", days / 57)
}

fn safari_version(now_secs: i64, late: f64) -> String {
    let anchored = now_secs.max(SAFARI_RELEASE_DAY * SECONDS_PER_DAY);
    let mut release_year = year_from_days(anchored.div_euclid(SECONDS_PER_DAY));
    let delayed_days = (late * late * late * 75.0).floor() as i64;
    let mut split =
        days_from_civil(release_year, 9, 23) * SECONDS_PER_DAY + delayed_days * SECONDS_PER_DAY;
    if anchored < split {
        release_year -= 1;
        split =
            days_from_civil(release_year, 9, 23) * SECONDS_PER_DAY + delayed_days * SECONDS_PER_DAY;
    }
    let index = (anchored.saturating_sub(split) / 1_296_000) as usize;
    let minor = SAFARI_MINOR_MAP.get(index).copied().unwrap_or(0);
    format!("{}.{minor}", release_year - 1999)
}

/// Converts days since the Unix epoch to a UTC civil year.
fn year_from_days(days: i64) -> i64 {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month = (5 * doy + 2) / 153;
    year + i64::from(month >= 10)
}

/// Converts a UTC civil date to days since the Unix epoch.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn greased_ch_ua(major: usize, edge: bool) -> String {
    const SEPARATORS: &[u8] = b" (:-./);=?_";
    const VERSIONS: [usize; 3] = [8, 99, 24];
    const SHUFFLE3: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let a = SEPARATORS[major % SEPARATORS.len()] as char;
    let b = SEPARATORS[(major + 1) % SEPARATORS.len()] as char;
    let version = VERSIONS[major % VERSIONS.len()];
    let invalid = format!(r#""Not{a}A{b}Brand";v="{version}""#);
    let chromium = format!(r#""Chromium";v="{major}""#);
    let product = if edge {
        format!(r#""Microsoft Edge";v="{major}""#)
    } else {
        format!(r#""Google Chrome";v="{major}""#)
    };
    let ungreased = [invalid, chromium, product];
    let order = SHUFFLE3[major % SHUFFLE3.len()];
    let mut brands = [const { String::new() }; 3];
    for (index, position) in order.into_iter().enumerate() {
        brands[position] = ungreased[index].clone();
    }
    brands.join(", ")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct TestHeaders(HashMap<String, String>);

    impl TestHeaders {
        fn key(&self, name: &str) -> Option<&String> {
            self.0.keys().find(|key| key.eq_ignore_ascii_case(name))
        }
    }

    impl HeaderTarget for TestHeaders {
        fn header(&self, name: &str) -> Option<&str> {
            self.key(name).map(|key| self.0[key].as_str())
        }

        fn has_header(&self, name: &str) -> bool {
            self.key(name).is_some()
        }

        fn set_header(&mut self, name: &str, value: &str) {
            if let Some(key) = self.key(name) {
                self.0.insert(key.clone(), value.to_owned());
            } else {
                self.0.insert(name.to_owned(), value.to_owned());
            }
        }

        fn remove_header(&mut self, name: &str) {
            if let Some(key) = self.key(name).cloned() {
                self.0.remove(&key);
            }
        }
    }

    #[test]
    fn greased_chrome_brands_match_go() {
        assert_eq!(
            greased_ch_ua(153, false),
            r#""Google Chrome";v="153", "Not_A Brand";v="8", "Chromium";v="153""#
        );
        assert_eq!(
            greased_ch_ua(155, true),
            r#""Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#
        );
        assert_eq!(
            greased_ch_ua(157, false),
            r#""Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157""#
        );
    }

    #[test]
    fn version_formulas_match_go_rollout_and_lag() {
        let release = CHROME_RELEASE_DAY * SECONDS_PER_DAY;
        assert_eq!(chrome_version_at(release + 6 * SECONDS_PER_DAY, 0.0), 153);
        assert_eq!(chrome_version_at(release + 7 * SECONDS_PER_DAY, 0.0), 153);
        assert_eq!(chrome_version_at(release + 22 * SECONDS_PER_DAY, 0.0), 153);
        assert_eq!(chrome_version_at(release + 23 * SECONDS_PER_DAY, 0.0), 154);
        // int(0.5^2 * 42) = 10 days of lag.
        assert_eq!(chrome_version_at(release + 23 * SECONDS_PER_DAY, 0.5), 153);
        assert_eq!(chrome_version_at(release + 33 * SECONDS_PER_DAY, 0.5), 154);

        let firefox_release = FIREFOX_RELEASE_DAY * SECONDS_PER_DAY;
        assert_eq!(
            firefox_version(firefox_release + 7 * SECONDS_PER_DAY, 0.0),
            155
        );
        assert_eq!(
            firefox_version(firefox_release + 23 * SECONDS_PER_DAY, 0.0),
            156
        );

        let curl_start = CURL_RELEASE_DAY * SECONDS_PER_DAY;
        assert_eq!(
            curl_version(curl_start + 59 * SECONDS_PER_DAY, 0.0),
            "8.0.0"
        );
        assert_eq!(
            curl_version(curl_start + 60 * SECONDS_PER_DAY, 0.0),
            "8.0.0"
        );
        assert_eq!(
            curl_version(
                curl_start + 60 * SECONDS_PER_DAY + 57 * SECONDS_PER_DAY,
                0.0
            ),
            "8.1.0"
        );

        let safari_release = SAFARI_RELEASE_DAY * SECONDS_PER_DAY;
        // Before the release anchor: 2026-12-01 minus 2026-09-23 = 69 days.
        assert_eq!(
            safari_version(safari_release - 30 * SECONDS_PER_DAY, 0.0),
            "27.1"
        );
        // 2026-12-31 is 99 days after 2026-09-23; index = 6.
        assert_eq!(safari_version(20_818 * SECONDS_PER_DAY, 0.0), "27.2");
        assert_eq!(days_from_civil(2026, 9, 23), 20_719);
        assert_eq!(year_from_days(20_818), 2026);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(year_from_days(19_782), 2024);
    }

    #[test]
    fn fetch_defaults_set_chrome_headers_without_overwriting_explicit_ones() {
        let mut headers = TestHeaders(HashMap::from([
            ("Accept".into(), "application/dns-message".into()),
            ("cache-control".into(), "custom".into()),
            ("priority".into(), "u=7".into()),
        ]));
        try_default_headers(&mut headers, HeaderVariant::Fetch);
        assert_eq!(headers.header("Accept"), Some("application/dns-message"));
        assert_eq!(headers.header("Cache-Control"), Some("custom"));
        assert_eq!(headers.header("Priority"), Some("u=7"));
        assert_eq!(headers.header("Content-Type"), None);
        assert_eq!(headers.header("User-Agent"), Some(chrome_user_agent()));
        assert_eq!(headers.header("Sec-CH-UA"), Some(chrome_client_hints()));
        assert_eq!(headers.header("Sec-CH-UA-Mobile"), Some("?0"));
        assert_eq!(headers.header("Sec-CH-UA-Platform"), Some("\"Windows\""));
        assert_eq!(headers.header("DNT"), Some("1"));
        assert_eq!(headers.header("Accept-Language"), Some("en-US,en;q=0.9"));
        assert_eq!(headers.header("Sec-Fetch-Mode"), Some("cors"));
        assert_eq!(headers.header("Sec-Fetch-Dest"), Some("empty"));
        assert_eq!(headers.header("Sec-Fetch-Site"), Some("same-origin"));
        assert_eq!(headers.header("Pragma"), Some("no-cache"));
        assert_eq!(headers.header("Accept-Language"), Some("en-US,en;q=0.9"));
    }

    #[test]
    fn browser_aliases_follow_go_apply_masqueraded_headers() {
        let mut golang = TestHeaders(HashMap::from([("User-Agent".into(), "golang".into())]));
        try_default_headers(&mut golang, HeaderVariant::Fetch);
        assert_eq!(golang.header("User-Agent"), None);
        assert_eq!(golang.header("Sec-Fetch-Mode"), None);
        assert_eq!(golang.header("Accept"), None);

        let mut curl = TestHeaders(HashMap::from([("User-Agent".into(), "curl".into())]));
        try_default_headers(&mut curl, HeaderVariant::Fetch);
        assert_eq!(curl.header("User-Agent"), Some(curl_user_agent()));
        assert_eq!(curl.header("Sec-Fetch-Mode"), None);

        let mut firefox = TestHeaders(HashMap::from([("User-Agent".into(), "firefox".into())]));
        try_default_headers(&mut firefox, HeaderVariant::WebSocket);
        assert_eq!(firefox.header("User-Agent"), Some(firefox_user_agent()));
        assert_eq!(firefox.header("Sec-Fetch-Mode"), Some("websocket"));
        assert_eq!(firefox.header("Priority"), None);

        let mut safari = TestHeaders(HashMap::from([("User-Agent".into(), "safari".into())]));
        try_default_headers(&mut safari, HeaderVariant::Fetch);
        assert_eq!(safari.header("User-Agent"), Some(safari_user_agent()));
        assert_eq!(safari.header("Priority"), Some("u=3, i"));

        let mut custom = TestHeaders(HashMap::from([("User-Agent".into(), "custom/1.0".into())]));
        try_default_headers(&mut custom, HeaderVariant::Fetch);
        assert_eq!(custom.header("User-Agent"), Some("custom/1.0"));
        assert_eq!(custom.header("Sec-Fetch-Mode"), None);
    }

    #[test]
    fn navigation_defaults_match_go() {
        let mut headers = TestHeaders(HashMap::new());
        try_default_headers(&mut headers, HeaderVariant::Nav);
        assert_eq!(headers.header("Cache-Control"), Some("max-age=0"));
        assert!(headers.header("Accept").unwrap().contains("image/jxl"));
        assert_eq!(headers.header("Sec-Fetch-Site"), Some("none"));
        assert_eq!(headers.header("Sec-Fetch-Mode"), Some("navigate"));
        assert_eq!(headers.header("Sec-Fetch-User"), Some("?1"));
        assert_eq!(headers.header("Upgrade-Insecure-Requests"), Some("1"));
        assert_eq!(headers.header("Sec-Fetch-Dest"), Some("document"));
        assert_eq!(headers.header("Priority"), Some("u=0, i"));
    }
}
