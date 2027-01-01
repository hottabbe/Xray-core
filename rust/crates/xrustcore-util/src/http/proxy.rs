#[cfg(test)]
use std::sync::Arc;
use std::{io, net::IpAddr, sync::OnceLock};

use http::Uri;
use url::Url;

#[derive(Clone, Default)]
pub(super) enum ProxyConfig {
    #[default]
    Disabled,
    Process,
    #[cfg(test)]
    Test(Arc<Environment>),
}

pub(super) struct Environment {
    http: Option<Url>,
    https: Option<Url>,
    no_proxy: Vec<Bypass>,
    cgi: bool,
}

impl ProxyConfig {
    #[cfg(test)]
    pub(super) fn with_proxy(http: &str, https: &str) -> Self {
        Self::Test(Arc::new(Environment::new(http, https, "", false)))
    }

    pub(super) fn from_env() -> Self {
        Self::Process
    }

    fn process_environment() -> &'static Environment {
        static ENV: OnceLock<Environment> = OnceLock::new();
        ENV.get_or_init(|| {
            let get = |upper, lower| {
                std::env::var(upper)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .or_else(|| std::env::var(lower).ok())
                    .unwrap_or_default()
            };
            Environment::new(
                &get("HTTP_PROXY", "http_proxy"),
                &get("HTTPS_PROXY", "https_proxy"),
                &get("NO_PROXY", "no_proxy"),
                !std::env::var("REQUEST_METHOD")
                    .unwrap_or_default()
                    .is_empty(),
            )
        })
    }

    pub(super) fn select(&self, uri: &Uri) -> io::Result<Option<&Url>> {
        let env = match self {
            Self::Disabled => return Ok(None),
            Self::Process => Self::process_environment(),
            #[cfg(test)]
            Self::Test(env) => env,
        };
        let proxy = match uri.scheme_str() {
            Some("http") => {
                if env.cgi && env.http.is_some() {
                    return Err(io::Error::other(
                        "refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy",
                    ));
                }
                env.http.as_ref()
            }
            Some("https") => env.https.as_ref(),
            _ => None,
        };
        Ok(proxy.filter(|_| !env.bypass(uri)))
    }
}

impl Environment {
    fn new(http: &str, https: &str, no_proxy: &str, cgi: bool) -> Self {
        fn proxy(raw: &str) -> Option<Url> {
            Url::parse(raw).ok().filter(Url::has_host).or_else(|| {
                Url::parse(&format!("http://{raw}"))
                    .ok()
                    .filter(Url::has_host)
            })
        }
        Self {
            http: proxy(http),
            https: proxy(https),
            no_proxy: no_proxy.split(',').filter_map(Bypass::parse).collect(),
            cgi,
        }
    }

    fn bypass(&self, uri: &Uri) -> bool {
        let Some(host) = uri.host() else {
            return false;
        };
        let ip = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_canonical());
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        host == "localhost"
            || ip.is_some_and(|ip| ip.is_loopback())
            || self
                .no_proxy
                .iter()
                .any(|entry| entry.matches(host, ip, port))
    }
}

enum Bypass {
    All,
    Cidr(IpAddr, u8),
    Ip(IpAddr, Option<u16>),
    Domain {
        suffix: String,
        include_host: bool,
        port: Option<u16>,
    },
}

impl Bypass {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw == "*" {
            return Some(Self::All);
        }
        if let Some((ip, prefix)) = raw.split_once('/') {
            let ip = ip.parse::<IpAddr>().ok()?;
            let prefix = prefix.parse::<u8>().ok()?;
            if prefix > if ip.is_ipv4() { 32 } else { 128 } {
                return None;
            }
            let network = match (ip, ip.to_canonical()) {
                (IpAddr::V6(_), ip @ IpAddr::V4(_)) if prefix >= 96 => Self::Cidr(ip, prefix - 96),
                _ => Self::Cidr(ip, prefix),
            };
            return Some(network);
        }
        let (host, port) = match raw.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.ends_with(']') => (
                host,
                if port.is_empty() {
                    None
                } else {
                    Some(port.parse().ok()?)
                },
            ),
            _ => (raw, None),
        };
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Some(Self::Ip(ip.to_canonical(), port));
        }
        let host = host.strip_prefix("*.").map_or(host, |_| &host[1..]);
        let include_host = !host.starts_with('.');
        let host = host.strip_prefix('.').unwrap_or(host);
        if host.is_empty() {
            return None;
        }
        let suffix = url::Host::parse(host).ok()?.to_string();
        Some(Self::Domain {
            suffix: format!(".{suffix}"),
            include_host,
            port,
        })
    }

    fn matches(&self, host: &str, ip: Option<IpAddr>, port: u16) -> bool {
        match self {
            Self::All => true,
            Self::Ip(wanted, wanted_port) => {
                ip == Some(*wanted) && wanted_port.is_none_or(|p| p == port)
            }
            Self::Cidr(wanted, prefix) => match (wanted, ip) {
                (IpAddr::V4(wanted), Some(IpAddr::V4(ip))) => {
                    (wanted.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(*prefix)
                }
                (IpAddr::V6(wanted), Some(IpAddr::V6(ip))) => {
                    (wanted.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(*prefix)
                }
                _ => false,
            },
            Self::Domain {
                suffix,
                include_host,
                port: wanted_port,
            } => {
                ip.is_none()
                    && wanted_port.is_none_or(|p| p == port)
                    && (host.ends_with(suffix) || *include_host && host == &suffix[1..])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_proxy_environment_matching() {
        let env = |cgi| {
            ProxyConfig::Test(Arc::new(Environment::new(
                "proxy.test:3128",
                "https://proxy.test",
                ".example.test,host.test:443,192.0.2.0/24,[2001:db8::1]:80",
                cgi,
            )))
        };
        for endpoint in [
            "http://localhost:9000",
            "http://127.0.0.2",
            "https://[::1]",
            "http://[::ffff:127.0.0.1]",
            "http://sub.example.test",
            "https://host.test",
            "http://192.0.2.2",
            "http://[2001:db8::1]",
        ] {
            assert!(
                env(false)
                    .select(&endpoint.parse().unwrap())
                    .unwrap()
                    .is_none(),
                "{endpoint}"
            );
        }
        for endpoint in [
            "http://example.test",
            "http://notexample.test",
            "http://host.test",
            "http://198.51.100.1",
            "https://[2001:db8::1]",
        ] {
            assert!(
                env(false)
                    .select(&endpoint.parse().unwrap())
                    .unwrap()
                    .is_some(),
                "{endpoint}"
            );
        }
        assert!(
            env(true)
                .select(&"http://localhost".parse().unwrap())
                .is_err()
        );
        assert!(
            env(true)
                .select(&"https://other.test".parse().unwrap())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn mapped_cidrs_bypass_ipv4_but_dns_suffixes_do_not() {
        let env = Environment::new("proxy.test:3128", "", "::ffff:192.0.2.0/120,.88", false);
        for uri in ["http://192.0.2.8", "http://[::ffff:192.0.2.8]"] {
            assert!(env.bypass(&uri.parse().unwrap()), "{uri}");
        }
        assert!(!env.bypass(&"http://198.51.100.88".parse().unwrap()));
    }
}
