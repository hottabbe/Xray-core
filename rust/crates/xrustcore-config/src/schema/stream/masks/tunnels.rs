use std::{collections::HashMap, net::IpAddr};

use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::finalmask::{xdns, xicmp};
use xrustcore_util::PlatformEnv;

use super::{
    super::{security::Tls, socket::Quic},
    Result, TypedMessage, decode,
    extra::endpoint,
    invalid,
};

pub(in super::super) fn xicmp(settings: &Value) -> Result<TypedMessage> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Settings {
        #[serde(alias = "DGRAM")]
        dgram: bool,
        #[serde(alias = "IPs")]
        ips: Vec<String>,
    }
    let c: Settings = decode(settings)?;
    if c.ips.len() > 4096 {
        return Err(invalid("too many xicmp addresses"));
    }
    for ip in &c.ips {
        ip.parse::<IpAddr>().map_err(invalid)?;
    }
    Ok(TypedMessage::pack(&xicmp::Config {
        dgram: c.dgram,
        i_ps: c.ips,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    domains: Vec<Domain>,
    resolvers: Vec<Resolver>,
    extra_poll: i32,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Domain {
    names: Vec<String>,
    len_limit: i32,
    label_limit: i32,
    types: Vec<i32>,
    edns0: i32,
    alphabet: String,
}

impl Domain {
    fn expand(mut self, out: &mut Vec<xdns::DomainProto>) -> Result<()> {
        if self.len_limit == 0 {
            self.len_limit = 255;
        }
        if self.label_limit == 0 {
            self.label_limit = 63;
        }
        if !(1..=255).contains(&self.len_limit)
            || !(1..=63).contains(&self.label_limit)
            || !matches!(self.edns0, 0 | 512..=4096)
            || self.types.len() > 256
            || self.types.iter().any(|t| !matches!(t, 1 | 5 | 16 | 28))
        {
            return Err(invalid("invalid xdns domain limits or question types"));
        }
        if !self.alphabet.is_empty() {
            let mut letters = self.alphabet.to_ascii_lowercase().into_bytes();
            letters.sort_unstable();
            if letters.len() != 32
                || !letters.iter().all(u8::is_ascii_alphanumeric)
                || letters.windows(2).any(|p| p[0] == p[1])
            {
                return Err(invalid("invalid xdns base32 alphabet"));
            }
        }
        for name in self.names {
            let ascii = idna::domain_to_ascii(&name).map_err(invalid)?;
            let suffix = ascii.trim_matches('.');
            // The largest mandatory uplink header (poll) is 17 bytes,
            // i.e. 28 unpadded base32 digits plus their label lengths.
            if ascii.contains("..")
                || suffix.is_empty()
                || suffix.split('.').any(|s| s.len() > 63)
                || suffix.len() + 2 + 28 + 28_usize.div_ceil(self.label_limit as usize)
                    > self.len_limit as usize
                || out.len() >= 256
            {
                return Err(invalid("invalid xdns domain or insufficient name capacity"));
            }
            out.push(xdns::DomainProto {
                name,
                len_limit: self.len_limit,
                label_limit: self.label_limit,
                types: self.types.clone(),
                edns0: self.edns0,
                alphabet: self.alphabet.clone(),
            });
        }
        Ok(())
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Resolver {
    addrs: Vec<String>,
    worker: i32,
    tls_config: Option<Tls>,
    quic_config: Option<Quic>,
}

impl Resolver {
    fn expand(
        self,
        platform: &PlatformEnv,
        env: &mut HashMap<String, String>,
        out: &mut Vec<xdns::ResolverProto>,
    ) -> Result<()> {
        let worker = if self.worker == 0 { 32 } else { self.worker };
        let tls_config = self
            .tls_config
            .map(|tls| tls.build("", platform))
            .transpose()?;
        let quic_config = self.quic_config.map(|q| q.build(env)).transpose()?;
        if quic_config
            .as_ref()
            .is_some_and(|q| q.congestion == "brutal")
        {
            return Err(invalid("xdns: brutal is only for Hysteria"));
        }
        for addr in self.addrs {
            let (scheme, rest) = addr.split_once("://").unwrap_or(("udp", &addr));
            let scheme = scheme.to_ascii_lowercase();
            let https = scheme == "https";
            if !matches!(scheme.as_str(), "tcp" | "udp" | "https")
                || !(1..=256).contains(&worker)
                || out.len() >= 64
            {
                return Err(invalid("invalid xdns resolver protocol or worker count"));
            }
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let (host, port) = endpoint(authority, if https { 443 } else { 53 })?;
            let addr = if https {
                format!("https://{rest}")
            } else if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            out.push(xdns::ResolverProto {
                r#type: scheme,
                addr,
                worker,
                tls_config: tls_config.clone(),
                quic_config: quic_config.clone(),
            });
        }
        Ok(())
    }
}

pub(in super::super) fn xdns(
    settings: &Value,
    platform: &PlatformEnv,
    env: &mut HashMap<String, String>,
) -> Result<TypedMessage> {
    let c: Settings = decode(settings)?;
    if !(0..=3).contains(&c.extra_poll) {
        return Err(invalid("xdns extraPoll must be 0..3"));
    }
    let mut config = xdns::Config {
        extra_poll: c.extra_poll,
        ..Default::default()
    };
    for domain in c.domains {
        domain.expand(&mut config.domains)?;
    }
    for resolver in c.resolvers {
        resolver.expand(platform, env, &mut config.resolvers)?;
    }
    if config
        .resolvers
        .iter()
        .map(|r| if r.r#type == "udp" { 1 } else { r.worker })
        .sum::<i32>()
        > 512
    {
        return Err(invalid("too many xdns resolver workers"));
    }
    Ok(TypedMessage::pack(&config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dns_and_icmp_go_fields() {
        let env = PlatformEnv::default();
        let cfg: xdns::Config = xdns(&json!({
            "domains":[{"names":["a.io","пример.рф"],"edns0":1232}],
            "resolvers":[{"addrs":["dns.test","tcp://[::1]:54"]},
              {"addrs":["https://dns.test/query"],"worker":2,"tlsConfig":{"serverName":"dns.test"},"quicConfig":{"congestion":"bbr"}}],
            "extraPoll":2
        }), &env, &mut Default::default()).unwrap().unpack().unwrap();
        assert_eq!(cfg.domains.len(), 2);
        assert_eq!(
            (cfg.domains[0].len_limit, cfg.domains[0].label_limit),
            (255, 63)
        );
        assert_eq!(cfg.domains[1].name, "пример.рф");
        assert_eq!(cfg.resolvers[0].addr, "dns.test:53");
        assert_eq!(cfg.resolvers[1].addr, "[::1]:54");
        assert_eq!(cfg.resolvers[0].worker, 32);
        assert_eq!(
            cfg.resolvers[2].tls_config.as_ref().unwrap().server_name,
            "dns.test"
        );
        assert_eq!(
            cfg.resolvers[2].quic_config.as_ref().unwrap().congestion,
            "bbr"
        );
        for bad in [
            json!({"extraPoll":4}),
            json!({"domains":[{"names":["a..b"]}]}),
            json!({"domains":[{"names":["x"],"lenLimit":31}]}),
            json!({"resolvers":[{"addrs":["dot://dns"]}]}),
        ] {
            assert!(xdns(&bad, &env, &mut Default::default()).is_err());
        }
        let cfg: xicmp::Config = xicmp(&json!({"ips":["::1","127.0.0.1"],"dgram":true}))
            .unwrap()
            .unpack()
            .unwrap();
        assert!(cfg.dgram);
        assert_eq!(cfg.i_ps.len(), 2);
        assert!(xicmp(&json!({"ips":["localhost"]})).is_err());
    }
}
