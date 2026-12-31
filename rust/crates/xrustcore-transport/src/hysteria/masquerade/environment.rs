//! ProxyFromEnvironment, evaluated for the configured target before rewriting
//! Host. Unix origins bypass this entirely.

use std::{env, io, net::IpAddr, sync::Arc, time::Duration};

use http::{HeaderValue, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{BoxStream, MemoryStreamConfig, tls_config};

pub(super) struct Proxy {
    pub destination: Destination,
    pub tls: Option<Arc<MemoryStreamConfig>>,
    pub authorization: Option<HeaderValue>,
    pub cgi: bool,
}

fn variable(key: &str) -> String {
    [key.to_owned(), key.to_ascii_lowercase()]
        .into_iter()
        .find_map(|k| env::var(k).ok().filter(|v| !v.is_empty()))
        .unwrap_or_default()
}

impl Proxy {
    pub(super) fn from_environment(
        host: &str,
        port: u16,
        secure: bool,
        insecure: bool,
    ) -> Option<Self> {
        let value = variable(if secure { "HTTPS_PROXY" } else { "HTTP_PROXY" });
        if value.is_empty() {
            return None;
        }
        let cgi = !secure && env::var("REQUEST_METHOD").is_ok_and(|s| !s.is_empty());
        if !cgi && bypass(&variable("NO_PROXY"), host, port) {
            return None;
        }
        let url: Uri = if value.contains("://") {
            value
        } else {
            format!("http://{value}")
        }
        .parse()
        .ok()?;
        let tls = match url.scheme_str()? {
            "https" => Some(tls_config(insecure, false)),
            "http" => None,
            _ => return None,
        };
        let address = Address::parse_host(url.host()?).ok()?;
        let port = url
            .port_u16()
            .unwrap_or(if tls.is_some() { 443 } else { 80 });
        let destination = Destination::new(Network::Tcp, address, Port::new(port)).ok()?;
        let authorization = if let Some((info, _)) = url.authority()?.as_str().rsplit_once('@') {
            let mut plain: Vec<_> = percent_encoding::percent_decode_str(info).collect();
            if !info.contains(':') {
                plain.push(b':');
            }
            let mut header: HeaderValue = format!("Basic {}", data_encoding::BASE64.encode(&plain))
                .parse()
                .ok()?;
            header.set_sensitive(true);
            Some(header)
        } else {
            None
        };
        Some(Self {
            destination,
            tls,
            authorization,
            cgi,
        })
    }

    pub(super) async fn tunnel(
        &self,
        socket: &mut BoxStream,
        target: &Destination,
    ) -> io::Result<()> {
        let authority = format!("{}:{}", target.address, target.port.get());
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Go-http-client/1.1\r\n"
        );
        if let Some(auth) = &self.authorization {
            request.push_str("Proxy-Authorization: ");
            request.push_str(auth.to_str().map_err(io::Error::other)?);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        tokio::time::timeout(Duration::from_secs(60), async {
            socket.write_all(request.as_bytes()).await?;
            socket.flush().await?;
            let mut bytes = Vec::new();
            let mut block = [0; 4096];
            loop {
                let n = socket.read(&mut block).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let start = bytes.len().saturating_sub(3);
                bytes.extend_from_slice(&block[..n]);
                if bytes.len() > 10 << 20 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if bytes[start..].windows(4).any(|s| s == b"\r\n\r\n") {
                    break;
                }
            }
            let mut fields = [httparse::EMPTY_HEADER; 128];
            let mut response = httparse::Response::new(&mut fields);
            if !response
                .parse(&bytes)
                .map_err(io::Error::other)?
                .is_complete()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if response.code != Some(200) {
                return Err(io::Error::other(
                    response.reason.unwrap_or("proxy CONNECT failed").to_owned(),
                ));
            }
            Ok(())
        })
        .await?
    }
}

fn bypass(list: &str, host: &str, port: u16) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if host == "localhost" || ip.is_some_and(|ip| ip.is_loopback()) {
        return true;
    }
    let port = port.to_string();
    list.split(',').any(|entry| {
        let entry = entry.trim().to_lowercase();
        if entry == "*" {
            return true;
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            return match (ip, network.parse::<IpAddr>(), prefix.parse::<u32>()) {
                (Some(IpAddr::V4(a)), Ok(IpAddr::V4(b)), Ok(n)) => {
                    (u32::from(a) ^ u32::from(b)).leading_zeros() >= n
                }
                (Some(IpAddr::V6(a)), Ok(IpAddr::V6(b)), Ok(n)) => {
                    (u128::from(a) ^ u128::from(b)).leading_zeros() >= n
                }
                _ => false,
            };
        }
        let pattern = match entry.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                if !p.is_empty() && p != port {
                    return false;
                }
                h.trim_matches(['[', ']'])
            }
            _ => &entry,
        };
        if let Ok(addr) = pattern.parse::<IpAddr>() {
            return Some(addr.to_canonical()) == ip;
        }
        if ip.is_some() || pattern.is_empty() {
            return false;
        }
        let pattern = pattern
            .strip_prefix("*.")
            .map_or(pattern, |_| &pattern[1..]);
        let domain = pattern.strip_prefix('.').unwrap_or(pattern);
        let domain = idna::domain_to_ascii(domain).unwrap_or_else(|_| domain.to_owned());
        (!pattern.starts_with('.') && domain == host)
            || host
                .strip_suffix(&domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_proxy_matches_canonical_addresses() {
        let list =
            "EXAMPLE.com:443, .local,*.org, 10.1.0.0/16,2001:db8::/32,[fe80::1]:81,192.0.2.1";
        for (host, port, expected) in [
            ("localhost", 81, true),
            ("127.0.0.2", 80, true),
            ("[::1]", 443, true),
            ("example.com", 443, true),
            ("example.com", 80, false),
            ("a.example.com", 443, true),
            ("notexample.com", 443, false),
            ("x.local", 80, true),
            ("local", 80, false),
            ("example.org", 80, true),
            ("org", 80, false),
            ("10.1.255.1", 80, true),
            ("10.11.0.1", 80, false),
            ("[2001:db8::1]", 443, true),
            ("[fe80::1]", 81, true),
            ("[fe80::1]", 80, false),
            ("192.0.2.1", 21, true),
        ] {
            assert_eq!(bypass(list, host, port), expected, "{host}:{port}");
        }
        assert!(bypass("*", "arbitrary.invalid", 80));
    }
}
