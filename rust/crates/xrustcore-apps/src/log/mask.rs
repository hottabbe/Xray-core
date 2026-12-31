use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

/// The number of unmasked bits for each IP family. Domain names are preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpMask {
    ipv4: u8,
    ipv6: u8,
}

impl Default for IpMask {
    fn default() -> Self {
        Self {
            ipv4: 32,
            ipv6: 128,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "invalid IP mask: use half, quarter, full, or /IPv4-bits+/IPv6-bits (IPv4 in whole octets)"
)]
pub struct InvalidIpMask;

impl FromStr for IpMask {
    type Err = InvalidIpMask;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "" => Ok(Self::default()),
            "half" => Self::new(16, 32),
            "quarter" => Self::new(8, 16),
            "full" => Self::new(0, 0),
            _ => {
                let (ipv4, ipv6) = value.split_once('+').unwrap_or((value, ""));
                let bits = |part: &str| {
                    if part.is_empty() {
                        Ok(0)
                    } else {
                        part.strip_prefix('/')
                            .unwrap_or(part)
                            .parse()
                            .map_err(|_| InvalidIpMask)
                    }
                };
                Self::new(bits(ipv4)?, bits(ipv6)?)
            }
        }
    }
}

impl IpMask {
    pub fn new(ipv4: u8, ipv6: u8) -> Result<Self, InvalidIpMask> {
        if ipv4 > 32 || !ipv4.is_multiple_of(8) || ipv6 > 128 {
            return Err(InvalidIpMask);
        }
        Ok(Self { ipv4, ipv6 })
    }

    /// Masks a typed IP using Xray-style IPv4 wildcards or an IPv6 prefix.
    pub fn mask_ip(self, address: IpAddr) -> String {
        match address {
            IpAddr::V4(_) if self.ipv4 == 0 => "[Masked IPv4]".to_owned(),
            IpAddr::V6(_) if self.ipv6 == 0 => "Masked IPv6".to_owned(),
            IpAddr::V4(address) if self.ipv4 < 32 => {
                let octets = address.octets();
                let mut parts = [
                    "*".to_owned(),
                    "*".to_owned(),
                    "*".to_owned(),
                    "*".to_owned(),
                ];
                for (part, octet) in parts
                    .iter_mut()
                    .zip(octets)
                    .take(usize::from(self.ipv4 / 8))
                {
                    *part = octet.to_string();
                }
                parts.join(".")
            }
            IpAddr::V6(address) if self.ipv6 < 128 => {
                let shift = 128 - self.ipv6;
                let prefix = std::net::Ipv6Addr::from((u128::from(address) >> shift) << shift);
                format!("{prefix}/{}", self.ipv6)
            }
            _ => address.to_string(),
        }
    }

    /// Masks IP literals in log text, retaining domain names, ports and TCP/UDP
    /// prefixes. Brackets distinguish IPv6 endpoints from bare IPv6 addresses.
    pub fn mask_text(self, text: &str) -> Cow<'_, str> {
        if self == Self::default() {
            return Cow::Borrowed(text);
        }
        let mut output = String::with_capacity(text.len());
        let mut start = 0;
        for (index, ch) in text.char_indices() {
            if !ch.is_ascii()
                || ch.is_ascii_alphanumeric()
                || matches!(ch, '.' | ':' | '%' | '-' | '_')
            {
                continue;
            }
            self.write_token(&mut output, &text[start..index]);
            output.push(ch);
            start = index + ch.len_utf8();
        }
        self.write_token(&mut output, &text[start..]);
        Cow::Owned(output)
    }

    fn write_token(self, output: &mut String, token: &str) {
        let address = token.trim_end_matches('.');
        let endpoint = match address.split_once(':') {
            Some((prefix, rest))
                if prefix.eq_ignore_ascii_case("tcp") || prefix.eq_ignore_ascii_case("udp") =>
            {
                rest
            }
            _ => address,
        };
        let host = endpoint.split_once('%').map_or(endpoint, |(host, _)| host);
        let masked = match host.parse::<IpAddr>() {
            Ok(ip @ IpAddr::V6(_)) if self.ipv6 != 128 => Some((ip, host.len())),
            Ok(ip @ IpAddr::V4(_)) if self.ipv4 != 32 => Some((ip, host.len())),
            _ if self.ipv4 != 32 => endpoint.split_once(':').and_then(|(host, _)| {
                host.parse::<Ipv4Addr>()
                    .ok()
                    .map(|ip| (ip.into(), host.len()))
            }),
            _ => None,
        };
        if let Some((ip, length)) = masked {
            output.push_str(&address[..address.len() - endpoint.len()]);
            output.push_str(&self.mask_ip(ip));
            output.push_str(&token[address.len() - endpoint.len() + length..]);
        } else {
            output.push_str(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_ipv4_ipv6_and_leaves_domains() {
        let input =
            "tcp:11.45.1.4:443 [11:45:14:19:19:81:0::]:80 example.org 11.45.1.4.example.org.";
        for (mask, expected) in [
            ("", input),
            (
                "half",
                "tcp:11.45.*.*:443 [11:45::/32]:80 example.org 11.45.1.4.example.org.",
            ),
            (
                "/16+/64",
                "tcp:11.45.*.*:443 [11:45:14:19::/64]:80 example.org 11.45.1.4.example.org.",
            ),
            (
                "quarter",
                "tcp:11.*.*.*:443 [11::/16]:80 example.org 11.45.1.4.example.org.",
            ),
            (
                "full",
                "tcp:[Masked IPv4]:443 [Masked IPv6]:80 example.org 11.45.1.4.example.org.",
            ),
        ] {
            assert_eq!(mask.parse::<IpMask>().unwrap().mask_text(input), expected);
        }
        assert_eq!(
            "half"
                .parse::<IpMask>()
                .unwrap()
                .mask_text("mapped=::ffff:192.0.2.1 scope=[fe80::a%eth0]"),
            "mapped=::/32 scope=[fe80::/32%eth0]"
        );
    }

    #[test]
    fn rejects_invalid_prefixes_and_extra_parts() {
        for mask in ["/17", "/40", "/8+/129", "/8+/-1", "/8+/64+/8", "invalid"] {
            assert_eq!(mask.parse::<IpMask>(), Err(InvalidIpMask));
        }
    }
}
