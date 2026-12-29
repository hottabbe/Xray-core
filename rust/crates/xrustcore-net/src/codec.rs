use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Address, AddressError, Port, parse_ip, valid_domain};

/// Address and big-endian port encodings shared by multiple Xray protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressCodec {
    /// SOCKS-style type/address followed by the port (tags 1, 3, 4).
    Socks,
    /// VLESS/VMess-style port followed by type/address (tags 1, 2, 3).
    Xray,
}

impl AddressCodec {
    fn domain_tag(self) -> u8 {
        match self {
            Self::Socks => 3,
            Self::Xray => 2,
        }
    }

    fn ipv6_tag(self) -> u8 {
        match self {
            Self::Socks => 4,
            Self::Xray => 3,
        }
    }

    /// Appends a complete field, leaving `output` unchanged on validation failure.
    pub fn encode(
        self,
        address: &Address,
        port: Port,
        output: &mut Vec<u8>,
    ) -> Result<(), AddressError> {
        let ipv4;
        let ipv6;
        let (tag, domain_len, bytes): (u8, Option<u8>, &[u8]) = match address {
            Address::Ipv4(ip) => {
                ipv4 = ip.octets();
                (1, None, &ipv4)
            }
            Address::Ipv6(ip) => {
                if let Some(ip) = ip.to_ipv4_mapped() {
                    ipv4 = ip.octets();
                    (1, None, &ipv4)
                } else {
                    ipv6 = ip.octets();
                    (self.ipv6_tag(), None, &ipv6)
                }
            }
            Address::Domain(domain) => {
                let len = u8::try_from(domain.len()).map_err(|_| AddressError::DomainLength)?;
                if !valid_domain(domain) {
                    return Err(AddressError::Address);
                }
                (self.domain_tag(), Some(len), domain.as_bytes())
            }
            Address::Unix(_) => return Err(AddressError::Family),
        };
        let port = port.get().to_be_bytes();
        if self == Self::Xray {
            output.extend_from_slice(&port);
        }
        output.push(tag);
        output.extend(domain_len);
        output.extend_from_slice(bytes);
        if self == Self::Socks {
            output.extend_from_slice(&port);
        }
        Ok(())
    }

    /// Decodes one field, returning the host, port and number of bytes consumed.
    /// Trailing bytes belong to the caller.
    pub fn decode(self, input: &[u8]) -> Result<(Address, Port, usize), AddressError> {
        let mut rest = input;
        let (address, port) = match self {
            Self::Socks => {
                let address = self.decode_address(&mut rest)?;
                (address, read_port(&mut rest)?)
            }
            Self::Xray => {
                let port = read_port(&mut rest)?;
                (self.decode_address(&mut rest)?, port)
            }
        };
        Ok((address, port, input.len() - rest.len()))
    }

    fn decode_address(self, input: &mut &[u8]) -> Result<Address, AddressError> {
        let &[tag] = take_array(input)?;
        if tag == 1 {
            return Ok(Address::Ipv4(Ipv4Addr::from(*take_array::<4>(input)?)));
        }
        if tag == self.ipv6_tag() {
            return Ok(Address::from(IpAddr::V6(Ipv6Addr::from(
                *take_array::<16>(input)?,
            ))));
        }
        if tag != self.domain_tag() {
            return Err(AddressError::Type(tag));
        }
        let &[len] = take_array(input)?;
        let (bytes, rest) = input
            .split_at_checked(len.into())
            .ok_or(AddressError::Truncated)?;
        *input = rest;
        let domain = std::str::from_utf8(bytes).map_err(|_| AddressError::Address)?;
        // Go treats numeric or bracketed IP literals in the domain field as IPs.
        if matches!(bytes.first(), Some(b'[' | b'0'..=b'9'))
            && let Some(ip) = parse_ip(domain.trim())
        {
            return Ok(ip);
        }
        if !valid_domain(domain) {
            return Err(AddressError::Address);
        }
        Ok(Address::Domain(domain.to_owned()))
    }
}

fn read_port(input: &mut &[u8]) -> Result<Port, AddressError> {
    Ok(Port::new(u16::from_be_bytes(*take_array::<2>(input)?)))
}

fn take_array<'a, const N: usize>(input: &mut &'a [u8]) -> Result<&'a [u8; N], AddressError> {
    let (bytes, rest) = input.split_first_chunk().ok_or(AddressError::Truncated)?;
    *input = rest;
    Ok(bytes)
}
