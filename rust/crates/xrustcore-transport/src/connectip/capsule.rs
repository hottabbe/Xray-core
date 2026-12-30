//! CONNECT-IP capsules (RFC 9484).

use std::{
    cmp::Ordering,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use super::{
    address::IpPrefix,
    varint::{self, VarIntError},
};

pub const CAPSULE_TYPE_DATAGRAM: u64 = 0;
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 1;
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 2;
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 3;

pub(crate) const MAX_ADDRESSES_PER_CAPSULE: usize = 8192;
pub(crate) const MAX_ROUTES_PER_CAPSULE: usize = 8192;
pub(crate) const MAX_CAPSULE_BODY: usize = 1 << 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CapsuleError {
    #[error("connect-ip: incomplete capsule")]
    Incomplete,
    #[error("connect-ip: {0}")]
    Protocol(String),
    #[error("connect-ip: capsule limit exceeded: {0}")]
    Limit(String),
    #[error("connect-ip: capsule body too large: {0}")]
    TooLarge(usize),
}

impl From<VarIntError> for CapsuleError {
    fn from(_: VarIntError) -> Self {
        Self::Protocol("malformed variable-length integer".into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub prefix: IpPrefix,
}

impl AssignedAddress {
    pub fn rejected(&self) -> bool {
        self.prefix.rejected()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressAssignCapsule {
    pub addresses: Vec<AssignedAddress>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressRequestCapsule {
    pub request_ids: Vec<u64>,
    pub prefixes: Vec<IpPrefix>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpRoute {
    pub start: IpAddr,
    pub end: IpAddr,
    pub protocol: u8,
}

impl IpRoute {
    pub fn new(start: IpAddr, end: IpAddr, protocol: u8) -> Self {
        Self {
            start,
            end,
            protocol,
        }
    }

    pub fn validate(&self) -> Result<(), CapsuleError> {
        if self.start.is_ipv4() != self.end.is_ipv4() {
            return Err(CapsuleError::Protocol(format!(
                "IP address range {}-{} mixes IP versions",
                self.start, self.end
            )));
        }
        if self.start > self.end {
            return Err(CapsuleError::Protocol(format!(
                "start IP {} is greater than end IP {}",
                self.start, self.end
            )));
        }
        Ok(())
    }

    pub fn prefixes(&self) -> Vec<IpPrefix> {
        super::iprange::range_to_prefixes(self.start, self.end)
    }
}

pub(crate) fn check_route_order(a: IpRoute, b: IpRoute) -> Result<(), CapsuleError> {
    let a_bits = if a.start.is_ipv4() { 32 } else { 128 };
    let b_bits = if b.start.is_ipv4() { 32 } else { 128 };
    match a_bits.cmp(&b_bits).then(a.protocol.cmp(&b.protocol)) {
        Ordering::Greater => Err(CapsuleError::Protocol(format!(
            "routes are not ordered by IP version and IP protocol: {}-{} (protocol {}) precedes {}-{} (protocol {})",
            a.start, a.end, a.protocol, b.start, b.end, b.protocol
        ))),
        Ordering::Equal if a.end >= b.start => Err(CapsuleError::Protocol(format!(
            "IP address ranges {}-{} and {}-{} (protocol {}) overlap or are not in ascending order",
            a.start, a.end, b.start, b.end, a.protocol
        ))),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteAdvertisementCapsule {
    pub routes: Vec<IpRoute>,
}

/// A decoded CONNECT-IP capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capsule {
    Datagram(Vec<u8>),
    AddressAssign(AddressAssignCapsule),
    AddressRequest(AddressRequestCapsule),
    RouteAdvertisement(RouteAdvertisementCapsule),
    Unknown { type_id: u64, payload: Vec<u8> },
}

impl Capsule {
    pub fn type_id(&self) -> u64 {
        match self {
            Self::Datagram(_) => CAPSULE_TYPE_DATAGRAM,
            Self::AddressAssign(_) => CAPSULE_TYPE_ADDRESS_ASSIGN,
            Self::AddressRequest(_) => CAPSULE_TYPE_ADDRESS_REQUEST,
            Self::RouteAdvertisement(_) => CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
            Self::Unknown { type_id, .. } => *type_id,
        }
    }

    /// Serialize this capsule including its type and length varints.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CapsuleError> {
        match self {
            Self::Datagram(data) => encode_capsule(CAPSULE_TYPE_DATAGRAM, data, out)?,
            Self::AddressAssign(c) => {
                let mut body = Vec::new();
                encode_address_assign(c, &mut body)?;
                encode_capsule(CAPSULE_TYPE_ADDRESS_ASSIGN, &body, out)?;
            }
            Self::AddressRequest(c) => {
                let mut body = Vec::new();
                encode_address_request(c, &mut body)?;
                encode_capsule(CAPSULE_TYPE_ADDRESS_REQUEST, &body, out)?;
            }
            Self::RouteAdvertisement(c) => {
                let mut body = Vec::new();
                encode_route_advertisement(c, &mut body)?;
                encode_capsule(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &body, out)?;
            }
            Self::Unknown { type_id, payload } => encode_capsule(*type_id, payload, out)?,
        }
        Ok(())
    }

    pub fn encoded(&self) -> Result<Vec<u8>, CapsuleError> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }
}

fn encode_capsule(type_id: u64, payload: &[u8], out: &mut Vec<u8>) -> Result<(), CapsuleError> {
    varint::push(out, type_id)?;
    varint::push(out, payload.len() as u64)?;
    out.extend_from_slice(payload);
    Ok(())
}

fn push_prefix(prefix: IpPrefix, out: &mut Vec<u8>) {
    match prefix.addr() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.push(prefix.bits());
}

fn encode_address_assign(
    capsule: &AddressAssignCapsule,
    out: &mut Vec<u8>,
) -> Result<(), CapsuleError> {
    if capsule.addresses.len() > MAX_ADDRESSES_PER_CAPSULE {
        return Err(CapsuleError::Limit(format!(
            "ADDRESS_ASSIGN capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
        )));
    }
    for assigned in &capsule.addresses {
        varint::push(out, assigned.request_id)?;
        push_prefix(assigned.prefix, out);
    }
    Ok(())
}

fn encode_address_request(
    capsule: &AddressRequestCapsule,
    out: &mut Vec<u8>,
) -> Result<(), CapsuleError> {
    if capsule.prefixes.len() > MAX_ADDRESSES_PER_CAPSULE {
        return Err(CapsuleError::Limit(format!(
            "ADDRESS_REQUEST capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
        )));
    }
    if capsule.prefixes.len() != capsule.request_ids.len() {
        return Err(CapsuleError::Protocol(
            "ADDRESS_REQUEST request ID and prefix counts differ".into(),
        ));
    }
    for (id, prefix) in capsule.request_ids.iter().zip(&capsule.prefixes) {
        varint::push(out, *id)?;
        push_prefix(*prefix, out);
    }
    Ok(())
}

fn encode_route_advertisement(
    capsule: &RouteAdvertisementCapsule,
    out: &mut Vec<u8>,
) -> Result<(), CapsuleError> {
    if capsule.routes.len() > MAX_ROUTES_PER_CAPSULE {
        return Err(CapsuleError::Limit(format!(
            "ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {MAX_ROUTES_PER_CAPSULE})"
        )));
    }
    for (i, route) in capsule.routes.iter().enumerate() {
        route.validate()?;
        if i > 0 {
            check_route_order(capsule.routes[i - 1], *route)?;
        }
        match route.start {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        match route.end {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
        out.push(route.protocol);
    }
    Ok(())
}

fn parse_prefix(reader: &mut &[u8]) -> Result<IpPrefix, CapsuleError> {
    let version = *reader.first().ok_or(CapsuleError::Incomplete)?;
    *reader = &reader[1..];
    let (addr, bit_len) = match version {
        4 => {
            let octets: [u8; 4] = reader
                .get(..4)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[4..];
            (IpAddr::V4(Ipv4Addr::from(octets)), 32u8)
        }
        6 => {
            let octets: [u8; 16] = reader
                .get(..16)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[16..];
            (IpAddr::V6(Ipv6Addr::from(octets)), 128u8)
        }
        other => {
            return Err(CapsuleError::Protocol(format!(
                "invalid IP version: {other}"
            )));
        }
    };
    let bits = *reader.first().ok_or(CapsuleError::Incomplete)?;
    *reader = &reader[1..];
    if bits > bit_len {
        return Err(CapsuleError::Protocol(format!(
            "prefix length {bits} exceeds IP address length ({bit_len})"
        )));
    }
    IpPrefix::new(addr, bits).ok_or_else(|| {
        CapsuleError::Protocol("lower bits not covered by prefix length are not all zero".into())
    })
}

pub fn parse_address_assign(body: &[u8]) -> Result<AddressAssignCapsule, CapsuleError> {
    let mut reader = body;
    let mut addresses = Vec::new();
    while !reader.is_empty() {
        if addresses.len() >= MAX_ADDRESSES_PER_CAPSULE {
            return Err(CapsuleError::Limit(format!(
                "ADDRESS_ASSIGN capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
            )));
        }
        let request_id = varint::read(&mut reader)?;
        let prefix = parse_prefix(&mut reader)?;
        addresses.push(AssignedAddress { request_id, prefix });
    }
    Ok(AddressAssignCapsule { addresses })
}

pub fn parse_address_request(body: &[u8]) -> Result<AddressRequestCapsule, CapsuleError> {
    if body.is_empty() {
        return Err(CapsuleError::Protocol(
            "ADDRESS_REQUEST capsule contains no addresses".into(),
        ));
    }
    let mut reader = body;
    let mut request_ids = Vec::new();
    let mut prefixes = Vec::new();
    while !reader.is_empty() {
        if prefixes.len() >= MAX_ADDRESSES_PER_CAPSULE {
            return Err(CapsuleError::Limit(format!(
                "ADDRESS_REQUEST capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
            )));
        }
        let id = varint::read(&mut reader)?;
        let prefix = parse_prefix(&mut reader)?;
        if id == 0 {
            return Err(CapsuleError::Protocol(
                "ADDRESS_REQUEST capsule contains a zero request ID".into(),
            ));
        }
        request_ids.push(id);
        prefixes.push(prefix);
    }
    Ok(AddressRequestCapsule {
        request_ids,
        prefixes,
    })
}

fn parse_ip_address_range(reader: &mut &[u8]) -> Result<IpRoute, CapsuleError> {
    let version = *reader.first().ok_or(CapsuleError::Incomplete)?;
    *reader = &reader[1..];
    let (start, end) = match version {
        4 => {
            let start: [u8; 4] = reader
                .get(..4)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[4..];
            let end: [u8; 4] = reader
                .get(..4)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[4..];
            (
                IpAddr::V4(Ipv4Addr::from(start)),
                IpAddr::V4(Ipv4Addr::from(end)),
            )
        }
        6 => {
            let start: [u8; 16] = reader
                .get(..16)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[16..];
            let end: [u8; 16] = reader
                .get(..16)
                .ok_or(CapsuleError::Incomplete)?
                .try_into()
                .map_err(|_| CapsuleError::Incomplete)?;
            *reader = &reader[16..];
            (
                IpAddr::V6(Ipv6Addr::from(start)),
                IpAddr::V6(Ipv6Addr::from(end)),
            )
        }
        other => {
            return Err(CapsuleError::Protocol(format!(
                "invalid IP version: {other}"
            )));
        }
    };
    if start > end {
        return Err(CapsuleError::Protocol(
            "start IP is greater than end IP".into(),
        ));
    }
    let protocol = *reader.first().ok_or(CapsuleError::Incomplete)?;
    *reader = &reader[1..];
    Ok(IpRoute {
        start,
        end,
        protocol,
    })
}

pub fn parse_route_advertisement(body: &[u8]) -> Result<RouteAdvertisementCapsule, CapsuleError> {
    let mut reader = body;
    let mut routes = Vec::new();
    while !reader.is_empty() {
        if routes.len() >= MAX_ROUTES_PER_CAPSULE {
            return Err(CapsuleError::Limit(format!(
                "ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {MAX_ROUTES_PER_CAPSULE})"
            )));
        }
        let route = parse_ip_address_range(&mut reader)?;
        if let Some(previous) = routes.last() {
            check_route_order(*previous, route)?;
        }
        routes.push(route);
    }
    Ok(RouteAdvertisementCapsule { routes })
}

/// Parse the capsule body once both type and length are known.
pub fn parse_capsule_body(
    type_id: u64,
    body: Vec<u8>,
    datagram_limit: usize,
) -> Result<Capsule, CapsuleError> {
    match type_id {
        CAPSULE_TYPE_DATAGRAM => {
            if body.len() > datagram_limit {
                return Err(CapsuleError::Protocol(format!(
                    "DATAGRAM capsule exceeds maximum size ({datagram_limit})"
                )));
            }
            Ok(Capsule::Datagram(body))
        }
        CAPSULE_TYPE_ADDRESS_ASSIGN => Ok(Capsule::AddressAssign(parse_address_assign(&body)?)),
        CAPSULE_TYPE_ADDRESS_REQUEST => Ok(Capsule::AddressRequest(parse_address_request(&body)?)),
        CAPSULE_TYPE_ROUTE_ADVERTISEMENT => Ok(Capsule::RouteAdvertisement(
            parse_route_advertisement(&body)?,
        )),
        other => Ok(Capsule::Unknown {
            type_id: other,
            payload: body,
        }),
    }
}

/// Parse one capsule from a byte slice. Returns the capsule and bytes consumed.
pub fn parse_capsule(data: &[u8]) -> Result<(Capsule, usize), CapsuleError> {
    let (type_id, type_len) = varint::decode(data)?.ok_or(CapsuleError::Incomplete)?;
    let mut offset = type_len;
    let Some(after_type) = data.get(offset..) else {
        return Err(CapsuleError::Incomplete);
    };
    let (length, len_len) = varint::decode(after_type)?.ok_or(CapsuleError::Incomplete)?;
    offset += len_len;
    let length = usize::try_from(length).map_err(|_| CapsuleError::TooLarge(usize::MAX))?;
    if length > MAX_CAPSULE_BODY && type_id != CAPSULE_TYPE_DATAGRAM {
        return Err(CapsuleError::TooLarge(length));
    }
    let datagram_limit = (std::mem::size_of::<u8>() + 65_535).min(MAX_CAPSULE_BODY);
    if type_id == CAPSULE_TYPE_DATAGRAM && length > datagram_limit {
        return Err(CapsuleError::Protocol(format!(
            "DATAGRAM capsule exceeds maximum size ({datagram_limit})"
        )));
    }
    let end = offset
        .checked_add(length)
        .ok_or(CapsuleError::TooLarge(length))?;
    let body = data
        .get(offset..end)
        .ok_or(CapsuleError::Incomplete)?
        .to_vec();
    let capsule = parse_capsule_body(type_id, body, datagram_limit)?;
    Ok((capsule, end))
}

impl fmt::Display for Capsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Datagram(data) => write!(f, "DATAGRAM({} bytes)", data.len()),
            Self::AddressAssign(c) => write!(f, "ADDRESS_ASSIGN({})", c.addresses.len()),
            Self::AddressRequest(c) => write!(f, "ADDRESS_REQUEST({})", c.prefixes.len()),
            Self::RouteAdvertisement(c) => {
                write!(f, "ROUTE_ADVERTISEMENT({})", c.routes.len())
            }
            Self::Unknown { type_id, payload } => {
                write!(f, "UNKNOWN({type_id}, {} bytes)", payload.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectip::address::IpPrefix;

    fn varint_vec(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        varint::push(&mut out, value).unwrap();
        out
    }

    #[test]
    fn address_assign_golden_and_roundtrip() {
        let mut a1 = varint_vec(1337);
        a1.extend_from_slice(&[4, 1, 2, 3, 0, 24]);
        let mut a2 = varint_vec(1338);
        a2.extend_from_slice(&[6]);
        a2.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        a2.push(128);
        let mut body = a1.clone();
        body.extend_from_slice(&a2);
        let mut wire = varint_vec(1);
        wire.extend(varint_vec(body.len() as u64));
        wire.extend_from_slice(&body);

        let (capsule, used) = parse_capsule(&wire).unwrap();
        assert_eq!(used, wire.len());
        let Capsule::AddressAssign(assign) = capsule else {
            panic!("wrong capsule");
        };
        assert_eq!(
            assign.addresses,
            vec![
                AssignedAddress {
                    request_id: 1337,
                    prefix: IpPrefix::parse("1.2.3.0/24").unwrap()
                },
                AssignedAddress {
                    request_id: 1338,
                    prefix: IpPrefix::parse("2001:db8::1/128").unwrap()
                }
            ]
        );
        assert_eq!(wire, Capsule::AddressAssign(assign).encoded().unwrap());
    }

    #[test]
    fn address_request_golden_and_limits() {
        let capsule = AddressRequestCapsule {
            request_ids: vec![1337, 1338],
            prefixes: vec![
                IpPrefix::parse("1.2.3.0/24").unwrap(),
                IpPrefix::parse("2001:db8::1/128").unwrap(),
            ],
        };
        let encoded = Capsule::AddressRequest(capsule.clone()).encoded().unwrap();
        let (parsed, used) = parse_capsule(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(parsed, Capsule::AddressRequest(capsule));

        let empty = [2, 0];
        assert!(
            parse_capsule(&empty)
                .unwrap_err()
                .to_string()
                .contains("contains no addresses")
        );
        let zero_id = [2, 7, 0, 4, 192, 0, 2, 1, 32];
        assert!(
            parse_capsule(&zero_id)
                .unwrap_err()
                .to_string()
                .contains("zero request ID")
        );
    }

    #[test]
    fn capsule_rejects_malformed_inputs_without_panicking() {
        for case in [
            &[][..],
            &[1][..],
            &[1, 5, 0, 0][..],
            &[1, 255, 255, 255, 255, 255, 255, 255, 255][..],
        ] {
            assert!(parse_capsule(case).is_err(), "{case:?}");
        }
        // Invalid IP version.
        let bad_version = [1, 7, 1, 5, 1, 2, 3, 4, 32];
        assert!(
            parse_capsule(&bad_version)
                .unwrap_err()
                .to_string()
                .contains("invalid IP version")
        );
        // Prefix length over address length.
        let bad_prefix = [1, 7, 1, 4, 1, 2, 3, 4, 33];
        assert!(
            parse_capsule(&bad_prefix)
                .unwrap_err()
                .to_string()
                .contains("exceeds IP address length")
        );
        // Unmasked prefix bits.
        let unmasked = [1, 7, 1, 4, 1, 2, 3, 4, 28];
        assert!(
            parse_capsule(&unmasked)
                .unwrap_err()
                .to_string()
                .contains("lower bits")
        );
        // Too many entries: 8192 fit, 8193 do not.
        let entry = [1u8, 4, 192, 0, 2, 1, 32];
        let mut body = entry.repeat(MAX_ADDRESSES_PER_CAPSULE);
        let mut wire = vec![1u8];
        varint::push(&mut wire, body.len() as u64).unwrap();
        wire.extend_from_slice(&body);
        assert!(parse_capsule(&wire).is_ok());
        body.extend_from_slice(&entry);
        let mut wire = vec![1u8];
        varint::push(&mut wire, body.len() as u64).unwrap();
        wire.extend_from_slice(&body);
        assert!(
            parse_capsule(&wire)
                .unwrap_err()
                .to_string()
                .contains("too many")
        );
    }

    #[test]
    fn route_advertisement_order_and_roundtrip() {
        let capsule = RouteAdvertisementCapsule {
            routes: vec![
                IpRoute::new(
                    "10.0.0.0".parse().unwrap(),
                    "10.0.0.255".parse().unwrap(),
                    0,
                ),
                IpRoute::new(
                    "10.1.0.0".parse().unwrap(),
                    "10.1.0.255".parse().unwrap(),
                    6,
                ),
                IpRoute::new(
                    "2001:db8::".parse().unwrap(),
                    "2001:db8::ff".parse().unwrap(),
                    17,
                ),
            ],
        };
        let encoded = Capsule::RouteAdvertisement(capsule.clone())
            .encoded()
            .unwrap();
        let (parsed, used) = parse_capsule(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(parsed, Capsule::RouteAdvertisement(capsule));

        let misordered = RouteAdvertisementCapsule {
            routes: vec![IpRoute::new(
                "192.0.2.2".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                0,
            )],
        };
        assert!(misordered.routes[0].validate().is_err());
        let overlap = RouteAdvertisementCapsule {
            routes: vec![
                IpRoute::new(
                    "10.0.0.0".parse().unwrap(),
                    "10.0.0.255".parse().unwrap(),
                    0,
                ),
                IpRoute::new(
                    "10.0.0.128".parse().unwrap(),
                    "10.0.1.0".parse().unwrap(),
                    0,
                ),
            ],
        };
        assert!(Capsule::RouteAdvertisement(overlap).encoded().is_err());
    }

    #[test]
    fn unknown_capsules_and_fuzz_like_truncations() {
        let unknown = Capsule::Unknown {
            type_id: 42,
            payload: b"foo".to_vec(),
        };
        let encoded = unknown.encoded().unwrap();
        assert_eq!(parse_capsule(&encoded).unwrap(), (unknown, encoded.len()));

        // Every proper prefix of a valid stream is either incomplete or
        // malformed, never a panic.
        let assign = AddressAssignCapsule {
            addresses: vec![AssignedAddress {
                request_id: 7,
                prefix: IpPrefix::parse("192.0.2.0/24").unwrap(),
            }],
        };
        let encoded = Capsule::AddressAssign(assign).encoded().unwrap();
        for i in 0..encoded.len() {
            assert!(parse_capsule(&encoded[..i]).is_err(), "prefix {i}");
        }
        // Binary bytes at many lengths never panic.
        let mut state = 0x1234_5678u32;
        for len in 0..256 {
            let mut data = vec![0u8; len];
            for byte in &mut data {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (state >> 24) as u8;
            }
            let _ = parse_capsule(&data);
        }
    }
}
