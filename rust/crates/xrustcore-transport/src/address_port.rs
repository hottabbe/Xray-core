use xrustcore_dns::{
    lookup_system_records,
    wire::{RecordClass, RecordData, RecordType},
};
use xrustcore_net::{Address, Destination, Port};
use xrustcore_proto::xray::transport::internet::AddressPortStrategy;

pub(crate) async fn lookup(
    destination: &Destination,
    strategy: AddressPortStrategy,
) -> Option<Destination> {
    use AddressPortStrategy::{
        SrvAddressOnly, SrvPortAndAddress, SrvPortOnly, TxtAddressOnly, TxtPortAndAddress,
        TxtPortOnly,
    };
    let Address::Domain(host) = &destination.address else {
        return None;
    };
    let query = match strategy {
        AddressPortStrategy::None => return None,
        SrvPortOnly | SrvAddressOnly | SrvPortAndAddress => {
            let mut labels = host.splitn(3, '.');
            labels.next()?.strip_prefix('_')?;
            labels.next()?.strip_prefix('_')?;
            labels.next()?;
            RecordType::SRV
        }
        TxtPortOnly | TxtAddressOnly | TxtPortAndAddress => RecordType::TXT,
    };
    let reply = lookup_system_records(host, query).await.ok()?;
    let records = reply
        .answers
        .into_iter()
        .filter(|record| record.class == RecordClass::IN)
        .map(|record| record.data);
    let (address, port) = if query == RecordType::SRV {
        srv_target(records)?
    } else {
        records.filter_map(txt_target).next()?
    };
    let mut resolved = destination.clone();
    if matches!(
        strategy,
        SrvAddressOnly | SrvPortAndAddress | TxtAddressOnly | TxtPortAndAddress
    ) {
        resolved.address = address;
    }
    if rewrites_port(strategy) {
        resolved.port = port;
    }
    Some(resolved)
}

pub(crate) fn rewrites_port(strategy: AddressPortStrategy) -> bool {
    use AddressPortStrategy::*;
    matches!(
        strategy,
        SrvPortOnly | SrvPortAndAddress | TxtPortOnly | TxtPortAndAddress
    )
}

fn srv_target(records: impl Iterator<Item = RecordData>) -> Option<(Address, Port)> {
    let mut servers: Vec<_> = records
        .filter_map(|record| match record {
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } if target.as_str() != "." => Some((priority, weight, port, target)),
            _ => None,
        })
        .collect();
    let highest = servers.iter().map(|(priority, ..)| *priority).min()?;
    servers.retain(|(priority, ..)| *priority == highest);
    let total: u64 = servers
        .iter()
        .map(|(_, weight, ..)| u64::from(*weight))
        .sum();
    let (_, _, port, target) = if total == 0 {
        &servers[0]
    } else {
        let mut pick = fastrand::u64(0..total);
        servers.iter().find(|(_, weight, ..)| {
            let weight = u64::from(*weight);
            let chosen = pick < weight;
            pick = pick.saturating_sub(weight);
            chosen
        })?
    };
    Some((Address::parse_host(target.as_str()).ok()?, Port::new(*port)))
}

fn txt_target(record: RecordData) -> Option<(Address, Port)> {
    let RecordData::Txt(strings) = record else {
        return None;
    };
    let bytes = strings.concat();
    let text = std::str::from_utf8(&bytes).ok()?;
    let (host, port) = text.rsplit_once(':')?;
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return None;
    }
    Some((Address::parse_host(host).ok()?, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_joins_strings_and_requires_host_port() {
        let record = RecordData::Txt(vec![b"[::1]".to_vec(), b":8443".to_vec()]);
        assert_eq!(
            txt_target(record),
            Some((
                Address::Ipv6(std::net::Ipv6Addr::LOCALHOST),
                Port::new(8443)
            ))
        );
        for value in ["::1:443", "example.com", "example.com:65536"] {
            assert!(txt_target(RecordData::Txt(vec![value.as_bytes().to_vec()])).is_none());
        }
    }

    #[test]
    fn srv_prefers_lowest_priority_then_weight() {
        let record = |priority, weight, port| RecordData::Srv {
            priority,
            weight,
            port,
            target: "target.example.".parse().unwrap(),
        };
        let (_, port) =
            srv_target([record(2, 100, 1), record(1, 0, 2), record(1, 1, 3)].into_iter()).unwrap();
        assert_eq!(port.get(), 3);
    }

    #[test]
    fn bootstrap_port_is_used_unless_dns_rewrites_it() {
        use std::sync::Arc;

        use xrustcore_proto::xray::transport::internet::SocketConfig;
        use xrustcore_session::CancellationToken;

        use crate::{DialContext, MemoryStreamConfig, stream::SocketEndpoint};

        for (strategy, expected) in [
            (AddressPortStrategy::SrvAddressOnly, 8443),
            (AddressPortStrategy::SrvPortAndAddress, 443),
        ] {
            let mut ctx = DialContext::new(
                "_proxy._tcp.example.com:443".parse().unwrap(),
                Arc::new(MemoryStreamConfig {
                    sockopt: Some(SocketConfig {
                        address_port_strategy: strategy.into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                CancellationToken::new(),
            );
            ctx.socket_endpoint = Some(SocketEndpoint::Rewritten(
                "backend.example.com:443".parse().unwrap(),
            ));
            ctx.set_dial_port(Port::new(8443));
            assert_eq!(ctx.socket_endpoint().port, Port::new(expected));
            assert_eq!(ctx.destination.port, Port::new(8443));
        }
    }
}
