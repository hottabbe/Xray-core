use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Weak,
};

use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;
use xrustcore_dns::DomainStrategy as Query;

use super::*;
use crate::dns::is_upstream_query;

pub(super) type Candidates = (PublicKey, Vec<SocketAddr>);

pub(super) fn socket(family: bool) -> io::Result<UdpSocket> {
    let bind = if family {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, None)?;
    if !family {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    UdpSocket::from_std(socket.into())
}

pub(super) async fn resolve(
    dispatcher: &Dispatcher,
    destination: &Destination,
    strategy: DomainStrategy,
) -> io::Result<Vec<SocketAddr>> {
    let port = destination.port.get();
    let name = match &destination.address {
        Address::Ipv4(ip) => return Ok(vec![SocketAddr::from((*ip, port))]),
        Address::Ipv6(ip) => return Ok(vec![SocketAddr::from((*ip, port))]),
        Address::Domain(name) => name,
        _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
    };
    use DomainStrategy::*;
    let preferred = match strategy {
        UseIp4 | ForceIp4 | UseIp46 | ForceIp46 => Query::UseIPv4,
        UseIp6 | ForceIp6 | UseIp64 | ForceIp64 => Query::UseIPv6,
        _ => Query::UseIP,
    };
    let mut addrs = Vec::new();
    if !is_upstream_query() {
        let answer = dispatcher.dns.resolve_ip_restricted(name, preferred).await;
        if let Ok(ips) = &answer {
            addrs.extend(ips.iter().map(|&ip| SocketAddr::new(ip, port)));
        }
        let secondary = match strategy {
            UseIp46 | ForceIp46 => Some(Query::UseIPv6),
            UseIp64 | ForceIp64 => Some(Query::UseIPv4),
            _ => None,
        };
        if let Some(query) = secondary
            && let Ok(ips) = dispatcher.dns.resolve_ip_restricted(name, query).await
        {
            addrs.extend(ips.into_iter().map(|ip| SocketAddr::new(ip, port)));
        }
        if addrs.is_empty()
            && matches!(
                strategy,
                ForceIp | ForceIp4 | ForceIp6 | ForceIp46 | ForceIp64
            )
        {
            return Err(answer.err().map_or_else(
                || io::Error::other("WireGuard endpoint DNS returned no addresses"),
                io::Error::other,
            ));
        }
    }
    if addrs.is_empty() {
        addrs.extend(tokio::net::lookup_host((name.as_str(), port)).await?);
        match strategy {
            UseIp4 => addrs.retain(SocketAddr::is_ipv4),
            UseIp6 => addrs.retain(SocketAddr::is_ipv6),
            UseIp46 => addrs.sort_by_key(SocketAddr::is_ipv6),
            UseIp64 => addrs.sort_by_key(SocketAddr::is_ipv4),
            _ => {}
        }
    }
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|addr| !addr.ip().is_unspecified() && seen.insert(*addr));
    addrs.truncate(8);
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "WireGuard endpoint DNS returned no usable address",
        ));
    }
    Ok(addrs)
}

pub(super) async fn refresh(
    dispatcher: Weak<Dispatcher>,
    domains: &[(PublicKey, Destination)],
    strategy: DomainStrategy,
    budget: Duration,
    updates: mpsc::Sender<Candidates>,
) {
    loop {
        sleep(Duration::from_secs(30)).await;
        for (key, destination) in domains {
            let Some(dispatcher) = dispatcher.upgrade() else {
                return;
            };
            if let Ok(Ok(addrs)) =
                timeout(budget, resolve(&dispatcher, destination, strategy)).await
                && updates.send((*key, addrs)).await.is_err()
            {
                return;
            }
        }
    }
}
