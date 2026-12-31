use std::{collections::HashMap, io, net::IpAddr, sync::Mutex, time::Duration};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout},
};
use xrustcore_dns::wire::{Header, Message, Name, RCode, RecordClass, RecordData, RecordType};
use xrustcore_proxy::ProxyError;
use xrustcore_util::fill_random;

use super::Link;

const CACHE_LIMIT: usize = 256;
const MAX_TTL: u32 = 300;

struct Cached {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<String, Cached>>);

/// Go's WireGuard resolver queries the absolute name (no search list or
/// ndots expansion) over the tunnel, including for the default DNS servers.
pub(super) async fn resolve(link: &Link, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if let Some(addresses) = link
        .dns_cache
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&domain)
        .filter(|entry| entry.expires > Instant::now())
        .map(|entry| entry.addresses.clone())
    {
        return Ok(addresses);
    }
    let mut queries = FuturesUnordered::new();
    for &server in link
        .dns
        .iter()
        .filter(|&&ip| link.config.source_for(ip).is_ok())
    {
        for (v4, kind) in [(true, RecordType::A), (false, RecordType::AAAA)] {
            if link
                .config
                .local_addresses
                .iter()
                .any(|prefix| prefix.address().is_ipv4() == v4)
            {
                queries.push(timeout(
                    Duration::from_secs(3),
                    query(link, server, &domain, kind),
                ));
            }
        }
    }
    let mut last_error = None;
    while let Some(result) = queries.next().await {
        match result {
            Ok(Ok((ips, ttl))) => {
                let reachable: Vec<_> = ips
                    .into_iter()
                    .filter(|&ip| link.config.source_for(ip).is_ok())
                    .collect();
                if !reachable.is_empty() {
                    drop(queries);
                    if ttl > 0 {
                        let now = Instant::now();
                        let mut cache = link.dns_cache.0.lock().unwrap_or_else(|e| e.into_inner());
                        cache.retain(|_, entry| entry.expires > now);
                        if cache.len() < CACHE_LIMIT {
                            cache.insert(
                                domain,
                                Cached {
                                    addresses: reachable.clone(),
                                    expires: now + Duration::from_secs(u64::from(ttl)),
                                },
                            );
                        }
                    }
                    return Ok(reachable);
                }
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => last_error = Some(ProxyError::Timeout("WireGuard remoteDNS query")),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::other("WireGuard remoteDNS returned no reachable address").into()
    }))
}

async fn query(
    link: &Link,
    server: IpAddr,
    domain: &str,
    kind: RecordType,
) -> Result<(Vec<IpAddr>, u32), ProxyError> {
    let mut request = Message::query(domain, kind).map_err(io::Error::other)?;
    let mut id = [0; 2];
    fill_random(&mut id).map_err(io::Error::other)?;
    request.header.id = u16::from_be_bytes(id);
    let wire = request.to_bytes().map_err(io::Error::other)?;
    let endpoint = (server, 53).into();
    let socket = link.dial_udp(endpoint).await?;
    socket.send(&wire).await?;
    let mut buffer = vec![0; super::PACKET_SIZE];
    loop {
        let (len, _) = socket.recv(&mut buffer).await?;
        let response = &buffer[..len];
        if response.get(..2) != Some(&id) {
            continue;
        }
        if response.get(2).is_some_and(|&flags| {
            let mask = ((Header::RESPONSE | Header::TRUNCATED) >> 8) as u8;
            flags & mask == mask
        }) {
            let mut stream = link.dial_tcp(endpoint).await?;
            stream.write_u16(wire.len() as u16).await?;
            stream.write_all(&wire).await?;
            let len = stream.read_u16().await?;
            let mut bytes = vec![0; usize::from(len)];
            stream.read_exact(&mut bytes).await?;
            return addresses(&request, &bytes, kind);
        }
        return addresses(&request, response, kind);
    }
}

fn addresses(
    request: &Message,
    bytes: &[u8],
    kind: RecordType,
) -> Result<(Vec<IpAddr>, u32), ProxyError> {
    let response = Message::parse(bytes).map_err(io::Error::other)?;
    if response.header.id != request.header.id
        || !response.header.is_response()
        || response.header.is_truncated()
        || response.header.opcode() != request.header.opcode()
        || response.questions != request.questions
    {
        return Err(io::Error::other("invalid WireGuard remoteDNS response").into());
    }
    if response.rcode() != RCode::NO_ERROR {
        return Err(
            io::Error::other(format!("WireGuard remoteDNS error: {:?}", response.rcode())).into(),
        );
    }
    let mut name: &Name = &request.questions[0].name;
    let mut ttl = MAX_TTL;
    for _ in 0..8 {
        let mut next = None;
        let mut ips = Vec::new();
        for answer in response
            .answers
            .iter()
            .filter(|r| r.name == *name && r.class == RecordClass::IN)
        {
            match &answer.data {
                RecordData::A(ip) if kind == RecordType::A => {
                    ips.push((*ip).into());
                    ttl = ttl.min(answer.ttl);
                }
                RecordData::Aaaa(ip) if kind == RecordType::AAAA => {
                    ips.push((*ip).into());
                    ttl = ttl.min(answer.ttl);
                }
                RecordData::Cname(target) => {
                    next = Some(target);
                    ttl = ttl.min(answer.ttl);
                }
                _ => {}
            }
        }
        if !ips.is_empty() {
            return Ok((ips, ttl));
        }
        let Some(target) = next else { break };
        name = target;
    }
    Ok((Vec::new(), 0))
}
