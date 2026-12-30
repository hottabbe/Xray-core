use std::{io, net::IpAddr};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xrustcore_dns::wire::{Header, Message, Name, RCode, RecordClass, RecordData, RecordType};
use xrustcore_proxy::ProxyError;
use xrustcore_util::fill_random;

use super::Link;

/// `remoteDNS` is an explicit request to resolve through the tunnel. There is
/// no fallback to the local resolver if those servers time out or refuse.
pub(super) async fn resolve(link: &Link, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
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
                queries.push(query(link, server, domain, kind));
            }
        }
    }
    while let Some(answer) = queries.next().await {
        if let Ok(ips) = answer {
            let reachable: Vec<_> = ips
                .into_iter()
                .filter(|&ip| link.config.source_for(ip).is_ok())
                .collect();
            if !reachable.is_empty() {
                return Ok(reachable);
            }
        }
    }
    Err(io::Error::other("WireGuard remoteDNS returned no reachable address").into())
}

async fn query(
    link: &Link,
    server: IpAddr,
    domain: &str,
    kind: RecordType,
) -> Result<Vec<IpAddr>, ProxyError> {
    let mut request = Message::query(domain, kind).map_err(io::Error::other)?;
    let mut id = [0; 2];
    fill_random(&mut id).map_err(io::Error::other)?;
    request.header.id = u16::from_be_bytes(id);
    let wire = request.to_bytes().map_err(io::Error::other)?;
    link.wait_ready(server).await?;
    let endpoint = (server, 53).into();
    let socket = link.stack.dial_udp().await.map_err(io::Error::other)?;
    socket.connect(endpoint).map_err(io::Error::other)?;
    socket.send(&wire).await.map_err(io::Error::other)?;
    loop {
        let response = socket.recv().await.map_err(io::Error::other)?;
        if response.get(..2) != Some(&id) {
            continue;
        }
        if response.get(2).is_some_and(|&flags| {
            let mask = ((Header::RESPONSE | Header::TRUNCATED) >> 8) as u8;
            flags & mask == mask
        }) {
            let mut stream = link
                .stack
                .dial_tcp(endpoint)
                .await
                .map_err(io::Error::other)?;
            stream.write_u16(wire.len() as u16).await?;
            stream.write_all(&wire).await?;
            let len = stream.read_u16().await?;
            let mut bytes = vec![0; usize::from(len)];
            stream.read_exact(&mut bytes).await?;
            return addresses(&request, &bytes, kind);
        }
        return addresses(&request, &response, kind);
    }
}

fn addresses(request: &Message, bytes: &[u8], kind: RecordType) -> Result<Vec<IpAddr>, ProxyError> {
    let response = Message::parse(bytes).map_err(io::Error::other)?;
    if response.header.id != request.header.id
        || !response.header.is_response()
        || response.header.is_truncated()
        || response.header.opcode() != request.header.opcode()
        || response.questions != request.questions
        || response.rcode() != RCode::NO_ERROR
    {
        return Err(io::Error::other("invalid WireGuard remoteDNS response").into());
    }
    let mut name: &Name = &request.questions[0].name;
    for _ in 0..8 {
        let mut next = None;
        let mut ips = Vec::new();
        for answer in response
            .answers
            .iter()
            .filter(|r| r.name == *name && r.class == RecordClass::IN)
        {
            match &answer.data {
                RecordData::A(ip) if kind == RecordType::A => ips.push((*ip).into()),
                RecordData::Aaaa(ip) if kind == RecordType::AAAA => ips.push((*ip).into()),
                RecordData::Cname(target) => next = Some(target),
                _ => {}
            }
        }
        if !ips.is_empty() {
            return Ok(ips);
        }
        let Some(target) = next else { break };
        name = target;
    }
    Ok(Vec::new())
}
