//! Resolve the core's own lookups with ordinary bound outbound sockets,
//! rather than sending them through the Windows DNS Client and into WFP.
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use xrustcore_dns::{DnsClient, DnsClientConfig, NameServer};
use xrustcore_net::{Destination, Network, Port, SystemResolver, set_tun_resolver};

struct PhysicalResolver {
    index: u32,
    cached: Arc<Mutex<Option<(Instant, Arc<DnsClient>)>>>,
}

pub(super) fn install(index: u32) -> Arc<dyn SystemResolver> {
    let resolver: Arc<dyn SystemResolver> = Arc::new(PhysicalResolver {
        index,
        cached: Default::default(),
    });
    set_tun_resolver(&resolver);
    resolver
}

impl SystemResolver for PhysicalResolver {
    fn lookup(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let index = self.index;
        let cached = self.cached.clone();
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
                return Ok(vec![
                    SocketAddr::from(([127, 0, 0, 1], port)),
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
                ]);
            }
            // Refresh on demand at Go's five-second cadence. Never fall back
            // to Windows DNS if enumeration fails or all servers are TUN-only.
            let client = {
                let mut cache = cached.lock().await;
                if let Some((at, client)) = &*cache
                    && at.elapsed() < Duration::from_secs(5)
                {
                    client.clone()
                } else {
                    let ips = tokio::task::spawn_blocking(move || {
                        xrustcore_tun::platform::windows::physical_dns(index)
                    })
                    .await??;
                    if ips.is_empty() {
                        return Err(io::Error::other("no DNS servers outside the TUN"));
                    }
                    let name_servers = ips
                        .into_iter()
                        .map(|ip| {
                            let mut server = NameServer::new(Destination {
                                network: Network::Udp,
                                address: ip.into(),
                                port: Port::new(53),
                            });
                            server.timeout = Duration::from_secs(2);
                            server
                        })
                        .collect();
                    let client = Arc::new(
                        DnsClient::new(DnsClientConfig {
                            name_servers,
                            ..Default::default()
                        })
                        .map_err(io::Error::other)?,
                    );
                    *cache = Some((Instant::now(), client.clone()));
                    client
                }
            };
            Ok(client
                .resolve_ip(&host)
                .await
                .map_err(io::Error::other)?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        })
    }
}
