use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, OnceLock, atomic::Ordering},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_api::{ApiResult, OnlineUsers, StatsBackend, stats::SysStatsResponse, tonic::Status};
use xrustcore_apps::stats::{
    Counter, Direction, OnlineSession, StatsRegistry, inbound_traffic, outbound_traffic,
    user_traffic,
};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination};
use xrustcore_proto::xray::app::policy::{self, system_policy::Stats};
use xrustcore_proxy::{AsyncStream, BoxStream, ProxyError, udp::UdpSession};
use xrustcore_transport::{HysteriaDatagram, HysteriaIdentity, StreamAddr, tls::TlsInfo};

use crate::hray::FlowLog;

pub(crate) struct SystemStats(pub(crate) Arc<StatsRegistry>);

#[async_trait]
impl StatsBackend for SystemStats {
    fn counters(&self) -> &StatsRegistry {
        &self.0
    }

    async fn online(&self, email: Option<&str>) -> ApiResult<OnlineUsers> {
        Ok(self.0.online_snapshot(email))
    }

    async fn system_stats(&self, uptime: u32) -> ApiResult<SysStatsResponse> {
        let mut response = self.0.system_stats(uptime).await?;
        let memory = tokio::task::spawn_blocking(crate::metrics::process::Memory::read)
            .await
            .map_err(|_| Status::internal("process memory statistics task failed"))?;
        // Same sources as /debug/vars and pprof. Procfs cannot distinguish
        // Rust heap allocations from other anonymous memory. It does not
        // count allocation/free events or objects, and Rust has no GC.
        response.alloc = memory.anonymous_resident.max(0) as u64;
        response.sys = memory.virtual_size.max(0) as u64;
        Ok(response)
    }
}

#[derive(Clone)]
pub(crate) struct Traffic {
    read: Option<Arc<Counter>>,
    written: Option<Arc<Counter>>,
}

impl Traffic {
    pub(crate) const fn disabled() -> Self {
        Self {
            read: None,
            written: None,
        }
    }

    pub(crate) fn inbound(stats: Option<&StatsRegistry>, tag: &str, policy: &Stats) -> Self {
        Self {
            read: counter(stats, tag, policy.inbound_uplink, || {
                inbound_traffic(tag, Direction::Uplink)
            }),
            written: counter(stats, tag, policy.inbound_downlink, || {
                inbound_traffic(tag, Direction::Downlink)
            }),
        }
    }

    pub(crate) fn outbound(stats: Option<&StatsRegistry>, tag: &str, policy: &Stats) -> Self {
        Self {
            read: counter(stats, tag, policy.outbound_downlink, || {
                outbound_traffic(tag, Direction::Downlink)
            }),
            written: counter(stats, tag, policy.outbound_uplink, || {
                outbound_traffic(tag, Direction::Uplink)
            }),
        }
    }

    pub(crate) fn wrap(&self, stream: BoxStream) -> BoxStream {
        self.wrap_flow(stream, None)
    }

    pub(crate) fn wrap_flow(&self, stream: BoxStream, flow: Option<FlowLog>) -> BoxStream {
        if self.read.is_none() && self.written.is_none() && flow.is_none() {
            return stream;
        }
        Box::new(Counted {
            stream,
            traffic: self.clone(),
            flow,
            closing_write: false,
        })
    }

    pub(crate) fn wrap_udp(
        &self,
        session: Box<dyn UdpSession>,
        user: Arc<OnceLock<UserSession>>,
    ) -> Box<dyn UdpSession> {
        Box::new(CountedUdp {
            session,
            traffic: self.clone(),
            _user: user,
        })
    }

    pub(crate) fn read(&self, n: usize) {
        if let Some(counter) = &self.read {
            counter.add(n as i64);
        }
    }

    pub(crate) fn written(&self, n: usize) {
        if let Some(counter) = &self.written {
            counter.add(n as i64);
        }
    }
}

pub(crate) struct UserStats {
    pub(crate) registry: Option<Arc<StatsRegistry>>,
    pub(crate) policy: Option<policy::Config>,
}

pub(crate) struct UserSession {
    pub(crate) email: Option<String>,
    pub(crate) level: u32,
    pub(crate) route: Option<u16>,
    pub(crate) traffic: Traffic,
    _online: Option<OnlineSession>,
}

impl UserStats {
    pub(crate) fn session(
        &self,
        email: Option<&str>,
        level: u32,
        route: Option<u16>,
        source: Option<&Destination>,
    ) -> UserSession {
        let email = email.filter(|email| !email.is_empty());
        let mut traffic = Traffic::disabled();
        let mut online = None;
        if let (Some(registry), Some(email), Some(policy)) = (
            self.registry.as_deref(),
            email,
            self.policy
                .as_ref()
                .and_then(|config| config.level.get(&level))
                .and_then(|level| level.stats.as_ref()),
        ) {
            traffic = Traffic {
                read: counter(Some(registry), email, policy.user_downlink, || {
                    user_traffic(email, Direction::Downlink)
                }),
                written: counter(Some(registry), email, policy.user_uplink, || {
                    user_traffic(email, Direction::Uplink)
                }),
            };
            if policy.user_online
                && let Some(ip) = source.and_then(|source| match source.address {
                    Address::Ipv4(ip) => Some(IpAddr::from(ip)),
                    Address::Ipv6(ip) => Some(IpAddr::from(ip)),
                    _ => None,
                })
            {
                online = registry.track_online(email, ip);
            }
        }
        UserSession {
            email: email.map(str::to_owned),
            level,
            route,
            traffic,
            _online: online,
        }
    }
}

struct CountedUdp {
    session: Box<dyn UdpSession>,
    traffic: Traffic,
    _user: Arc<OnceLock<UserSession>>,
}

#[async_trait]
impl UdpSession for CountedUdp {
    fn rejection(&self) -> Option<&'static str> {
        self.session.rejection()
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.session.send(payload).await?;
        self.traffic.written(payload.len());
        Ok(())
    }

    // Keep a target-aware SOCKS or XUDP link on the same association.
    // Opening a second carrier with the same global ID evicts the first.
    fn supports_target_change(&self) -> bool {
        self.session.supports_target_change()
    }

    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.session.send_to(target, payload).await?;
        self.traffic.written(payload.len());
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let result = self.session.recv(buffer).await?;
        self.traffic.read(result.0);
        Ok(result)
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let result = self.session.recv_from(buffer).await?;
        self.traffic.read(result.0);
        Ok(result)
    }
}

fn counter(
    stats: Option<&StatsRegistry>,
    tag: &str,
    enabled: bool,
    name: impl FnOnce() -> String,
) -> Option<Arc<Counter>> {
    let stats = stats?;
    (enabled && !tag.is_empty()).then(|| stats.get_or_register(&name()))
}

struct Counted {
    stream: BoxStream,
    traffic: Traffic,
    flow: Option<FlowLog>,
    closing_write: bool,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let size = buf.filled().len() - before;
            self.traffic.read(size);
            if let Some(flow) = &self.flow {
                flow.rx.fetch_add(size as u64, Ordering::Relaxed);
            }
        }
        result
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.traffic.written(n);
            if let Some(flow) = &self.flow {
                flow.tx.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing_write {
            self.closing_write = true;
            if let Some(flow) = &mut self.flow {
                flow.sample_transport();
            }
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for Counted {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.stream.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.stream.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.stream.tls_info()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.stream.hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.stream.hysteria_identity()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(
        &self,
        direction: xrustcore_transport::SpliceDirection,
    ) -> Option<&tokio::net::TcpStream> {
        self.stream.splice_socket(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &xrustcore_transport::SplicePipe,
        direction: xrustcore_transport::SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        let result = self.stream.poll_splice(cx, pipe, direction, limit);
        if let Poll::Ready(Ok(n)) = result {
            if direction == xrustcore_transport::SpliceDirection::Read {
                self.traffic.read(n);
                if let Some(flow) = &self.flow {
                    flow.rx.fetch_add(n as u64, Ordering::Relaxed);
                }
            } else {
                self.traffic.written(n);
                if let Some(flow) = &self.flow {
                    flow.tx.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        result
    }
}
