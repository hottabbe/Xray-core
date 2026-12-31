//! Client-side MASQUE CONNECT-IP tunnel backed by a `xrustcore-tun` stack.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_dns::wire::{Message, RCode, RecordData, RecordType, matching_header};
use xrustcore_mux::CancellationToken;
use xrustcore_transport::{
    AsyncStream, BoxStream, DialContext, StreamAddr,
    connectip::{IpPrefix, MIN_PACKET_SIZE},
    masque::{MasqueClient, MasqueConn},
};
use xrustcore_tun::{Config as TunConfig, Stack, TcpStream, UdpSocket};

use super::{MasqueError, device::MasqueDevice};
use crate::{ProxyError, udp::UdpSession};

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_ROUNDS: usize = 2;
const MAX_TASKS_SHUTDOWN: Duration = Duration::from_secs(2);

fn dns_query(host: &str, qtype: RecordType) -> Result<Message, MasqueError> {
    let mut query = Message::query(host, qtype)?;
    query.header.id = xrustcore_util::random_nonzero_u16()?;
    Ok(query)
}

/// One established CONNECT-IP tunnel with its userspace stack.
///
/// The stack multiplexes any number of TCP connections and UDP flows over the
/// single `MasqueConn`, so callers can share one tunnel per outbound.
pub struct MasqueClientTunnel {
    conn: Arc<MasqueConn>,
    stack: Stack,
    device: MasqueDevice,
    local_addrs: Vec<IpAddr>,
    remote_dns: Vec<IpAddr>,
    cancel: CancellationToken,
    alive: Arc<AtomicBool>,
    closed: AtomicBool,
    close_lock: tokio::sync::Mutex<()>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl MasqueClientTunnel {
    /// Dial the CONNECT-IP server and start the userspace stack on the
    /// assigned (or WARP-configured) local addresses.
    pub async fn connect(ctx: &DialContext, remote_dns: &[IpAddr]) -> Result<Self, MasqueError> {
        Self::connect_with_reject(ctx, remote_dns, false).await
    }

    /// Like [`Self::connect`], with the Hray `hray.icmp.reject443` stack flag.
    /// The dialect flag is accepted for parity with Go `wireguard.CreateNetTUN`;
    /// as in Go, the client stack has no inbound handler, so rejection only
    /// applies to the MASQUE server-side stack with an accept handler.
    pub async fn connect_with_reject(
        ctx: &DialContext,
        remote_dns: &[IpAddr],
        reject_udp_443: bool,
    ) -> Result<Self, MasqueError> {
        let conn = MasqueClient::connect(ctx).await?;
        let local_addrs = conn.local_addrs();
        if local_addrs.is_empty() {
            conn.close().await;
            return Err(MasqueError::Protocol("no address assigned".into()));
        }
        let max_packet = conn.max_packet_size();
        if max_packet < MIN_PACKET_SIZE {
            conn.close().await;
            return Err(MasqueError::Protocol(format!(
                "the tunnel can only carry {max_packet}-byte packets, less than {MIN_PACKET_SIZE}"
            )));
        }
        let mut tun = TunConfig::remote()
            .mtu(MIN_PACKET_SIZE)
            .reject_udp_443(reject_udp_443);
        for addr in &local_addrs {
            tun = tun.address(*addr);
        }
        if let Err(error) = tun.validate() {
            conn.close().await;
            return Err(MasqueError::Tun(error));
        }
        // Like Go's wireguard.Net, prefer remote DNS servers whose family is
        // one of the tunnel's assigned local address families.
        let mut dns: Vec<IpAddr> = remote_dns
            .iter()
            .copied()
            .filter(|server| {
                local_addrs
                    .iter()
                    .any(|local| local.is_ipv4() == server.is_ipv4())
            })
            .collect();
        if dns.is_empty() {
            dns = remote_dns.to_vec();
        }

        let conn = Arc::new(conn);
        let cancel = CancellationToken::new();
        let alive = Arc::new(AtomicBool::new(true));
        let (device, _sender) = MasqueDevice::new(conn.clone(), alive.clone());
        let stack = match Stack::start(tun, device.clone()) {
            Ok(stack) => stack,
            Err(error) => {
                conn.close().await;
                return Err(MasqueError::Tun(error));
            }
        };

        let reader = device.spawn_reader(cancel.clone());
        let request_conn = conn.clone();
        let request_task = tokio::spawn(async move {
            loop {
                let Ok(req) = request_conn.connectip().receive_address_request().await else {
                    break;
                };
                let rejected: Vec<Option<IpPrefix>> =
                    (0..req.prefixes().len()).map(|_| None).collect();
                if req.respond(&rejected, &[]).is_err() {
                    break;
                }
            }
        });
        let assignment_conn = conn.clone();
        let watched_addrs = local_addrs.clone();
        let assignment_cancel = cancel.clone();
        let assignment_alive = alive.clone();
        let assignment_task = tokio::spawn(async move {
            loop {
                let assigned = tokio::select! {
                    biased;
                    () = assignment_cancel.cancelled() => break,
                    assigned = assignment_conn.connectip().receive_address_assignment() => match assigned {
                        Ok(assigned) => assigned,
                        Err(_) => break,
                    },
                };
                let prefixes: Vec<IpPrefix> = assigned
                    .iter()
                    .filter(|item| !item.rejected())
                    .map(|item| item.prefix)
                    .collect();
                let withdrawn = watched_addrs
                    .iter()
                    .any(|addr| !prefixes.iter().any(|prefix| prefix.contains(*addr)));
                if withdrawn {
                    assignment_alive.store(false, Ordering::Release);
                    assignment_cancel.cancel();
                    break;
                }
            }
        });

        Ok(Self {
            conn,
            stack,
            device,
            local_addrs,
            remote_dns: dns,
            cancel,
            alive,
            closed: AtomicBool::new(false),
            close_lock: tokio::sync::Mutex::new(()),
            tasks: StdMutex::new(vec![reader, request_task, assignment_task]),
        })
    }

    pub fn local_addrs(&self) -> &[IpAddr] {
        &self.local_addrs
    }

    pub fn remote_dns(&self) -> &[IpAddr] {
        &self.remote_dns
    }

    pub fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self.alive.load(Ordering::Acquire)
            && !self.conn.connectip().is_closed()
            && !self.device.is_closed()
    }

    /// Open a TCP flow to `target` through the tunnel stack.
    pub async fn dial_tcp(&self, target: SocketAddr) -> Result<BoxStream, ProxyError> {
        if !self.is_alive() {
            return Err(MasqueError::Protocol("tunnel closed".into()).into());
        }
        let stream = self
            .stack
            .dial_tcp(target)
            .await
            .map_err(MasqueError::from)?;
        let peer = stream.remote_addr();
        let local = stream.local_addr();
        Ok(Box::new(MasqueTcpStream {
            inner: stream,
            peer,
            local,
        }))
    }

    /// Open a connected UDP flow to `target` through the tunnel stack.
    pub async fn dial_udp(&self, target: SocketAddr) -> Result<Box<dyn UdpSession>, ProxyError> {
        if !self.is_alive() {
            return Err(MasqueError::Protocol("tunnel closed".into()).into());
        }
        let socket = self.stack.dial_udp().await.map_err(MasqueError::from)?;
        socket.connect(target).map_err(MasqueError::from)?;
        Ok(Box::new(MasqueUdpSession { socket, target }))
    }

    /// Resolve `host` through `remoteDNS` UDP/TCP queries carried inside the
    /// tunnel. IP literals are returned directly. IPv6 results precede IPv4
    /// when the tunnel has an IPv6 local address, matching Go's wireguard.Net.
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, ProxyError> {
        let host = host.strip_suffix('.').unwrap_or(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if host.is_empty() {
            return Err(MasqueError::Protocol("no such host".into()).into());
        }
        let has_v4 = self.local_addrs.iter().any(IpAddr::is_ipv4);
        let has_v6 = self.local_addrs.iter().any(IpAddr::is_ipv6);
        if !has_v4 && !has_v6 {
            return Err(MasqueError::Protocol("no local address".into()).into());
        }
        let has_dns = !self.remote_dns.is_empty();
        let v4 = async {
            if has_v4 && has_dns {
                Some(self.lookup_qtype(host, RecordType::A).await)
            } else {
                None
            }
        };
        let v6 = async {
            if has_v6 && has_dns {
                Some(self.lookup_qtype(host, RecordType::AAAA).await)
            } else {
                None
            }
        };
        let (v4, v6) = tokio::join!(v4, v6);
        let mut addrs = Vec::new();
        if has_v6 && let Some(Ok(list)) = &v6 {
            addrs.extend(list.iter().copied());
        }
        if let Some(Ok(list)) = &v4 {
            addrs.extend(list.iter().copied());
        }
        if !has_v6 && let Some(Ok(list)) = &v6 {
            addrs.extend(list.iter().copied());
        }
        if addrs.is_empty() {
            let error = match (v6, v4) {
                (Some(Err(error)), _) => error,
                (_, Some(Err(error))) => error,
                _ => MasqueError::Protocol(format!("no such host: {host}")),
            };
            return Err(error.into());
        }
        Ok(addrs)
    }

    async fn lookup_qtype(
        &self,
        host: &str,
        qtype: RecordType,
    ) -> Result<Vec<IpAddr>, MasqueError> {
        let query = dns_query(host, qtype)?;
        let bytes = query.to_bytes()?;
        let servers = self.remote_dns.clone();
        if servers.is_empty() {
            return Err(MasqueError::Protocol(format!(
                "no remote DNS server for {qtype:?}"
            )));
        }
        let mut last_error = None;
        for _ in 0..DNS_ROUNDS {
            for server in &servers {
                let udp = timeout(
                    DNS_QUERY_TIMEOUT,
                    self.exchange_udp(*server, &bytes, &query),
                );
                let response = match udp.await {
                    Ok(Ok(Some(message))) => message,
                    Ok(Ok(None)) => {
                        let tcp = timeout(
                            DNS_QUERY_TIMEOUT,
                            self.exchange_tcp(*server, &bytes, &query),
                        );
                        match tcp.await {
                            Ok(Ok(message)) => message,
                            Ok(Err(error)) => {
                                last_error = Some(error.to_string());
                                continue;
                            }
                            Err(_) => {
                                last_error = Some("remote DNS TCP timed out".to_owned());
                                continue;
                            }
                        }
                    }
                    Ok(Err(error)) => {
                        last_error = Some(error.to_string());
                        continue;
                    }
                    Err(_) => {
                        last_error = Some("remote DNS UDP timed out".to_owned());
                        continue;
                    }
                };
                if response.rcode() == RCode::NX_DOMAIN {
                    return Err(MasqueError::Protocol(format!("no such host: {host}")));
                }
                if let Some(addrs) = extract_answers(&response, qtype) {
                    return Ok(addrs);
                }
                last_error = Some("no address in DNS answer".to_owned());
            }
        }
        Err(MasqueError::Protocol(format!(
            "remote DNS lookup for {host} failed: {}",
            last_error.unwrap_or_else(|| "no answer".to_owned())
        )))
    }

    async fn exchange_udp(
        &self,
        server: IpAddr,
        query_bytes: &[u8],
        query: &Message,
    ) -> Result<Option<Message>, MasqueError> {
        let socket = self.stack.dial_udp().await?;
        let target = SocketAddr::new(server, 53);
        socket.connect(target)?;
        socket.send(query_bytes).await?;
        loop {
            let raw = socket.recv().await?;
            let Ok(Some(header)) = matching_header(&raw, query) else {
                continue;
            };
            if header.is_truncated() {
                return Ok(None);
            }
            let Ok(message) = Message::parse(&raw) else {
                continue;
            };
            return Ok(Some(message));
        }
    }

    async fn exchange_tcp(
        &self,
        server: IpAddr,
        query_bytes: &[u8],
        query: &Message,
    ) -> Result<Message, MasqueError> {
        let mut stream = self.stack.dial_tcp(SocketAddr::new(server, 53)).await?;
        let len = u16::try_from(query_bytes.len())
            .map_err(|_| MasqueError::Protocol("DNS query too large".into()))?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query_bytes).await?;
        stream.flush().await?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let response_len = usize::from(u16::from_be_bytes(len_buf));
        let mut response = vec![0u8; response_len];
        stream.read_exact(&mut response).await?;
        if matching_header(&response, query)?.is_none() {
            return Err(MasqueError::Protocol("invalid DNS response".into()));
        }
        Ok(Message::parse(&response)?)
    }

    /// Close the tunnel, its stack and all background tasks. Concurrent
    /// callers wait for the first close to finish before returning.
    pub async fn close(&self) {
        let _guard = self.close_lock.lock().await;
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.alive.store(false, Ordering::Release);
        self.cancel.cancel();
        self.device.mark_closed();
        self.conn.close().await;
        self.stack.close().await;
        let tasks = {
            let mut guard = self
                .tasks
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            std::mem::take(&mut *guard)
        };
        for task in tasks {
            let _ = timeout(MAX_TASKS_SHUTDOWN, task).await;
        }
    }
}

impl Drop for MasqueClientTunnel {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.alive.store(false, Ordering::Release);
        self.device.mark_closed();
    }
}

fn extract_answers(message: &Message, qtype: RecordType) -> Option<Vec<IpAddr>> {
    if message.rcode() != RCode::NO_ERROR {
        return None;
    }
    let mut addrs = Vec::new();
    for answer in &message.answers {
        match (&answer.data, qtype) {
            (RecordData::A(ip), RecordType::A) => addrs.push(IpAddr::V4(*ip)),
            (RecordData::Aaaa(ip), RecordType::AAAA) => addrs.push(IpAddr::V6(*ip)),
            _ => {}
        }
    }
    (!addrs.is_empty()).then_some(addrs)
}

struct MasqueTcpStream {
    inner: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
}

impl AsyncRead for MasqueTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MasqueTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for MasqueTcpStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.peer)))
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.local)))
    }
}

struct MasqueUdpSession {
    socket: UdpSocket,
    target: SocketAddr,
}

#[async_trait]
impl UdpSession for MasqueUdpSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket.send(payload).await.map_err(MasqueError::from)?;
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let data = self.socket.recv().await.map_err(MasqueError::from)?;
        let size = data.len().min(buffer.len());
        buffer[..size].copy_from_slice(&data[..size]);
        Ok((size, self.target))
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use xrustcore_dns::wire::Header;

    #[test]
    fn dns_transaction_id_is_nonzero_in_network_order_and_matches_truncated_replies() {
        let query = dns_query("destination.test", RecordType::AAAA).unwrap();
        assert_ne!(query.header.id, 0);
        assert_eq!(
            &query.to_bytes().unwrap()[..2],
            &query.header.id.to_be_bytes()
        );

        let mut response = query.clone();
        response.header.flags |= Header::RESPONSE | Header::TRUNCATED;
        let matching = response.to_bytes().unwrap();
        response.header.id ^= 1;
        let mismatched = response.to_bytes().unwrap();
        assert!(
            matching_header(&matching, &query)
                .unwrap()
                .unwrap()
                .is_truncated()
        );
        assert!(matching_header(&mismatched, &query).unwrap().is_none());
    }
}
