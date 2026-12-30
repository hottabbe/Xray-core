use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock, atomic::Ordering},
    time::Duration,
};

use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use xrustcore_apps::log::Level;
use xrustcore_core::async_trait;
use xrustcore_mux::{BoxStream, MuxSessionError, MuxUdpSocket};
use xrustcore_net::{Address, Destination};
use xrustcore_proxy::{
    ProxyError,
    udp::{UdpConnector, UdpSession},
    vless::{
        MAX_UDP_PAYLOAD, VlessUdpStream,
        xudp::{XudpHalves, XudpReader, XudpWriter},
    },
    vmess::{OptimisticVmessMuxClient, VmessPacketReader, VmessPacketWriter, VmessUdpStream},
};

use crate::{dispatch::RoutedConnector, hray::FlowLog, stats::Traffic};

const MAX_TARGETS_PER_FLOW: usize = 16;
const MAX_TARGETS_PER_CARRIER: usize = 256;
const MAX_FLOWS_PER_CARRIER: usize = 1024;
const PACKET_QUEUE: usize = 8;

pub(crate) const XTLS_UDP443_REJECTED: &str = "XTLS rejected UDP/443 traffic";

pub(crate) fn xudp_base_key(env: &xrustcore_util::PlatformEnv) -> Result<[u8; 32], &'static str> {
    if let Some(value) = env.get_os("xray.xudp.basekey")
        && !value.is_empty()
    {
        return data_encoding::BASE64URL_NOPAD
            .decode(value.as_encoded_bytes())
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or("xray.xudp.basekey must encode 32 bytes");
    }
    static BASE_KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    BASE_KEY
        .get_or_init(|| {
            ring::rand::generate::<[u8; 32]>(&ring::rand::SystemRandom::new())
                .ok()
                .map(ring::rand::Random::expose)
        })
        .ok_or("failed to generate an XUDP base key")
}

pub(crate) fn xudp_global_id(name: &str, source: SocketAddr, key: &[u8; 32]) -> [u8; 8] {
    let mut id = [0; 8];
    if matches!(name, "dokodemo-door" | "socks" | "shadowsocks" | "tun") {
        let hash = blake3::keyed_hash(key, format!("udp:{source}").as_bytes());
        id.copy_from_slice(&hash.as_bytes()[..8]);
    }
    id
}

/// Retain the inbound association while it drains, without a carrier or
/// replies. Ingresses with a shorter idle policy can release it sooner.
pub(crate) struct DroppedUdp443 {
    activity: Notify,
    _flow: FlowLog,
}

impl DroppedUdp443 {
    pub(crate) fn new(flow: FlowLog) -> Self {
        Self {
            activity: Notify::new(),
            _flow: flow,
        }
    }
}

#[async_trait]
impl UdpSession for DroppedUdp443 {
    fn rejection(&self) -> Option<&'static str> {
        Some(XTLS_UDP443_REJECTED)
    }

    async fn send(&self, _: &[u8]) -> Result<(), ProxyError> {
        self.activity.notify_one();
        Ok(())
    }

    async fn recv(&self, _: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        while timeout(Duration::from_secs(60), self.activity.notified())
            .await
            .is_ok()
        {}
        Err(io::Error::new(io::ErrorKind::PermissionDenied, XTLS_UDP443_REJECTED).into())
    }
}

pub(crate) struct TunnelUdp {
    link: UdpLink,
    target: Destination,
    traffic: Traffic,
    flow: Option<FlowLog>,
}

enum UdpLink {
    Mux {
        socket: MuxUdpSocket,
        _carrier: Option<Box<OptimisticVmessMuxClient>>,
    },
    Vless {
        reader: Mutex<VlessUdpStream<ReadHalf<BoxStream>>>,
        writer: Mutex<VlessUdpStream<WriteHalf<BoxStream>>>,
    },
    Xudp {
        reader: Mutex<XudpReader<ReadHalf<BoxStream>>>,
        writer: Mutex<XudpWriter<WriteHalf<BoxStream>>>,
    },
    Vmess {
        reader: Mutex<VmessPacketReader<ReadHalf<BoxStream>>>,
        writer: Mutex<VmessPacketWriter<WriteHalf<BoxStream>>>,
        max_payload: usize,
    },
}

impl TunnelUdp {
    pub(crate) fn mux(socket: MuxUdpSocket, target: Destination, traffic: Traffic) -> Self {
        Self {
            link: UdpLink::Mux {
                socket,
                _carrier: None,
            },
            target,
            traffic,
            flow: None,
        }
    }

    pub(crate) fn single_xudp(
        socket: MuxUdpSocket,
        carrier: OptimisticVmessMuxClient,
        target: Destination,
        traffic: Traffic,
    ) -> Self {
        Self {
            link: UdpLink::Mux {
                socket,
                _carrier: Some(Box::new(carrier)),
            },
            target,
            traffic,
            flow: None,
        }
    }

    pub(crate) fn vless(
        stream: VlessUdpStream<BoxStream>,
        target: Destination,
        traffic: Traffic,
    ) -> Self {
        let (reader, writer) = stream.into_split();
        Self {
            link: UdpLink::Vless {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            },
            target,
            traffic,
            flow: None,
        }
    }

    pub(crate) fn vless_xudp(
        (reader, writer): XudpHalves,
        target: Destination,
        traffic: Traffic,
    ) -> Self {
        Self {
            link: UdpLink::Xudp {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            },
            target,
            traffic,
            flow: None,
        }
    }

    pub(crate) fn vmess(
        stream: VmessUdpStream<BoxStream>,
        target: Destination,
        traffic: Traffic,
    ) -> Self {
        let (reader, writer) = stream.into_split();
        let max_payload = writer.max_payload_len();
        Self {
            link: UdpLink::Vmess {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
                max_payload,
            },
            target,
            traffic,
            flow: None,
        }
    }

    pub(crate) fn with_flow(mut self, flow: FlowLog) -> Self {
        self.flow = Some(flow);
        self
    }
}

#[async_trait]
impl UdpSession for TunnelUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        let limit = match &self.link {
            UdpLink::Mux { .. } | UdpLink::Xudp { .. } => xrustcore_mux::MAX_XUDP_PAYLOAD,
            UdpLink::Vless { .. } => MAX_UDP_PAYLOAD,
            UdpLink::Vmess { max_payload, .. } => *max_payload,
        };
        // An unencodable local datagram must not tear down the association.
        if payload.is_empty() || payload.len() > limit {
            return Ok(());
        }
        match &self.link {
            UdpLink::Mux { socket, .. } => socket.send_to(self.target.clone(), payload).await?,
            UdpLink::Vless { writer, .. } => writer.lock().await.send_packet(payload).await?,
            UdpLink::Xudp { writer, .. } => {
                writer.lock().await.send_to(&self.target, payload).await?
            }
            UdpLink::Vmess { writer, .. } => writer.lock().await.send_packet(payload).await?,
        }
        self.traffic.written(payload.len());
        if let Some(flow) = &self.flow {
            flow.tx.fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.recv_from(buf).await?;
        let ip = match source.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "UDP tunnel reply source is not an IP",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, source.port.get())))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (size, source) = match &self.link {
            UdpLink::Mux { socket, .. } => socket.recv_from(buf).await?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "mux UDP session closed")
            })?,
            UdpLink::Vless { reader, .. } => {
                let payload = reader.lock().await.recv_packet().await?;
                let size = payload.len().min(buf.len());
                buf[..size].copy_from_slice(&payload[..size]);
                (size, self.target.clone())
            }
            UdpLink::Xudp { reader, .. } => reader.lock().await.recv_from(buf).await?,
            UdpLink::Vmess { reader, .. } => {
                let payload = reader.lock().await.recv_packet().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP session closed")
                })?;
                let size = payload.len().min(buf.len());
                buf[..size].copy_from_slice(&payload[..size]);
                (size, self.target.clone())
            }
        };
        self.traffic.read(size);
        if let Some(flow) = &self.flow {
            flow.rx.fetch_add(size as u64, Ordering::Relaxed);
        }
        Ok((size, source))
    }
}

/// One adapter per mux carrier, VMess UDP or Hysteria DATAGRAM session. Each flow
/// gets a bounded set of independently routed target sessions.
pub(crate) struct RoutedMuxUdp {
    connector: Arc<RoutedConnector>,
    peer: SocketAddr,
    idle: Duration,
    max_payload: usize,
    flows: Arc<Semaphore>,
    targets: Arc<Semaphore>,
}

impl RoutedMuxUdp {
    pub(crate) fn new(connector: Arc<RoutedConnector>, peer: SocketAddr, idle: Duration) -> Self {
        Self {
            connector,
            peer,
            idle,
            max_payload: xrustcore_mux::MAX_XUDP_PAYLOAD,
            flows: Arc::new(Semaphore::new(MAX_FLOWS_PER_CARRIER)),
            targets: Arc::new(Semaphore::new(MAX_TARGETS_PER_CARRIER)),
        }
    }

    pub(crate) fn hysteria(
        connector: Arc<RoutedConnector>,
        peer: SocketAddr,
        idle: Duration,
    ) -> Self {
        Self {
            max_payload: xrustcore_proxy::hysteria::udp::MAX_UDP_PAYLOAD,
            ..Self::new(connector, peer, idle)
        }
    }

    pub(crate) fn with_max_payload(mut self, max_payload: usize) -> Self {
        self.max_payload = max_payload;
        self
    }
}

#[async_trait]
impl xrustcore_mux::UdpConnector for RoutedMuxUdp {
    async fn connect_udp(
        &self,
        _: Destination,
    ) -> Result<xrustcore_mux::BoxUdpSession, MuxSessionError> {
        let permit = self
            .flows
            .clone()
            .try_acquire_owned()
            .map_err(|_| MuxSessionError::Connect("UDP flow limit reached".into()))?;
        let (reply_tx, reply_rx) = mpsc::channel(PACKET_QUEUE);
        Ok(Box::new(RoutedFlow {
            connector: self.connector.clone(),
            peer: self.peer,
            idle: self.idle,
            max_payload: self.max_payload,
            targets: self.targets.clone(),
            state: Mutex::default(),
            reply_tx,
            reply_rx: Mutex::new(reply_rx),
            activity: Notify::new(),
            _permit: permit,
        }))
    }
}

type Reply = (Vec<u8>, Destination);

#[derive(Default)]
struct Targets {
    sessions: HashMap<Destination, mpsc::Sender<Vec<u8>>>,
    workers: JoinSet<()>,
}

struct RoutedFlow {
    connector: Arc<RoutedConnector>,
    peer: SocketAddr,
    idle: Duration,
    max_payload: usize,
    targets: Arc<Semaphore>,
    state: Mutex<Targets>,
    reply_tx: mpsc::Sender<Reply>,
    reply_rx: Mutex<mpsc::Receiver<Reply>>,
    activity: Notify,
    _permit: OwnedSemaphorePermit,
}

#[async_trait]
impl xrustcore_mux::UdpSession for RoutedFlow {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        let mut state = self.state.lock().await;
        if state.workers.try_join_next().is_some() {
            while state.workers.try_join_next().is_some() {}
            state.sessions.retain(|_, sender| !sender.is_closed());
        }
        if let Some(tx) = state.sessions.get(target).filter(|tx| !tx.is_closed()) {
            if tx.capacity() > 0 {
                let _ = tx.try_send(payload.to_vec());
                self.activity.notify_one();
            }
        } else if state.workers.len() < MAX_TARGETS_PER_FLOW
            && let Ok(permit) = self.targets.clone().try_acquire_owned()
        {
            let (tx, rx) = mpsc::channel(PACKET_QUEUE);
            let _ = tx.try_send(payload.to_vec());
            state.sessions.insert(target.clone(), tx);
            let mut worker = TargetWorker {
                connector: self.connector.clone(),
                peer: self.peer,
                idle: self.idle,
                max_payload: self.max_payload,
                target: target.clone(),
                replies: self.reply_tx.clone(),
                packets: rx,
                _permit: permit,
            };
            state.workers.spawn(async move {
                tokio::select! {
                    biased;
                    () = worker.connector.cancel.clone().cancelled_owned() => {}
                    result = worker.relay() => {
                        if let Err(error) = result {
                            let _ = worker.connector.logger.log(Level::Debug, format_args!(
                                "{} UDP target {}: {error}",
                                worker.connector.inbound.name, worker.target,
                            ));
                        }
                    }
                }
            });
            self.activity.notify_one();
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        let mut replies = self.reply_rx.lock().await;
        loop {
            let activity = async {
                tokio::select! {
                    () = self.activity.notified() => None,
                    reply = replies.recv() => reply,
                }
            };
            if let Some((payload, source)) = timeout(self.idle, activity).await.map_err(|_| {
                MuxSessionError::Io(io::Error::new(io::ErrorKind::TimedOut, "UDP flow idle"))
            })? {
                let size = payload.len().min(buf.len());
                buf[..size].copy_from_slice(&payload[..size]);
                return Ok((size, source));
            }
        }
    }
}

struct TargetWorker {
    connector: Arc<RoutedConnector>,
    peer: SocketAddr,
    idle: Duration,
    max_payload: usize,
    target: Destination,
    replies: mpsc::Sender<Reply>,
    packets: mpsc::Receiver<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}

impl TargetWorker {
    async fn relay(&mut self) -> Result<(), ProxyError> {
        let Some(session) = self
            .connector
            .connect_udp(self.peer, self.target.clone())
            .await?
        else {
            return Ok(());
        };
        let mut reply = vec![0; self.max_payload + 1];
        loop {
            let activity = async {
                tokio::select! {
                    payload = self.packets.recv() => {
                        let Some(payload) = payload else { return Ok(false); };
                        session.send(&payload).await?;
                    }
                    result = session.recv_from(&mut reply) => {
                        let (size, source) = result?;
                        if (1..=self.max_payload).contains(&size) && self.replies.capacity() > 0 {
                            let _ = self.replies.try_send((reply[..size].to_vec(), source));
                        }
                    }
                }
                Ok::<_, ProxyError>(true)
            };
            let Ok(result) = timeout(self.idle, activity).await else {
                return Ok(());
            };
            if !result? {
                return Ok(());
            }
        }
    }
}
