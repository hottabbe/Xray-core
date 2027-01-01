//! Async Tokio driver and in-memory packet device.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};

use crate::{
    config::Config,
    engine::Engine,
    error::{Error, Result},
    gro::GroCoalescer,
    stream::{IncomingTcp, IncomingUdp, TcpStream, UdpSocket},
    virtio::{DEFAULT_OFFLOAD_FEATURES, VIRTIO_NET_HDR_LEN, VirtioError, VirtioNetHdr},
};

/// Error returned by an [`IpDevice`] when it is closed or fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("packet device closed")]
pub struct DeviceError;

/// Identity of a native TUN interface, used for system route and outbound
/// interface configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceRef {
    pub name: String,
    pub index: u32,
}

/// One packet with optional Linux virtio-net header metadata.
///
/// Raw devices (and non-offload TUNs) use `header: None`. A `Some(header)` on
/// an offload-capable device carries GSO/checksum metadata; the payload is the
/// IP packet (or GSO superpacket) without the 10/12-byte header prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunPacket {
    pub header: Option<VirtioNetHdr>,
    pub payload: Vec<u8>,
}

impl TunPacket {
    /// A plain IP packet without offload metadata.
    pub fn raw(payload: Vec<u8>) -> Self {
        Self {
            header: None,
            payload,
        }
    }

    /// A packet with an explicit virtio-net header.
    pub fn with_header(header: VirtioNetHdr, payload: Vec<u8>) -> Self {
        Self {
            header: Some(header),
            payload,
        }
    }

    /// Serializes the packet as a 10- or 12-byte virtio prefix plus payload.
    pub fn encode_frame(&self, header_len: usize) -> std::result::Result<Vec<u8>, VirtioError> {
        match self.header {
            Some(header) => {
                if !matches!(
                    header_len,
                    VIRTIO_NET_HDR_LEN | crate::virtio::VIRTIO_NET_HDR_V1_LEN
                ) {
                    return Err(VirtioError::InvalidHeaderLength);
                }
                let mut frame = vec![0u8; header_len + self.payload.len()];
                header.encode(&mut frame[..header_len], header_len)?;
                frame[header_len..].copy_from_slice(&self.payload);
                Ok(frame)
            }
            None => {
                if header_len == 0 {
                    Ok(self.payload.clone())
                } else {
                    if !matches!(
                        header_len,
                        VIRTIO_NET_HDR_LEN | crate::virtio::VIRTIO_NET_HDR_V1_LEN
                    ) {
                        return Err(VirtioError::InvalidHeaderLength);
                    }
                    let mut frame = vec![0u8; header_len + self.payload.len()];
                    frame[header_len..].copy_from_slice(&self.payload);
                    Ok(frame)
                }
            }
        }
    }
}

/// Asynchronous raw IP packet device (TUN, WireGuard tunnel, MASQUE tunnel or
/// in-memory test link). Packets are opaque IPv4/IPv6 bytes.
///
/// Devices that carry Linux `IFF_VNET_HDR` framing override
/// [`IpDevice::vnet_hdr_len`], [`IpDevice::offload_features`],
/// [`IpDevice::read_tun_packet`] and [`IpDevice::write_tun_packet`]. The
/// default implementations preserve raw packet semantics for existing
/// devices.
#[async_trait]
pub trait IpDevice: Send + Sync + 'static {
    /// Reads the next IP packet sent into the stack.
    async fn read_packet(&self) -> std::result::Result<Vec<u8>, DeviceError>;
    /// Writes one outgoing IP packet produced by the stack.
    async fn write_packet(&self, packet: &[u8]) -> std::result::Result<(), DeviceError>;
    /// Releases device resources; pending operations return `DeviceError`.
    async fn close(&self);
    /// Native interface name and index when the device is attached to one.
    /// In-memory and externally supplied queue devices return `None`.
    fn interface_ref(&self) -> Option<InterfaceRef> {
        None
    }
    /// Linux virtio-net header size in bytes (10, or 0 when framing is raw).
    fn vnet_hdr_len(&self) -> usize {
        0
    }
    /// Linux `TUNSETOFFLOAD` feature mask advertised by this device.
    fn offload_features(&self) -> u32 {
        0
    }
    /// Reads one packet including optional virtio-net header metadata.
    async fn read_tun_packet(&self) -> std::result::Result<TunPacket, DeviceError> {
        Ok(TunPacket::raw(self.read_packet().await?))
    }
    /// Writes one packet including optional virtio-net header metadata.
    async fn write_tun_packet(&self, packet: TunPacket) -> std::result::Result<(), DeviceError> {
        if packet.header.is_some() {
            return Err(DeviceError);
        }
        self.write_packet(&packet.payload).await
    }
}

struct MemoryTunInner {
    inbound_tx: mpsc::Sender<TunPacket>,
    inbound_rx: Mutex<mpsc::Receiver<TunPacket>>,
    outbound_tx: mpsc::Sender<TunPacket>,
    outbound_rx: Mutex<mpsc::Receiver<TunPacket>>,
    pending_raw: StdMutex<VecDeque<Vec<u8>>>,
    closed: watch::Sender<bool>,
    vnet_hdr_len: usize,
    offload_features: u32,
}

/// Bounded in-memory packet device for loopback tests and simple integrations.
///
/// `MemoryTun` is a cheap handle: clones share the same two bounded queues.
/// `inject`/`try_inject` push packets into the stack (what the stack reads);
/// `recv_outbound`/`try_recv_outbound` consume packets the stack wrote.
#[derive(Clone)]
pub struct MemoryTun {
    inner: Arc<MemoryTunInner>,
}

impl MemoryTun {
    /// Creates a raw packet device whose queues hold `capacity` packets each
    /// (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self::with_framing(capacity, 0, 0)
    }

    /// Creates an in-memory device with a 10-byte `virtio_net_hdr` prefix and
    /// all offload features advertised (TSO4/6, ECN, USO4/6, checksum).
    pub fn with_vnet_hdr(capacity: usize) -> Self {
        Self::with_framing(capacity, VIRTIO_NET_HDR_LEN, DEFAULT_OFFLOAD_FEATURES)
    }

    /// Creates an in-memory virtio-net device advertising `features`.
    pub fn with_vnet_hdr_features(capacity: usize, features: u32) -> Self {
        Self::with_framing(capacity, VIRTIO_NET_HDR_LEN, features)
    }

    fn with_framing(capacity: usize, vnet_hdr_len: usize, offload_features: u32) -> Self {
        let capacity = capacity.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        let (closed, _) = watch::channel(false);
        Self {
            inner: Arc::new(MemoryTunInner {
                inbound_tx,
                inbound_rx: Mutex::new(inbound_rx),
                outbound_tx,
                outbound_rx: Mutex::new(outbound_rx),
                pending_raw: StdMutex::new(VecDeque::new()),
                closed,
                vnet_hdr_len,
                offload_features,
            }),
        }
    }

    /// Returns a handle sharing this device's queues.
    pub fn handle(&self) -> Self {
        self.clone()
    }

    pub fn is_closed(&self) -> bool {
        *self.inner.closed.borrow()
    }

    /// Closes the device, waking blocked readers/writers and boundary methods.
    pub fn close(&self) {
        self.inner.closed.send_replace(true);
    }

    /// Pushes a raw packet that the stack will read. Waits if the inbound
    /// queue is full.
    pub async fn inject(&self, packet: Vec<u8>) -> std::result::Result<(), DeviceError> {
        self.inject_tun_packet(TunPacket::raw(packet)).await
    }

    /// Non-blocking variant of [`MemoryTun::inject`].
    pub fn try_inject(&self, packet: Vec<u8>) -> std::result::Result<(), DeviceError> {
        self.try_inject_tun_packet(TunPacket::raw(packet))
    }

    /// Pushes a packet with optional virtio-net header that the stack will
    /// read. Header metadata is rejected on a raw (`new`) device.
    pub async fn inject_tun_packet(
        &self,
        packet: TunPacket,
    ) -> std::result::Result<(), DeviceError> {
        self.validate_packet(&packet)?;
        if self.is_closed() {
            return Err(DeviceError);
        }
        let mut closed = self.inner.closed.subscribe();
        tokio::select! {
            biased;
            changed = closed.changed() => {
                if changed.is_err() || *closed.borrow() {
                    return Err(DeviceError);
                }
                Err(DeviceError)
            }
            result = self.inner.inbound_tx.send(packet) => result.map_err(|_| DeviceError),
        }
    }

    /// Non-blocking variant of [`MemoryTun::inject_tun_packet`].
    pub fn try_inject_tun_packet(&self, packet: TunPacket) -> std::result::Result<(), DeviceError> {
        self.validate_packet(&packet)?;
        if self.is_closed() {
            return Err(DeviceError);
        }
        self.inner
            .inbound_tx
            .try_send(packet)
            .map_err(|_| DeviceError)
    }

    fn validate_packet(&self, packet: &TunPacket) -> std::result::Result<(), DeviceError> {
        if self.inner.vnet_hdr_len == 0 && packet.header.is_some() {
            return Err(DeviceError);
        }
        Ok(())
    }

    /// Receives the next raw packet payload written by the stack.
    pub async fn recv_outbound(&self) -> std::result::Result<Vec<u8>, DeviceError> {
        self.recv_outbound_tun_packet()
            .await
            .map(|packet| packet.payload)
    }

    /// Non-blocking variant of [`MemoryTun::recv_outbound`].
    pub fn try_recv_outbound(&self) -> std::result::Result<Vec<u8>, DeviceError> {
        self.try_recv_outbound_tun_packet()
            .map(|packet| packet.payload)
    }

    /// Receives the next packet including optional virtio-net metadata.
    pub async fn recv_outbound_tun_packet(&self) -> std::result::Result<TunPacket, DeviceError> {
        let mut closed = self.inner.closed.subscribe();
        let mut rx = self.inner.outbound_rx.lock().await;
        loop {
            if *closed.borrow() {
                return Err(DeviceError);
            }
            tokio::select! {
                biased;
                changed = closed.changed() => {
                    if changed.is_err() || *closed.borrow() {
                        return Err(DeviceError);
                    }
                }
                packet = rx.recv() => return packet.ok_or(DeviceError),
            }
        }
    }

    /// Non-blocking variant of [`MemoryTun::recv_outbound_tun_packet`].
    pub fn try_recv_outbound_tun_packet(&self) -> std::result::Result<TunPacket, DeviceError> {
        if self.is_closed() {
            return Err(DeviceError);
        }
        let mut rx = self.inner.outbound_rx.try_lock().map_err(|_| DeviceError)?;
        rx.try_recv().map_err(|_| DeviceError)
    }

    /// Returns the configured virtio-net header size (0 for raw devices).
    pub fn vnet_hdr_len(&self) -> usize {
        self.inner.vnet_hdr_len
    }

    /// Returns the advertised offload feature mask.
    pub fn offload_features(&self) -> u32 {
        self.inner.offload_features
    }
}

#[async_trait]
impl IpDevice for MemoryTun {
    async fn read_packet(&self) -> std::result::Result<Vec<u8>, DeviceError> {
        loop {
            if let Some(packet) = {
                let mut pending = self
                    .inner
                    .pending_raw
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                pending.pop_front()
            } {
                return Ok(packet);
            }
            let packet = self.read_tun_packet().await?;
            match packet.header {
                None => return Ok(packet.payload),
                Some(header) => {
                    let Ok(segments) = header.segment_payload(&packet.payload) else {
                        // Malformed vnet frames are dropped on the raw stream
                        // instead of tearing the device down.
                        continue;
                    };
                    let mut segments = segments.into_iter();
                    let Some(first) = segments.next() else {
                        continue;
                    };
                    let rest: Vec<Vec<u8>> = segments.collect();
                    if !rest.is_empty() {
                        let mut pending = self
                            .inner
                            .pending_raw
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner());
                        for packet in rest.into_iter().rev() {
                            pending.push_front(packet);
                        }
                    }
                    return Ok(first);
                }
            }
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> std::result::Result<(), DeviceError> {
        self.write_tun_packet(TunPacket::raw(packet.to_vec())).await
    }

    async fn close(&self) {
        self.close();
    }

    fn vnet_hdr_len(&self) -> usize {
        self.inner.vnet_hdr_len
    }

    fn offload_features(&self) -> u32 {
        self.inner.offload_features
    }

    async fn read_tun_packet(&self) -> std::result::Result<TunPacket, DeviceError> {
        let mut closed = self.inner.closed.subscribe();
        let mut rx = self.inner.inbound_rx.lock().await;
        loop {
            if *closed.borrow() {
                return Err(DeviceError);
            }
            tokio::select! {
                biased;
                changed = closed.changed() => {
                    if changed.is_err() || *closed.borrow() {
                        return Err(DeviceError);
                    }
                }
                packet = rx.recv() => return packet.ok_or(DeviceError),
            }
        }
    }

    async fn write_tun_packet(&self, packet: TunPacket) -> std::result::Result<(), DeviceError> {
        self.validate_packet(&packet)?;
        if self.is_closed() {
            return Err(DeviceError);
        }
        let mut closed = self.inner.closed.subscribe();
        tokio::select! {
            biased;
            changed = closed.changed() => {
                let _ = changed;
                Err(DeviceError)
            }
            result = self.inner.outbound_tx.send(packet) => {
                result.map_err(|_| DeviceError)
            }
        }
    }
}

#[async_trait]
impl<T: IpDevice + ?Sized> IpDevice for Arc<T> {
    async fn read_packet(&self) -> std::result::Result<Vec<u8>, DeviceError> {
        (**self).read_packet().await
    }

    async fn write_packet(&self, packet: &[u8]) -> std::result::Result<(), DeviceError> {
        (**self).write_packet(packet).await
    }

    async fn close(&self) {
        (**self).close().await;
    }

    fn interface_ref(&self) -> Option<InterfaceRef> {
        (**self).interface_ref()
    }

    fn vnet_hdr_len(&self) -> usize {
        (**self).vnet_hdr_len()
    }

    fn offload_features(&self) -> u32 {
        (**self).offload_features()
    }

    async fn read_tun_packet(&self) -> std::result::Result<TunPacket, DeviceError> {
        (**self).read_tun_packet().await
    }

    async fn write_tun_packet(&self, packet: TunPacket) -> std::result::Result<(), DeviceError> {
        (**self).write_tun_packet(packet).await
    }
}

enum Command {
    DialTcp {
        target: SocketAddr,
        reply: oneshot::Sender<Result<TcpStream>>,
    },
    AcceptTcp {
        reply: oneshot::Sender<Result<IncomingTcp>>,
    },
    DialUdp {
        reply: oneshot::Sender<Result<UdpSocket>>,
    },
    AcceptUdp {
        reply: oneshot::Sender<Result<IncomingUdp>>,
    },
    DeviceClosed,
}

const COMMAND_CAPACITY: usize = 256;
const PACKET_CAPACITY: usize = 1024;
const OUTPUT_CAPACITY: usize = 1024;
const MAX_PENDING_OUTPUT: usize = 4096;
const MAX_PENDING_ACCEPTS: usize = 256;
const SHUTDOWN_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

struct StackInner {
    cmd_tx: mpsc::Sender<Command>,
    cancel_tx: watch::Sender<bool>,
    handles: std::sync::Mutex<Option<Vec<JoinHandle<()>>>>,
    done_tx: watch::Sender<bool>,
}

impl Drop for StackInner {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
        let handles = self
            .handles
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(handles) = handles {
            for handle in handles {
                handle.abort();
            }
        }
    }
}

/// Asynchronous userspace stack driver.
///
/// Spawns three bounded tasks on the current Tokio runtime: a device reader, a
/// single-owner protocol actor and a device writer. `close()` shuts down the
/// engine, closes all streams/sockets/flows and awaits all tasks.
#[derive(Clone)]
pub struct Stack {
    inner: Arc<StackInner>,
}

impl Stack {
    /// Starts a stack on the current Tokio runtime using `device` for raw IP
    /// packets. Requires an active Tokio runtime (returns `Error::Config`
    /// otherwise instead of panicking).
    pub fn start<D>(config: Config, device: D) -> Result<Self>
    where
        D: IpDevice + 'static,
    {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Config("Stack::start requires a Tokio runtime"))?;
        let egress_gro = config.egress_gro;
        let mut engine = Engine::new(config)?;
        let device: Arc<dyn IpDevice> = Arc::new(device);
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (packet_tx, packet_rx) = mpsc::channel(PACKET_CAPACITY);
        let (out_tx, out_rx): (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) =
            mpsc::channel(OUTPUT_CAPACITY);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<Engine>();
        let (wake_tx, wake_rx) = mpsc::unbounded_channel::<()>();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (done_tx, _) = watch::channel(false);
        engine.set_wake(wake_tx.clone());

        let reader_device = device.clone();
        let reader_cmd = cmd_tx.clone();
        let mut reader_cancel = cancel_rx.clone();
        let reader_tx = packet_tx;
        let reader = runtime.spawn(async move {
            loop {
                let packet = tokio::select! {
                    biased;
                    changed = reader_cancel.changed() => {
                        let _ = changed;
                        break;
                    }
                    result = reader_device.read_tun_packet() => match result {
                        Ok(packet) => packet,
                        Err(_) => {
                            let _ = reader_cmd.send(Command::DeviceClosed).await;
                            break;
                        }
                    }
                };
                let segments = match packet.header {
                    Some(header) => match header.segment_payload(&packet.payload) {
                        Ok(segments) => segments,
                        // Malformed vnet frames are dropped without stopping
                        // the stack or panicking.
                        Err(_) => continue,
                    },
                    None => vec![packet.payload],
                };
                let mut cancelled = false;
                for segment in segments {
                    tokio::select! {
                        biased;
                        changed = reader_cancel.changed() => {
                            let _ = changed;
                            cancelled = true;
                            break;
                        }
                        sent = reader_tx.send(segment) => if sent.is_err() {
                            cancelled = true;
                            break;
                        },
                    }
                }
                if cancelled {
                    break;
                }
            }
        });

        let writer_device = device.clone();
        let writer_cmd = cmd_tx.clone();
        let mut writer_cancel = cancel_rx.clone();
        let gro_features = writer_device.offload_features();
        let use_gro =
            egress_gro && writer_device.vnet_hdr_len() >= VIRTIO_NET_HDR_LEN && gro_features != 0;
        let writer = runtime.spawn(async move {
            let mut out_rx = out_rx;
            let mut coalescer = GroCoalescer::new();
            'writer: loop {
                if use_gro {
                    let first = tokio::select! {
                        biased;
                        _ = writer_cancel.changed() => break 'writer,
                        packet = out_rx.recv() => match packet {
                            Some(packet) => packet,
                            None => break 'writer,
                        },
                    };
                    let mut batch = Vec::with_capacity(64);
                    batch.push(first);
                    while batch.len() < 64 {
                        match out_rx.try_recv() {
                            Ok(packet) => batch.push(packet),
                            Err(_) => break,
                        }
                    }
                    let packets = coalescer.coalesce_with_features(batch, gro_features);
                    let mut failed = false;
                    for packet in packets {
                        let result = tokio::select! {
                            biased;
                            _ = writer_cancel.changed() => break 'writer,
                            result = writer_device.write_tun_packet(packet) => result,
                        };
                        if result.is_err() {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        let _ = writer_cmd.send(Command::DeviceClosed).await;
                        return;
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = writer_cancel.changed() => break 'writer,
                        packet = out_rx.recv() => match packet {
                            Some(packet) => {
                                let result = tokio::select! {
                                    biased;
                                    _ = writer_cancel.changed() => break 'writer,
                                    result = writer_device.write_packet(&packet) => result,
                                };
                                if result.is_err() {
                                    let _ = writer_cmd.send(Command::DeviceClosed).await;
                                    return;
                                }
                            }
                            None => break 'writer,
                        }
                    }
                }
            }
            if let Ok(mut engine) = shutdown_rx.await {
                // Reset peers before closing the device, but never let an
                // unwritable TUN hold up runtime shutdown.
                let _ = tokio::time::timeout(SHUTDOWN_WRITE_TIMEOUT, async {
                    while let Some(reset) = engine.poll_transmit() {
                        if writer_device.write_packet(&reset).await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            }
        });

        let start = Instant::now();
        let actor_cancel_tx = cancel_tx.clone();
        let actor = runtime.spawn(async move {
            run_actor(
                engine,
                packet_rx,
                cmd_rx,
                wake_rx,
                out_tx,
                shutdown_tx,
                cancel_rx,
                actor_cancel_tx,
                start,
            )
            .await;
        });

        Ok(Self {
            inner: Arc::new(StackInner {
                cmd_tx,
                cancel_tx,
                handles: std::sync::Mutex::new(Some(vec![reader, writer, actor])),
                done_tx,
            }),
        })
    }

    /// Starts a stack over several packet queues/devices sharing one Engine.
    /// Incoming packets from all queues fan in; egress writes are distributed
    /// round-robin by [`crate::MultiQueueDevice`].
    pub fn start_multi<D>(config: Config, devices: Vec<D>) -> Result<Self>
    where
        D: IpDevice + 'static,
    {
        if devices.is_empty() {
            return Err(Error::Config(
                "Stack::start_multi requires at least one device",
            ));
        }
        Self::start(config, crate::multiqueue::MultiQueueDevice::new(devices))
    }

    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T>>) -> Command,
    ) -> Result<T> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .cmd_tx
            .send(make(reply_tx))
            .await
            .map_err(|_| Error::Closed)?;
        reply_rx.await.map_err(|_| Error::Closed)?
    }

    /// Opens a TCP connection and waits for the handshake to complete.
    pub async fn dial_tcp(&self, target: SocketAddr) -> Result<TcpStream> {
        let stream = self
            .request(|reply| Command::DialTcp { target, reply })
            .await?;
        stream.wait_connected().await?;
        Ok(stream)
    }

    /// Waits for the next established incoming TCP connection.
    pub async fn accept_tcp(&self) -> Result<IncomingTcp> {
        self.request(|reply| Command::AcceptTcp { reply }).await
    }

    /// Opens a UDP socket on a fresh ephemeral port.
    pub async fn dial_udp(&self) -> Result<UdpSocket> {
        self.request(|reply| Command::DialUdp { reply }).await
    }

    /// Waits for the next incoming full-cone UDP flow.
    pub async fn accept_udp(&self) -> Result<IncomingUdp> {
        self.request(|reply| Command::AcceptUdp { reply }).await
    }

    /// Stops the stack and awaits its driver tasks. Idempotent and safe to
    /// call from multiple cloned handles.
    pub async fn close(&self) {
        let mut done = self.inner.done_tx.subscribe();
        let handles = {
            let mut guard = self
                .inner
                .handles
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.take()
        };
        let Some(handles) = handles else {
            while !*done.borrow() {
                if done.changed().await.is_err() {
                    break;
                }
            }
            return;
        };
        let _ = self.inner.cancel_tx.send(true);
        for handle in handles {
            let _ = handle.await;
        }
        self.inner.done_tx.send_replace(true);
    }

    /// True once `close()` has completed or the device closed the stack.
    pub fn is_closed(&self) -> bool {
        *self.inner.done_tx.borrow()
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_actor(
    mut engine: Engine,
    mut packet_rx: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<Command>,
    mut wake_rx: mpsc::UnboundedReceiver<()>,
    out_tx: mpsc::Sender<Vec<u8>>,
    shutdown_tx: oneshot::Sender<Engine>,
    mut cancel_rx: watch::Receiver<bool>,
    cancel_tx: watch::Sender<bool>,
    start: Instant,
) {
    let mut pending_tcp: VecDeque<oneshot::Sender<Result<IncomingTcp>>> = VecDeque::new();
    let mut pending_udp: VecDeque<oneshot::Sender<Result<IncomingUdp>>> = VecDeque::new();
    let mut pending_out: VecDeque<Vec<u8>> = VecDeque::new();
    'outer: loop {
        while pending_out.len() < MAX_PENDING_OUTPUT {
            match engine.poll_transmit() {
                Some(packet) => pending_out.push_back(packet),
                None => break,
            }
        }
        while let Some(packet) = pending_out.pop_front() {
            match out_tx.try_send(packet) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    pending_out.push_front(packet);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    break 'outer;
                }
            }
        }
        deliver_accepts(&mut engine, &mut pending_tcp, &mut pending_udp);

        let deadline = engine.next_deadline().map(|offset| start + offset);
        let timer = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timer);
        let can_process_input = pending_out.len() < MAX_PENDING_OUTPUT;
        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break 'outer;
                }
            }
            command = cmd_rx.recv() => {
                match command {
                    Some(Command::DialTcp { target, reply }) => {
                        let now = start.elapsed();
                        let result = engine.dial_tcp(target, now);
                        let _ = reply.send(result);
                        engine.poll(now);
                    }
                    Some(Command::AcceptTcp { reply }) => {
                        if let Some(incoming) = engine.accept_tcp() {
                            let _ = reply.send(Ok(incoming));
                        } else if pending_tcp.len() < MAX_PENDING_ACCEPTS {
                            pending_tcp.push_back(reply);
                        } else {
                            let _ = reply.send(Err(Error::QueueFull));
                        }
                    }
                    Some(Command::DialUdp { reply }) => {
                        let now = start.elapsed();
                        let result = engine.dial_udp(now);
                        let _ = reply.send(result);
                        engine.poll(now);
                    }
                    Some(Command::AcceptUdp { reply }) => {
                        if let Some(incoming) = engine.accept_udp() {
                            let _ = reply.send(Ok(incoming));
                        } else if pending_udp.len() < MAX_PENDING_ACCEPTS {
                            pending_udp.push_back(reply);
                        } else {
                            let _ = reply.send(Err(Error::QueueFull));
                        }
                    }
                    Some(Command::DeviceClosed) | None => {
                        break 'outer;
                    }
                }
            }
            packet = packet_rx.recv(), if can_process_input => {
                match packet {
                    Some(packet) => {
                        let now = start.elapsed();
                        let _ = engine.input_packet(&packet, now);
                        engine.poll(now);
                    }
                    None => {
                        break 'outer;
                    }
                }
            }
            _ = wake_rx.recv(), if can_process_input => {
                engine.poll(start.elapsed());
            }
            _ = &mut timer, if can_process_input => {
                engine.poll(start.elapsed());
            }
            permit = out_tx.reserve(), if !pending_out.is_empty() => {
                match permit {
                    Ok(permit) => {
                        if let Some(packet) = pending_out.pop_front() {
                            permit.send(packet);
                        }
                    }
                    Err(_) => {
                        break 'outer;
                    }
                }
            }
        }
    }
    engine.shutdown(start.elapsed());
    fail_accepts(&mut pending_tcp, &mut pending_udp);
    let _ = cancel_tx.send(true);
    let _ = shutdown_tx.send(engine);
}

fn deliver_accepts(
    engine: &mut Engine,
    pending_tcp: &mut VecDeque<oneshot::Sender<Result<IncomingTcp>>>,
    pending_udp: &mut VecDeque<oneshot::Sender<Result<IncomingUdp>>>,
) {
    while !pending_tcp.is_empty() {
        let Some(incoming) = engine.accept_tcp() else {
            break;
        };
        if let Some(reply) = pending_tcp.pop_front() {
            let _ = reply.send(Ok(incoming));
        }
    }
    while !pending_udp.is_empty() {
        let Some(incoming) = engine.accept_udp() else {
            break;
        };
        if let Some(reply) = pending_udp.pop_front() {
            let _ = reply.send(Ok(incoming));
        }
    }
}

fn fail_accepts(
    pending_tcp: &mut VecDeque<oneshot::Sender<Result<IncomingTcp>>>,
    pending_udp: &mut VecDeque<oneshot::Sender<Result<IncomingUdp>>>,
) {
    for reply in pending_tcp.drain(..) {
        let _ = reply.send(Err(Error::Closed));
    }
    for reply in pending_udp.drain(..) {
        let _ = reply.send(Err(Error::Closed));
    }
}
