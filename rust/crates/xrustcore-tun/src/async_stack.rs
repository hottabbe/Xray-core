//! Async Tokio driver and in-memory packet device.

use std::{collections::VecDeque, net::SocketAddr, sync::Arc};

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
    stream::{IncomingTcp, IncomingUdp, TcpStream, UdpSocket},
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

/// Asynchronous raw IP packet device (TUN, WireGuard tunnel, MASQUE tunnel or
/// in-memory test link). Packets are opaque IPv4/IPv6 bytes.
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
}

struct MemoryTunInner {
    inbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    outbound_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: watch::Sender<bool>,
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
    /// Creates a device whose queues hold `capacity` packets each (minimum 1).
    pub fn new(capacity: usize) -> Self {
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
                closed,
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

    /// Pushes a packet that the stack will read. Waits if the inbound queue is
    /// full.
    pub async fn inject(&self, packet: Vec<u8>) -> std::result::Result<(), DeviceError> {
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

    /// Non-blocking variant of [`MemoryTun::inject`].
    pub fn try_inject(&self, packet: Vec<u8>) -> std::result::Result<(), DeviceError> {
        if self.is_closed() {
            return Err(DeviceError);
        }
        self.inner
            .inbound_tx
            .try_send(packet)
            .map_err(|_| DeviceError)
    }

    /// Receives the next packet written by the stack. Waits if the outbound
    /// queue is empty.
    pub async fn recv_outbound(&self) -> std::result::Result<Vec<u8>, DeviceError> {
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

    /// Non-blocking variant of [`MemoryTun::recv_outbound`].
    pub fn try_recv_outbound(&self) -> std::result::Result<Vec<u8>, DeviceError> {
        if self.is_closed() {
            return Err(DeviceError);
        }
        let mut rx = self.inner.outbound_rx.try_lock().map_err(|_| DeviceError)?;
        rx.try_recv().map_err(|_| DeviceError)
    }
}

#[async_trait]
impl IpDevice for MemoryTun {
    async fn read_packet(&self) -> std::result::Result<Vec<u8>, DeviceError> {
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

    async fn write_packet(&self, packet: &[u8]) -> std::result::Result<(), DeviceError> {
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
            result = self.inner.outbound_tx.send(packet.to_vec()) => {
                result.map_err(|_| DeviceError)
            }
        }
    }

    async fn close(&self) {
        self.close();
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
        let mut engine = Engine::new(config)?;
        let device: Arc<dyn IpDevice> = Arc::new(device);
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (packet_tx, packet_rx) = mpsc::channel(PACKET_CAPACITY);
        let (out_tx, out_rx): (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) =
            mpsc::channel(OUTPUT_CAPACITY);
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
                tokio::select! {
                    biased;
                    _ = reader_cancel.changed() => break,
                    result = reader_device.read_packet() => match result {
                        Ok(packet) => {
                            tokio::select! {
                                biased;
                                _ = reader_cancel.changed() => break,
                                sent = reader_tx.send(packet) => if sent.is_err() { break; },
                            }
                        }
                        Err(_) => {
                            let _ = reader_cmd.send(Command::DeviceClosed).await;
                            break;
                        }
                    }
                }
            }
        });

        let writer_device = device.clone();
        let writer_cmd = cmd_tx.clone();
        let mut writer_cancel = cancel_rx.clone();
        let writer = runtime.spawn(async move {
            let mut out_rx = out_rx;
            loop {
                tokio::select! {
                    biased;
                    _ = writer_cancel.changed() => break,
                    packet = out_rx.recv() => match packet {
                        Some(packet) => {
                            let result = tokio::select! {
                                biased;
                                _ = writer_cancel.changed() => break,
                                result = writer_device.write_packet(&packet) => result,
                            };
                            if result.is_err() {
                                let _ = writer_cmd.send(Command::DeviceClosed).await;
                                break;
                            }
                        }
                        None => break,
                    }
                }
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
                    engine.shutdown(start.elapsed());
                    fail_accepts(&mut pending_tcp, &mut pending_udp);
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
                    engine.shutdown(start.elapsed());
                    fail_accepts(&mut pending_tcp, &mut pending_udp);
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
                        engine.shutdown(start.elapsed());
                        fail_accepts(&mut pending_tcp, &mut pending_udp);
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
                        engine.shutdown(start.elapsed());
                        fail_accepts(&mut pending_tcp, &mut pending_udp);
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
                        engine.shutdown(start.elapsed());
                        fail_accepts(&mut pending_tcp, &mut pending_udp);
                        break 'outer;
                    }
                }
            }
        }
    }
    let _ = cancel_tx.send(true);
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
