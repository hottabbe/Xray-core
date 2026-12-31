//! Server-side MASQUE CONNECT-IP tunnel manager and address pools.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::JoinSet,
    time::timeout,
};
use xrustcore_mux::CancellationToken;
use xrustcore_transport::{
    ListenContext, TransportError,
    connectip::{AddressPool, IpHeader, IpPrefix, MIN_PACKET_SIZE, WriteResult},
    masque::{MasqueAccept, MasqueConn, MasqueReject, MasqueRequestFilter, MasqueServer},
};
use xrustcore_tun::{
    Config as TunConfig, DeviceError, IpDevice, Reject443Event, Stack, TcpStream, UdpFlow,
};

use super::{
    MasqueAuthenticator, MasqueError, MasqueProxyConfig, MasqueUser, auth::unauthorized_reject,
    config::full_routes,
};

const TUNNEL_QUEUE_SIZE: usize = 512;
const STACK_QUEUE_SIZE: usize = 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Handles TCP/UDP flows accepted by the server's userspace stack.
#[async_trait]
pub trait MasqueServerHandler: Send + Sync {
    async fn handle_tcp(
        &self,
        user: MasqueUser,
        source: SocketAddr,
        destination: SocketAddr,
        stream: TcpStream,
        cancel: CancellationToken,
    );

    async fn handle_udp(
        &self,
        user: MasqueUser,
        source: SocketAddr,
        destination: SocketAddr,
        flow: UdpFlow,
        cancel: CancellationToken,
    );
}

struct RegistryState {
    next_id: u64,
    tunnels: HashMap<String, Vec<(u64, CancellationToken)>>,
}

/// Active MASQUE tunnels by user email. Removing a user through the Handler
/// API cancels every tunnel of that user, matching Go `Server.RemoveUser`
/// which closes active connections and cancels the account context.
#[derive(Default)]
pub struct MasqueTunnelRegistry {
    state: StdMutex<RegistryState>,
}

impl std::fmt::Debug for MasqueTunnelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueTunnelRegistry")
            .field("active", &self.active())
            .finish()
    }
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            next_id: 1,
            tunnels: HashMap::new(),
        }
    }
}

impl MasqueTunnelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        self: &Arc<Self>,
        email: &str,
        cancel: CancellationToken,
    ) -> MasqueTunnelRegistration {
        let key = email.to_ascii_lowercase();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        state
            .tunnels
            .entry(key.clone())
            .or_default()
            .push((id, cancel));
        drop(state);
        MasqueTunnelRegistration {
            registry: self.clone(),
            email: key,
            id,
        }
    }

    /// Cancel all tunnels belonging to `email`; returns how many were active.
    pub fn remove_user(&self, email: &str) -> usize {
        let key = email.to_ascii_lowercase();
        let removed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            state.tunnels.remove(&key).unwrap_or_default()
        };
        let count = removed.len();
        for (_, cancel) in removed {
            cancel.cancel();
        }
        count
    }

    pub fn active(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .tunnels
            .values()
            .map(Vec::len)
            .sum()
    }

    pub fn active_for(&self, email: &str) -> usize {
        let key = email.to_ascii_lowercase();
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .tunnels
            .get(&key)
            .map_or(0, Vec::len)
    }

    fn unregister(&self, email: &str, id: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let remove_key = if let Some(entries) = state.tunnels.get_mut(email) {
            entries.retain(|(entry_id, _)| *entry_id != id);
            entries.is_empty()
        } else {
            false
        };
        if remove_key {
            state.tunnels.remove(email);
        }
    }
}

/// RAII registration of one active tunnel in a [`MasqueTunnelRegistry`].
pub struct MasqueTunnelRegistration {
    registry: Arc<MasqueTunnelRegistry>,
    email: String,
    id: u64,
}

impl Drop for MasqueTunnelRegistration {
    fn drop(&mut self) {
        self.registry.unregister(&self.email, self.id);
    }
}

struct ServerTunnel {
    user: Arc<MasqueUser>,
    addrs: Vec<IpAddr>,
    conn: Arc<MasqueConn>,
    queue: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

impl ServerTunnel {
    fn send_packet(&self, packet: Vec<u8>) {
        // A slow tunnel must not block other tunnels or the stack writer.
        let _ = self.queue.try_send(packet);
    }
}

struct ServerShared {
    pools: StdMutex<Vec<AddressPool>>,
    pool_prefixes: Vec<IpPrefix>,
    local_addrs: Vec<IpAddr>,
    tunnels: Arc<RwLock<HashMap<IpAddr, Arc<ServerTunnel>>>>,
}

impl ServerShared {
    fn reserve(self: &Arc<Self>) -> Result<AddressReservation, MasqueReject> {
        let mut pools = self
            .pools
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let mut addrs = Vec::with_capacity(pools.len());
        for pool in pools.iter_mut() {
            if let Some(addr) = pool.allocate() {
                addrs.push(addr.to_canonical());
            }
        }
        if addrs.is_empty() {
            return Err(MasqueReject::new(503));
        }
        Ok(AddressReservation {
            shared: self.clone(),
            addrs,
        })
    }

    fn register(&self, tunnel: &Arc<ServerTunnel>) {
        let mut tunnels = self
            .tunnels
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        for addr in &tunnel.addrs {
            tunnels.insert(*addr, tunnel.clone());
        }
    }

    fn lookup(&self, addr: IpAddr) -> Option<Arc<ServerTunnel>> {
        let addr = addr.to_canonical();
        self.tunnels
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&addr)
            .cloned()
    }

    fn in_pool(&self, addr: IpAddr) -> bool {
        self.pool_prefixes
            .iter()
            .any(|prefix| prefix.contains(addr))
    }
}

struct TunnelReservation {
    user: Arc<MasqueUser>,
    addresses: AddressReservation,
}

/// Held from admission until the tunnel is removed from the routing map.
struct AddressReservation {
    shared: Arc<ServerShared>,
    addrs: Vec<IpAddr>,
}

impl Drop for AddressReservation {
    fn drop(&mut self) {
        let mut pools = self
            .shared
            .pools
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for addr in &self.addrs {
            for pool in pools.iter_mut() {
                if pool.prefix().contains(*addr) {
                    pool.release(*addr);
                }
            }
        }
    }
}

struct ReleaseGuard {
    addresses: AddressReservation,
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        let mut tunnels = self
            .addresses
            .shared
            .tunnels
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        for addr in &self.addresses.addrs {
            tunnels.remove(addr);
        }
    }
}

#[derive(Clone)]
struct ServerDevice {
    incoming_tx: mpsc::Sender<Vec<u8>>,
    incoming_rx: Arc<AsyncMutex<mpsc::Receiver<Vec<u8>>>>,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    tunnels: Arc<RwLock<HashMap<IpAddr, Arc<ServerTunnel>>>>,
}

impl ServerDevice {
    async fn inject(&self, packet: Vec<u8>) -> Result<(), DeviceError> {
        if *self.closed_rx.borrow() {
            return Err(DeviceError);
        }
        let mut closed = self.closed_rx.clone();
        if *closed.borrow() {
            return Err(DeviceError);
        }
        tokio::select! {
            biased;
            changed = closed.changed() => {
                let _ = changed;
                Err(DeviceError)
            }
            result = self.incoming_tx.send(packet) => result.map_err(|_| DeviceError),
        }
    }

    fn close(&self) {
        self.closed_tx.send_replace(true);
    }
}

#[async_trait]
impl IpDevice for ServerDevice {
    async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
        let mut rx = self.incoming_rx.lock().await;
        let mut closed = self.closed_rx.clone();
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

    async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
        let Some(destination) = packet_destination(packet) else {
            return Ok(());
        };
        let tunnel = self
            .tunnels
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&destination.to_canonical())
            .cloned();
        if let Some(tunnel) = tunnel {
            tunnel.send_packet(packet.to_vec());
        }
        Ok(())
    }

    async fn close(&self) {
        self.close();
    }
}

/// Bound MASQUE proxy. It authenticates and reserves addresses before accepting
/// CONNECT-IP, then serves tunnels and dispatches their stack flows.
pub struct MasqueProxyServer {
    listener: MasqueServer,
    config: Arc<MasqueProxyConfig>,
    auth: Arc<dyn MasqueAuthenticator>,
    shared: Arc<ServerShared>,
    registry: Option<Arc<MasqueTunnelRegistry>>,
    reject_event: Option<Reject443Event>,
}

impl MasqueProxyServer {
    /// Bind one inbound's endpoints with a shared pool and stack. A bind error
    /// identifies the index of the failed endpoint.
    pub async fn bind(
        endpoints: &[ListenContext],
        config: Arc<MasqueProxyConfig>,
        auth: Arc<dyn MasqueAuthenticator>,
    ) -> Result<Self, (usize, MasqueError)> {
        let pools = config.build_pools().map_err(|error| (0, error))?;
        let shared = Arc::new(ServerShared {
            pool_prefixes: pools.iter().map(AddressPool::prefix).collect(),
            pools: StdMutex::new(pools),
            local_addrs: config.local_addrs.clone(),
            tunnels: Arc::default(),
        });
        let filter: MasqueRequestFilter = Arc::new({
            let auth = auth.clone();
            let shared = shared.clone();
            move |request| {
                let user = auth.authenticate(request).ok_or_else(unauthorized_reject)?;
                let addresses = shared.reserve()?;
                Ok(MasqueAccept::with_data(TunnelReservation {
                    user,
                    addresses,
                }))
            }
        });
        let listener = MasqueServer::listen_many_with_filter(endpoints, Some(filter))
            .await
            .map_err(|(index, error)| (index, error.into()))?;
        Ok(Self {
            listener,
            config,
            auth,
            shared,
            registry: None,
            reject_event: None,
        })
    }

    pub fn endpoint_addrs(&self) -> impl Iterator<Item = &[SocketAddr]> {
        self.listener.endpoint_addrs()
    }

    pub async fn close(self) {
        self.listener.close().await;
    }

    /// Attach the per-inbound active tunnel registry used by `RemoveUser`.
    pub fn with_tunnel_registry(mut self, registry: Arc<MasqueTunnelRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Attach the Hray `hray.udp443.icmp` debug event callback.
    pub fn with_reject_event(mut self, event: Reject443Event) -> Self {
        self.reject_event = Some(event);
        self
    }

    pub async fn run(
        mut self,
        handler: Arc<dyn MasqueServerHandler>,
        cancel: CancellationToken,
    ) -> Result<(), MasqueError> {
        let server_cancel = cancel.child_token();
        let shared = self.shared.clone();
        let (incoming_tx, incoming_rx) = mpsc::channel(STACK_QUEUE_SIZE);
        let (closed_tx, closed_rx) = watch::channel(false);
        let device = ServerDevice {
            incoming_tx,
            incoming_rx: Arc::new(AsyncMutex::new(incoming_rx)),
            closed_tx,
            closed_rx,
            tunnels: shared.tunnels.clone(),
        };

        let mut tun = TunConfig::remote()
            .accept_incoming(true)
            .mtu(self.config.mtu)
            .reject_udp_443(self.config.reject_udp_443);
        if let Some(event) = self.reject_event.clone() {
            tun = tun.reject_udp_443_event(event);
        }
        for addr in &self.config.local_addrs {
            tun = tun.address(*addr);
        }
        let stack = match Stack::start(tun, device.clone()) {
            Ok(stack) => stack,
            Err(error) => {
                self.close().await;
                return Err(error.into());
            }
        };

        let mut stack_tasks = JoinSet::new();
        for is_tcp in [true, false] {
            let stack = stack.clone();
            let shared = shared.clone();
            let handler = handler.clone();
            let cancel = server_cancel.clone();
            stack_tasks.spawn(async move {
                if is_tcp {
                    accept_tcp_loop(stack, shared, handler, cancel).await;
                } else {
                    accept_udp_loop(stack, shared, handler, cancel).await;
                }
            });
        }

        let mut tunnel_tasks: JoinSet<()> = JoinSet::new();
        let outcome: Result<(), MasqueError> = loop {
            tokio::select! {
                biased;
                () = server_cancel.cancelled() => break Ok(()),
                Some(_result) = tunnel_tasks.join_next(), if !tunnel_tasks.is_empty() => {}
                accepted = self.listener.accept() => match accepted {
                    Ok(mut conn) => {
                        let Some(TunnelReservation { user, addresses }) =
                            conn.take_accept_data()
                        else {
                            conn.close().await;
                            continue;
                        };
                        if server_cancel.is_cancelled() || conn.max_packet_size() < MIN_PACKET_SIZE {
                            drop(addresses);
                            conn.close().await;
                            continue;
                        }
                        let (queue, queue_rx) = mpsc::channel(TUNNEL_QUEUE_SIZE);
                        let tunnel = Arc::new(ServerTunnel {
                            user,
                            addrs: addresses.addrs.clone(),
                            conn: Arc::new(conn),
                            queue,
                            cancel: server_cancel.child_token(),
                        });
                        shared.register(&tunnel);
                        let guard = ReleaseGuard { addresses };
                        let registration = self
                            .registry
                            .as_ref()
                            .map(|registry| registry.register(&tunnel.user.email, tunnel.cancel.clone()));
                        if !self.auth.contains_user(&tunnel.user) {
                            tunnel.cancel.cancel();
                            drop(registration);
                            drop(guard);
                            tunnel.conn.close().await;
                            continue;
                        }
                        let device = device.clone();
                        let shared = shared.clone();
                        tunnel_tasks.spawn(async move {
                            run_tunnel(tunnel, guard, registration, queue_rx, device, shared).await;
                        });
                    }
                    Err(TransportError::Cancelled) => break Ok(()),
                    Err(error) => break Err(error.into()),
                }
            }
        };

        server_cancel.cancel();
        self.listener.close().await;

        let drain_tunnels = async { while tunnel_tasks.join_next().await.is_some() {} };
        if timeout(SHUTDOWN_TIMEOUT, drain_tunnels).await.is_err() {
            tunnel_tasks.abort_all();
            while tunnel_tasks.join_next().await.is_some() {}
        }
        let drain_stack = async { while stack_tasks.join_next().await.is_some() {} };
        if timeout(SHUTDOWN_TIMEOUT, drain_stack).await.is_err() {
            stack_tasks.abort_all();
            while stack_tasks.join_next().await.is_some() {}
        }
        device.close();
        stack.close().await;
        outcome
    }
}

async fn accept_tcp_loop(
    stack: Stack,
    shared: Arc<ServerShared>,
    handler: Arc<dyn MasqueServerHandler>,
    cancel: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    // Keep the pending accept request alive across handler-task completions:
    // dropping a Stack accept future loses the queued IncomingTcp reply.
    let mut accept = Box::pin(stack.accept_tcp());
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    let _ = error;
                }
            }
            result = &mut accept => {
                match result {
                    Ok(incoming) => {
                        if let Some(tunnel) = shared.lookup(incoming.source.ip()) {
                            let user = (*tunnel.user).clone();
                            let task_cancel = tunnel.cancel.clone();
                            let handler = handler.clone();
                            tasks.spawn(async move {
                                handler.handle_tcp(
                                    user,
                                    incoming.source,
                                    incoming.destination,
                                    incoming.stream,
                                    task_cancel,
                                ).await;
                            });
                        }
                    }
                    Err(_) => break,
                }
                accept = Box::pin(stack.accept_tcp());
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn accept_udp_loop(
    stack: Stack,
    shared: Arc<ServerShared>,
    handler: Arc<dyn MasqueServerHandler>,
    cancel: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    let mut accept = Box::pin(stack.accept_udp());
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    let _ = error;
                }
            }
            result = &mut accept => {
                match result {
                    Ok(incoming) => {
                        if let Some(tunnel) = shared.lookup(incoming.source.ip()) {
                            let user = (*tunnel.user).clone();
                            let task_cancel = tunnel.cancel.clone();
                            let handler = handler.clone();
                            tasks.spawn(async move {
                                handler.handle_udp(
                                    user,
                                    incoming.source,
                                    incoming.destination,
                                    incoming.flow,
                                    task_cancel,
                                ).await;
                            });
                        }
                    }
                    Err(_) => break,
                }
                accept = Box::pin(stack.accept_udp());
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn run_tunnel(
    tunnel: Arc<ServerTunnel>,
    guard: ReleaseGuard,
    _registration: Option<MasqueTunnelRegistration>,
    mut queue_rx: mpsc::Receiver<Vec<u8>>,
    device: ServerDevice,
    shared: Arc<ServerShared>,
) {
    let conn = tunnel.conn.clone();
    let cancel = tunnel.cancel.clone();
    let prefixes: Vec<IpPrefix> = tunnel
        .addrs
        .iter()
        .filter_map(|addr| IpPrefix::new(*addr, host_bits(*addr)))
        .collect();
    if conn.connectip().assign_addresses(Some(&prefixes)).is_err() {
        return;
    }
    if conn
        .connectip()
        .advertise_route(&full_routes(&tunnel.addrs))
        .is_err()
    {
        return;
    }

    let request_conn = conn.clone();
    let request_addrs = tunnel.addrs.clone();
    let request_task = tokio::spawn(async move {
        serve_address_requests(&request_conn, &request_addrs).await;
    });

    let writer_tunnel = tunnel.clone();
    let writer_device = device.clone();
    let writer_cancel = cancel.clone();
    let writer = tokio::spawn(async move {
        loop {
            let packet = tokio::select! {
                biased;
                () = writer_cancel.cancelled() => break,
                packet = queue_rx.recv() => match packet {
                    Some(packet) => packet,
                    None => break,
                },
            };
            match writer_tunnel.conn.write_packet(&packet).await {
                Ok(WriteResult::Sent | WriteResult::Dropped) => {}
                Ok(WriteResult::PacketTooBig(icmp)) => {
                    let _ = writer_device.inject(icmp).await;
                }
                Err(_) => break,
            }
        }
        writer_cancel.cancel();
    });

    let read = read_tunnel_loop(&tunnel, &shared, &device, &cancel);
    tokio::pin!(read);
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = &mut read => {}
    }
    cancel.cancel();
    conn.close().await;
    if timeout(Duration::from_secs(1), writer).await.is_err() {
        // writer future was moved into the timeout; nothing to abort here.
    }
    request_task.abort();
    let _ = request_task.await;
    drop(guard);
}

async fn read_tunnel_loop(
    tunnel: &Arc<ServerTunnel>,
    shared: &Arc<ServerShared>,
    device: &ServerDevice,
    cancel: &CancellationToken,
) -> Result<(), MasqueError> {
    let conn = &tunnel.conn;
    let max = conn.max_packet_size().clamp(MIN_PACKET_SIZE, 65535);
    let mut buf = vec![0u8; max];
    loop {
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            result = conn.read_packet(&mut buf) => result,
        };
        let size = match result {
            Ok(size) => size,
            Err(error) if error.is_closed() => return Ok(()),
            Err(_) => continue,
        };
        if size == 0 {
            continue;
        }
        let packet = &buf[..size];
        let Some(destination) = packet_destination(packet) else {
            continue;
        };
        if forbidden_destination(destination) {
            continue;
        }
        if let Some(other) = shared.lookup(destination) {
            if !Arc::ptr_eq(&other, tunnel) {
                other.send_packet(packet.to_vec());
            }
            continue;
        }
        if shared.in_pool(destination) && !shared.local_addrs.contains(&destination) {
            continue;
        }
        let injected = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            result = device.inject(packet.to_vec()) => result,
        };
        if injected.is_err() {
            return Ok(());
        }
    }
}

async fn serve_address_requests(conn: &Arc<MasqueConn>, addrs: &[IpAddr]) {
    loop {
        let Ok(request) = conn.connectip().receive_address_request().await else {
            break;
        };
        let mut used = Vec::new();
        let mut assignments = Vec::with_capacity(request.prefixes().len());
        for requested in request.prefixes() {
            let mut chosen = None;
            for addr in addrs {
                if addr.is_ipv4() == requested.is_v4()
                    && !used.contains(addr)
                    && let Some(prefix) = IpPrefix::new(*addr, host_bits(*addr))
                {
                    used.push(*addr);
                    chosen = Some(prefix);
                    break;
                }
            }
            assignments.push(chosen);
        }
        let mut additional = Vec::new();
        for addr in addrs {
            if !used.contains(addr)
                && let Some(prefix) = IpPrefix::new(*addr, host_bits(*addr))
            {
                additional.push(prefix);
            }
        }
        if request.respond(&assignments, &additional).is_err() {
            break;
        }
    }
}

fn host_bits(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    IpHeader::parse(packet)
        .ok()
        .map(|header| header.destination)
}

fn forbidden_destination(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_multicast(),
        IpAddr::V6(ip) => ip.is_multicast() || (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}
