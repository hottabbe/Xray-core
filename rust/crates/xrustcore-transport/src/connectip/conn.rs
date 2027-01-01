//! CONNECT-IP tunnel state machine and packet I/O (port of Go `connectip/conn.go`
//! and `address.go`).

use std::{
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use futures_util::FutureExt;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    address::{IpPrefix, REJECTED_V4, REJECTED_V6},
    capsule::{
        self, AddressAssignCapsule, AddressRequestCapsule, AssignedAddress, Capsule, CapsuleError,
        IpRoute, MAX_ADDRESSES_PER_CAPSULE, MAX_CAPSULE_BODY, MAX_ROUTES_PER_CAPSULE,
        check_route_order,
    },
    icmp::{IcmpError, compose_icmp_too_large_packet},
    ip::{IPPROTO_ICMP, IPPROTO_ICMPV6, IpHeader, IpVersion, prepare_outgoing_packet},
    varint,
};

pub const MAX_QUEUED_CAPSULES: usize = 128;
pub const MAX_QUEUED_DATAGRAMS: usize = 128;
pub const MAX_CAPSULE_PACKET_SIZE: usize = (1 << 16) - 1;
pub(crate) const MAX_DATAGRAM_CAPSULE_SIZE: usize = 65_535 + 1;
pub(crate) const HTTP3_NO_ERROR: u64 = 0x100;
pub(crate) const HTTP3_EXCESSIVE_LOAD: u64 = 0x107;
pub(crate) const HTTP3_MESSAGE_ERROR: u64 = 0x10e;
pub(crate) const HTTP3_REQUEST_CANCELLED: u64 = 0x10c;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CloseReason {
    pub remote: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectIpError {
    #[error("connect-ip: connection closed")]
    Closed { remote: bool },
    #[error("connect-ip: {0}")]
    Protocol(String),
    #[error("connect-ip: capsule limit exceeded: {0}")]
    CapsuleLimit(String),
    #[error("connect-ip: capsule queue full")]
    QueueFull,
    #[error("connect-ip: tunnel MTU below the minimum link MTU: {0} bytes")]
    MtuTooSmall(usize),
    #[error("connect-ip: short buffer")]
    ShortBuffer,
    #[error("connect-ip: invalid address request")]
    InvalidAddressRequest,
    #[error("connect-ip: address request already answered")]
    AlreadyAnswered,
    #[error("connect-ip: malformed datagram: {0}")]
    MalformedDatagram(String),
    #[error("connect-ip: datagram source address not allowed: {0}")]
    SourceNotAllowed(IpAddr),
    #[error("connect-ip: datagram destination address / protocol not allowed: {0} (protocol: {1})")]
    DestinationNotAllowed(IpAddr, u8),
    #[error("connect-ip: {0}")]
    Io(#[from] io::Error),
}

impl ConnectIpError {
    pub fn is_closed(&self) -> bool {
        matches!(self, Self::Closed { .. })
    }

    pub fn is_mtu_too_small(&self) -> bool {
        matches!(self, Self::MtuTooSmall(_))
    }
}

/// Result of [`ConnectIpConn::write_packet`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteResult {
    /// The packet was handed to the tunnel.
    Sent,
    /// The packet was invalid (or unsupported) and silently dropped, matching
    /// Go's `WritePacket` returning `(nil, nil)` for malformed packets.
    Dropped,
    /// The packet exceeded the tunnel MTU; this ICMP Packet Too Big packet
    /// should be delivered to the local sender.
    PacketTooBig(Vec<u8>),
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DatagramError {
    #[error("datagram too large")]
    TooLarge { max_payload: usize },
    #[error("datagrams are not supported")]
    Unsupported,
    #[error("datagram transport closed")]
    Closed,
    #[error("datagram transport failed")]
    Failed,
}

/// Read half of the capsule byte stream.
#[async_trait]
pub trait TunnelRead: Send {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn cancel_read(&mut self, _code: u64) {}
}

/// Write half of the capsule byte stream.
#[async_trait]
pub trait TunnelWrite: Send {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
    async fn finish(&mut self) -> io::Result<()>;
    fn cancel_write(&mut self, _code: u64) {}
}

/// Reliable/unreliable datagram transport used by HTTP/3 CONNECT-IP.
///
/// `send`/`recv` payloads include the CONNECT-IP context ID but not the HTTP/3
/// quarter-stream-ID prefix. `max_payload_size` is the maximum accepted `send`
/// payload length (already excluding the quarter-stream-ID prefix).
#[async_trait]
pub trait DatagramTransport: Send + Sync {
    fn send(&self, data: &[u8]) -> Result<(), DatagramError>;
    fn max_payload_size(&self) -> Option<usize>;
    async fn recv(&self) -> Result<Bytes, DatagramError>;
    fn close(&self) {}
}

#[derive(Clone, Copy, Debug)]
enum WriterSignal {
    Finish,
    Abort(u64),
}

#[derive(Debug)]
struct State {
    close: Option<CloseReason>,
    peer_addresses: Option<Vec<IpPrefix>>,
    local_routes: Vec<IpRoute>,
    assigned_addresses: Vec<IpPrefix>,
    last_address_request_id: u64,
}

#[derive(Clone)]
struct Shared {
    state: Arc<Mutex<State>>,
    close_watch: watch::Sender<Option<CloseReason>>,
    writer_signal: watch::Sender<Option<WriterSignal>>,
    reader_cancel: CancellationToken,
    write_done: Arc<AtomicBool>,
    write_notify: Arc<Notify>,
    h3: bool,
    bare: bool,
}

impl Shared {
    fn close_error(&self) -> Option<ConnectIpError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .close
            .map(|c| ConnectIpError::Closed { remote: c.remote })
    }

    fn closed_or(&self, fallback: ConnectIpError) -> ConnectIpError {
        self.close_error().unwrap_or(fallback)
    }

    /// Returns true only when this call transitioned the connection to closed.
    fn set_close(&self, remote: bool) -> bool {
        let first = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.close.is_some() {
                false
            } else {
                state.close = Some(CloseReason { remote });
                true
            }
        };
        if first {
            self.close_watch.send_replace(Some(CloseReason { remote }));
        }
        first
    }

    fn signal_writer(&self, signal: WriterSignal) {
        let _ = self.writer_signal.send_if_modified(|current| {
            let replace = matches!(
                (current.as_ref(), &signal),
                (None, _) | (Some(WriterSignal::Finish), WriterSignal::Abort(_))
            );
            if replace {
                *current = Some(signal);
            }
            replace
        });
    }

    fn fail_local(&self, code: u64) {
        self.set_close(false);
        self.signal_writer(WriterSignal::Abort(code));
        self.reader_cancel.cancel();
    }
}

struct Inner {
    shared: Shared,
    write_tx: mpsc::Sender<WriteCmd>,
    datagram_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    assigned_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<AssignedAddress>>>>,
    requests_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<AddressRequestCapsule>>>,
    routes_rx: Arc<tokio::sync::Mutex<watch::Receiver<Option<Vec<IpRoute>>>>>,
    request_id_lock: Mutex<()>,
    datagrams: Option<Arc<dyn DatagramTransport>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shared
            .signal_writer(WriterSignal::Abort(HTTP3_NO_ERROR));
        self.shared.reader_cancel.cancel();
    }
}

enum WriteCmd {
    Data {
        data: Vec<u8>,
        ack: Option<oneshot::Sender<Result<(), io::ErrorKind>>>,
    },
}

/// One CONNECT-IP tunnel carrying IP packets and control capsules.
#[derive(Clone)]
pub struct ConnectIpConn {
    inner: Arc<Inner>,
}

impl ConnectIpConn {
    /// Construct a tunnel from a capsule stream and optional HTTP/3 datagram
    /// transport. For HTTP/2 pass `datagrams = None`; IP packets are then sent
    /// as DATAGRAM capsules on the stream. `bare` selects the Cloudflare WARP
    /// bare packet format used for H2 (no context ID).
    pub fn new(
        reader: Box<dyn TunnelRead>,
        writer: Box<dyn TunnelWrite>,
        datagrams: Option<Arc<dyn DatagramTransport>>,
        bare: bool,
    ) -> Self {
        let h3 = datagrams.is_some();
        let shared = Shared {
            state: Arc::new(Mutex::new(State {
                close: None,
                peer_addresses: None,
                local_routes: Vec::new(),
                assigned_addresses: Vec::new(),
                last_address_request_id: 0,
            })),
            close_watch: watch::channel(None).0,
            writer_signal: watch::channel(None).0,
            reader_cancel: CancellationToken::new(),
            write_done: Arc::new(AtomicBool::new(false)),
            write_notify: Arc::new(Notify::new()),
            h3,
            bare,
        };
        let (write_tx, write_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let (datagram_tx, datagram_rx) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        let (assigned_tx, assigned_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let (requests_tx, requests_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let (routes_tx, routes_rx) = watch::channel(None);

        let reader_ctx = ReaderCtx {
            shared: shared.clone(),
            assigned_tx,
            requests_tx,
            routes_tx,
            datagram_tx,
        };
        let reader_shared = shared.clone();
        let reader_cancel = shared.reader_cancel.clone();
        tokio::spawn(async move {
            reader_task(reader_shared, reader_ctx, reader_cancel, reader).await;
        });
        let writer_shared = shared.clone();
        let writer_signal_rx = shared.writer_signal.subscribe();
        let writer_datagrams = datagrams.clone();
        tokio::spawn(async move {
            writer_task(
                writer_shared,
                writer,
                write_rx,
                writer_signal_rx,
                writer_datagrams,
            )
            .await;
        });

        let inner = Inner {
            shared,
            write_tx,
            datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
            assigned_rx: Arc::new(tokio::sync::Mutex::new(assigned_rx)),
            requests_rx: Arc::new(tokio::sync::Mutex::new(requests_rx)),
            routes_rx: Arc::new(tokio::sync::Mutex::new(routes_rx)),
            request_id_lock: Mutex::new(()),
            datagrams,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    fn shared(&self) -> &Shared {
        &self.inner.shared
    }

    fn close_error(&self) -> Option<ConnectIpError> {
        self.shared().close_error()
    }

    pub fn is_closed(&self) -> bool {
        self.close_error().is_some()
    }

    pub(crate) async fn closed(&self) {
        wait_for_close(self.shared()).await;
    }

    // Keep the lock across enqueue and the corresponding policy update.
    // Concurrent callers must publish restrictions in the same order as
    // their capsules, before any packet from the peer can be validated.
    fn try_queue(
        &self,
        capsule: &Capsule,
    ) -> Result<std::sync::MutexGuard<'_, State>, ConnectIpError> {
        let encoded = capsule.encoded().map_err(|e| self.capsule_error(e))?;
        let state = self
            .shared()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = state.close {
            return Err(ConnectIpError::Closed {
                remote: reason.remote,
            });
        }
        match self.inner.write_tx.try_send(WriteCmd::Data {
            data: encoded,
            ack: None,
        }) {
            Ok(()) => Ok(state),
            Err(mpsc::error::TrySendError::Full(_)) => {
                drop(state);
                self.shared().fail_local(HTTP3_EXCESSIVE_LOAD);
                Err(ConnectIpError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(ConnectIpError::Protocol("tunnel writer is closed".into()))
            }
        }
    }

    fn capsule_error(&self, error: CapsuleError) -> ConnectIpError {
        match error {
            CapsuleError::Limit(msg) => ConnectIpError::CapsuleLimit(msg),
            CapsuleError::TooLarge(size) => {
                ConnectIpError::Protocol(format!("capsule body too large: {size}"))
            }
            other => ConnectIpError::Protocol(other.to_string()),
        }
    }

    fn closed_or(&self, fallback: ConnectIpError) -> ConnectIpError {
        self.shared().closed_or(fallback)
    }

    /// Advertise routes to the peer. The routes are validated and must be
    /// ordered by IP version, protocol and ascending range, like Go.
    pub fn advertise_route(&self, routes: &[IpRoute]) -> Result<(), ConnectIpError> {
        for (i, route) in routes.iter().enumerate() {
            if let Err(error) = route.validate().and_then(|()| {
                if i > 0 {
                    check_route_order(routes[i - 1], *route)
                } else {
                    Ok(())
                }
            }) {
                return Err(ConnectIpError::Protocol(format!(
                    "invalid route {i}: {}",
                    match error {
                        CapsuleError::Limit(msg) => format!("capsule limit exceeded: {msg}"),
                        other => other.to_string(),
                    }
                )));
            }
        }
        if routes.len() > MAX_ROUTES_PER_CAPSULE {
            return Err(ConnectIpError::CapsuleLimit(format!(
                "ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {MAX_ROUTES_PER_CAPSULE})"
            )));
        }
        if let Some(err) = self.close_error() {
            return Err(err);
        }
        let capsule = Capsule::RouteAdvertisement(capsule::RouteAdvertisementCapsule {
            routes: routes.to_vec(),
        });
        self.try_queue(&capsule)?.local_routes = routes.to_vec();
        Ok(())
    }

    /// Request addresses from the peer, returning assigned request IDs.
    pub fn request_addresses(&self, prefixes: &[IpPrefix]) -> Result<Vec<u64>, ConnectIpError> {
        if prefixes.is_empty() {
            return Err(ConnectIpError::Protocol(
                "address request must contain at least one prefix".into(),
            ));
        }
        if prefixes.len() > MAX_ADDRESSES_PER_CAPSULE {
            return Err(ConnectIpError::CapsuleLimit(format!(
                "ADDRESS_REQUEST capsule contains too many addresses (maximum {MAX_ADDRESSES_PER_CAPSULE})"
            )));
        }
        let _guard = self
            .inner
            .request_id_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(err) = self.close_error() {
            return Err(err);
        }
        let last = {
            let state = self
                .shared()
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.last_address_request_id
        };
        let mut ids = Vec::with_capacity(prefixes.len());
        let mut next = last;
        for _ in 0..prefixes.len() {
            next = next.wrapping_add(1);
            if next == 0 {
                return Err(ConnectIpError::Protocol(
                    "address request ID space exhausted".into(),
                ));
            }
            ids.push(next);
        }
        let capsule = Capsule::AddressRequest(AddressRequestCapsule {
            request_ids: ids.clone(),
            prefixes: prefixes.to_vec(),
        });
        self.try_queue(&capsule)?.last_address_request_id = next;
        Ok(ids)
    }

    /// Wait for the next ADDRESS_ASSIGN capsule from the peer.
    pub async fn receive_address_assignment(&self) -> Result<Vec<AssignedAddress>, ConnectIpError> {
        let mut rx = self.inner.assigned_rx.lock().await;
        if let Some(err) = self.close_error() {
            return match rx.try_recv() {
                Ok(item) => Ok(item),
                Err(_) => Err(err),
            };
        }
        tokio::select! {
            biased;
            item = rx.recv() => item.ok_or_else(|| {
                self.closed_or(ConnectIpError::Protocol("assignment queue closed".into()))
            }),
            () = wait_for_close(self.shared()) => {
                match rx.try_recv() {
                    Ok(item) => Ok(item),
                    Err(_) => Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true })),
                }
            }
        }
    }

    /// Set the local assigned addresses (used by WARP or by a server before
    /// accepting packets). Does not send a capsule.
    pub fn set_assigned_addresses(&self, prefixes: Vec<IpPrefix>) {
        let mut state = self
            .shared()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.assigned_addresses = prefixes;
    }

    /// Wait for the next ADDRESS_REQUEST capsule from the peer.
    pub async fn receive_address_request(&self) -> Result<AddressRequest, ConnectIpError> {
        let mut rx = self.inner.requests_rx.lock().await;
        let item = if let Some(err) = self.close_error() {
            rx.try_recv().map_err(|_| err)?
        } else {
            tokio::select! {
                biased;
                item = rx.recv() => item.ok_or_else(|| {
                    self.closed_or(ConnectIpError::Protocol("request queue closed".into()))
                })?,
                () = wait_for_close(self.shared()) => {
                    rx.try_recv().map_err(|_| {
                        self.close_error().unwrap_or(ConnectIpError::Closed { remote: true })
                    })?
                }
            }
        };
        Ok(AddressRequest {
            prefixes: item.prefixes.clone(),
            requested: item,
            conn: self.clone(),
            responded: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Send an ADDRESS_ASSIGN capsule. `None` mirrors Go's nil slice (no peer
    /// restriction); `Some(&[])` restricts the peer to no source addresses.
    pub fn assign_addresses(&self, prefixes: Option<&[IpPrefix]>) -> Result<(), ConnectIpError> {
        let is_nil = prefixes.is_none();
        let addresses = prefixes
            .map(|list| {
                list.iter()
                    .map(|prefix| AssignedAddress {
                        request_id: 0,
                        prefix: *prefix,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let capsule = Capsule::AddressAssign(AddressAssignCapsule { addresses });
        self.send_address_assignment(&capsule, true, is_nil)
    }

    fn send_address_assignment(
        &self,
        capsule: &Capsule,
        restrict_peer: bool,
        addresses_is_nil: bool,
    ) -> Result<(), ConnectIpError> {
        if let Some(err) = self.close_error() {
            return Err(err);
        }
        let mut state = self.try_queue(capsule)?;
        if !restrict_peer && state.peer_addresses.is_none() {
            return Ok(());
        }
        let prefixes = if addresses_is_nil {
            None
        } else {
            let Capsule::AddressAssign(assign) = capsule else {
                return Ok(());
            };
            Some(
                assign
                    .addresses
                    .iter()
                    .filter(|a| !a.rejected())
                    .map(|a| a.prefix)
                    .collect(),
            )
        };
        state.peer_addresses = prefixes;
        Ok(())
    }

    fn send_address_assign_capsule(
        &self,
        assign: AddressAssignCapsule,
        restrict_peer: bool,
    ) -> Result<(), ConnectIpError> {
        let capsule = Capsule::AddressAssign(assign);
        self.send_address_assignment(&capsule, restrict_peer, false)
    }

    /// Return the latest advertised routes, waiting for the next update.
    pub async fn routes(&self) -> Result<Vec<IpRoute>, ConnectIpError> {
        let mut rx = self.inner.routes_rx.lock().await;
        loop {
            if let Some(err) = self.close_error() {
                return Err(err);
            }
            tokio::select! {
                biased;
                result = rx.changed() => {
                    if result.is_err() {
                        return Err(self.closed_or(ConnectIpError::Closed { remote: true }));
                    }
                    if let Some(routes) = rx.borrow_and_update().clone() {
                        return Ok(routes);
                    }
                }
                () = wait_for_close(self.shared()) => {
                    return Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true }));
                }
            }
        }
    }

    /// Read one IP packet. Malformed or disallowed packets are dropped
    /// internally; a buffer that is too small yields [`ConnectIpError::ShortBuffer`].
    pub async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, ConnectIpError> {
        loop {
            if let Some(err) = self.close_error() {
                return Err(err);
            }
            let data: Bytes = if let Some(datagrams) = &self.inner.datagrams {
                let mut close_rx = self.shared().close_watch.subscribe();
                tokio::select! {
                    biased;
                    () = wait_close_rx(&mut close_rx) => {
                        return Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true }));
                    }
                    result = datagrams.recv() => match result {
                        Ok(data) => data,
                        Err(DatagramError::Closed) => {
                            return Err(self.closed_or(ConnectIpError::Closed { remote: true }));
                        }
                        Err(error) => return Err(self.closed_or(ConnectIpError::Io(io::Error::other(error)))),
                    }
                }
            } else {
                let mut rx = self.inner.datagram_rx.lock().await;
                let mut close_rx = self.shared().close_watch.subscribe();
                tokio::select! {
                    biased;
                    () = wait_close_rx(&mut close_rx) => {
                        return Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true }));
                    }
                    item = rx.recv() => match item {
                        Some(data) => Bytes::from(data),
                        None => return Err(self.closed_or(ConnectIpError::Closed { remote: true })),
                    }
                }
            };
            let mut packet: &[u8] = &data;
            if !self.shared().bare || packet.is_empty() || packet[0] == 0 {
                match varint::decode(packet) {
                    Ok(Some((0, used))) => {
                        packet = &packet[used..];
                    }
                    _ => continue,
                }
            }
            if self.validate_incoming(packet).is_err() {
                continue;
            }
            if packet.len() > buf.len() {
                return Err(ConnectIpError::ShortBuffer);
            }
            buf[..packet.len()].copy_from_slice(packet);
            return Ok(packet.len());
        }
    }

    fn validate_incoming(&self, data: &[u8]) -> Result<(), ConnectIpError> {
        if data.is_empty() {
            return Err(ConnectIpError::MalformedDatagram("empty packet".into()));
        }
        let header = IpHeader::parse(data).map_err(|e| match e {
            super::ip::IpError::TooShort => ConnectIpError::MalformedDatagram("too short".into()),
            super::ip::IpError::UnknownVersion => {
                ConnectIpError::Protocol("unknown IP versions".into())
            }
            other => ConnectIpError::MalformedDatagram(other.to_string()),
        })?;
        let state = self
            .shared()
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = &state.peer_addresses
            && !peer.iter().any(|p| p.contains(header.source))
        {
            return Err(ConnectIpError::SourceNotAllowed(header.source));
        }
        let mut allowed_dst = state
            .assigned_addresses
            .iter()
            .any(|p| p.contains(header.destination));
        if !allowed_dst {
            let is_icmp = match header.version {
                IpVersion::V4 => header.protocol == IPPROTO_ICMP,
                IpVersion::V6 => header.protocol == IPPROTO_ICMPV6,
            };
            allowed_dst = state.local_routes.iter().any(|route| {
                if route.start.is_ipv4() != header.destination.is_ipv4() {
                    return false;
                }
                if header.destination < route.start || header.destination > route.end {
                    return false;
                }
                is_icmp || route.protocol == 0 || route.protocol == header.protocol
            });
        }
        if !allowed_dst {
            return Err(ConnectIpError::DestinationNotAllowed(
                header.destination,
                header.protocol,
            ));
        }
        Ok(())
    }

    /// Send one IP packet. The input slice is never mutated.
    pub async fn write_packet(&self, packet: &[u8]) -> Result<WriteResult, ConnectIpError> {
        if let Some(err) = self.close_error() {
            return Err(err);
        }
        let mut outgoing = packet.to_vec();
        if prepare_outgoing_packet(&mut outgoing).is_err() {
            return Ok(WriteResult::Dropped);
        }
        let context_len = if self.shared().bare { 0 } else { 1 };
        let mut payload = Vec::with_capacity(context_len + outgoing.len());
        if context_len == 1 {
            payload.push(0);
        }
        payload.extend_from_slice(&outgoing);

        if let Some(datagrams) = &self.inner.datagrams {
            match datagrams.send(&payload) {
                Ok(()) => Ok(WriteResult::Sent),
                Err(DatagramError::TooLarge { max_payload }) => {
                    let mtu = max_payload.saturating_sub(context_len);
                    // Go mutates the IP header before attempting SendDatagram.
                    // Quote that forwarded packet without changing the caller's buffer.
                    match compose_icmp_too_large_packet(&outgoing, mtu as i64) {
                        Ok(icmp) => Ok(WriteResult::PacketTooBig(icmp)),
                        Err(IcmpError::MtuTooSmall(_)) => Err(ConnectIpError::MtuTooSmall(mtu)),
                        Err(_) => Ok(WriteResult::Dropped),
                    }
                }
                Err(DatagramError::Closed) => {
                    Err(self.closed_or(ConnectIpError::Closed { remote: true }))
                }
                Err(DatagramError::Unsupported | DatagramError::Failed) => {
                    Err(ConnectIpError::Io(io::Error::other("datagram send failed")))
                }
            }
        } else {
            let capsule = Capsule::Datagram(payload);
            let data = capsule.encoded().map_err(|e| self.capsule_error(e))?;
            let (ack_tx, mut ack_rx) = oneshot::channel();
            let mut close_rx = self.shared().close_watch.subscribe();
            let send = self.inner.write_tx.send(WriteCmd::Data {
                data,
                ack: Some(ack_tx),
            });
            tokio::select! {
                biased;
                () = wait_close_rx(&mut close_rx) => {
                    return match ack_rx.try_recv() {
                        Ok(Ok(())) => Ok(WriteResult::Sent),
                        _ => Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true })),
                    };
                }
                result = send => {
                    if result.is_err() {
                        return Err(self.closed_or(ConnectIpError::Closed { remote: true }));
                    }
                }
            }
            tokio::select! {
                biased;
                () = wait_close_rx(&mut close_rx) => {
                    match ack_rx.try_recv() {
                        Ok(Ok(())) => Ok(WriteResult::Sent),
                        Ok(Err(_)) => Err(self.closed_or(ConnectIpError::Closed { remote: true })),
                        Err(_) => Err(self.close_error().unwrap_or(ConnectIpError::Closed { remote: true })),
                    }
                }
                result = &mut ack_rx => match result {
                    Ok(Ok(())) => Ok(WriteResult::Sent),
                    Ok(Err(kind)) => Err(self.closed_or(ConnectIpError::Io(io::Error::new(
                        kind,
                        "tunnel write failed",
                    )))),
                    Err(_) => Err(self.closed_or(ConnectIpError::Closed { remote: true })),
                }
            }
        }
    }

    /// Maximum IP packet size the tunnel can carry, or 0 when closed.
    pub fn max_packet_size(&self) -> usize {
        if self.close_error().is_some() {
            return 0;
        }
        if let Some(datagrams) = &self.inner.datagrams {
            let Some(max_payload) = datagrams.max_payload_size() else {
                return 0;
            };
            let context_len = if self.shared().bare { 0 } else { 1 };
            max_payload.saturating_sub(context_len)
        } else {
            MAX_CAPSULE_PACKET_SIZE
        }
    }

    /// Close the stream, stop the reader and wait for the writer to finish.
    pub async fn close(&self) {
        let shared = self.shared();
        if shared.set_close(false) {
            shared.signal_writer(WriterSignal::Finish);
            shared.reader_cancel.cancel();
        }
        loop {
            if shared.write_done.load(Ordering::Acquire) {
                return;
            }
            let notified = shared.write_notify.notified();
            if shared.write_done.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// A peer's ADDRESS_REQUEST waiting for a response.
pub struct AddressRequest {
    prefixes: Vec<IpPrefix>,
    requested: AddressRequestCapsule,
    conn: ConnectIpConn,
    responded: Arc<AtomicBool>,
}

impl AddressRequest {
    pub fn prefixes(&self) -> &[IpPrefix] {
        &self.prefixes
    }

    /// Respond with one assignment per requested prefix (`None` rejects that
    /// request) and optional additional addresses.
    pub fn respond(
        &self,
        assignments: &[Option<IpPrefix>],
        additional: &[IpPrefix],
    ) -> Result<(), ConnectIpError> {
        if assignments.len() != self.requested.request_ids.len() {
            return Err(ConnectIpError::Protocol(format!(
                "expected {} address assignments, got {}",
                self.requested.request_ids.len(),
                assignments.len()
            )));
        }
        let mut addresses = Vec::with_capacity(assignments.len() + additional.len());
        for (i, assignment) in assignments.iter().enumerate() {
            let prefix = match assignment {
                Some(prefix) => *prefix,
                None => {
                    if self.requested.prefixes[i].is_v4() {
                        REJECTED_V4
                    } else {
                        REJECTED_V6
                    }
                }
            };
            addresses.push(AssignedAddress {
                request_id: self.requested.request_ids[i],
                prefix,
            });
        }
        for prefix in additional {
            addresses.push(AssignedAddress {
                request_id: 0,
                prefix: *prefix,
            });
        }
        let restrict = addresses.iter().any(|a| !a.rejected());
        if self
            .responded
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ConnectIpError::AlreadyAnswered);
        }
        let result = self
            .conn
            .send_address_assign_capsule(AddressAssignCapsule { addresses }, restrict);
        if result.is_err() {
            self.responded.store(false, Ordering::Release);
        }
        result
    }
}

// --- Reader task -----------------------------------------------------------

struct ReaderCtx {
    shared: Shared,
    assigned_tx: mpsc::Sender<Vec<AssignedAddress>>,
    requests_tx: mpsc::Sender<AddressRequestCapsule>,
    routes_tx: watch::Sender<Option<Vec<IpRoute>>>,
    datagram_tx: mpsc::Sender<Vec<u8>>,
}

enum ReaderFail {
    Limit,
    Protocol,
    Transport(io::Error),
}

impl From<io::Error> for ReaderFail {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl ReaderFail {
    fn protocol(_message: impl Into<String>) -> Self {
        Self::Protocol
    }

    fn limit(_message: impl Into<String>) -> Self {
        Self::Limit
    }
}

async fn reader_task(
    shared: Shared,
    ctx: ReaderCtx,
    cancel: CancellationToken,
    mut reader: Box<dyn TunnelRead>,
) {
    let outcome: Option<Result<(), ReaderFail>> = {
        let fut = read_loop(&ctx, reader.as_mut());
        tokio::pin!(fut);
        tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = &mut fut => Some(result),
        }
    };
    let Some(outcome) = outcome else {
        let code = match *shared.writer_signal.borrow() {
            Some(WriterSignal::Abort(code)) => code,
            _ => HTTP3_NO_ERROR,
        };
        reader.cancel_read(code);
        return;
    };
    match outcome {
        Ok(()) => {
            if shared.set_close(true) {
                shared.signal_writer(WriterSignal::Finish);
            }
        }
        Err(ReaderFail::Limit) => {
            shared.set_close(true);
            shared.signal_writer(WriterSignal::Abort(HTTP3_EXCESSIVE_LOAD));
            reader.cancel_read(HTTP3_EXCESSIVE_LOAD);
        }
        Err(ReaderFail::Protocol) => {
            shared.set_close(true);
            shared.signal_writer(WriterSignal::Abort(HTTP3_MESSAGE_ERROR));
            reader.cancel_read(HTTP3_MESSAGE_ERROR);
        }
        Err(ReaderFail::Transport(error)) => {
            let code = match error.kind() {
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
                    HTTP3_REQUEST_CANCELLED
                }
                _ => HTTP3_MESSAGE_ERROR,
            };
            shared.set_close(true);
            shared.signal_writer(WriterSignal::Abort(code));
            reader.cancel_read(code);
        }
    }
}

async fn read_loop(ctx: &ReaderCtx, reader: &mut dyn TunnelRead) -> Result<(), ReaderFail> {
    loop {
        let Some(type_id) = read_varint_optional(reader).await? else {
            return Ok(());
        };
        let length = read_varint_required(reader).await?;
        // Discard unknown and oversized DATAGRAM capsules incrementally. The
        // allocation bound applies only to capsule types we actually parse.
        match type_id {
            capsule::CAPSULE_TYPE_DATAGRAM
                if !ctx.shared.h3 && length <= MAX_DATAGRAM_CAPSULE_SIZE as u64 => {}
            capsule::CAPSULE_TYPE_ADDRESS_ASSIGN
            | capsule::CAPSULE_TYPE_ADDRESS_REQUEST
            | capsule::CAPSULE_TYPE_ROUTE_ADVERTISEMENT => {
                if length > MAX_CAPSULE_BODY as u64 {
                    return Err(ReaderFail::Limit);
                }
            }
            _ => {
                skip_body(reader, length).await?;
                continue;
            }
        }
        let length = length as usize;
        match type_id {
            capsule::CAPSULE_TYPE_DATAGRAM => {
                let body = read_body(reader, length).await?;
                if ctx.datagram_tx.send(body).await.is_err() {
                    return Ok(());
                }
            }
            capsule::CAPSULE_TYPE_ADDRESS_ASSIGN => {
                let body = read_body(reader, length).await?;
                let parsed = capsule::parse_address_assign(&body).map_err(map_capsule_error)?;
                let prefixes: Vec<IpPrefix> = parsed
                    .addresses
                    .iter()
                    .filter(|a| !a.rejected())
                    .map(|a| a.prefix)
                    .collect();
                {
                    let mut state = ctx.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.assigned_addresses = prefixes;
                }
                ctx.assigned_tx
                    .try_send(parsed.addresses)
                    .map_err(|_| ReaderFail::limit("address assignment queue full"))?;
            }
            capsule::CAPSULE_TYPE_ADDRESS_REQUEST => {
                let body = read_body(reader, length).await?;
                let parsed = capsule::parse_address_request(&body).map_err(map_capsule_error)?;
                ctx.requests_tx
                    .try_send(parsed)
                    .map_err(|_| ReaderFail::limit("address request queue full"))?;
            }
            capsule::CAPSULE_TYPE_ROUTE_ADVERTISEMENT => {
                let body = read_body(reader, length).await?;
                let parsed =
                    capsule::parse_route_advertisement(&body).map_err(map_capsule_error)?;
                ctx.routes_tx.send_replace(Some(parsed.routes));
            }
            _ => unreachable!("unknown capsule was discarded"),
        }
    }
}

fn map_capsule_error(error: CapsuleError) -> ReaderFail {
    match error {
        CapsuleError::Limit(_) => ReaderFail::Limit,
        _other => ReaderFail::Protocol,
    }
}

async fn read_exact_reader(reader: &mut dyn TunnelRead, buf: &mut [u8]) -> Result<(), ReaderFail> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..]).await?;
        if n == 0 {
            return Err(ReaderFail::protocol("unexpected end of stream"));
        }
        offset += n;
    }
    Ok(())
}

async fn read_varint_optional(reader: &mut dyn TunnelRead) -> Result<Option<u64>, ReaderFail> {
    let mut first = [0u8; 1];
    let n = reader.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }
    let size = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    read_exact_reader(reader, &mut buf[1..size]).await?;
    let (value, _) = varint::decode(&buf[..size])
        .map_err(|_| ReaderFail::protocol("malformed variable-length integer"))?
        .ok_or_else(|| ReaderFail::protocol("malformed variable-length integer"))?;
    Ok(Some(value))
}

async fn read_varint_required(reader: &mut dyn TunnelRead) -> Result<u64, ReaderFail> {
    read_varint_optional(reader)
        .await?
        .ok_or_else(|| ReaderFail::protocol("unexpected end of stream"))
}

async fn read_body(reader: &mut dyn TunnelRead, length: usize) -> Result<Vec<u8>, ReaderFail> {
    let mut body = vec![0u8; length];
    read_exact_reader(reader, &mut body).await?;
    Ok(body)
}

async fn skip_body(reader: &mut dyn TunnelRead, mut length: u64) -> Result<(), ReaderFail> {
    let mut scratch = [0u8; 4096];
    while length > 0 {
        let take = length.min(scratch.len() as u64) as usize;
        read_exact_reader(reader, &mut scratch[..take]).await?;
        length -= take as u64;
    }
    Ok(())
}

// --- Writer task -----------------------------------------------------------

async fn writer_task(
    shared: Shared,
    mut writer: Box<dyn TunnelWrite>,
    mut rx: mpsc::Receiver<WriteCmd>,
    mut signal_rx: watch::Receiver<Option<WriterSignal>>,
    datagrams: Option<Arc<dyn DatagramTransport>>,
) {
    // Go's queueFin sets an immediate write deadline. A peer can withhold
    // stream credit indefinitely, including midway through a capsule. Never
    // retry a partial write or append FIN to an incomplete capsule.
    let mut writing = false;
    tokio::select! {
        biased;
        _ = signal_rx.wait_for(Option::is_some) => (),
        failed = async {
            while let Some(command) = rx.recv().await {
                writing = true;
                if write_command(writer.as_mut(), command).await.is_err() {
                    return true;
                }
                writing = false;
            }
            false
        } => {
            if failed && shared.set_close(true) {
                shared.signal_writer(WriterSignal::Abort(HTTP3_EXCESSIVE_LOAD));
                shared.reader_cancel.cancel();
            }
        }
    };
    match *signal_rx.borrow() {
        Some(WriterSignal::Abort(code)) => writer.cancel_write(code),
        _ if writing => writer.cancel_write(HTTP3_NO_ERROR),
        _ => {
            if !matches!(writer.finish().now_or_never(), Some(Ok(()))) {
                writer.cancel_write(HTTP3_NO_ERROR);
            }
        }
    }
    drop(rx);
    if let Some(datagrams) = datagrams {
        datagrams.close();
    }
    shared.write_done.store(true, Ordering::Release);
    shared.write_notify.notify_waiters();
}

async fn write_command(writer: &mut dyn TunnelWrite, command: WriteCmd) -> io::Result<()> {
    let WriteCmd::Data { data, ack } = command;
    let outcome = writer.write_all(&data).await;
    match ack {
        Some(ack) => {
            let kind = outcome.as_ref().err().map(io::Error::kind);
            let _ = ack.send(outcome.map_err(|e| e.kind()));
            if let Some(kind) = kind {
                return Err(io::Error::new(kind, "tunnel write failed"));
            }
            Ok(())
        }
        None => outcome,
    }
}

async fn wait_close_rx(rx: &mut watch::Receiver<Option<CloseReason>>) {
    if rx.borrow().is_some() {
        return;
    }
    while rx.changed().await.is_ok() {
        if rx.borrow().is_some() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn wait_for_close(shared: &Shared) {
    let mut rx = shared.close_watch.subscribe();
    wait_close_rx(&mut rx).await;
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        net::IpAddr,
        sync::{Arc, Mutex as StdMutex},
        time::Duration,
    };

    use tokio::sync::{Notify, Semaphore, mpsc};

    use super::*;
    use crate::connectip::{
        capsule::{AddressAssignCapsule, AddressRequestCapsule, AssignedAddress, Capsule, IpRoute},
        checksum::{calculate_ipv4_checksum, ipv4_checksum_valid},
        icmp::compose_icmp_too_large_packet,
        ip::IpHeader,
    };

    struct MockRead {
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
        buf: VecDeque<u8>,
        cancelled: Arc<StdMutex<Vec<u64>>>,
    }

    #[async_trait]
    impl TunnelRead for MockRead {
        async fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            while self.buf.is_empty() {
                match self.rx.recv().await {
                    Some(chunk) => self.buf.extend(chunk),
                    None => return Ok(0),
                }
            }
            let n = out.len().min(self.buf.len());
            for byte in &mut out[..n] {
                *byte = self.buf.pop_front().unwrap_or(0);
            }
            Ok(n)
        }

        fn cancel_read(&mut self, code: u64) {
            self.cancelled.lock().unwrap().push(code);
        }
    }

    #[derive(Default)]
    struct WriteState {
        finished: bool,
        cancelled: Option<u64>,
    }

    struct MockWrite {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        state: Arc<StdMutex<WriteState>>,
    }

    #[async_trait]
    impl TunnelWrite for MockWrite {
        async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            self.tx
                .send(data.to_vec())
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
        }

        async fn finish(&mut self) -> io::Result<()> {
            self.state.lock().unwrap().finished = true;
            Ok(())
        }

        fn cancel_write(&mut self, code: u64) {
            self.state.lock().unwrap().cancelled = Some(code);
        }
    }

    struct BlockingWrite {
        gate: Arc<Semaphore>,
        started: Arc<Notify>,
        writes: Arc<StdMutex<Vec<Vec<u8>>>>,
    }

    #[async_trait]
    impl TunnelWrite for BlockingWrite {
        async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            self.writes.lock().unwrap().push(data.to_vec());
            self.started.notify_waiters();
            let _ = self.gate.acquire().await;
            Ok(())
        }

        async fn finish(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn cancel_write(&mut self, _code: u64) {}
    }

    struct MockDatagrams {
        max_payload: Option<usize>,
        sent: Arc<StdMutex<Vec<Vec<u8>>>>,
        tx: mpsc::UnboundedSender<Bytes>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>,
        closed: Arc<AtomicBool>,
    }

    impl MockDatagrams {
        fn new(max_payload: Option<usize>) -> Self {
            let (tx, rx) = mpsc::unbounded_channel();
            Self {
                max_payload,
                sent: Arc::new(StdMutex::new(Vec::new())),
                tx,
                rx: tokio::sync::Mutex::new(rx),
                closed: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    #[async_trait]
    impl DatagramTransport for MockDatagrams {
        fn send(&self, data: &[u8]) -> Result<(), DatagramError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(DatagramError::Closed);
            }
            let Some(max) = self.max_payload else {
                return Err(DatagramError::Unsupported);
            };
            if data.len() > max {
                return Err(DatagramError::TooLarge { max_payload: max });
            }
            self.sent.lock().unwrap().push(data.to_vec());
            Ok(())
        }

        fn max_payload_size(&self) -> Option<usize> {
            self.max_payload
        }

        async fn recv(&self) -> Result<Bytes, DatagramError> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(DatagramError::Closed)
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    struct Harness {
        conn: ConnectIpConn,
        feed: mpsc::UnboundedSender<Vec<u8>>,
        written: mpsc::UnboundedReceiver<Vec<u8>>,
        write_state: Arc<StdMutex<WriteState>>,
        read_cancelled: Arc<StdMutex<Vec<u64>>>,
    }

    fn harness() -> Harness {
        let (feed, read_rx) = mpsc::unbounded_channel();
        let (write_tx, written) = mpsc::unbounded_channel();
        let write_state = Arc::new(StdMutex::new(WriteState::default()));
        let read_cancelled = Arc::new(StdMutex::new(Vec::new()));
        let reader = MockRead {
            rx: read_rx,
            buf: VecDeque::new(),
            cancelled: read_cancelled.clone(),
        };
        let writer = MockWrite {
            tx: write_tx,
            state: write_state.clone(),
        };
        let conn = ConnectIpConn::new(Box::new(reader), Box::new(writer), None, false);
        Harness {
            conn,
            feed,
            written,
            write_state,
            read_cancelled,
        }
    }

    struct DatagramHarness {
        conn: ConnectIpConn,
        sent: Arc<StdMutex<Vec<Vec<u8>>>>,
        datagram: mpsc::UnboundedSender<Bytes>,
        _feed: mpsc::UnboundedSender<Vec<u8>>,
    }

    fn harness_datagrams(max_payload: Option<usize>, bare: bool) -> DatagramHarness {
        let (feed, read_rx) = mpsc::unbounded_channel();
        let (write_tx, _written) = mpsc::unbounded_channel();
        let reader = MockRead {
            rx: read_rx,
            buf: VecDeque::new(),
            cancelled: Arc::new(StdMutex::new(Vec::new())),
        };
        let writer = MockWrite {
            tx: write_tx,
            state: Arc::new(StdMutex::new(WriteState::default())),
        };
        let datagrams = MockDatagrams::new(max_payload);
        let sent = datagrams.sent.clone();
        let datagram = datagrams.tx.clone();
        let conn = ConnectIpConn::new(
            Box::new(reader),
            Box::new(writer),
            Some(Arc::new(datagrams)),
            bare,
        );
        DatagramHarness {
            conn,
            sent,
            datagram,
            _feed: feed,
        }
    }

    fn ipv4_packet(
        ttl: u8,
        proto: u8,
        src: IpAddr,
        dst: IpAddr,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let header_len = 20 + options.len();
        let mut b = vec![0u8; header_len];
        b[0] = 0x40 | (header_len as u8 / 4);
        b[2..4].copy_from_slice(&((header_len + payload.len()) as u16).to_be_bytes());
        b[8] = ttl;
        b[9] = proto;
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                b[12..16].copy_from_slice(&s.octets());
                b[16..20].copy_from_slice(&d.octets());
            }
            _ => panic!("IPv4 required"),
        }
        b[20..].copy_from_slice(options);
        let checksum = calculate_ipv4_checksum(&b);
        b[10..12].copy_from_slice(&checksum.to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    fn ipv6_packet(hop: u8, src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        b[6] = 17;
        b[7] = hop;
        if let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) {
            b[8..24].copy_from_slice(&s.octets());
            b[24..40].copy_from_slice(&d.octets());
        }
        b.extend_from_slice(payload);
        b
    }

    fn capsule_bytes(capsule: &Capsule) -> Vec<u8> {
        capsule.encoded().unwrap()
    }

    fn datagram_capsule(packet: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(packet);
        capsule_bytes(&Capsule::Datagram(body))
    }

    async fn next_written(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("written timeout")
            .expect("writer closed")
    }

    async fn wait_closed(conn: &ConnectIpConn) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !conn.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection did not close");
    }

    #[tokio::test]
    async fn address_request_ids_respond_and_rejections() {
        let mut h = harness();
        let v4 = IpPrefix::new("0.0.0.0".parse().unwrap(), 32).unwrap();
        let v6 = IpPrefix::new("::".parse().unwrap(), 128).unwrap();
        let ids = h.conn.request_addresses(&[v4, v4, v6]).unwrap();
        assert_eq!(ids, vec![1, 2, 3]);
        let written = next_written(&mut h.written).await;
        let (capsule, _) = crate::connectip::parse_capsule(&written).unwrap();
        assert_eq!(
            capsule,
            Capsule::AddressRequest(AddressRequestCapsule {
                request_ids: vec![1, 2, 3],
                prefixes: vec![v4, v4, v6],
            })
        );
        assert!(h.conn.request_addresses(&[]).is_err());

        // Peer requests addresses; we respond with one real and two rejected.
        let request = Capsule::AddressRequest(AddressRequestCapsule {
            request_ids: vec![7, 8, 9],
            prefixes: vec![v4, v4, v6],
        });
        h.feed.send(capsule_bytes(&request)).unwrap();
        let req = h.conn.receive_address_request().await.unwrap();
        assert_eq!(req.prefixes(), &[v4, v4, v6]);
        assert!(req.respond(&[], &[]).is_err());
        let assigned_v4 = IpPrefix::new("192.0.2.1".parse().unwrap(), 32).unwrap();
        let additional = IpPrefix::parse("2001:db8::/64").unwrap();
        req.respond(&[Some(assigned_v4), None, None], &[additional])
            .unwrap();
        assert!(matches!(
            req.respond(&[Some(assigned_v4), None, None], &[]),
            Err(ConnectIpError::AlreadyAnswered)
        ));
        let written = next_written(&mut h.written).await;
        let (capsule, _) = crate::connectip::parse_capsule(&written).unwrap();
        let Capsule::AddressAssign(assign) = capsule else {
            panic!("expected ADDRESS_ASSIGN");
        };
        assert_eq!(assign.addresses.len(), 4);
        assert_eq!(assign.addresses[0].prefix, assigned_v4);
        assert_eq!(assign.addresses[1].request_id, 8);
        assert!(assign.addresses[1].rejected());
        assert_eq!(assign.addresses[2].request_id, 9);
        assert!(assign.addresses[2].rejected());
        assert_eq!(assign.addresses[3].request_id, 0);
        assert_eq!(assign.addresses[3].prefix, additional);

        // Receive an assignment and check state filters.
        let assign = Capsule::AddressAssign(AddressAssignCapsule {
            addresses: vec![AssignedAddress {
                request_id: 1,
                prefix: assigned_v4,
            }],
        });
        h.feed.send(capsule_bytes(&assign)).unwrap();
        let received = h.conn.receive_address_assignment().await.unwrap();
        assert_eq!(received[0].prefix, assigned_v4);
    }

    #[tokio::test]
    async fn write_packet_drops_malformed_without_sending_or_mutating() {
        let mut h = harness();
        let src = "192.0.2.1".parse().unwrap();
        let dst = "198.51.100.1".parse().unwrap();
        let payload = [0u8; 20];
        let mut bad_ihl = ipv4_packet(64, 17, src, dst, &[], &payload);
        bad_ihl[0] = 0x44;
        let mut bad_total = ipv4_packet(64, 17, src, dst, &[], &payload);
        bad_total[2..4].copy_from_slice(&41u16.to_be_bytes());
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            ipv4_packet(1, 17, src, dst, &[], &payload),
            ipv4_packet(0, 17, src, dst, &[], &payload),
            ipv6_packet(
                0,
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
                &payload,
            ),
            ipv6_packet(
                1,
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
                &payload,
            ),
            bad_ihl,
            bad_total,
            vec![0x50; 20],
        ];
        for packet in cases {
            let original = packet.clone();
            assert_eq!(
                h.conn.write_packet(&packet).await.unwrap(),
                WriteResult::Dropped
            );
            assert_eq!(packet, original);
        }
        assert!(h.written.try_recv().is_err());
    }

    #[tokio::test]
    async fn h2_packet_is_wrapped_in_datagram_capsule_with_checksum() {
        let mut h = harness();
        let src = "192.0.2.1".parse().unwrap();
        let dst = "198.51.100.1".parse().unwrap();
        let options = [0x94, 0x04, 0x00, 0x00];
        let packet = ipv4_packet(64, 17, src, dst, &options, b"foobar");
        let original = packet.clone();
        assert_eq!(
            h.conn.write_packet(&packet).await.unwrap(),
            WriteResult::Sent
        );
        assert_eq!(packet, original);
        let written = next_written(&mut h.written).await;
        let (capsule, used) = crate::connectip::parse_capsule(&written).unwrap();
        assert_eq!(used, written.len());
        let Capsule::Datagram(body) = capsule else {
            panic!("expected DATAGRAM capsule");
        };
        assert_eq!(body[0], 0, "context id");
        let ip = &body[1..];
        assert_eq!(ip.len(), packet.len());
        assert_eq!(ip[8], 63);
        assert!(ipv4_checksum_valid(&ip[..24]));
        assert_eq!(&ip[24..], &packet[24..]);
    }

    #[tokio::test]
    async fn h2_read_packet_validates_and_drops_bad_datagrams() {
        let mut h = harness();
        let client_addr: IpAddr = "192.168.0.10".parse().unwrap();
        let dst: IpAddr = "10.1.2.3".parse().unwrap();
        let src: IpAddr = client_addr;
        let client_prefix = IpPrefix::new(client_addr, 32).unwrap();
        h.conn.assign_addresses(Some(&[client_prefix])).unwrap();
        let _ = next_written(&mut h.written).await;
        h.conn
            .advertise_route(&[IpRoute::new(
                "10.0.0.0".parse().unwrap(),
                "10.1.2.3".parse().unwrap(),
                17,
            )])
            .unwrap();
        let _ = next_written(&mut h.written).await;

        let good = ipv4_packet(64, 17, src, dst, &[], b"ok");
        // Wrong source address.
        let wrong_src = ipv4_packet(64, 17, "192.168.0.11".parse().unwrap(), dst, &[], b"no");
        // Wrong protocol for the route.
        let wrong_proto = ipv4_packet(64, 6, src, dst, &[], b"no");
        // Bare/datagram context ID must be zero.
        let mut nonzero_ctx = vec![2];
        nonzero_ctx.extend_from_slice(&good);
        h.feed.send(datagram_capsule(&wrong_src)).unwrap();
        h.feed.send(vec![]).unwrap();
        h.feed
            .send(capsule_bytes(&Capsule::Datagram(vec![0])))
            .unwrap();
        h.feed.send(datagram_capsule(&wrong_proto)).unwrap();
        h.feed
            .send(capsule_bytes(&Capsule::Datagram(nonzero_ctx)))
            .unwrap();
        h.feed.send(datagram_capsule(&good)).unwrap();

        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(2), h.conn.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &good);
        // Short buffer consumes and reports.
        h.feed.send(datagram_capsule(&good)).unwrap();
        let err = tokio::time::timeout(
            Duration::from_millis(200),
            h.conn.read_packet(&mut buf[..n - 1]),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, ConnectIpError::ShortBuffer));
    }

    #[tokio::test]
    async fn h3_datagram_mtu_and_packet_too_big() {
        let src: IpAddr = "192.0.2.1".parse().unwrap();
        let dst: IpAddr = "198.51.100.1".parse().unwrap();

        for (max_payload, bare, want_mtu) in [
            (1200usize, false, 1199usize),
            (1200, true, 1200),
            (69, false, 68),
        ] {
            let DatagramHarness { conn, sent, .. } = harness_datagrams(Some(max_payload), bare);
            assert_eq!(conn.max_packet_size(), want_mtu);
            let packet = ipv4_packet(64, 17, src, dst, &[], &vec![0u8; want_mtu - 20]);
            assert_eq!(conn.write_packet(&packet).await.unwrap(), WriteResult::Sent);
            {
                let sent = sent.lock().unwrap();
                assert_eq!(sent.len(), 1);
                if bare {
                    assert_eq!(sent[0][8], 63);
                    assert_eq!(&sent[0][20..], &packet[20..]);
                } else {
                    assert_eq!(sent[0][0], 0);
                    assert_eq!(sent[0][1..][8], 63);
                    assert_eq!(&sent[0][1 + 20..], &packet[20..]);
                }
            }

            let too_big = ipv4_packet(64, 17, src, dst, &[], &vec![0u8; want_mtu + 1 - 20]);
            match conn.write_packet(&too_big).await.unwrap() {
                WriteResult::PacketTooBig(icmp) => {
                    assert_eq!(icmp[0] >> 4, 4);
                    assert_eq!(icmp[9], 1);
                    let icmp_msg = &icmp[20..];
                    assert_eq!(&icmp_msg[..2], &[3, 4]);
                    assert_eq!(
                        u32::from_be_bytes(icmp_msg[4..8].try_into().unwrap()),
                        want_mtu as u32
                    );
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }

        // Below minimum IPv4 MTU returns ErrMTUTooSmall.
        let DatagramHarness { conn, .. } = harness_datagrams(Some(68), false);
        assert_eq!(conn.max_packet_size(), 67);
        let packet = ipv4_packet(64, 17, src, dst, &[], &[0u8; 48]);
        assert!(matches!(
            conn.write_packet(&packet).await,
            Err(ConnectIpError::MtuTooSmall(67))
        ));
        // Datagrams disabled / closed.
        let DatagramHarness { conn, .. } = harness_datagrams(None, false);
        assert_eq!(conn.max_packet_size(), 0);
        assert!(matches!(
            conn.write_packet(&packet).await,
            Err(ConnectIpError::Io(_))
        ));
        let DatagramHarness { conn, .. } = harness_datagrams(Some(1200), false);
        conn.close().await;
        assert_eq!(conn.max_packet_size(), 0);
        assert!(matches!(
            conn.write_packet(&packet).await,
            Err(ConnectIpError::Closed { .. })
        ));
    }

    #[tokio::test]
    async fn forwarded_fragment_and_ipv6_ptb_match_go_wire() {
        // Go 1.27.3 connectip.Conn.WritePacket, StreamID=256 and QUIC
        // payload=1283 (two quarter-ID bytes and one context byte).
        let h = harness_datagrams(Some(1281), false);
        let mut fragment = ipv4_packet(
            64,
            17,
            "192.0.2.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            &[1, 1, 1, 0],
            &[0; 1400],
        );
        fragment[6..8].copy_from_slice(&0x2003u16.to_be_bytes());
        let v6 = ipv6_packet(
            64,
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            &[0; 1400],
        );
        for (packet, len, digest) in [
            (
                &fragment,
                60,
                "9cedd5d31f95442ec8bbadf258cc1124495b78293c9ac3582283475419ebbcf7",
            ),
            (
                &v6,
                1280,
                "706d4cbf20b92ddfc99b734e3784d993ce30e0ac8e6b9936234f76e124ca3022",
            ),
        ] {
            let WriteResult::PacketTooBig(icmp) = h.conn.write_packet(packet).await.unwrap() else {
                panic!("expected ICMP Packet Too Big")
            };
            assert_eq!(icmp.len(), len);
            assert_eq!(
                data_encoding::HEXLOWER
                    .encode(ring::digest::digest(&ring::digest::SHA256, &icmp).as_ref()),
                digest
            );
        }
        let small = harness_datagrams(Some(1280), false);
        assert!(matches!(
            small.conn.write_packet(&v6).await,
            Err(ConnectIpError::MtuTooSmall(1279))
        ));
    }

    #[tokio::test]
    async fn h3_read_packet_strips_context_and_skips_nonzero() {
        let DatagramHarness {
            conn,
            datagram: feed,
            ..
        } = harness_datagrams(Some(1200), false);
        let client_addr: IpAddr = "192.168.0.10".parse().unwrap();
        conn.set_assigned_addresses(vec![IpPrefix::new(client_addr, 32).unwrap()]);
        let packet = ipv4_packet(
            64,
            17,
            "203.0.113.9".parse().unwrap(),
            client_addr,
            &[],
            b"x",
        );
        let mut good = vec![0u8];
        good.extend_from_slice(&packet);
        let mut nonzero = vec![1u8];
        nonzero.extend_from_slice(&packet);
        feed.send(Bytes::from(nonzero)).unwrap();
        feed.send(Bytes::from(good)).unwrap();
        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &packet);
    }

    #[tokio::test]
    async fn capsule_queue_limit_closes_connection() {
        let (_feed, read_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (_write_tx, _write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(Notify::new());
        let writes = Arc::new(StdMutex::new(Vec::new()));
        let reader = MockRead {
            rx: read_rx,
            buf: VecDeque::new(),
            cancelled: Arc::new(StdMutex::new(Vec::new())),
        };
        let writer = BlockingWrite {
            gate: gate.clone(),
            started: started.clone(),
            writes: writes.clone(),
        };
        let conn = ConnectIpConn::new(Box::new(reader), Box::new(writer), None, false);

        conn.assign_addresses(None).unwrap();
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("writer did not start");
        for _ in 0..MAX_QUEUED_CAPSULES {
            conn.assign_addresses(None).unwrap();
        }
        assert!(matches!(
            conn.assign_addresses(None),
            Err(ConnectIpError::QueueFull)
        ));
        assert!(matches!(
            conn.assign_addresses(None),
            Err(ConnectIpError::Closed { .. })
        ));
        tokio::time::timeout(Duration::from_secs(2), conn.close())
            .await
            .expect("queue overflow must interrupt a blocked write");
        assert_eq!(writes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn oversized_datagrams_and_unknown_capsules_are_streamed_past() {
        let h = harness();
        let mut wire = Vec::new();
        for typ in [99, capsule::CAPSULE_TYPE_DATAGRAM] {
            varint::push(&mut wire, typ).unwrap();
            varint::push(&mut wire, (MAX_CAPSULE_BODY + 1) as u64).unwrap();
            wire.resize(wire.len() + MAX_CAPSULE_BODY + 1, 0);
        }
        wire.extend_from_slice(&[1, 0]);
        for chunk in wire.chunks(8191) {
            h.feed.send(chunk.to_vec()).unwrap();
        }
        let assignment =
            tokio::time::timeout(Duration::from_secs(2), h.conn.receive_address_assignment())
                .await
                .unwrap()
                .unwrap();
        assert!(assignment.is_empty());
        assert!(!h.conn.is_closed());
    }

    #[tokio::test]
    async fn write_failure_resets_both_halves_and_wakes_waiters() {
        let h = harness();
        drop(h.written);
        h.conn.advertise_route(&[]).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(matches!(
                h.conn.routes().await,
                Err(ConnectIpError::Closed { remote: true })
            ));
            h.conn.close().await;
            while h.read_cancelled.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            h.write_state.lock().unwrap().cancelled,
            Some(HTTP3_EXCESSIVE_LOAD)
        );
        assert_eq!(
            *h.read_cancelled.lock().unwrap(),
            vec![HTTP3_EXCESSIVE_LOAD]
        );
    }

    #[tokio::test]
    async fn malformed_capsule_and_receive_queue_limit_close() {
        // Misordered route advertisement capsule triggers MessageError.
        let h = harness();
        let bad = Capsule::RouteAdvertisement(crate::connectip::RouteAdvertisementCapsule {
            routes: vec![IpRoute::new(
                "192.0.2.2".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                0,
            )],
        });
        // Serialize manually because encode validates routes.
        let mut wire = vec![3u8, 10];
        wire.extend_from_slice(&[4, 192, 0, 2, 2, 192, 0, 2, 1, 0]);
        let _ = bad;
        h.feed.send(wire).unwrap();
        wait_closed(&h.conn).await;
        // Protocol error aborts the stream with H3_MESSAGE_ERROR and reader cancel.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if h.write_state.lock().unwrap().cancelled == Some(HTTP3_MESSAGE_ERROR)
                    && h.read_cancelled
                        .lock()
                        .unwrap()
                        .contains(&HTTP3_MESSAGE_ERROR)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut buf = [0u8; 1500];
        assert!(h.conn.read_packet(&mut buf).await.unwrap_err().is_closed());

        // Queue limit on received assignments closes with ExcessiveLoad.
        let h = harness();
        let mut data = Vec::new();
        for _ in 0..=MAX_QUEUED_CAPSULES {
            data.extend_from_slice(&capsule_bytes(&Capsule::AddressAssign(
                AddressAssignCapsule { addresses: vec![] },
            )));
        }
        h.feed.send(data).unwrap();
        wait_closed(&h.conn).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if h.write_state.lock().unwrap().cancelled == Some(HTTP3_EXCESSIVE_LOAD) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routes_latest_and_peer_restriction() {
        let mut h = harness();
        let route1 = IpRoute::new(
            "10.0.0.0".parse().unwrap(),
            "10.0.0.255".parse().unwrap(),
            0,
        );
        h.conn.advertise_route(&[route1]).unwrap();
        let written = next_written(&mut h.written).await;
        let (capsule, _) = crate::connectip::parse_capsule(&written).unwrap();
        assert_eq!(
            capsule,
            Capsule::RouteAdvertisement(crate::connectip::RouteAdvertisementCapsule {
                routes: vec![route1]
            })
        );
        assert!(h.conn.advertise_route(&[]).is_ok());
        let _ = next_written(&mut h.written).await;
        // Invalid route list is rejected before writing.
        assert!(
            h.conn
                .advertise_route(&[IpRoute::new(
                    "10.0.0.2".parse().unwrap(),
                    "10.0.0.1".parse().unwrap(),
                    0
                )])
                .is_err()
        );

        let route2 = IpRoute::new(
            "2001:db8::".parse().unwrap(),
            "2001:db8::ffff".parse().unwrap(),
            17,
        );
        let capsule = Capsule::RouteAdvertisement(crate::connectip::RouteAdvertisementCapsule {
            routes: vec![route2],
        });
        h.feed.send(capsule_bytes(&capsule)).unwrap();
        let routes = tokio::time::timeout(Duration::from_secs(2), h.conn.routes())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(routes, vec![route2]);
        assert!(
            h.conn.routes().now_or_never().is_none(),
            "route updates must be consumed once"
        );
        h.feed.send(vec![3, 0]).unwrap();
        assert!(h.conn.routes().await.unwrap().is_empty());

        // assign_addresses with Some(&[]) restricts peer sources to none.
        h.conn.assign_addresses(Some(&[])).unwrap();
        let _ = next_written(&mut h.written).await;
        let packet = ipv4_packet(
            64,
            17,
            "192.0.2.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            &[],
            b"x",
        );
        h.feed.send(datagram_capsule(&packet)).unwrap();
        // No packet is accepted because peer_addresses is empty, so close
        // wakes a blocked read.
        let mut buf = [0u8; 1500];
        let pending = h.conn.read_packet(&mut buf);
        tokio::select! {
            _ = pending => panic!("packet should have been dropped"),
            _ = tokio::time::sleep(Duration::from_millis(80)) => {}
        }
    }

    #[tokio::test]
    async fn route_protocol_and_source_policy_survive_rejection_and_withdrawal() {
        let h = harness();
        let peer = IpPrefix::parse("192.0.2.0/24").unwrap();
        let dest = "198.51.100.1".parse().unwrap();
        let allowed = "192.0.2.8".parse().unwrap();
        let packet = |source, protocol| ipv4_packet(64, protocol, source, dest, &[], b"test");
        h.conn
            .advertise_route(&[IpRoute::new(dest, dest, 6)])
            .unwrap();
        h.conn.assign_addresses(Some(&[peer])).unwrap();
        assert!(h.conn.validate_incoming(&packet(allowed, 6)).is_ok());
        assert!(
            h.conn
                .validate_incoming(&packet(allowed, IPPROTO_ICMP))
                .is_ok()
        );
        assert!(matches!(
            h.conn.validate_incoming(&packet(allowed, 17)),
            Err(ConnectIpError::DestinationNotAllowed(..))
        ));
        assert!(matches!(
            h.conn.validate_incoming(&packet(dest, IPPROTO_ICMP)),
            Err(ConnectIpError::SourceNotAllowed(..))
        ));
        h.conn
            .set_assigned_addresses(vec![IpPrefix::new(dest, 32).unwrap()]);
        assert!(h.conn.validate_incoming(&packet(allowed, 17)).is_ok());
        h.feed.send(vec![1, 0]).unwrap();
        assert!(
            h.conn
                .receive_address_assignment()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(h.conn.validate_incoming(&packet(allowed, 17)).is_err());
        // A rejected request revokes a previously restricted peer, while
        // explicitly assigning nil removes the restriction.
        h.feed
            .send(capsule_bytes(&Capsule::AddressRequest(
                AddressRequestCapsule {
                    prefixes: vec![REJECTED_V4],
                    request_ids: vec![1],
                },
            )))
            .unwrap();
        let request = h.conn.receive_address_request().await.unwrap();
        request.respond(&[None], &[]).unwrap();
        assert!(matches!(
            h.conn.validate_incoming(&packet(allowed, 6)),
            Err(ConnectIpError::SourceNotAllowed(..))
        ));
        h.conn.assign_addresses(None).unwrap();
        assert!(h.conn.validate_incoming(&packet(allowed, 6)).is_ok());
    }

    #[tokio::test]
    async fn address_limits_preserve_ids_and_abort_oversized_peer_requests() {
        let h = harness();
        let mut prefixes = vec![REJECTED_V6; MAX_ADDRESSES_PER_CAPSULE + 1];
        assert!(matches!(
            h.conn.request_addresses(&prefixes),
            Err(ConnectIpError::CapsuleLimit(_))
        ));
        prefixes.pop();
        let ids = h.conn.request_addresses(&prefixes).unwrap();
        assert_eq!(
            (ids[0], ids[ids.len() - 1]),
            (1, MAX_ADDRESSES_PER_CAPSULE as u64)
        );
        let mut body = Vec::new();
        for id in 1..=MAX_ADDRESSES_PER_CAPSULE + 1 {
            varint::push(&mut body, id as u64).unwrap();
            body.extend([4, 0, 0, 0, 0, 32]);
        }
        let mut wire = vec![2];
        varint::push(&mut wire, body.len() as u64).unwrap();
        wire.extend(body);
        h.feed.send(wire).unwrap();
        wait_closed(&h.conn).await;
        h.conn.close().await;
        assert_eq!(
            h.write_state.lock().unwrap().cancelled,
            Some(HTTP3_EXCESSIVE_LOAD)
        );
    }

    #[tokio::test]
    async fn close_is_idempotent_and_wakes_reads_and_writes() {
        let mut h = harness();
        let addr = "192.0.2.1".parse().unwrap();
        let packet = ipv4_packet(64, 17, addr, "198.51.100.1".parse().unwrap(), &[], b"x");
        h.conn.advertise_route(&[]).unwrap();
        let _ = next_written(&mut h.written).await;
        assert_eq!(
            h.conn.write_packet(&packet).await.unwrap(),
            WriteResult::Sent
        );
        let _ = next_written(&mut h.written).await;
        h.conn.close().await;
        h.conn.close().await;
        assert!(h.write_state.lock().unwrap().finished);
        assert!(matches!(
            h.conn.write_packet(&packet).await,
            Err(ConnectIpError::Closed { remote: false })
        ));
        let mut buf = [0u8; 1500];
        assert!(h.conn.read_packet(&mut buf).await.unwrap_err().is_closed());
    }

    #[tokio::test]
    async fn icmp_helper_and_edge_cases() {
        // Sanity: IPv4 and IPv6 MTU helper outputs parse as ICMP PTB.
        let v4 = ipv4_packet(
            64,
            17,
            "192.0.2.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            &[],
            &[0u8; 40],
        );
        let icmp = compose_icmp_too_large_packet(&v4, 1200).unwrap();
        let header = IpHeader::parse(&icmp).unwrap();
        assert_eq!(header.protocol, IPPROTO_ICMP);
        assert_eq!(header.source, "198.51.100.1".parse::<IpAddr>().unwrap());
        assert_eq!(header.destination, "192.0.2.1".parse::<IpAddr>().unwrap());
        // Large IPv6 range prefix conversion is bounded.
        let prefixes = crate::connectip::range_to_prefixes(
            "::".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        );
        assert_eq!(prefixes.len(), 1);
    }
}
