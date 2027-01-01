//! User-facing TCP/UDP handles and shared bounded queues between the user and
//! the single-owner engine.

use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{config::Route, error::Error, ip::IPV4_HEADER, udp::UDP_MAX_PAYLOAD};

fn udp_payload_fits(endpoint: SocketAddr, len: usize, queue_bytes: usize) -> bool {
    let ip_limit = if endpoint.is_ipv4() {
        UDP_MAX_PAYLOAD - IPV4_HEADER
    } else {
        UDP_MAX_PAYLOAD
    };
    len <= ip_limit.min(queue_bytes)
}

pub(crate) type WakeSender = tokio::sync::mpsc::UnboundedSender<()>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn io_error(error: Error) -> io::Error {
    io::Error::new(error.io_kind(), error.to_string())
}

fn stream_error(kind: io::ErrorKind) -> io::Error {
    let message = match kind {
        io::ErrorKind::ConnectionReset => "connection reset",
        io::ErrorKind::BrokenPipe => "broken pipe",
        io::ErrorKind::TimedOut => "connection timed out",
        io::ErrorKind::ConnectionRefused => "connection refused",
        io::ErrorKind::HostUnreachable => "destination unreachable",
        _ => "stream closed",
    };
    io::Error::new(kind, message)
}

struct StreamState {
    rx: VecDeque<u8>,
    rx_fin: bool,
    error: Option<io::ErrorKind>,
    tx: VecDeque<u8>,
    tx_fin: bool,
    fin_sent: bool,
    aborted: bool,
    local_closed: bool,
    user_dropped: bool,
    write_closed: bool,
    consumed: usize,
    connect: Option<Result<(), Error>>,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    connect_waker: Option<Waker>,
}

/// Shared state for one TCP connection. The engine owns protocol state; the
/// user side owns bounded transmit/receive byte queues and wakers.
pub(crate) struct StreamIo {
    pub(crate) id: u64,
    local: SocketAddr,
    remote: SocketAddr,
    max_send: usize,
    wake: Option<WakeSender>,
    state: Mutex<StreamState>,
    users: AtomicUsize,
}

impl StreamIo {
    pub(crate) fn new(
        id: u64,
        local: SocketAddr,
        remote: SocketAddr,
        max_send: usize,
        wake: Option<WakeSender>,
    ) -> Self {
        Self {
            id,
            local,
            remote,
            max_send,
            wake,
            state: Mutex::new(StreamState {
                rx: VecDeque::new(),
                rx_fin: false,
                error: None,
                tx: VecDeque::new(),
                tx_fin: false,
                fin_sent: false,
                aborted: false,
                local_closed: false,
                user_dropped: false,
                write_closed: false,
                consumed: 0,
                connect: None,
                rx_waker: None,
                tx_waker: None,
                connect_waker: None,
            }),
            users: AtomicUsize::new(0),
        }
    }

    fn wake_driver(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.send(());
        }
    }

    // ---- engine-side operations ----

    pub(crate) fn push_rx(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut state = lock(&self.state);
        if state.error.is_some() || state.rx_fin {
            return;
        }
        state.rx.extend(data);
        let waker = state.rx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn finish_rx(&self) {
        let mut state = lock(&self.state);
        state.rx_fin = true;
        let waker = state.rx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_local_eof(&self) {
        self.finish_rx();
    }

    pub(crate) fn fail(&self, kind: io::ErrorKind) {
        let mut state = lock(&self.state);
        if state.error.is_none() {
            state.error = Some(kind);
        }
        // A terminal TCP error leaves received data readable, but the
        // connection will never send from this queue again.
        state.tx = VecDeque::new();
        let rx = state.rx_waker.take();
        let tx = state.tx_waker.take();
        let connect = state.connect_waker.take();
        drop(state);
        if let Some(waker) = rx {
            waker.wake();
        }
        if let Some(waker) = tx {
            waker.wake();
        }
        if let Some(waker) = connect {
            waker.wake();
        }
    }

    pub(crate) fn fail_connect(&self, error: Error) {
        let mut state = lock(&self.state);
        if state.connect.is_none() {
            state.connect = Some(Err(error.clone()));
        }
        if state.error.is_none() {
            state.error = Some(error.io_kind());
        }
        let rx = state.rx_waker.take();
        let tx = state.tx_waker.take();
        let connect = state.connect_waker.take();
        drop(state);
        if let Some(waker) = rx {
            waker.wake();
        }
        if let Some(waker) = tx {
            waker.wake();
        }
        if let Some(waker) = connect {
            waker.wake();
        }
    }

    pub(crate) fn set_connected(&self) {
        let mut state = lock(&self.state);
        if state.connect.is_none() {
            state.connect = Some(Ok(()));
        }
        let waker = state.connect_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_fin_sent(&self) {
        let mut state = lock(&self.state);
        state.fin_sent = true;
        let waker = state.tx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_write_closed(&self) {
        let mut state = lock(&self.state);
        state.write_closed = true;
        let waker = state.tx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn discard_rx(&self) {
        lock(&self.state).rx.clear();
    }

    pub(crate) fn take_consumed(&self) -> usize {
        std::mem::take(&mut lock(&self.state).consumed)
    }

    pub(crate) fn rx_len(&self) -> usize {
        lock(&self.state).rx.len()
    }

    pub(crate) fn is_aborted(&self) -> bool {
        lock(&self.state).aborted
    }

    pub(crate) fn is_closed_by_user(&self) -> bool {
        let state = lock(&self.state);
        state.local_closed || state.user_dropped
    }

    pub(crate) fn tx_fin(&self) -> bool {
        lock(&self.state).tx_fin
    }

    pub(crate) fn tx_len(&self) -> usize {
        lock(&self.state).tx.len()
    }

    pub(crate) fn read_tx_at(&self, offset: usize, len: usize) -> Vec<u8> {
        let state = lock(&self.state);
        state.tx.iter().skip(offset).take(len).copied().collect()
    }

    /// Removes acknowledged bytes from the front of the transmit queue and
    /// wakes a blocked writer.
    pub(crate) fn drain_tx(&self, count: usize) {
        let mut state = lock(&self.state);
        let count = count.min(state.tx.len());
        state.tx.drain(..count);
        let waker = if state.tx.len() < self.max_send {
            state.tx_waker.take()
        } else {
            None
        };
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    // ---- user-side polling ----

    fn poll_read_io(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = lock(&self.state);
        if !state.rx.is_empty() {
            let n = buf.len().min(state.rx.len());
            for (dst, src) in buf[..n].iter_mut().zip(state.rx.drain(..n)) {
                *dst = src;
            }
            state.consumed += n;
            drop(state);
            self.wake_driver();
            return Poll::Ready(Ok(n));
        }
        if state.rx_fin {
            return Poll::Ready(Ok(0));
        }
        if let Some(kind) = state.error {
            return Poll::Ready(Err(stream_error(kind)));
        }
        state.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_write_io(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = lock(&self.state);
        if let Some(kind) = state.error {
            return Poll::Ready(Err(stream_error(kind)));
        }
        if state.tx_fin || state.local_closed || state.user_dropped || state.write_closed {
            return Poll::Ready(Err(stream_error(io::ErrorKind::BrokenPipe)));
        }
        let room = self.max_send.saturating_sub(state.tx.len());
        if room == 0 {
            state.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(room);
        state.tx.extend(&buf[..n]);
        drop(state);
        self.wake_driver();
        Poll::Ready(Ok(n))
    }

    fn poll_shutdown_io(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.state);
        if let Some(kind) = state.error {
            return Poll::Ready(Err(stream_error(kind)));
        }
        state.tx_fin = true;
        if state.fin_sent || state.write_closed || state.local_closed || state.user_dropped {
            drop(state);
            self.wake_driver();
            return Poll::Ready(Ok(()));
        }
        state.tx_waker = Some(cx.waker().clone());
        drop(state);
        self.wake_driver();
        Poll::Pending
    }

    fn poll_connect(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut state = lock(&self.state);
        if let Some(result) = &state.connect {
            return Poll::Ready(result.clone());
        }
        state.connect_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn abort(&self) {
        lock(&self.state).aborted = true;
        self.wake_driver();
    }

    fn local_close(&self) {
        {
            let mut state = lock(&self.state);
            state.local_closed = true;
            state.tx_fin = true;
        }
        self.wake_driver();
    }
}

/// An asynchronous TCP stream backed by the userspace stack.
///
/// Dropping the stream closes the connection (sends FIN after queued data, or
/// RST if unread data remains); `abort()` sends an immediate RST. The stream
/// also has non-blocking `try_read`/`try_write` helpers for synchronous engine
/// testing.
pub struct TcpStream {
    pub(crate) io: Arc<StreamIo>,
}

impl TcpStream {
    pub(crate) fn from_io(io: Arc<StreamIo>) -> Self {
        io.users.fetch_add(1, Ordering::AcqRel);
        Self { io }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.io.local
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.io.remote
    }

    /// Waits until the active open handshake finishes.
    pub(crate) async fn wait_connected(&self) -> Result<(), Error> {
        std::future::poll_fn(|cx| self.io.poll_connect(cx)).await
    }

    /// Returns the connect outcome once the active open handshake finished.
    pub fn connect_result(&self) -> Option<Result<(), Error>> {
        lock(&self.io.state).connect.clone()
    }

    /// Non-blocking read. Returns `WouldBlock` when no data is queued yet.
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.io.poll_read_io(&mut cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "no data queued")),
        }
    }

    /// Non-blocking write into the bounded send queue.
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.io.poll_write_io(&mut cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "send buffer full",
            )),
        }
    }

    /// Non-blocking half-close attempt.
    pub fn try_shutdown_write(&self) -> io::Result<()> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.io.poll_shutdown_io(&mut cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "FIN pending")),
        }
    }

    /// Closes the stream gracefully (FIN after queued data; RST if unread
    /// bytes remain). Pending readers observe EOF.
    pub fn close(&self) {
        self.io.local_close();
    }

    /// Aborts the connection with an RST.
    pub fn abort(&self) {
        self.io.abort();
    }
}

impl std::fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpStream")
            .field("id", &self.io.id)
            .field("local", &self.io.local)
            .field("remote", &self.io.remote)
            .finish()
    }
}

impl Clone for TcpStream {
    fn clone(&self) -> Self {
        self.io.users.fetch_add(1, Ordering::AcqRel);
        Self {
            io: self.io.clone(),
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if self.io.users.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut state = lock(&self.io.state);
            state.user_dropped = true;
            drop(state);
            self.io.wake_driver();
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        match self.io.poll_read_io(cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io.poll_write_io(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_shutdown_io(cx)
    }
}

struct UdpSocketState {
    rx: VecDeque<(SocketAddr, Vec<u8>)>,
    rx_bytes: usize,
    tx: VecDeque<(SocketAddr, Vec<u8>)>,
    tx_bytes: usize,
    peer: Option<SocketAddr>,
    closed: bool,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
}

/// Shared state for a dialed UDP socket (ephemeral port on all local addresses).
pub(crate) struct UdpSocketIo {
    pub(crate) port: u16,
    local: SocketAddr,
    local_addrs: Vec<IpAddr>,
    routes: Vec<Route>,
    max_datagrams: usize,
    max_bytes: usize,
    wake: Option<WakeSender>,
    state: Mutex<UdpSocketState>,
}

impl UdpSocketIo {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        port: u16,
        local: SocketAddr,
        local_addrs: Vec<IpAddr>,
        routes: Vec<Route>,
        max_datagrams: usize,
        max_bytes: usize,
        wake: Option<WakeSender>,
    ) -> Self {
        Self {
            port,
            local,
            local_addrs,
            routes,
            max_datagrams,
            max_bytes,
            wake,
            state: Mutex::new(UdpSocketState {
                rx: VecDeque::new(),
                rx_bytes: 0,
                tx: VecDeque::new(),
                tx_bytes: 0,
                peer: None,
                closed: false,
                rx_waker: None,
                tx_waker: None,
            }),
        }
    }

    fn wake_driver(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.send(());
        }
    }

    fn validate_target(&self, target: SocketAddr) -> Result<(), Error> {
        if target.port() == 0 {
            return Err(Error::Config("UDP destination port is zero"));
        }
        if self.local_addrs.contains(&target.ip()) {
            return Err(Error::Loop);
        }
        if !self
            .local_addrs
            .iter()
            .any(|address| address.is_ipv4() == target.ip().is_ipv4())
        {
            return Err(Error::NoAddress);
        }
        if !self.routes.is_empty()
            && !self
                .routes
                .iter()
                .any(|route| route.prefix.contains(target.ip()))
        {
            return Err(Error::NoRoute);
        }
        if target.ip().is_loopback() || target.ip().is_multicast() || target.ip().is_unspecified() {
            return Err(Error::NoRoute);
        }
        Ok(())
    }

    pub(crate) fn push_rx(&self, from: SocketAddr, data: Vec<u8>) -> bool {
        let mut state = lock(&self.state);
        if state.closed
            || state.rx.len() >= self.max_datagrams
            || state.rx_bytes + data.len() > self.max_bytes
        {
            return false;
        }
        state.rx_bytes += data.len();
        state.rx.push_back((from, data));
        let waker = state.rx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    pub(crate) fn take_tx(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut state = lock(&self.state);
        let drained: Vec<_> = state.tx.drain(..).collect();
        state.tx_bytes = 0;
        let waker = state.tx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        drained
    }

    pub(crate) fn is_closed(&self) -> bool {
        lock(&self.state).closed
    }

    pub(crate) fn rx_len(&self) -> usize {
        lock(&self.state).rx.len()
    }

    pub(crate) fn close_by_stack(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.tx.clear();
        state.tx_bytes = 0;
        let rx = state.rx_waker.take();
        let tx = state.tx_waker.take();
        drop(state);
        if let Some(waker) = rx {
            waker.wake();
        }
        if let Some(waker) = tx {
            waker.wake();
        }
    }

    fn close(&self) {
        self.close_by_stack();
        self.wake_driver();
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        target: SocketAddr,
    ) -> Poll<Result<usize, Error>> {
        if !udp_payload_fits(target, data.len(), self.max_bytes) {
            return Poll::Ready(Err(Error::Packet(crate::error::PacketError::Length)));
        }
        if let Err(error) = self.validate_target(target) {
            return Poll::Ready(Err(error));
        }
        let mut state = lock(&self.state);
        if state.closed {
            return Poll::Ready(Err(Error::Closed));
        }
        if state.tx.len() >= self.max_datagrams || state.tx_bytes + data.len() > self.max_bytes {
            state.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.tx_bytes += data.len();
        state.tx.push_back((target, data.to_vec()));
        drop(state);
        self.wake_driver();
        Poll::Ready(Ok(data.len()))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        peer: Option<SocketAddr>,
    ) -> Poll<Result<(Vec<u8>, SocketAddr), Error>> {
        let mut state = lock(&self.state);
        loop {
            match state.rx.pop_front() {
                Some((from, data)) => {
                    state.rx_bytes = state.rx_bytes.saturating_sub(data.len());
                    if peer.is_none_or(|peer| peer == from) {
                        return Poll::Ready(Ok((data, from)));
                    }
                    // Connected socket: discard datagrams from other peers.
                }
                None => {
                    if state.closed {
                        return Poll::Ready(Err(Error::Closed));
                    }
                    state.rx_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }
    }
}

/// A UDP socket on an ephemeral port of the stack's local addresses.
///
/// `recv_from`/`send_to` implement full-cone behavior (any peer can reach the
/// port and the socket can send to anyone); `connect` selects a default peer
/// and filters `recv` to datagrams from it.
pub struct UdpSocket {
    io: Arc<UdpSocketIo>,
}

impl UdpSocket {
    pub(crate) fn from_io(io: Arc<UdpSocketIo>) -> Self {
        Self { io }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.io.local
    }

    pub fn port(&self) -> u16 {
        self.io.port
    }

    /// Number of received datagrams waiting to be read.
    pub fn pending_datagrams(&self) -> usize {
        self.io.rx_len()
    }

    pub async fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<usize, Error> {
        std::future::poll_fn(|cx| self.io.poll_send(cx, data, target)).await
    }

    pub fn try_send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.io.poll_send(&mut cx, data, target) {
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(error)) => Err(io_error(error)),
            Poll::Pending => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "UDP send queue full",
            )),
        }
    }

    pub async fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr), Error> {
        std::future::poll_fn(|cx| self.io.poll_recv(cx, None)).await
    }

    pub fn try_recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.io.poll_recv(&mut cx, None) {
            Poll::Ready(Ok(value)) => Ok(value),
            Poll::Ready(Err(error)) => Err(io_error(error)),
            Poll::Pending => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no datagram queued",
            )),
        }
    }

    /// Connects the socket to a default peer for `send`/`recv`.
    pub fn connect(&self, peer: SocketAddr) -> Result<(), Error> {
        self.io.validate_target(peer)?;
        {
            let mut state = lock(&self.io.state);
            if state.closed {
                return Err(Error::Closed);
            }
            state.peer = Some(peer);
        }
        self.io.wake_driver();
        Ok(())
    }

    pub async fn send(&self, data: &[u8]) -> Result<usize, Error> {
        let peer = self.peer().ok_or(Error::NotConnected)?;
        self.send_to(data, peer).await
    }

    pub async fn recv(&self) -> Result<Vec<u8>, Error> {
        let peer = self.peer().ok_or(Error::NotConnected)?;
        let (data, _) = std::future::poll_fn(|cx| self.io.poll_recv(cx, Some(peer))).await?;
        Ok(data)
    }

    pub fn peer(&self) -> Option<SocketAddr> {
        lock(&self.io.state).peer
    }

    pub fn close(&self) {
        self.io.close();
    }
}

impl std::fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSocket")
            .field("local", &self.io.local)
            .field("port", &self.io.port)
            .finish()
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        self.io.close();
    }
}

struct UdpFlowState {
    rx: VecDeque<(SocketAddr, Vec<u8>)>,
    rx_bytes: usize,
    tx: VecDeque<(SocketAddr, Vec<u8>)>,
    tx_bytes: usize,
    closed: bool,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
}

/// One incoming UDP datagram with the destination it was sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingDatagram {
    pub data: Vec<u8>,
    /// Original destination address of this datagram; useful as the reply
    /// source when one full-cone flow talks to several destinations.
    pub destination: SocketAddr,
}

/// A full-cone UDP flow opened by an incoming datagram in Local mode.
pub struct UdpFlow {
    io: Arc<UdpFlowIo>,
    source: SocketAddr,
    destination: SocketAddr,
}

impl UdpFlow {
    pub(crate) fn new(io: Arc<UdpFlowIo>, source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            io,
            source,
            destination,
        }
    }

    pub fn source(&self) -> SocketAddr {
        self.source
    }

    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.io.is_closed()
    }

    /// Number of received datagrams waiting to be read.
    pub fn pending_datagrams(&self) -> usize {
        self.io.rx_len()
    }

    /// Receives the next datagram of this flow with its original destination.
    pub async fn recv(&self) -> Result<IncomingDatagram, Error> {
        let (destination, data) = self.io.poll_recv().await?;
        Ok(IncomingDatagram { data, destination })
    }

    pub fn try_recv(&self) -> io::Result<IncomingDatagram> {
        match self.io.poll_recv_now() {
            Poll::Ready(Ok((destination, data))) => Ok(IncomingDatagram { data, destination }),
            Poll::Ready(Err(error)) => Err(io_error(error)),
            Poll::Pending => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no datagram queued",
            )),
        }
    }

    /// Sends a reply from the flow's original destination to the flow's source.
    pub async fn send(&self, data: &[u8]) -> Result<usize, Error> {
        self.io.poll_send(data, self.destination).await
    }

    /// Sends a reply from an arbitrary source address to the flow's source.
    pub async fn send_from(&self, data: &[u8], from: SocketAddr) -> Result<usize, Error> {
        self.validate_from(from)?;
        self.io.poll_send(data, from).await
    }

    pub fn try_send(&self, data: &[u8]) -> io::Result<usize> {
        try_flow_send(&self.io, data, self.destination)
    }

    pub fn try_send_from(&self, data: &[u8], from: SocketAddr) -> io::Result<usize> {
        self.validate_from(from).map_err(io_error)?;
        try_flow_send(&self.io, data, from)
    }

    fn validate_from(&self, from: SocketAddr) -> Result<(), Error> {
        if from.port() == 0 {
            return Err(Error::Config("UDP source port is zero"));
        }
        if from.ip().is_ipv4() != self.source.ip().is_ipv4() {
            return Err(Error::Config("UDP flow source family mismatch"));
        }
        Ok(())
    }

    pub fn close(&self) {
        self.io.close();
    }
}

impl std::fmt::Debug for UdpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpFlow")
            .field("source", &self.source)
            .field("destination", &self.destination)
            .finish()
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.io.close();
    }
}

fn try_flow_send(io: &UdpFlowIo, data: &[u8], from: SocketAddr) -> io::Result<usize> {
    let mut cx = Context::from_waker(Waker::noop());
    match io.poll_send_now(&mut cx, data, from) {
        Poll::Ready(Ok(n)) => Ok(n),
        Poll::Ready(Err(error)) => Err(io_error(error)),
        Poll::Pending => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "UDP send queue full",
        )),
    }
}

pub(crate) struct UdpFlowIo {
    max_datagrams: usize,
    max_bytes: usize,
    wake: Option<WakeSender>,
    state: Mutex<UdpFlowState>,
}

impl UdpFlowIo {
    pub(crate) fn new(max_datagrams: usize, max_bytes: usize, wake: Option<WakeSender>) -> Self {
        Self {
            max_datagrams,
            max_bytes,
            wake,
            state: Mutex::new(UdpFlowState {
                rx: VecDeque::new(),
                rx_bytes: 0,
                tx: VecDeque::new(),
                tx_bytes: 0,
                closed: false,
                rx_waker: None,
                tx_waker: None,
            }),
        }
    }

    fn wake_driver(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.send(());
        }
    }

    pub(crate) fn push_rx(&self, destination: SocketAddr, data: Vec<u8>) -> bool {
        let mut state = lock(&self.state);
        if state.closed
            || state.rx.len() >= self.max_datagrams
            || state.rx_bytes + data.len() > self.max_bytes
        {
            return false;
        }
        state.rx_bytes += data.len();
        state.rx.push_back((destination, data));
        let waker = state.rx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    pub(crate) fn take_tx(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut state = lock(&self.state);
        let drained: Vec<_> = state.tx.drain(..).collect();
        state.tx_bytes = 0;
        let waker = state.tx_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        drained
    }

    pub(crate) fn is_closed(&self) -> bool {
        lock(&self.state).closed
    }

    pub(crate) fn rx_len(&self) -> usize {
        lock(&self.state).rx.len()
    }

    pub(crate) fn close_by_stack(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.tx.clear();
        state.tx_bytes = 0;
        let rx = state.rx_waker.take();
        let tx = state.tx_waker.take();
        drop(state);
        if let Some(waker) = rx {
            waker.wake();
        }
        if let Some(waker) = tx {
            waker.wake();
        }
    }

    fn close(&self) {
        self.close_by_stack();
        self.wake_driver();
    }

    fn poll_read(&self, cx: &mut Context<'_>) -> Poll<Result<(SocketAddr, Vec<u8>), Error>> {
        let mut state = lock(&self.state);
        if let Some((destination, data)) = state.rx.pop_front() {
            state.rx_bytes = state.rx_bytes.saturating_sub(data.len());
            return Poll::Ready(Ok((destination, data)));
        }
        if state.closed {
            return Poll::Ready(Err(Error::Closed));
        }
        state.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    async fn poll_recv(&self) -> Result<(SocketAddr, Vec<u8>), Error> {
        std::future::poll_fn(|cx| self.poll_read(cx)).await
    }

    fn poll_recv_now(&self) -> Poll<Result<(SocketAddr, Vec<u8>), Error>> {
        let mut cx = Context::from_waker(Waker::noop());
        self.poll_read(&mut cx)
    }

    fn poll_send_now(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        from: SocketAddr,
    ) -> Poll<Result<usize, Error>> {
        if !udp_payload_fits(from, data.len(), self.max_bytes) {
            return Poll::Ready(Err(Error::Packet(crate::error::PacketError::Length)));
        }
        if from.port() == 0 {
            return Poll::Ready(Err(Error::Config("UDP source port is zero")));
        }
        let mut state = lock(&self.state);
        if state.closed {
            return Poll::Ready(Err(Error::Closed));
        }
        if state.tx.len() >= self.max_datagrams || state.tx_bytes + data.len() > self.max_bytes {
            state.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.tx_bytes += data.len();
        state.tx.push_back((from, data.to_vec()));
        drop(state);
        self.wake_driver();
        Poll::Ready(Ok(data.len()))
    }

    async fn poll_send(&self, data: &[u8], from: SocketAddr) -> Result<usize, Error> {
        std::future::poll_fn(|cx| self.poll_send_now(cx, data, from)).await
    }
}

/// An established incoming TCP connection returned by `accept_tcp`.
#[derive(Debug)]
pub struct IncomingTcp {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub stream: TcpStream,
}

/// An incoming UDP full-cone flow returned by `accept_udp`.
pub struct IncomingUdp {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub flow: UdpFlow,
}

impl std::fmt::Debug for IncomingUdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingUdp")
            .field("source", &self.source)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}
