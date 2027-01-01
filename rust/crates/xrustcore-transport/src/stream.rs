use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf},
    net::TcpStream,
};
use xrustcore_core::async_trait;
use xrustcore_net::{
    Address, AddressFamilyPreference, Destination, DialDiagnostics, DialOptions, DomainStrategy,
    Network, Port, TcpRace,
};
use xrustcore_proto::xray::transport::internet::{
    AddressPortStrategy, DomainStrategy as SocketDomainStrategy,
};
use xrustcore_session::CancellationToken;

use crate::{
    HysteriaDatagram, HysteriaIdentity, HysteriaMasqueradeErrorHandler, HysteriaValidator,
    MemoryStreamConfig, TransportError, tls::TlsInfo,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod splice;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use splice::{SpliceDirection, SplicePipe};

/// Serve buffered input before reading the underlying stream. Writes go
/// directly to the underlying stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// A connected, packet-preserving link to a single UDP destination.
/// A reader and a writer can operate concurrently.
#[async_trait]
pub trait ProxyDatagram: Send + Sync {
    async fn send(&self, packet: &[u8]) -> io::Result<()>;
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize>;
}

/// Redirects the physical connection of a transport through a named
/// outbound, matching Go `sockopt.dialerProxy` / `internet.DialSystem`.
#[async_trait]
pub trait DialerProxy: Send + Sync {
    /// Dials `destination` through the outbound named `tag` and returns the
    /// stream the outer transport wraps with its TLS/upgrade layer.
    async fn dial_proxy(
        &self,
        tag: &str,
        destination: Destination,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError>;

    /// h2c ECH lookup: forward the resolver host to the tagged RAW TLS dialer.
    async fn dial_proxy_h2c(
        &self,
        tag: &str,
        destination: Destination,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        self.dial_proxy(tag, destination, cancel).await
    }

    /// Like `dial_proxy_h2c`, but preserve the logical resolver host when a
    /// socket strategy rewrites the physical destination before routing.
    async fn dial_proxy_h2c_target(
        &self,
        tag: &str,
        destination: Destination,
        _server_name: &Address,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        self.dial_proxy_h2c(tag, destination, cancel).await
    }

    /// UDP equivalent of `dial_proxy`. TCP-only embedders fail closed.
    async fn dial_proxy_udp(
        &self,
        tag: &str,
        _destination: Destination,
        _cancel: CancellationToken,
    ) -> Result<Box<dyn ProxyDatagram>, TransportError> {
        Err(TransportError::UnsupportedDialerProxy(tag.to_owned()))
    }

    /// Resolve a resolver's own endpoint when its socket settings request an
    /// application DNS strategy. Embedders without application DNS can use AsIs.
    async fn lookup_socket_ips(
        &self,
        _destination: &Destination,
        _strategy: SocketDomainStrategy,
        _source_ip: Option<IpAddr>,
    ) -> io::Result<Vec<IpAddr>> {
        Err(io::Error::other("DNS client not initialized"))
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) enum SocketEndpoint {
    Original,
    Rewritten(Destination),
}

#[derive(Clone)]
pub struct DialContext {
    /// Logical remote endpoint, retained for consumers such as TLS name verification.
    pub destination: Destination,
    pub stream_config: Arc<MemoryStreamConfig>,
    pub cancel: CancellationToken,
    /// Connection budget including resolution and handshake. Zero expires immediately.
    pub timeout: Duration,
    /// Optional outbound tag, in addition to the tag stored in sockopt.
    pub dialer_proxy: Option<String>,
    /// Embedder hook implementing `sockopt.dialerProxy`. Without it, transports
    /// return [`TransportError::UnsupportedDialerProxy`].
    pub proxy_dialer: Option<Arc<dyn DialerProxy>>,
    /// Use this IP instead of resolving a domain in the system resolver.
    pub resolved_addr: Option<IpAddr>,
    /// Physical endpoint after SRV/TXT lookup; retain `destination` for SNI
    /// and HTTP authority. `None` means no preflight lookup was performed.
    pub(crate) socket_endpoint: Option<SocketEndpoint>,
    pub(crate) tcp_candidates: Arc<[IpAddr]>,
    /// Local IP for system sockets opened by this dial.
    pub source_ip: Option<IpAddr>,
    /// Original inbound address for the PROXY protocol mask. Defaults to
    /// the local endpoint of the connected socket.
    pub proxy_source: Option<SocketAddr>,
    /// Forwarded TLS name and protocol for RAW `fromMitm` settings.
    pub mitm: xrustcore_session::Mitm,
    /// Resolution policy passed to xrustcore-net (currently the system resolver).
    pub resolve_strategy: DomainStrategy,
    pub address_family: AddressFamilyPreference,
    /// Request a Hysteria UDP session instead of a bidirectional QUIC stream.
    pub hysteria_datagram: bool,
    /// Optional structured debug observer shared with the network layer.
    pub diagnostics: Option<DialDiagnostics>,
    /// Optional cap for FinalMask TLS-handshake records (Route12 parser limit).
    pub(crate) fragment_record_limit: Option<usize>,
}

impl DialContext {
    /// Emits one structured debug event into the attach observer, if any.
    pub fn emit_diagnostic(&self, stage: &str, status: &str, detail: &str) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.emit(stage, status, detail);
        }
    }

    pub(crate) fn proxy_tag(&self) -> Option<&str> {
        self.dialer_proxy
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.stream_config.dialer_proxy())
    }

    /// Prepare the physical endpoint before the runtime's domainStrategy DNS lookup.
    pub async fn prepare_socket_endpoint(&mut self) -> Result<(), TransportError> {
        if self.address_port_strategy() != AddressPortStrategy::None
            && self.socket_endpoint.is_none()
        {
            self.socket_endpoint = Some(
                self.lookup_socket_endpoint(&self.destination)
                    .await?
                    .map_or(SocketEndpoint::Original, SocketEndpoint::Rewritten),
            );
        }
        Ok(())
    }

    fn address_port_strategy(&self) -> AddressPortStrategy {
        self.stream_config
            .sockopt
            .as_ref()
            .map_or(AddressPortStrategy::None, |opts| {
                opts.address_port_strategy()
            })
    }

    /// The endpoint to use for IP resolution, before any `resolved_addr` override.
    pub fn socket_endpoint(&self) -> &Destination {
        match &self.socket_endpoint {
            Some(SocketEndpoint::Rewritten(endpoint)) => endpoint,
            _ => &self.destination,
        }
    }

    pub(crate) fn set_dial_port(&mut self, port: Port) {
        self.destination.port = port;
        if !crate::address_port::rewrites_port(self.address_port_strategy())
            && let Some(SocketEndpoint::Rewritten(endpoint)) = &mut self.socket_endpoint
        {
            endpoint.port = port;
        }
    }

    pub(crate) async fn socket_target(
        &self,
        destination: &Destination,
    ) -> Result<Destination, TransportError> {
        if destination.address == self.destination.address
            && destination.port == self.destination.port
            && self.socket_endpoint.is_some()
        {
            let mut endpoint = self.socket_endpoint().clone();
            endpoint.network = destination.network;
            return Ok(endpoint);
        }
        Ok(self
            .lookup_socket_endpoint(destination)
            .await?
            .unwrap_or_else(|| destination.clone()))
    }

    async fn lookup_socket_endpoint(
        &self,
        destination: &Destination,
    ) -> Result<Option<Destination>, TransportError> {
        let strategy = self.address_port_strategy();
        if strategy == AddressPortStrategy::None
            || self.resolved_addr.is_some()
            || !matches!(destination.address, Address::Domain(_))
        {
            return Ok(None);
        }
        with_budget(&self.cancel, self.timeout, async {
            Ok(crate::address_port::lookup(destination, strategy).await)
        })
        .await
    }

    /// Use the runtime DNS result. Only a physical TCP dial may race the
    /// candidates; UDP and dialerProxy continue to use a single address.
    pub fn set_socket_ips(&mut self, ips: Vec<IpAddr>) {
        self.resolved_addr = (!ips.is_empty()).then(|| ips[fastrand::usize(..ips.len())]);
        if ips.len() > 1 && self.destination.network == Network::Tcp && self.tcp_race().is_some() {
            self.tcp_candidates = ips.into();
        } else {
            self.tcp_candidates = Arc::default();
        }
    }

    pub(crate) fn tcp_race(&self) -> Option<TcpRace> {
        let happy = self.stream_config.sockopt.as_ref()?.happy_eyeballs?;
        (self.proxy_tag().is_none() && happy.try_delay_ms != 0 && happy.max_concurrent_try != 0)
            .then(|| TcpRace {
                prioritize_ipv6: happy.prioritize_ipv6,
                interleave: happy.interleave,
                delay: Duration::from_millis(happy.try_delay_ms),
                concurrency: happy.max_concurrent_try as usize,
            })
    }

    pub fn new(
        destination: Destination,
        stream_config: Arc<MemoryStreamConfig>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            destination,
            stream_config,
            cancel,
            timeout: DialOptions::default().connect_timeout,
            dialer_proxy: None,
            proxy_dialer: None,
            resolved_addr: None,
            socket_endpoint: None,
            tcp_candidates: Arc::default(),
            source_ip: None,
            proxy_source: None,
            mitm: Default::default(),
            resolve_strategy: DomainStrategy::AsIs,
            address_family: AddressFamilyPreference::System,
            hysteria_datagram: false,
            diagnostics: None,
            fragment_record_limit: None,
        }
    }
}

#[derive(Clone)]
pub struct ListenContext {
    pub bind: Destination,
    pub stream_config: Arc<MemoryStreamConfig>,
    pub cancel: CancellationToken,
    /// Budget per accepted connection, starting after socket accept.
    pub handshake_timeout: Duration,
    /// Go's proxy supplies a validator even with an empty user list. `Some`
    /// enables Hysteria UDP; a nonempty list takes precedence over config.auth.
    pub hysteria_users: Option<Vec<String>>,
    /// If supplied, supersedes both the token list and shared auth and enables DATAGRAM.
    pub hysteria_validator: Option<HysteriaValidator>,
    /// Error log for Hysteria's HTTP/3 reverse proxy.
    pub hysteria_masquerade_error: Option<HysteriaMasqueradeErrorHandler>,
}

impl ListenContext {
    pub fn new(
        bind: Destination,
        stream_config: Arc<MemoryStreamConfig>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            bind,
            stream_config,
            cancel,
            handshake_timeout: DialOptions::default().connect_timeout,
            hysteria_users: None,
            hysteria_validator: None,
            hysteria_masquerade_error: None,
        }
    }
}

/// An actual socket address, including unnamed and abstract Unix addresses.
#[derive(Clone, Debug)]
pub enum StreamAddr {
    Ip(SocketAddr),
    #[cfg(unix)]
    Unix(tokio::net::unix::SocketAddr),
}

/// A connected byte stream with optional underlying address metadata.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>>;
    fn local_addr(&self) -> io::Result<Option<StreamAddr>>;

    /// Hysteria UDP has packet boundaries and reserves four bytes per write.
    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        None
    }

    /// Authenticated proxy identity, shared by every stream and datagram session.
    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        None
    }

    /// Negotiated TLS metadata for secured streams.
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        None
    }

    /// Original destination captured by a TPROXY/REDIRECT listener before
    /// transport wrapping. Logical HTTP streams inherit the carrier's value.
    fn original_destination(&self) -> Option<Destination> {
        None
    }

    /// Outer TCP socket for diagnostics. A secured stream can expose its
    /// socket here without making it eligible for bypassing framing.
    fn tcp_socket(&self) -> Option<&TcpStream> {
        None
    }

    /// TCP socket eligible for splice in this direction. Layers must opt in
    /// only once ordinary reads or writes are unframed and fully drained.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, _direction: SpliceDirection) -> Option<&TcpStream> {
        None
    }

    /// Transfer one chunk, keeping any wrapper's policy and counters active.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        direction: SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        match self.splice_socket(direction) {
            Some(socket) => pipe.poll_transfer(cx, socket, direction, limit),
            None => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
        }
    }
}

pub type BoxStream = Box<dyn AsyncStream>;

impl AsyncStream for BoxStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        (**self).peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        (**self).local_addr()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        (**self).hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        (**self).hysteria_identity()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        (**self).tls_info()
    }

    fn original_destination(&self) -> Option<Destination> {
        (**self).original_destination()
    }

    fn tcp_socket(&self) -> Option<&TcpStream> {
        (**self).tcp_socket()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, direction: SpliceDirection) -> Option<&TcpStream> {
        (**self).splice_socket(direction)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        pipe: &SplicePipe,
        direction: SpliceDirection,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        (**self).poll_splice(cx, pipe, direction, limit)
    }
}

/// Time the entire operation, not just the final socket or handshake step.
/// An already cancelled context takes precedence over a zero budget.
pub(crate) async fn with_budget<T>(
    cancel: &CancellationToken,
    budget: Duration,
    operation: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    if budget.is_zero() && !cancel.is_cancelled() {
        return Err(TransportError::TimedOut(budget));
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(TransportError::Cancelled),
        result = tokio::time::timeout(budget, operation) => result.map_err(|_| TransportError::TimedOut(budget))?,
    }
}

impl dyn AsyncStream {
    /// Splits the stream into Tokio read/write halves.
    pub fn split(self: Box<Self>) -> (ReadHalf<BoxStream>, WriteHalf<BoxStream>) {
        tokio::io::split(self)
    }
}

impl AsyncStream for TcpStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.peer_addr().map(StreamAddr::Ip).map(Some)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.local_addr().map(StreamAddr::Ip).map(Some)
    }

    fn tcp_socket(&self) -> Option<&TcpStream> {
        Some(self)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, _: SpliceDirection) -> Option<&TcpStream> {
        Some(self)
    }
}

#[cfg(unix)]
impl AsyncStream for tokio::net::UnixStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.peer_addr().map(StreamAddr::Unix).map(Some)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.local_addr().map(StreamAddr::Unix).map(Some)
    }
}

#[async_trait]
pub trait StreamDialer: Send + Sync {
    /// Opens a stream, respecting the supplied cancellation token and deadline.
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError>;
}

#[async_trait]
pub trait StreamListener: Send + Sync {
    /// Binds a listener whose lifetime is scoped to the supplied cancellation token.
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError>;
}

#[async_trait]
pub trait Listener: Send {
    fn local_addr(&self) -> &StreamAddr;

    /// Accepts one connection. Dropping this future leaves the listener usable.
    /// mKCP and Hysteria streams share the listener's UDP socket and end when it closes.
    /// A peer's failed handshake is a per-connection error; callers can continue
    /// accepting on the same listener.
    async fn accept(&mut self) -> Result<BoxStream, TransportError>;

    /// Close the listening socket and wait for any background acceptor.
    /// For mKCP and Hysteria this also closes all sessions on the socket.
    async fn close(self: Box<Self>) {
        drop(self);
    }
}
