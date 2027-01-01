//! Asynchronous VLESS client handshake helpers.
//!
//! [`connect_vless`] handles a plain TCP stream,
//! [`connect_vless_with_flow`] additionally supports XTLS Vision and returns a
//! [`VlessStream`], and [`connect_vless_udp`] wraps a VLESS UDP session in
//! [`VlessUdpStream`]. All work on an already connected stream (plain TCP, or
//! TCP wrapped in TLS/REALITY outside this crate), write one VLESS request
//! header, verify the server response header and keep any bytes following that
//! header in the underlying stream.
//! Use [`super::xudp::connect_vless_xudp`] for standalone XUDP over plain
//! VLESS or Vision.

use std::{io, pin::Pin, task::Poll, time::Duration};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};
use xrustcore_net::{Destination, Network};
use xrustcore_transport::{
    AsyncStream, HysteriaDatagram, HysteriaIdentity, StreamAddr, tls::TlsInfo,
};

use super::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, VlessError,
    capabilities::{Offer, ResponseScan},
    decode_response_header, decode_response_header_negotiated, encode_request_header,
    encode_udp_packet,
    server::VlessUser,
    uuid::Uuid,
    vision::{Flow, TestSeed, TrafficState, VisionStream, wrap_client},
};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, ProxyError, timed};

pub use super::mux::{VlessMuxClient, connect_vless_mux, connect_vless_mux_with_options};
mod outbound;
pub use outbound::connect_vless_outbound;

/// Client configuration for a VLESS TCP connection.
#[derive(Clone, Debug)]
pub struct VlessClientConfig {
    /// User credentials, flow (`""`, `xtls-rprx-vision`,
    /// `xtls-rprx-vision-udp443`), UUID and `testseed`.
    pub user: VlessUser,
    /// Budget for writing the request header and for reading the response
    /// header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Advertise XRustCore v1 capabilities on guarded Mux carriers. Disabled
    /// by default so library callers keep the legacy wire format unless they
    /// explicitly opt in.
    pub xrc_v1: bool,
}

impl Default for VlessClientConfig {
    fn default() -> Self {
        Self {
            user: VlessUser::new(Uuid::from_bytes([0; 16])),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            xrc_v1: false,
        }
    }
}

impl VlessClientConfig {
    /// Creates a configuration for the given user ID with default timeout.
    pub fn new(id: Uuid) -> Self {
        Self {
            user: VlessUser::new(id),
            ..Self::default()
        }
    }

    /// Sets the handshake stage budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the user flow (`""` or `xtls-rprx-vision`,
    /// `xtls-rprx-vision-udp443`).
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.user.flow = Some(flow.into());
        self
    }

    /// Sets the account (`user`) Vision `testseed`.
    pub fn with_testseed(mut self, values: impl Into<Vec<u32>>) -> Self {
        self.user.testseed = values.into();
        self
    }

    /// Enables XRustCore v1 capability offers on guarded Mux carriers.
    pub fn with_xrc_v1(mut self, enabled: bool) -> Self {
        self.xrc_v1 = enabled;
        self
    }
}

/// A VLESS TCP stream returned by [`connect_vless_with_flow`].
///
/// Plain connections expose the original stream unchanged; XTLS Vision
/// connections wrap it in [`VisionStream`].
pub enum VlessStream<S> {
    /// Plain VLESS stream (no flow).
    Plain(S),
    /// XTLS Vision stream (`xtls-rprx-vision` / `-udp443`).
    Vision(VisionStream<S>),
}

impl<S> VlessStream<S> {
    /// Reports whether the stream uses XTLS Vision.
    pub const fn is_vision(&self) -> bool {
        matches!(self, Self::Vision(_))
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        match self {
            Self::Plain(stream) => stream,
            Self::Vision(stream) => stream.get_ref(),
        }
    }

    /// Returns the shared Vision traffic state for Vision streams.
    pub fn state(&self) -> Option<&TrafficState> {
        match self {
            Self::Plain(_) => None,
            Self::Vision(stream) => Some(stream.state()),
        }
    }

    /// Reports whether a Vision stream's reader switched to direct pass-through.
    pub fn is_vision_reader_direct(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Vision(stream) => stream.is_reader_direct(),
        }
    }

    /// Reports whether a Vision stream's writer switched to direct pass-through.
    pub fn is_vision_writer_direct(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Vision(stream) => stream.is_writer_direct(),
        }
    }

    /// Consumes the wrapper and returns the underlying stream.
    ///
    /// For Vision streams any queued or unread decoded bytes are discarded;
    /// call at a clean boundary.
    pub fn into_inner(self) -> S {
        match self {
            Self::Plain(stream) => stream,
            Self::Vision(stream) => stream.into_inner(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Vision(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Vision(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Vision(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Vision(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl<S: AsyncStream> AsyncStream for VlessStream<S> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().local_addr()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.get_ref().hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.get_ref().hysteria_identity()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.get_ref().tls_info()
    }
}

/// Performs the plain VLESS handshake over an already connected stream.
///
/// Sends a TCP request header for `target` with the configured UUID and no
/// flow, then reads and validates the VLESS response version and Addons.
/// Partial reads are handled with exact-length reads, so bytes following the
/// response header remain in `stream` for the caller.
///
/// Only a TCP destination with an empty user flow is supported. Unsupported
/// targets or flows return an error before any bytes are written. Use
/// [`connect_vless_with_flow`] for XTLS Vision.
pub async fn connect_vless<S>(
    stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    match connect_vless_with_flow(stream, config, target).await? {
        VlessStream::Plain(stream) => Ok(stream),
        VlessStream::Vision(_) => Err(ProxyError::Unsupported("VLESS flow")),
    }
}

/// Performs a VLESS TCP handshake with flow support over an already connected
/// stream.
///
/// The request header carries `Addons.Flow = "xtls-rprx-vision"` when the
/// configured user flow is `xtls-rprx-vision` (or the outbound-only
/// `xtls-rprx-vision-udp443`, normalized on the wire like Go). After the
/// server's `00 00` response header, Vision connections are wrapped in a
/// client [`VisionStream`] with the account UUID and resolved `testseed`.
///
/// Plain flows return [`VlessStream::Plain`]. Non-empty flows on non-TCP
/// destinations are rejected before any bytes are written.
pub async fn connect_vless_with_flow<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<VlessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let flow = write_tcp_request(&mut stream, config, target).await?;
    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(wrap_tcp_flow(stream, config, flow))
}

/// Opens VLESS TCP without waiting for the response header before allowing writes.
///
/// Go can buffer its response header until the target sends data. The first
/// read waits up to `response_start_timeout` for the first byte. The request
/// and the remaining response header each use `config.handshake_timeout`.
/// Because writes can reach the target before a read error, callers must not
/// replay the stream.
pub async fn connect_vless_with_flow_optimistic<S>(
    stream: S,
    config: &VlessClientConfig,
    target: Destination,
    response_start_timeout: Duration,
) -> Result<VlessStream<impl AsyncRead + AsyncWrite + Unpin + Send + use<S>>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vless_with_flow_optimistic_and_padding(
        stream,
        config,
        target,
        response_start_timeout,
        false,
    )
    .await
}

/// When `empty_padding` is set, write the Vision request header and an empty
/// Continue block together. Plain requests are unchanged.
pub async fn connect_vless_with_flow_optimistic_and_padding<S>(
    stream: S,
    config: &VlessClientConfig,
    target: Destination,
    response_start_timeout: Duration,
    empty_padding: bool,
) -> Result<VlessStream<impl AsyncRead + AsyncWrite + Unpin + Send + use<S>>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    optimistic_tcp(
        stream,
        config,
        target,
        response_start_timeout,
        empty_padding,
        std::convert::identity,
    )
    .await
}

async fn optimistic_tcp<S, T>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
    response_start_timeout: Duration,
    empty_padding: bool,
    wrap: impl FnOnce(super::mux::ResponseIo<S>) -> T,
) -> Result<VlessStream<T>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (flow, header) = tcp_request(config, target)?;
    let padded = flow.is_vision() && empty_padding;
    if !padded {
        write_request(&mut stream, config.handshake_timeout, &header).await?;
    }
    let stream = super::mux::with_pending_response(
        stream,
        config.handshake_timeout,
        Some(response_start_timeout),
    );
    let mut stream = wrap_tcp_flow(wrap(stream), config, flow);
    if padded && let VlessStream::Vision(vision) = &mut stream {
        vision.buffer_request_header(&header);
        timed(
            config.handshake_timeout,
            "VLESS Vision initial padding",
            async {
                vision.write_empty_padding().await?;
                Ok(())
            },
        )
        .await?;
    }
    Ok(stream)
}

async fn write_tcp_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<Flow, ProxyError> {
    let (flow, header) = tcp_request(config, target)?;
    write_request(stream, config.handshake_timeout, &header).await?;
    Ok(flow)
}

fn tcp_request(
    config: &VlessClientConfig,
    target: Destination,
) -> Result<(Flow, Vec<u8>), ProxyError> {
    let flow = Flow::parse_outbound(config.user.flow.as_deref().unwrap_or(""))
        .map_err(|_| ProxyError::Unsupported("VLESS flow"))?;
    match target.network {
        Network::Tcp => {}
        Network::Udp => {
            if flow.is_vision() {
                return Err(ProxyError::Unsupported("VLESS flow"));
            }
            return Err(ProxyError::Unsupported("VLESS UDP"));
        }
        Network::Unix => return Err(ProxyError::Unsupported("VLESS Unix destination")),
    }
    Ok((
        flow,
        request_wire(config, flow, RequestCommand::Tcp, target)?,
    ))
}

pub(super) fn request_wire(
    config: &VlessClientConfig,
    flow: Flow,
    command: RequestCommand,
    destination: Destination,
) -> Result<Vec<u8>, ProxyError> {
    let addons = if flow.is_vision() {
        Addons {
            flow: flow.wire().as_str().to_owned(),
            seed: Vec::new(),
        }
    } else {
        Addons::default()
    };
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons,
        command,
        destination,
    };
    let mut request_wire = Vec::new();
    encode_request_header(&header, &mut request_wire)?;
    Ok(request_wire)
}

pub(super) async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin),
    budget: Duration,
    header: &[u8],
) -> Result<(), ProxyError> {
    timed(budget, "VLESS request", async {
        stream.write_all(header).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

pub(super) fn wrap_carrier_flow<S>(
    stream: S,
    config: &VlessClientConfig,
    flow: Flow,
) -> VlessStream<S> {
    match wrap_tcp_flow(stream, config, flow) {
        VlessStream::Vision(vision) => VlessStream::Vision(vision.buffered_carrier()),
        plain => plain,
    }
}

fn wrap_tcp_flow<S>(stream: S, config: &VlessClientConfig, flow: Flow) -> VlessStream<S> {
    if flow.is_vision() {
        let testseed = TestSeed::resolve(&config.user.testseed, &[]);
        VlessStream::Vision(wrap_client(stream, config.user.id.into_bytes(), testseed))
    } else {
        VlessStream::Plain(stream)
    }
}

/// A VLESS UDP session over an already connected stream.
///
/// Created by [`connect_vless_udp`]. UDP payloads are exchanged as
/// length-prefixed packets (`u16` big-endian length followed by payload), one
/// packet per datagram. The wrapper deliberately does not implement
/// `AsyncRead`/`AsyncWrite`, because raw byte-stream semantics differ from
/// datagram framing.
#[derive(Debug)]
pub struct VlessUdpStream<S> {
    stream: S,
    pending: Vec<u8>,
}

impl<S> VlessUdpStream<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Consumes the wrapper and returns the underlying stream.
    ///
    /// Call at a packet boundary: partial framing retained by a cancelled
    /// receive is discarded.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + AsyncWrite> VlessUdpStream<S> {
    /// Splits the session into independently usable packet reader and writer.
    pub fn into_split(self) -> (VlessUdpStream<ReadHalf<S>>, VlessUdpStream<WriteHalf<S>>) {
        let (reader, writer) = split(self.stream);
        (
            VlessUdpStream {
                stream: reader,
                pending: self.pending,
            },
            VlessUdpStream::new(writer),
        )
    }
}

impl<S: AsyncWrite + Unpin> VlessUdpStream<S> {
    /// Encodes and sends one UDP payload as a VLESS length-prefixed packet.
    ///
    /// Matching [`encode_udp_packet`], empty payloads and payloads larger than
    /// 8190 bytes are rejected before writing anything to the stream.
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<(), ProxyError> {
        let mut wire = Vec::with_capacity(payload.len() + 2);
        encode_udp_packet(payload, &mut wire)?;
        self.stream.write_all(&wire).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Shuts down the write half of the underlying stream.
    ///
    /// VLESS UDP itself has no half-close: the server closes both relay
    /// directions when it observes stream EOF.
    pub async fn shutdown(&mut self) -> Result<(), ProxyError> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> VlessUdpStream<S> {
    /// Reads one VLESS length-prefixed UDP payload. If the future is cancelled,
    /// any partial packet is retained for the next call.
    pub async fn recv_packet(&mut self) -> Result<Vec<u8>, ProxyError> {
        let mut chunk = [0; 4096];
        loop {
            let total = if let [high, low, ..] = self.pending.as_slice() {
                2 + usize::from(u16::from_be_bytes([*high, *low]))
            } else {
                2
            };
            if self.pending.len() == total {
                let payload = self.pending.split_off(2);
                self.pending.clear();
                return Ok(payload);
            }
            let limit = (total - self.pending.len()).min(chunk.len());
            let read = self.stream.read(&mut chunk[..limit]).await?;
            if read == 0 {
                return Err(VlessError::Truncated.into());
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Performs the plain VLESS UDP handshake over an already connected stream.
///
/// Sends a UDP (`0x02`) request header for `target` with the configured UUID
/// and no flow, then reads and validates the VLESS response header. Bytes that
/// arrive after the response header remain in the stream and are read by the
/// returned [`VlessUdpStream`].
///
/// Only a UDP destination with an empty user flow is supported. Unsupported
/// targets or flows return an error before any bytes are written. The
/// handshake budget comes from [`VlessClientConfig::handshake_timeout`];
/// individual packet operations can be bounded by the caller with
/// `tokio::time::timeout`.
pub async fn connect_vless_udp<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<VlessUdpStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    write_udp_request(&mut stream, config, target).await?;
    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(VlessUdpStream::new(stream))
}

/// Opens standalone VLESS UDP without waiting for the response header.
/// The first receive validates the response under the handshake deadline;
/// this permits uplink to a Go server that waits for a reply before flushing.
pub async fn connect_vless_udp_optimistic<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<VlessUdpStream<xrustcore_mux::BoxStream>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    write_udp_request(&mut stream, config, target).await?;
    Ok(VlessUdpStream::new(Box::new(
        super::mux::with_pending_response(stream, config.handshake_timeout, None),
    )))
}

async fn write_udp_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<(), ProxyError> {
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    if target.network != Network::Udp {
        return Err(ProxyError::Unsupported("VLESS UDP destination"));
    }

    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons: Addons::default(),
        command: RequestCommand::Udp,
        destination: target,
    };
    let mut request_wire = Vec::new();
    encode_request_header(&header, &mut request_wire)?;

    timed(config.handshake_timeout, "VLESS request", async {
        stream.write_all(&request_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

pub(super) async fn read_response_header<S>(stream: &mut S) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    read_response_version(stream).await?;
    read_response_addons(stream).await
}

pub(super) async fn read_response_version<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(), ProxyError> {
    let mut version = [0u8; 1];
    read_exact_vless(stream, &mut version).await?;
    if version[0] != VLESS_VERSION {
        return Err(VlessError::VersionMismatch {
            expected: VLESS_VERSION,
            actual: version[0],
        }
        .into());
    }
    Ok(())
}

pub(super) async fn read_response_addons<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(), ProxyError> {
    let mut addons_len = [0u8; 1];
    read_exact_vless(stream, &mut addons_len).await?;
    let length = usize::from(addons_len[0]);
    let mut wire = Vec::with_capacity(2 + length);
    wire.push(VLESS_VERSION);
    wire.push(addons_len[0]);
    if length > 0 {
        let start = wire.len();
        wire.resize(start + length, 0);
        read_exact_vless(stream, &mut wire[start..]).await?;
    }

    let (response, _) = decode_response_header(&wire, VLESS_VERSION)?;
    if length > 0 || !response.addons.flow.is_empty() || !response.addons.seed.is_empty() {
        return Err(ProxyError::Unsupported("VLESS response addons"));
    }
    Ok(())
}

pub(super) async fn read_response_addons_negotiated<S>(
    stream: &mut S,
    offer: &Offer,
    limit: Option<&xrustcore_mux::StreamLimit>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut addons_len = [0u8; 1];
    read_exact_vless(stream, &mut addons_len).await?;
    let length = usize::from(addons_len[0]);
    if length == 0 {
        return Ok(());
    }
    let mut wire = Vec::with_capacity(2 + length);
    wire.push(VLESS_VERSION);
    wire.push(addons_len[0]);
    let start = wire.len();
    wire.resize(start + length, 0);
    read_exact_vless(stream, &mut wire[start..]).await?;
    let (_, _, scan) = decode_response_header_negotiated(&wire, VLESS_VERSION, Some(offer))?;
    match scan {
        ResponseScan::Accepted(accepted) => {
            if let (Some(limit), Some(mux_limit)) = (limit, accepted.params.mux_limit) {
                limit.lower(usize::from(mux_limit));
            }
            Ok(())
        }
        ResponseScan::Baseline => Ok(()),
        ResponseScan::UnsupportedKnownFields => {
            Err(ProxyError::Unsupported("VLESS response addons"))
        }
    }
}

pub(super) async fn read_response_header_negotiated<S>(
    stream: &mut S,
    offer: &Offer,
    limit: Option<&xrustcore_mux::StreamLimit>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    read_response_version(stream).await?;
    read_response_addons_negotiated(stream, offer, limit).await
}

async fn read_exact_vless<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(VlessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}
