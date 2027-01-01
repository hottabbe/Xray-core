//! VLESS Mux (`0x03`) integration helpers.
//!
//! A VLESS connection carrying the Mux command has no address on the wire:
//! the client sends a VLESS header with command `0x03` and the server
//! answers with the regular VLESS response header, after which the byte stream
//! carries `mux.cool` frames. The helpers here connect that stream to the
//! asynchronous mux layer in `xrustcore-mux`.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncWrite, join, split},
    net::UdpSocket,
};
use xrustcore_mux::{
    BoxStream as MuxBoxStream, BoxUdpSession, MuxClient, MuxConnector, MuxOptions, MuxSessionError,
    StreamLimit, UdpConnector, UdpSession,
};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, VlessStream,
    capabilities::Offer,
    client::{
        VlessClientConfig, read_response_addons, read_response_addons_negotiated,
        read_response_header, read_response_header_negotiated, read_response_version,
        wrap_carrier_flow, write_request,
    },
    encoding::{encode_request_header, encode_request_header_with_extension},
    vision::Flow,
};
use crate::{Connector, ProxyError, connector::ResponseReader, timed};

/// Client type for a multiplexed VLESS session.
///
/// Alias of [`xrustcore_mux::MuxClient`]: call
/// [`MuxClient::open_stream`] to open logical TCP streams over the carrier.
pub type VlessMuxClient<S> = MuxClient<VlessStream<S>>;

/// Adapts an [`xrustcore_proxy::Connector`] to [`MuxConnector`].
///
/// The mux server calls [`Connector::connect_with_payload`] for every accepted logical
/// `New` frame and wraps the returned stream as a mux target stream. Only TCP
/// destinations are accepted; UDP/XUDP targets are rejected before dialing.
pub struct ProxyMuxConnector<C: Connector + ?Sized> {
    connector: Arc<C>,
    udp_only: Option<xrustcore_mux::CancellationToken>,
}

impl<C: Connector + ?Sized> ProxyMuxConnector<C> {
    /// Wraps an existing outbound connector.
    pub fn new(connector: Arc<C>) -> Self {
        Self {
            connector,
            udp_only: None,
        }
    }

    pub(super) fn udp_only(mut self, carrier: xrustcore_mux::CancellationToken) -> Self {
        self.udp_only = Some(carrier);
        self
    }

    fn validate_network(&self, network: Network) -> Result<(), MuxSessionError> {
        if let Some(carrier) = &self.udp_only {
            // Go terminates the whole forward carrier on a TCP New frame.
            carrier.cancel();
            return Err(MuxSessionError::UnsupportedNetwork(network));
        }
        if network != Network::Tcp {
            return Err(MuxSessionError::UnsupportedNetwork(network));
        }
        Ok(())
    }

    /// Returns the wrapped connector.
    pub fn get_ref(&self) -> &Arc<C> {
        &self.connector
    }
}

#[async_trait]
impl<C: Connector + ?Sized> MuxConnector for ProxyMuxConnector<C> {
    async fn connect(&self, dest: Destination) -> Result<MuxBoxStream, MuxSessionError> {
        self.validate_network(dest.network)?;
        let stream = self
            .connector
            .connect(dest)
            .await
            .map_err(|error| MuxSessionError::Connect(error.to_string()))?;
        let boxed: MuxBoxStream = Box::new(stream);
        Ok(boxed)
    }

    async fn connect_with_payload(
        &self,
        dest: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<MuxBoxStream, MuxSessionError> {
        self.validate_network(dest.network)?;
        let stream = self
            .connector
            .connect_with_payload(dest, uplink, prefix)
            .await
            .map_err(|error| MuxSessionError::Connect(error.to_string()))?;
        Ok(Box::new(stream))
    }
}

/// Direct (local OS socket) UDP connector for VLESS mux XUDP sessions.
///
/// Opens one IPv4 and, when available, one IPv6 wildcard UDP socket per XUDP
/// flow. `send_to` resolves domains with the system resolver and sends via
/// the matching address-family socket; `recv_from` reports the source address
/// so the mux server can put it into the reply frame metadata. This mirrors
/// the direct UDP path used by the plain VLESS UDP handler and is intended as
/// the default adapter for loopback and local direct UDP proxying; runtime
/// policy (firewall/routing/DNS strategy) can supply its own [`UdpConnector`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectUdpConnector;

impl DirectUdpConnector {
    /// Creates a direct UDP connector.
    pub const fn new() -> Self {
        Self
    }
}

struct DirectUdpSession {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
}

#[async_trait]
impl UdpConnector for DirectUdpConnector {
    async fn connect_udp(
        &self,
        initial_target: Destination,
    ) -> Result<BoxUdpSession, MuxSessionError> {
        if initial_target.network != Network::Udp {
            return Err(MuxSessionError::UnsupportedNetwork(initial_target.network));
        }
        let v4 = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(MuxSessionError::Io)?;
        let v6 = UdpSocket::bind("[::]:0").await.ok();
        Ok(Box::new(DirectUdpSession { v4, v6 }))
    }
}

fn udp_source_destination(address: SocketAddr) -> Result<Destination, MuxSessionError> {
    Destination::new(
        Network::Udp,
        Address::from(address.ip()),
        Port::new(address.port()),
    )
    .map_err(|error| MuxSessionError::Protocol(format!("invalid UDP source address: {error}")))
}

impl DirectUdpSession {
    async fn send_socket(&self, address: SocketAddr, payload: &[u8]) -> io::Result<usize> {
        match address {
            SocketAddr::V4(_) => self.v4.send_to(payload, address).await,
            SocketAddr::V6(_) => match &self.v6 {
                Some(v6) => v6.send_to(payload, address).await,
                None => Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 UDP socket is unavailable",
                )),
            },
        }
    }
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        if target.network != Network::Udp {
            return Err(MuxSessionError::UnsupportedNetwork(target.network));
        }
        let port = target.port.get();
        match &target.address {
            Address::Ipv4(ip) => {
                let address = SocketAddr::new((*ip).into(), port);
                self.v4
                    .send_to(payload, address)
                    .await
                    .map(|_| ())
                    .map_err(MuxSessionError::Io)
            }
            Address::Ipv6(ip) => {
                let address = SocketAddr::new((*ip).into(), port);
                self.send_socket(address, payload)
                    .await
                    .map(|_| ())
                    .map_err(MuxSessionError::Io)
            }
            Address::Domain(host) => {
                let addresses = xrustcore_net::system_lookup(host, port)
                    .await
                    .map_err(MuxSessionError::Io)?;
                let mut last_error = None;
                for address in addresses {
                    match self.send_socket(address, payload).await {
                        Ok(_) => return Ok(()),
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(match last_error {
                    Some(error) => MuxSessionError::Io(error),
                    None => MuxSessionError::Connect(format!(
                        "UDP destination {host}:{port} resolved to no addresses"
                    )),
                })
            }
            Address::Unix(_) => Err(MuxSessionError::Connect(
                "Unix-domain UDP destination is not supported".into(),
            )),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        match &self.v6 {
            Some(v6) => loop {
                tokio::select! {
                    biased;
                    result = self.v4.readable() => {
                        result.map_err(MuxSessionError::Io)?;
                        match self.v4.try_recv_from(buf) {
                            Ok((length, source)) => {
                                return Ok((length, udp_source_destination(source)?));
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => return Err(MuxSessionError::Io(error)),
                        }
                    }
                    result = v6.readable() => {
                        result.map_err(MuxSessionError::Io)?;
                        match v6.try_recv_from(buf) {
                            Ok((length, source)) => {
                                return Ok((length, udp_source_destination(source)?));
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(error) => return Err(MuxSessionError::Io(error)),
                        }
                    }
                }
            },
            None => loop {
                self.v4.readable().await.map_err(MuxSessionError::Io)?;
                match self.v4.try_recv_from(buf) {
                    Ok((length, source)) => {
                        return Ok((length, udp_source_destination(source)?));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => return Err(MuxSessionError::Io(error)),
                }
            },
        }
    }
}

pub(super) fn mux_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain("v1.mux.cool".to_owned()),
        port: Port::default(),
    }
}

/// Performs the VLESS Mux handshake with client-default mux options.
///
/// Sends a Mux (`0x03`) request header (no address field, matching Go), reads
/// and validates the VLESS response header, and wraps the stream in a
/// [`MuxClient`]. Any bytes after the response header stay in `stream` and are
/// consumed by the mux reader, so early frames are not lost.
///
/// The handshake timeout comes from [`VlessClientConfig::handshake_timeout`].
/// Vision carriers support only UDP (as on Go's inbound). Use the optimistic
/// variant when the peer waits for the first frame before writing its header.
pub async fn connect_vless_mux<S>(
    stream: S,
    config: &VlessClientConfig,
) -> Result<VlessMuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_vless_mux_with_options(stream, config, MuxOptions::client_default()).await
}

/// Performs the VLESS Mux handshake with explicit [`MuxOptions`].
///
/// `options` configures the resulting [`MuxClient`] carrier (maximum logical
/// streams, idle timeout, keepalive interval, queue limits and cancellation).
pub async fn connect_vless_mux_with_options<S>(
    mut stream: S,
    config: &VlessClientConfig,
    options: MuxOptions,
) -> Result<VlessMuxClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let offer = mux_offer(config, &options);
    let limit = StreamLimit::new(options.max_streams);
    let flow = write_mux_request(&mut stream, config, offer.as_ref()).await?;
    match &offer {
        Some(offer) => {
            timed(
                config.handshake_timeout,
                "VLESS response",
                read_response_header_negotiated(&mut stream, offer, Some(&limit)),
            )
            .await?;
        }
        None => {
            timed(
                config.handshake_timeout,
                "VLESS response",
                read_response_header(&mut stream),
            )
            .await?;
        }
    }
    Ok(MuxClient::new_with_limit(
        wrap_carrier_flow(stream, config, flow),
        options,
        limit,
    ))
}

/// An optimistic VLESS Mux carrier with a pending response header.
pub type OptimisticMuxClient = MuxClient<MuxBoxStream>;

/// Sends the Mux request before starting independent frame reads and writes.
///
/// Some VLESS servers (including Go Xray) prefix the first downlink frame
/// with the response header. Waiting for the header before sending `New`
/// would prevent those servers from ever dialing the target. Here the reader
/// validates the header under the handshake deadline before consuming any mux
/// frames. Rejection, malformed headers and timeouts fail the carrier and its
/// logical streams, possibly after the caller has started sending data.
pub async fn connect_vless_mux_optimistic<S>(
    mut stream: S,
    config: &VlessClientConfig,
    options: MuxOptions,
) -> Result<OptimisticMuxClient, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let offer = mux_offer(config, &options);
    let limit = StreamLimit::new(options.max_streams);
    let flow = write_mux_request(&mut stream, config, offer.as_ref()).await?;
    let stream = match offer {
        Some(offer) => with_pending_response_negotiated(
            stream,
            config.handshake_timeout,
            None,
            offer,
            limit.clone(),
        ),
        None => with_pending_response(stream, config.handshake_timeout, None),
    };
    Ok(MuxClient::new_with_limit(
        Box::new(wrap_carrier_flow(stream, config, flow)),
        options,
        limit,
    ))
}

pub(super) type ResponseIo<S> =
    tokio::io::Join<ResponseReader<tokio::io::ReadHalf<S>>, tokio::io::WriteHalf<S>>;

pub(super) fn with_pending_response<S>(
    stream: S,
    budget: Duration,
    start_budget: Option<Duration>,
) -> ResponseIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = split(stream);
    let response = ResponseReader::Pending(Box::pin(async move {
        let response = async {
            if let Some(start_budget) = start_budget {
                timed(
                    start_budget,
                    "VLESS response start",
                    read_response_version(&mut reader),
                )
                .await?;
                timed(budget, "VLESS response", read_response_addons(&mut reader)).await
            } else {
                timed(budget, "VLESS response", read_response_header(&mut reader)).await
            }
        };
        response.await.map_err(io::Error::other)?;
        Ok(reader)
    }));
    join(response, writer)
}

pub(super) fn with_pending_response_negotiated<S>(
    stream: S,
    budget: Duration,
    start_budget: Option<Duration>,
    offer: Offer,
    limit: StreamLimit,
) -> ResponseIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = split(stream);
    let response = ResponseReader::Pending(Box::pin(async move {
        let response = async {
            if let Some(start_budget) = start_budget {
                timed(
                    start_budget,
                    "VLESS response start",
                    read_response_version(&mut reader),
                )
                .await?;
                timed(
                    budget,
                    "VLESS response",
                    read_response_addons_negotiated(&mut reader, &offer, Some(&limit)),
                )
                .await
            } else {
                timed(
                    budget,
                    "VLESS response",
                    read_response_header_negotiated(&mut reader, &offer, Some(&limit)),
                )
                .await
            }
        };
        response.await.map_err(io::Error::other)?;
        Ok(reader)
    }));
    join(response, writer)
}

fn mux_offer(config: &VlessClientConfig, options: &MuxOptions) -> Option<Offer> {
    if !config.xrc_v1 || options.max_streams == 0 {
        return None;
    }
    let limit = u16::try_from(options.max_streams.min(usize::from(u16::MAX))).ok()?;
    Offer::new_mux_limit(limit).ok()
}

async fn write_mux_request<S>(
    stream: &mut S,
    config: &VlessClientConfig,
    offer: Option<&Offer>,
) -> Result<Flow, ProxyError>
where
    S: AsyncWrite + Unpin,
{
    let flow = Flow::parse_outbound(config.user.flow.as_deref().unwrap_or(""))
        .map_err(|_| ProxyError::Unsupported("VLESS flow"))?;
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
        command: RequestCommand::Mux,
        destination: mux_destination(),
    };
    let mut wire = Vec::new();
    match offer {
        Some(offer) => {
            encode_request_header_with_extension(&header, offer.as_envelope(), &mut wire)?;
        }
        None => encode_request_header(&header, &mut wire)?,
    }
    write_request(stream, config.handshake_timeout, &wire).await?;
    Ok(flow)
}
