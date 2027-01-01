//! Asynchronous VLESS TCP (with XTLS Vision), UDP, Mux and reverse public
//! handler.
//!
//! This handler implements VLESS over an already accepted stream. TLS/REALITY
//! transports, VLESS Encryption and the 8 KiB VLESS header layer wrap the
//! stream outside this module, matching the Go inbound where the stream
//! transport is layered below the proxy protocol. XTLS Vision wraps TCP,
//! UDP-only forward Mux (including XUDP), and Rvs bodies.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::UdpSocket,
};
use xrustcore_mux::{MuxOptions, MuxServer, UdpConnector, XudpManager, serve_mux};
use xrustcore_net::{Address, AddressError, Destination, Network, SocketError};
use xrustcore_transport::PrefixedStream;

use super::{
    Addons, MAX_ADDONS_LEN, MAX_UDP_PAYLOAD, RequestCommand, RequestHeader, ResponseHeader,
    VLESS_VERSION, VlessError, VlessStream,
    capabilities::{Accept, Envelope, Offer, OfferScan},
    decode_request_header_with_extension, encode_response_header,
    encode_response_header_with_extension,
    fallback::{
        DirectFallbackConnector, FallbackConnector, FallbackMetadata, FallbackRequest,
        FallbackTable, http_request_path_incomplete, relay_fallback_policy,
    },
    mux::ProxyMuxConnector,
    policy::{PolicyTimeouts, relay_tcp_policy},
    reverse::{PublicPortal, ReverseError},
    uuid::Uuid,
    vision::{Flow, TestSeed, wrap_server},
};
use crate::{
    Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError,
    account::AccountLifecycle,
    timed,
    udp::{self, UdpSession},
};

/// Maximum encoded size of a plain VLESS request header.
///
/// version (1) + UUID (16) + Addons length (1) + Addons (255) + command (1) +
/// port (2) + address type (1) + domain length (1) + domain (255) = 533 bytes.
pub const MAX_REQUEST_HEADER_LEN: usize = 1 + 16 + 1 + MAX_ADDONS_LEN + 1 + 2 + 1 + 1 + 255;

/// A configured VLESS user.
#[derive(Clone, Debug, Eq)]
pub struct VlessUser {
    /// Configured 16-byte user UUID.
    pub id: Uuid,
    /// Optional flow: `None`/empty for plain VLESS or `xtls-rprx-vision`.
    pub flow: Option<String>,
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
    /// Per-account Vision `testseed` (fewer than four values fall back to the
    /// inbound-level seed and then to [`TestSeed::DEFAULT`]).
    pub testseed: Vec<u32>,
    /// Reverse tag from the VLESS account `reverse` proto. Users with a
    /// reverse tag are restricted to the `Rvs` command and routed to the
    /// matching [`VlessServerConfig::reverse_portals`] entry.
    pub reverse_tag: Option<String>,
    /// Runtime lifecycle shared with authentication snapshots of this account.
    pub lifecycle: AccountLifecycle,
}

impl PartialEq for VlessUser {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.flow == other.flow
            && self.email == other.email
            && self.level == other.level
            && self.testseed == other.testseed
            && self.reverse_tag == other.reverse_tag
    }
}

impl VlessUser {
    /// Creates a user with no flow, no email and level zero.
    pub fn new(id: Uuid) -> Self {
        Self {
            id,
            flow: None,
            email: None,
            level: 0,
            testseed: Vec::new(),
            reverse_tag: None,
            lifecycle: AccountLifecycle::default(),
        }
    }

    /// Sets the configured flow.
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = Some(flow.into());
        self
    }

    /// Sets the account email label.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Sets the policy level.
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// Sets the per-account Vision `testseed`.
    pub fn with_testseed(mut self, values: impl Into<Vec<u32>>) -> Self {
        self.testseed = values.into();
        self
    }

    /// Resolves the account seed against the inbound-level seed like Go
    /// `infra/conf/vless.go` and `NewVisionWriter`.
    pub fn resolved_testseed(&self, inbound: &[u32]) -> TestSeed {
        TestSeed::resolve(&self.testseed, inbound)
    }

    /// Marks the user as a reverse-proxy account with the given tag.
    pub fn with_reverse_tag(mut self, tag: impl Into<String>) -> Self {
        self.reverse_tag = Some(tag.into());
        self
    }

    /// Returns the configured reverse tag, if any.
    pub fn reverse_tag(&self) -> Option<&str> {
        self.reverse_tag.as_deref()
    }

    /// Reports whether a wire UUID matches this user like Go's validator.
    ///
    /// Go keys users by [`Uuid::processed`], which ignores bytes 6 and 7 of
    /// the UUID; those bytes carry `VlessRoute` on the wire.
    pub fn matches(&self, sent: &Uuid) -> bool {
        self.id.processed() == sent.processed()
    }

    fn parsed_flow(&self) -> Result<Flow, ProxyError> {
        Flow::parse_inbound(self.flow.as_deref().unwrap_or(""))
            .map_err(|_| ProxyError::Unsupported("VLESS flow"))
    }
}

/// Configuration for [`handle_vless`].
#[derive(Clone)]
pub struct VlessServerConfig {
    /// Accepted users. Later entries win when processed UUID keys collide,
    /// matching Go's map-backed `MemoryValidator`.
    pub users: Vec<VlessUser>,
    /// Budget for request parsing, dialing the target, and writing the
    /// response header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Inactivity limit while both relay directions are open
    /// (`policy.timeouts.connectionIdle`).
    pub relay_timeout: Duration,
    /// Inactivity limit for the remaining uplink after the peer finishes its
    /// downlink (`policy.timeouts.uplinkOnly`, Go default 1 s).
    pub uplink_only_timeout: Duration,
    /// Inactivity limit for the remaining downlink after the peer finishes its
    /// uplink (`policy.timeouts.downlinkOnly`, Go default 1 s).
    pub downlink_only_timeout: Duration,
    /// Options for mux.cool carriers accepted with the Mux command (`0x03`).
    ///
    /// Defaults to [`MuxOptions::server_default`] (`idle_timeout` 60 s, no
    /// keepalive). Supports stream limits, queue budgets, keepalive,
    /// cancellation and UDP/XUDP policies (`hray_no_udp_mux`,
    /// `xudp_proxy_udp_443`).
    pub mux: MuxOptions,
    /// Optional UDP connector used for VLESS Mux XUDP/UDP datagrams.
    ///
    /// When `None`, UDP `New` frames are rejected with `End(Error)` while TCP
    /// mux streams continue (the previous behavior). Set this to
    /// [`super::mux::DirectUdpConnector`] or a runtime UDP connector to enable
    /// datagram proxying through mux.
    pub udp_connector: Option<Arc<dyn UdpConnector>>,
    /// Optional shared XUDP association table.
    ///
    /// When set, non-zero GlobalID XUDP associations survive carrier closure
    /// and can be rebound by another carrier/handler sharing the same table,
    /// matching Go's `XUDPManager`. When `None`, associations are scoped to
    /// one mux carrier.
    pub xudp: Option<Arc<XudpManager>>,
    /// Public reverse portals keyed by reverse tag.
    ///
    /// When a user has [`VlessUser::reverse_tag`], only the `Rvs` command is
    /// allowed and the incoming carrier is handed to the matching portal via
    /// [`PublicPortal::accept_rvs`].
    pub reverse_portals: HashMap<String, Arc<PublicPortal>>,
    /// Inbound-level Vision `testseed`, used when an account has fewer than
    /// four values (matching Go `VLESSInboundConfig.testseed` Build).
    pub testseed: Vec<u32>,
    /// Whether this connection's outer transport permits Vision. Defaults to
    /// `true` for callers that manage transport security outside this handler.
    pub allow_vision: bool,
    /// Advertise/accept XRustCore v1 capabilities on guarded Mux carriers.
    /// Disabled by default; callers opt in only after proving the transport
    /// path preserves its own framing and protection.
    pub xrc_v1: bool,
}

impl std::fmt::Debug for VlessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessServerConfig")
            .field("users", &self.users)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_timeout", &self.relay_timeout)
            .field("uplink_only_timeout", &self.uplink_only_timeout)
            .field("downlink_only_timeout", &self.downlink_only_timeout)
            .field("mux", &self.mux)
            .field("udp_connector", &self.udp_connector.is_some())
            .field("xudp", &self.xudp.is_some())
            .field(
                "reverse_portals",
                &self.reverse_portals.keys().collect::<Vec<_>>(),
            )
            .field("testseed", &self.testseed)
            .field("allow_vision", &self.allow_vision)
            .field("xrc_v1", &self.xrc_v1)
            .finish()
    }
}

impl Default for VlessServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            uplink_only_timeout: Duration::from_secs(1),
            downlink_only_timeout: Duration::from_secs(1),
            mux: MuxOptions::server_default(),
            udp_connector: None,
            xudp: None,
            reverse_portals: HashMap::new(),
            testseed: Vec::new(),
            allow_vision: true,
            xrc_v1: false,
        }
    }
}

impl VlessServerConfig {
    /// Creates a configuration with the given users and default timeouts.
    pub fn new(users: impl IntoIterator<Item = VlessUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Sets the mux.cool server options.
    pub fn with_mux_options(mut self, mux: MuxOptions) -> Self {
        self.mux = mux;
        self
    }

    /// Configures the UDP connector used for XUDP/UDP mux sessions.
    pub fn with_udp_connector(mut self, connector: Arc<dyn UdpConnector>) -> Self {
        self.udp_connector = Some(connector);
        self
    }

    /// Configures a shared server-side XUDP association table.
    pub fn with_xudp_manager(mut self, xudp: Arc<XudpManager>) -> Self {
        self.xudp = Some(xudp);
        self
    }

    /// Registers a public reverse portal under its tag.
    pub fn with_reverse_portal(mut self, portal: Arc<PublicPortal>) -> Self {
        self.reverse_portals.insert(portal.tag().to_owned(), portal);
        self
    }

    /// Sets the inbound-level Vision `testseed`.
    pub fn with_testseed(mut self, values: impl Into<Vec<u32>>) -> Self {
        self.testseed = values.into();
        self
    }

    /// Enables XRustCore v1 negotiation for guarded Mux carriers.
    pub fn with_xrc_v1(mut self, enabled: bool) -> Self {
        self.xrc_v1 = enabled;
        self
    }

    /// Replaces the sliding relay policy timeouts.
    pub fn with_policy_timeouts(mut self, timeouts: PolicyTimeouts) -> Self {
        self.relay_timeout = timeouts.connection_idle;
        self.uplink_only_timeout = timeouts.uplink_only;
        self.downlink_only_timeout = timeouts.downlink_only;
        self
    }

    pub(crate) fn policy_timeouts(&self) -> PolicyTimeouts {
        PolicyTimeouts::new(
            self.relay_timeout,
            self.uplink_only_timeout,
            self.downlink_only_timeout,
        )
    }
}

/// Handles one plain VLESS client connection.
///
/// The request header is parsed incrementally under `handshake_timeout`,
/// including any payload arriving in the same read. After user, flow and
/// command validation:
///
/// - TCP dials `request.destination` through `connector`, sends the VLESS
///   response header, and relays the bidirectional byte stream.
/// - UDP resolves and opens one local UDP socket to `request.destination`,
///   sends the VLESS response header, and relays length-prefixed packets
///   between the stream and that socket. Client stream EOF, errors and the
///   total `relay_timeout` close both directions; UDP has no half-close.
/// - Mux sends the VLESS response header and serves the `mux.cool` carrier
///   through [`ProxyMuxConnector`] using [`VlessServerConfig::mux`]. Bytes
///   that arrived together with the request header are fed to the mux reader
///   first. UDP/XUDP mux targets use the configured UDP connector if present;
///   otherwise they receive `End(Error)`. The carrier runs until EOF, idle
///   timeout, cancellation or protocol/I/O error.
/// - A user with [`VlessUser::reverse_tag`] may only send `Rvs`; the carrier is
///   routed to the matching [`VlessServerConfig::reverse_portals`] entry via
///   [`PublicPortal::accept_rvs`]. Non-reverse users still reject `Rvs`, and
///   all non-empty flows are rejected before dialing.
///
/// Drop the future to cancel the session; streams and background mux tasks are
/// then closed.
pub async fn handle_vless<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    handle(stream, connector, config, None, None).await
}

/// Handles one VLESS connection with inbound fallback enabled.
///
/// A connection whose first bytes are not a VLESS request with a known UUID
/// (non-VLESS handshake, invalid version, unknown UUID, or a short/truncated
/// header) is matched against `fallback` using `meta` for SNI/ALPN and the
/// buffered HTTP request line for the path. All bytes already read are
/// forwarded to the selected fallback target, preceded by a PROXY protocol
/// header when the entry has `xver` 1 or 2.
///
/// TCP fallback targets are dialed through `connector`; Unix targets are dialed
/// directly through the system dialer. Use
/// [`handle_vless_with_fallback_connector`] to supply a separate fallback
/// connector. Valid VLESS requests keep the normal TCP, UDP and Mux behavior.
pub async fn handle_vless_with_fallback<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    fallback: &FallbackTable,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let direct = DirectFallbackConnector::new(Arc::clone(&connector));
    handle_vless_with_fallback_connector(stream, connector, config, fallback, &direct, meta).await
}

/// Like [`handle_vless_with_fallback`], but dials fallback targets through the
/// supplied [`FallbackConnector`].
pub async fn handle_vless_with_fallback_connector<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    fallback: &FallbackTable,
    fallback_connector: &dyn FallbackConnector,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let context = FallbackContext {
        table: fallback,
        connector: fallback_connector,
        meta: &meta,
    };
    handle(stream, connector, config, None, Some(context)).await
}

/// Like [`handle_vless`], but routes standalone UDP through a supplied
/// datagram connector. Mux UDP still uses [`VlessServerConfig::udp_connector`].
pub async fn handle_vless_with_udp<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    udp_connector: &dyn udp::UdpConnector,
    source: SocketAddr,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    handle(
        stream,
        connector,
        config,
        Some((udp_connector, source)),
        None,
    )
    .await
}

/// Like [`handle_vless_with_fallback_connector`], with routed standalone UDP.
///
/// `udp` contains the datagram connector and the incoming client's address.
/// Mux UDP still uses [`VlessServerConfig::udp_connector`].
pub async fn handle_vless_with_udp_and_fallback<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    udp: (&dyn udp::UdpConnector, SocketAddr),
    fallback: &FallbackTable,
    fallback_connector: &dyn FallbackConnector,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let context = FallbackContext {
        table: fallback,
        connector: fallback_connector,
        meta: &meta,
    };
    handle(stream, connector, config, Some(udp), Some(context)).await
}

#[derive(Clone, Copy)]
struct FallbackContext<'a> {
    table: &'a FallbackTable,
    connector: &'a dyn FallbackConnector,
    meta: &'a FallbackMetadata,
}

async fn handle<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    udp_connector: Option<(&dyn udp::UdpConnector, SocketAddr)>,
    fallback: Option<FallbackContext<'_>>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let (request, user, mut early_data, offer) = match fallback {
        Some(fallback) => {
            let outcome = timed(
                config.handshake_timeout,
                "VLESS handshake",
                read_request_header_with_fallback(
                    &mut stream,
                    &config.users,
                    fallback.table.has_path(),
                ),
            )
            .await?;
            match outcome {
                HeaderOutcome::Vless {
                    header,
                    user_index,
                    early_data,
                    offer,
                } => {
                    let user = config
                        .users
                        .get(user_index)
                        .ok_or(ProxyError::Authentication)?;
                    (header, user, early_data, offer)
                }
                HeaderOutcome::Fallback { buffered } => {
                    let request = FallbackRequest::from_http_preface(
                        &fallback.meta.name,
                        &fallback.meta.alpn,
                        &buffered,
                    );
                    let selected = fallback.table.select(&request)?;
                    return relay_fallback_policy(
                        &mut stream,
                        buffered,
                        selected,
                        fallback.connector,
                        fallback.meta,
                        config.handshake_timeout,
                        config.policy_timeouts(),
                    )
                    .await;
                }
            }
        }
        None => {
            timed(
                config.handshake_timeout,
                "VLESS handshake",
                read_request_header(&mut stream, &config.users),
            )
            .await?
        }
    };

    user.lifecycle
        .relay(async move {
            let flow = validate_request_flow(&request, user)?;
            let udp_only =
                request.command == RequestCommand::Mux && user.parsed_flow()?.is_vision();
            if udp_only && !flow.is_vision() {
                // Go allows a flow-less Mux request on a Vision account only when
                // the first frame is recognizable as standalone XUDP.
                if early_data.len() < 7 {
                    let start = early_data.len();
                    early_data.resize(7, 0);
                    timed(config.handshake_timeout, "VLESS XUDP preface", async {
                        stream.read_exact(&mut early_data[start..]).await?;
                        Ok(())
                    })
                    .await?;
                }
                if early_data[2..4] != [0, 0] || early_data[6] != xrustcore_mux::TARGET_NETWORK_UDP
                {
                    return Err(ProxyError::Unsupported("VLESS flow"));
                }
            }
            if flow.is_vision() && !config.allow_vision {
                return Err(ProxyError::Unsupported(
                    "VLESS Vision requires outer TLS 1.3 or VLESS Encryption",
                ));
            }
            if let Some(tag) = &user.reverse_tag {
                if request.command != RequestCommand::Rvs {
                    return Err(ReverseError::Rejected(
                        "reverse user is not allowed to use forward proxy".into(),
                    )
                    .into());
                }
                let portal = config
                    .reverse_portals
                    .get(tag)
                    .cloned()
                    .ok_or_else(|| ReverseError::UnknownPortal(tag.clone()))?;
                write_response_header(&mut stream, config, None).await?;
                let stream = wrap_carrier(stream, early_data, &request, user, config, flow);
                return portal.accept_rvs(stream).await;
            }
            let id = request.uuid.as_bytes();
            connector.authenticated(
                user.email.as_deref(),
                user.level,
                Some(u16::from_be_bytes([id[6], id[7]])),
            );
            let xrc_accept = if config.xrc_v1
                && request.command == RequestCommand::Mux
                && !udp_only
                && !flow.is_vision()
                && config.reverse_portals.is_empty()
                && request.addons.flow.is_empty()
                && request.addons.seed.is_empty()
            {
                offer.as_ref().and_then(|offer| {
                    let server_max =
                        u16::try_from(config.mux.max_streams.clamp(1, usize::from(u16::MAX)))
                            .unwrap_or(u16::MAX);
                    Accept::for_offer(offer, server_max)
                })
            } else {
                None
            };
            match request.command {
                RequestCommand::Tcp if flow.is_vision() => {
                    let uuid = *request.uuid.as_bytes();
                    let testseed = user.resolved_testseed(&config.testseed);
                    relay_vision_tcp(
                        stream,
                        connector,
                        config,
                        request.destination,
                        early_data,
                        uuid,
                        testseed,
                    )
                    .await
                }
                RequestCommand::Tcp => {
                    let early_reply = connector.inspects_payload();
                    if early_reply {
                        write_response_header(&mut stream, config, None).await?;
                    }
                    let mut early_data = early_data;
                    let target = timed(
                        config.handshake_timeout,
                        "dial",
                        connector.connect_with_payload(
                            request.destination,
                            &mut stream,
                            &mut early_data,
                        ),
                    )
                    .await?;

                    if !early_reply {
                        write_response_header(&mut stream, config, None).await?;
                    }

                    let stream = PrefixedStream::new(early_data, stream);
                    relay_tcp_policy(stream, target, config.policy_timeouts(), "relay").await
                }
                RequestCommand::Udp => {
                    let session: Box<dyn UdpSession> =
                        if let Some((connector, source)) = udp_connector {
                            let Some(session) = timed(
                                config.handshake_timeout,
                                "dial",
                                connector.connect_udp(source, request.destination),
                            )
                            .await?
                            else {
                                return Ok(());
                            };
                            session
                        } else {
                            let (socket, peer) = timed(
                                config.handshake_timeout,
                                "dial",
                                open_udp_socket(&request.destination),
                            )
                            .await?;
                            Box::new(DirectUdp { socket, peer })
                        };

                    if session.rejection().is_none() {
                        write_response_header(&mut stream, config, None).await?;
                    }

                    relay_udp(
                        stream,
                        session.as_ref(),
                        early_data,
                        config.policy_timeouts(),
                    )
                    .await
                }
                RequestCommand::Mux => {
                    write_response_header(
                        &mut stream,
                        config,
                        xrc_accept.as_ref().map(Accept::as_envelope),
                    )
                    .await?;
                    let stream = wrap_carrier(stream, early_data, &request, user, config, flow);
                    let mut options = config.mux.clone();
                    let mut mux_connector = ProxyMuxConnector::new(connector);
                    if udp_only {
                        let cancel = options.cancel.as_ref().map_or_else(
                            xrustcore_mux::CancellationToken::new,
                            xrustcore_mux::CancellationToken::child_token,
                        );
                        mux_connector = mux_connector.udp_only(cancel.clone());
                        options.cancel = Some(cancel);
                    }
                    let mux_connector = Arc::new(mux_connector);
                    let udp_connector = config.udp_connector.as_ref().map(|connector| {
                        crate::account::scoped_mux_udp(connector.clone(), &user.lifecycle)
                    });
                    match (&udp_connector, &config.xudp) {
                        (Some(udp_connector), Some(xudp)) => {
                            MuxServer::new_with_udp_and_manager(
                                mux_connector,
                                Arc::clone(udp_connector),
                                options,
                                Arc::clone(xudp),
                            )
                            .serve(stream)
                            .await?;
                        }
                        (Some(udp_connector), None) => {
                            MuxServer::new_with_udp(
                                mux_connector,
                                Arc::clone(udp_connector),
                                options,
                            )
                            .serve(stream)
                            .await?;
                        }
                        (None, _) => {
                            serve_mux(stream, mux_connector, options).await?;
                        }
                    }
                    Ok(())
                }
                RequestCommand::Rvs => Err(ProxyError::Unsupported("VLESS reverse")),
            }
        })
        .await
}

/// Validates the request/account flow pair and returns the negotiated flow.
///
/// Go permits a plain UDP or Rvs request on a Vision account; plain Mux also
/// needs the single-XUDP preface checked by the handler.
fn validate_request_flow(request: &RequestHeader, user: &VlessUser) -> Result<Flow, ProxyError> {
    let request_flow = Flow::parse_wire(&request.addons.flow)
        .map_err(|_| ProxyError::Unsupported("VLESS flow"))?;
    let account_flow = user.parsed_flow()?;
    match request_flow {
        Flow::None if account_flow.is_vision() && request.command == RequestCommand::Tcp => {
            Err(ProxyError::Unsupported("VLESS flow"))
        }
        Flow::None => Ok(Flow::None),
        Flow::Vision if request_flow != account_flow => Err(ProxyError::Unsupported("VLESS flow")),
        Flow::Vision => match request.command {
            RequestCommand::Udp => Err(ProxyError::Unsupported("VLESS flow with UDP")),
            _ => Ok(Flow::Vision),
        },
        Flow::VisionUdp443 => Err(ProxyError::Unsupported("VLESS flow")),
    }
}

fn wrap_carrier<S>(
    stream: S,
    early_data: Vec<u8>,
    request: &RequestHeader,
    user: &VlessUser,
    config: &VlessServerConfig,
    flow: Flow,
) -> VlessStream<PrefixedStream<S>> {
    let stream = PrefixedStream::new(early_data, stream);
    if flow.is_vision() {
        VlessStream::Vision(
            wrap_server(
                stream,
                *request.uuid.as_bytes(),
                user.resolved_testseed(&config.testseed),
            )
            .buffered_carrier(),
        )
    } else {
        VlessStream::Plain(stream)
    }
}

async fn relay_vision_tcp<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
    destination: Destination,
    early_data: Vec<u8>,
    uuid: [u8; 16],
    testseed: TestSeed,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let early_reply = connector.inspects_payload();
    if early_reply {
        write_response_header(&mut stream, config, None).await?;
    }
    // The initial read-ahead contains encoded Vision bytes. Both sniffing and
    // the outbound's lazy peek must operate on the decoded stream.
    let raw = PrefixedStream::new(early_data, stream);
    let mut vision = wrap_server(raw, uuid, testseed);
    let mut prefix = Vec::new();
    let target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_with_payload(destination, &mut vision, &mut prefix),
    )
    .await?;
    if !early_reply {
        write_response_header(vision.get_mut(), config, None).await?;
    }
    let stream = PrefixedStream::new(prefix, vision);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return super::splice::relay(stream, target, config.policy_timeouts(), connector.as_ref())
        .await;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    relay_tcp_policy(stream, target, config.policy_timeouts(), "relay").await
}

struct DirectUdp {
    socket: UdpSocket,
    peer: SocketAddr,
}

#[async_trait::async_trait]
impl UdpSession for DirectUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket.send_to(payload, self.peer).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        Ok(self.socket.recv_from(buf).await?)
    }
}

async fn write_response_header<S>(
    stream: &mut S,
    config: &VlessServerConfig,
    extension: Option<&Envelope>,
) -> Result<(), ProxyError>
where
    S: AsyncWrite + Unpin,
{
    let header = ResponseHeader {
        version: VLESS_VERSION,
        addons: Addons::default(),
    };
    let mut response_wire = Vec::with_capacity(2);
    match extension {
        Some(extension) => {
            encode_response_header_with_extension(&header, extension, &mut response_wire)?
        }
        None => encode_response_header(&header, &mut response_wire)?,
    }
    timed(config.handshake_timeout, "VLESS response", async {
        stream.write_all(&response_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

async fn open_udp_socket(dest: &Destination) -> Result<(UdpSocket, SocketAddr), ProxyError> {
    if dest.network != Network::Udp {
        return Err(ProxyError::Unsupported("VLESS UDP destination"));
    }
    let peer = resolve_udp_peer(dest).await?;
    let local = match peer {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let socket = UdpSocket::bind(local).await?;
    Ok((socket, peer))
}

async fn resolve_udp_peer(dest: &Destination) -> Result<SocketAddr, ProxyError> {
    let port = dest.port.get();
    match &dest.address {
        Address::Ipv4(ip) => Ok(SocketAddr::new((*ip).into(), port)),
        Address::Ipv6(ip) => Ok(normalize_socket_addr(SocketAddr::new((*ip).into(), port))),
        Address::Domain(host) => {
            let addresses = xrustcore_net::system_lookup(host, port)
                .await
                .map_err(|source| {
                    ProxyError::Socket(SocketError::Resolve {
                        destination: dest.clone(),
                        source,
                    })
                })?;
            addresses
                .into_iter()
                .next()
                .map(normalize_socket_addr)
                .ok_or_else(|| ProxyError::Socket(SocketError::NoAddresses(dest.clone())))
        }
        Address::Unix(_) => Err(ProxyError::Socket(SocketError::InvalidEndpoint {
            destination: dest.clone(),
            reason: "expected a UDP IP address or domain",
        })),
    }
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::new(ip.into(), v6.port())),
        SocketAddr::V4(_) => address,
    }
}

/// Relays VLESS length-prefixed packets between the client stream and one
/// connected destination UDP peer.
///
/// Client packets are read incrementally from the stream (including any bytes
/// that arrived with the request header). Empty frames are skipped like Go's
/// `LengthPacketReader` plus copy loop. Replies larger than the VLESS UDP
/// writer limit (`MAX_UDP_PAYLOAD`) or empty replies are dropped like Go's
/// `MultiLengthPacketWriter`. The first stream EOF or I/O error closes both
/// directions and drops the UDP socket.
async fn relay_udp<S>(
    stream: S,
    session: &dyn UdpSession,
    early_data: Vec<u8>,
    timeouts: PolicyTimeouts,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut reader, mut writer) = split(stream);
    let mut pending = early_data;
    let mut read_buf = [0u8; 4096];
    // Two prefix bytes plus one extra byte that distinguishes an oversized
    // datagram (truncated to the receive slice) from the largest payload the
    // VLESS writer accepts. The u16 prefix is written in place before send.
    let mut reply_buf = vec![0u8; 2 + MAX_UDP_PAYLOAD + 1];
    let mut timeout = timeouts.connection_idle;
    let mut uplink_open = true;

    loop {
        // Forward every complete length-prefixed packet already buffered,
        // compacting the consumed prefix once after the scan.
        let mut cursor = 0usize;
        while let Some(remaining) = pending.get(cursor..) {
            let Some(header) = remaining.get(..2) else {
                break;
            };
            let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
            let total = 2 + length;
            let Some(frame) = remaining.get(..total) else {
                break;
            };
            let payload = frame.get(2..).ok_or(VlessError::Truncated)?;
            if !payload.is_empty() {
                session.send(payload).await?;
            }
            cursor += total;
        }
        if cursor > 0 {
            pending.drain(..cursor);
        }

        let deadline = tokio::time::Instant::now() + timeout;
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                if uplink_open {
                    return Err(ProxyError::Timeout("relay"));
                }
                // Go arms DownlinkOnly after the client stream EOF; expiry
                // closes the downlink-only UDP session cleanly.
                return Ok(());
            }
            result = reader.read(&mut read_buf), if uplink_open => {
                let read = result?;
                if read == 0 {
                    if pending.is_empty() {
                        if let Some(reason) = session.rejection() {
                            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason).into());
                        }
                        uplink_open = false;
                        timeout = timeouts.downlink_only;
                        continue;
                    }
                    return Err(VlessError::Truncated.into());
                }
                pending.extend_from_slice(&read_buf[..read]);
                timeout = timeouts.connection_idle;
            }
            result = session.recv_from(&mut reply_buf[2..]) => {
                let (length, _source) = result?;
                timeout = if uplink_open {
                    timeouts.connection_idle
                } else {
                    timeouts.downlink_only
                };
                if length == 0 || length > MAX_UDP_PAYLOAD {
                    // Go's MultiLengthPacketWriter skips empty and oversized
                    // buffers (payload + 2-byte prefix must fit buf.Size).
                    continue;
                }
                let prefix = u16::try_from(length)
                    .map_err(|_| VlessError::UdpPacketTooLarge(length))?;
                reply_buf
                    .get_mut(..2)
                    .ok_or(VlessError::Truncated)?
                    .copy_from_slice(&prefix.to_be_bytes());
                let wire = reply_buf.get(..2 + length).ok_or(VlessError::Truncated)?;
                writer.write_all(wire).await?;
                writer.flush().await?;
            }
        }
    }
}

enum HeaderOutcome {
    Vless {
        header: RequestHeader,
        user_index: usize,
        early_data: Vec<u8>,
        offer: Option<Offer>,
    },
    Fallback {
        buffered: Vec<u8>,
    },
}

/// Reads a request header with fallback detection enabled.
///
/// Before a complete VLESS header can be validated, non-VLESS data, an invalid
/// version, an unknown UUID, or a short (`< 18` byte) stream returns
/// [`HeaderOutcome::Fallback`] with every byte read so far preserved. Once a
/// VLESS version and a known UUID have been seen, later errors (malformed
/// Addons, unknown command, invalid address, or an incomplete header of at
/// least 18 bytes) are returned as errors rather than falling back, matching
/// Go `encoding.DecodeRequestHeader`'s `isfb` return value.
async fn read_request_header_with_fallback<S>(
    stream: &mut S,
    users: &[VlessUser],
    match_path: bool,
) -> Result<HeaderOutcome, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(MAX_REQUEST_HEADER_LEN);
    let mut chunk = [0u8; 128];
    let mut eof = false;

    loop {
        match buffer.first().copied() {
            None => {
                if eof {
                    return Err(VlessError::Truncated.into());
                }
            }
            Some(version) if version != VLESS_VERSION => {
                if eof
                    || (buffer.len() >= 18
                        && !(match_path && http_request_path_incomplete(&buffer)))
                {
                    return Ok(HeaderOutcome::Fallback { buffered: buffer });
                }
            }
            Some(_) => {
                if let Some(id) = buffer.get(1..17) {
                    let raw: [u8; 16] = id.try_into().map_err(|_| VlessError::Truncated)?;
                    let sent = Uuid::from_bytes(raw);
                    if !users
                        .iter()
                        .any(|user| user.matches(&sent) && user.lifecycle.accepts_authentication())
                    {
                        return Ok(HeaderOutcome::Fallback { buffered: buffer });
                    }
                    match decode_request_header_with_extension(&buffer) {
                        Ok((header, consumed, offer)) => {
                            let user_index = users
                                .iter()
                                .enumerate()
                                .rev()
                                .find(|(_, user)| {
                                    user.matches(&header.uuid)
                                        && user.lifecycle.accepts_authentication()
                                })
                                .map(|(index, _)| index)
                                .ok_or(ProxyError::Authentication)?;
                            let early_data = buffer.get(consumed..).unwrap_or_default().to_vec();
                            let offer = match offer {
                                OfferScan::Present(offer) => Some(offer),
                                OfferScan::Absent | OfferScan::Invalid => None,
                            };
                            return Ok(HeaderOutcome::Vless {
                                header,
                                user_index,
                                early_data,
                                offer,
                            });
                        }
                        Err(error) if is_incomplete(&error) => {
                            if buffer.len() >= MAX_REQUEST_HEADER_LEN {
                                return Err(VlessError::Truncated.into());
                            }
                            if eof {
                                if buffer.len() < 18 {
                                    return Ok(HeaderOutcome::Fallback { buffered: buffer });
                                }
                                return Err(VlessError::Truncated.into());
                            }
                        }
                        Err(error) => return Err(error.into()),
                    }
                } else if eof {
                    return Ok(HeaderOutcome::Fallback { buffered: buffer });
                }
            }
        }

        if eof {
            return Err(VlessError::Truncated.into());
        }
        let remaining = MAX_REQUEST_HEADER_LEN.saturating_sub(buffer.len());
        if remaining == 0 {
            return Err(VlessError::Truncated.into());
        }
        let limit = remaining.min(chunk.len());
        let read = stream.read(&mut chunk[..limit]).await?;
        if read == 0 {
            eof = true;
        } else {
            buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

async fn read_request_header<'a, S>(
    stream: &mut S,
    users: &'a [VlessUser],
) -> Result<(RequestHeader, &'a VlessUser, Vec<u8>, Option<Offer>), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(MAX_REQUEST_HEADER_LEN);
    let mut chunk = [0u8; 128];
    loop {
        // Match Go's DecodeRequestHeader order: validate the user as soon as
        // the version and 16-byte UUID are present, before reading the rest.
        if buffer.first() == Some(&VLESS_VERSION)
            && let Some(id) = buffer.get(1..17)
        {
            let raw: [u8; 16] = id.try_into().map_err(|_| VlessError::Truncated)?;
            let sent = Uuid::from_bytes(raw);
            if !users
                .iter()
                .any(|user| user.matches(&sent) && user.lifecycle.accepts_authentication())
            {
                return Err(ProxyError::Authentication);
            }
        }
        match decode_request_header_with_extension(&buffer) {
            Ok((header, consumed, offer)) => {
                let user = users
                    .iter()
                    .rev()
                    .find(|user| {
                        user.matches(&header.uuid) && user.lifecycle.accepts_authentication()
                    })
                    .ok_or(ProxyError::Authentication)?;
                let early_data = buffer.get(consumed..).unwrap_or_default().to_vec();
                let offer = match offer {
                    OfferScan::Present(offer) => Some(offer),
                    OfferScan::Absent | OfferScan::Invalid => None,
                };
                return Ok((header, user, early_data, offer));
            }
            Err(error) if is_incomplete(&error) => {
                if buffer.len() >= MAX_REQUEST_HEADER_LEN {
                    return Err(VlessError::Truncated.into());
                }
                let limit = (MAX_REQUEST_HEADER_LEN - buffer.len()).min(chunk.len());
                let read = stream.read(&mut chunk[..limit]).await?;
                if read == 0 {
                    return Err(VlessError::Truncated.into());
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn is_incomplete(error: &VlessError) -> bool {
    matches!(
        error,
        VlessError::Truncated | VlessError::Address(AddressError::Truncated)
    )
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::vless::encode_udp_packet;

    struct MockUdpSession {
        sent: Mutex<Vec<Vec<u8>>>,
        replies: Mutex<VecDeque<Vec<u8>>>,
    }

    impl MockUdpSession {
        fn new(replies: Vec<Vec<u8>>) -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                replies: Mutex::new(replies.into()),
            }
        }

        fn sent(&self) -> Vec<Vec<u8>> {
            self.sent.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl UdpSession for MockUdpSession {
        async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
            self.sent.lock().unwrap().push(payload.to_vec());
            Ok(())
        }

        async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
            let datagram = self.replies.lock().unwrap().pop_front();
            let Some(datagram) = datagram else {
                std::future::pending::<()>().await;
                unreachable!();
            };
            // Match a datagram socket: a datagram larger than the receive
            // buffer is truncated to the buffer length.
            let length = datagram.len().min(buffer.len());
            buffer[..length].copy_from_slice(&datagram[..length]);
            Ok((length, SocketAddr::from(([127, 0, 0, 1], 9))))
        }
    }

    fn test_timeouts() -> PolicyTimeouts {
        PolicyTimeouts::new(
            Duration::from_secs(2),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
    }

    fn udp_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn relay_udp_downlink_prefixes_in_place_and_drops_empty_and_oversized() {
        let payloads = [
            Vec::new(),
            vec![0x01],
            vec![0x02; 53],
            vec![0x03; 512],
            vec![0x04; 1200],
            vec![0x05; MAX_UDP_PAYLOAD],
            vec![0x06; MAX_UDP_PAYLOAD + 1],
            vec![0x07; 65_535],
            b"tail".to_vec(),
        ];
        let session = Arc::new(MockUdpSession::new(payloads.to_vec()));
        let (mut client, server) = duplex(128 * 1024);
        client.shutdown().await.unwrap();

        let relay_session = Arc::clone(&session);
        let task = tokio::spawn(async move {
            relay_udp(server, relay_session.as_ref(), Vec::new(), test_timeouts()).await
        });
        let result = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_ok(), "unexpected relay result: {result:?}");

        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let mut expected = Vec::new();
        for payload in &payloads {
            if payload.is_empty() || payload.len() > MAX_UDP_PAYLOAD {
                continue;
            }
            let before = expected.len();
            encode_udp_packet(payload, &mut expected).unwrap();
            assert_eq!(
                &expected[before..before + 2],
                &(payload.len() as u16).to_be_bytes()
            );
            assert_eq!(&expected[before + 2..], payload.as_slice());
        }
        assert_eq!(wire, expected);
    }

    #[tokio::test]
    async fn relay_udp_uplink_parses_multiple_frames_with_cursor_and_waits_for_partial() {
        let session = Arc::new(MockUdpSession::new(Vec::new()));
        let (mut client, server) = duplex(128 * 1024);

        let early = udp_frame(b"early");
        let split = udp_frame(b"happy");
        let mut early_data = early;
        early_data.extend_from_slice(&split[..4]);
        let split_tail = &split[4..];

        let rest = [
            vec![0x00, 0x00], // empty payload is skipped
            udp_frame(&[0x01]),
            udp_frame(&[0x02; 53]),
            udp_frame(&[0x03; 512]),
            udp_frame(&[0x04; 1200]),
            udp_frame(&[0x05; MAX_UDP_PAYLOAD]),
            udp_frame(&[0x06; MAX_UDP_PAYLOAD + 1]),
        ];

        let relay_session = Arc::clone(&session);
        let task = tokio::spawn(async move {
            relay_udp(server, relay_session.as_ref(), early_data, test_timeouts()).await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(session.sent(), vec![b"early".to_vec()]);

        client.write_all(split_tail).await.unwrap();
        for frame in &rest {
            client.write_all(frame).await.unwrap();
        }
        client.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_ok(), "unexpected relay result: {result:?}");

        // The empty frame has no payload and must not reach the session.
        let expected = vec![
            b"early".to_vec(),
            b"happy".to_vec(),
            vec![0x01],
            vec![0x02; 53],
            vec![0x03; 512],
            vec![0x04; 1200],
            vec![0x05; MAX_UDP_PAYLOAD],
            vec![0x06; MAX_UDP_PAYLOAD + 1],
        ];
        assert_eq!(session.sent(), expected);
    }

    #[tokio::test]
    async fn relay_udp_eof_with_incomplete_frame_is_truncated() {
        let session = Arc::new(MockUdpSession::new(Vec::new()));
        let (mut client, server) = duplex(1024);

        let relay_session = Arc::clone(&session);
        let task = tokio::spawn(async move {
            relay_udp(server, relay_session.as_ref(), Vec::new(), test_timeouts()).await
        });

        client.write_all(&udp_frame(b"first")).await.unwrap();
        client.write_all(&[0x00, 0x05, b'a', b'b']).await.unwrap();
        client.shutdown().await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            result,
            Err(ProxyError::Vless(VlessError::Truncated))
        ));
        assert_eq!(session.sent(), vec![b"first".to_vec()]);
    }

    #[tokio::test]
    async fn relay_udp_eof_with_empty_pending_stays_downlink_only() {
        let session = Arc::new(MockUdpSession::new(vec![b"reply".to_vec()]));
        let (mut client, server) = duplex(1024);
        client.shutdown().await.unwrap();

        let relay_session = Arc::clone(&session);
        let task = tokio::spawn(async move {
            relay_udp(server, relay_session.as_ref(), Vec::new(), test_timeouts()).await
        });
        let result = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_ok(), "unexpected relay result: {result:?}");

        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, udp_frame(b"reply"));
    }
}
