//! Standard TLS and the extension point for other stream handshakes.
//!
//! [`TlsSecurity`] and [`RealitySecurity`] consume their corresponding
//! security `TypedMessage` in the supplied context.
//! RAW prepares the same client/server before opening the socket. Reuse an
//! `Arc<MemoryStreamConfig>` to share client sessions across dials.

mod certificates;
mod config;
mod ech;
mod keylog;
mod ocsp;
mod preferences;
mod profile;
pub(crate) use preferences::chrome_quic;
pub(crate) mod reality;
mod verify;
mod vision;

use std::{collections::VecDeque, fmt, io, str::FromStr, sync::Arc};

use rustls::{HandshakeKind, ProtocolVersion};
use rustls_pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::spawn_blocking,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use xrustcore_core::async_trait;
use xrustcore_net::Address;
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls::Config};

use crate::{
    AsyncStream, BoxStream, DialContext, ListenContext, MemoryStreamConfig, StreamAddr,
    TransportError, stream::with_budget,
};

pub(crate) use config::{
    ClientIdentity, browser_client, chimera_server as server_config, x25519_server as h3_server,
};
pub use reality::RealitySecurity;
pub use verify::PeerVerification;
pub use xrustcore_tls::direct;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SecurityType {
    #[default]
    None,
    Tls,
    Reality,
    /// ECH is configured within TLS; a standalone security layer is invalid.
    Ech,
}

impl SecurityType {
    /// Full protobuf name used in StreamConfig and TypedMessage.
    pub const fn proto_name(self) -> Option<&'static str> {
        match self {
            Self::None | Self::Ech => None,
            Self::Tls => Some("xray.transport.internet.tls.Config"),
            Self::Reality => Some("xray.transport.internet.reality.Config"),
        }
    }
}

impl FromStr for SecurityType {
    type Err = TransportError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "" | "none" => Ok(Self::None),
            "tls" => Ok(Self::Tls),
            "reality" => Ok(Self::Reality),
            "ech" => Ok(Self::Ech),
            _ if Some(name) == Self::Tls.proto_name() => Ok(Self::Tls),
            _ if Some(name) == Self::Reality.proto_name() => Ok(Self::Reality),
            _ => Err(TransportError::UnknownSecurity(name.to_owned())),
        }
    }
}

impl fmt::Display for SecurityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
            Self::Ech => "ech",
        })
    }
}

/// Consumes the underlying stream and returns a stream after the handshake.
/// Implementations must respect the context's cancellation and timeout.
#[async_trait]
pub trait SecurityLayer: Send + Sync {
    fn security_type(&self) -> SecurityType;

    async fn connect(
        &self,
        stream: BoxStream,
        ctx: &DialContext,
    ) -> Result<BoxStream, TransportError>;

    async fn accept(
        &self,
        stream: BoxStream,
        ctx: &ListenContext,
    ) -> Result<BoxStream, TransportError>;
}

/// Rust-only policy switches. Neither `allowInsecure` nor mandatory client
/// authentication is a field in the current Xray TLS protobuf.
#[derive(Default)]
pub struct TlsOptions {
    pub verification: PeerVerification,
    /// Require a client chain rooted in an explicit AUTHORITY_VERIFY certificate.
    pub require_client_certificate: bool,
    /// Allow a VLESS TCP Vision stream on RAW to hand off one direction at
    /// a time. Set before the handshake so rustls cannot consume raw tails.
    pub vision_direct: bool,
    client: Mutex<ClientCache>,
    ech: ech::Cache,
    lifetime: std::sync::OnceLock<tokio::sync::watch::Sender<()>>,
}

impl TlsOptions {
    /// The last profile owner stops background control sockets on reload.
    /// A receiver holds neither subscriptions nor an outbound context.
    pub(crate) fn profile_lifetime(&self) -> tokio::sync::watch::Receiver<()> {
        self.lifetime
            .get_or_init(|| tokio::sync::watch::channel(()).0)
            .subscribe()
    }
}

impl Clone for TlsOptions {
    fn clone(&self) -> Self {
        Self {
            verification: self.verification,
            require_client_certificate: self.require_client_certificate,
            vision_direct: self.vision_direct,
            // A new configuration has its own trust and session lifetime.
            client: Mutex::default(),
            ech: ech::Cache::default(),
            lifetime: Default::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsInfo<'a> {
    pub version: TlsVersion,
    pub alpn: Option<&'a [u8]>,
    /// SNI received on the server side, also available on REALITY clients.
    pub server_name: Option<&'a str>,
    pub resumed: bool,
    /// Negotiated TLS cipher suite identifier, when known.
    pub cipher_suite: Option<u16>,
}

impl AsyncStream for TlsStream<BoxStream> {
    fn tcp_socket(&self) -> Option<&tokio::net::TcpStream> {
        self.get_ref().0.tcp_socket()
    }

    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().0.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().0.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        tls_info(self)
    }
}

fn tls_info<S>(stream: &TlsStream<S>) -> Option<TlsInfo<'_>> {
    let (_, state) = stream.get_ref();
    Some(TlsInfo {
        version: match state.protocol_version()? {
            ProtocolVersion::TLSv1_2 => TlsVersion::Tls12,
            ProtocolVersion::TLSv1_3 => TlsVersion::Tls13,
            _ => return None,
        },
        alpn: state.alpn_protocol(),
        server_name: match stream {
            TlsStream::Server(stream) => stream.get_ref().1.server_name(),
            TlsStream::Client(_) => None,
        },
        resumed: state.handshake_kind() == Some(HandshakeKind::Resumed),
        cipher_suite: state
            .negotiated_cipher_suite()
            .map(|suite| u16::from(suite.suite())),
    })
}

/// Wrap an existing [`BoxStream`] with [`SecurityLayer::connect`] or
/// [`SecurityLayer::accept`]. Use RAW's listener for shared state across accepts.
#[derive(Clone, Copy, Debug, Default)]
pub struct TlsSecurity;

#[async_trait]
impl SecurityLayer for TlsSecurity {
    fn security_type(&self) -> SecurityType {
        SecurityType::Tls
    }

    async fn connect(
        &self,
        stream: BoxStream,
        ctx: &DialContext,
    ) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            Client::prepare(ctx).await?.connect(stream).await
        })
        .await
    }

    async fn accept(
        &self,
        stream: BoxStream,
        ctx: &ListenContext,
    ) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.handshake_timeout, async {
            Server::prepare(ctx).await?.accept(stream).await
        })
        .await
    }
}

fn settings(config: &MemoryStreamConfig) -> Result<&TypedMessage, TransportError> {
    if config.security_type != SecurityType::Tls {
        return Err(TransportError::InvalidConfig("expected TLS security"));
    }
    config
        .security_settings
        .as_ref()
        .ok_or(TransportError::UnsupportedSecurity(SecurityType::Tls))
}

/// QUIC uses the same identities and trust policy as RAW, but only TLS 1.3
/// and HTTP/3. Keep the effective settings in the client cache key.
pub(crate) fn h3_settings(memory: &MemoryStreamConfig) -> Result<Config, TransportError> {
    quic_settings(memory, false)
}

pub(crate) fn hysteria_client_settings(
    memory: &MemoryStreamConfig,
) -> Result<Config, TransportError> {
    quic_settings(memory, true)
}

fn quic_settings(
    memory: &MemoryStreamConfig,
    hysteria_client: bool,
) -> Result<Config, TransportError> {
    let mut tls: Config = settings(memory)?.unpack()?;
    if hysteria_client {
        // Client::h3 resolves these through the normal TLS cache and dialer.
        // The base validator (also used for QUIC listeners) rejects ECH.
        let list = std::mem::take(&mut tls.ech_config_list);
        let socket = tls.ech_socket_settings.take();
        config::validate(&tls)?;
        tls.ech_config_list = list;
        tls.ech_socket_settings = socket;
    } else {
        config::validate(&tls)?;
    }
    if tls.max_version == "1.2" {
        return Err(TransportError::InvalidConfig("QUIC requires TLS 1.3"));
    }
    // quic-go http3.Transport always overrides the client's NextProtos.
    if !tls.next_protocol.is_empty()
        && !config::alpn(&tls)?.iter().any(|v| v == b"h3")
        && !hysteria_client
    {
        return Err(TransportError::InvalidConfig("QUIC requires ALPN h3"));
    }
    tls.min_version = "1.3".into();
    tls.next_protocol = vec!["h3".into()];
    Ok(tls)
}

/// Read and validate the configured TLS settings for MASQUE.
pub(crate) fn masque_tls_config(memory: &MemoryStreamConfig) -> Result<Config, TransportError> {
    let tls: Config = settings(memory)?.unpack()?;
    config::validate(&tls)?;
    Ok(tls)
}

/// Normalize TLS settings for MASQUE over HTTP/3: TLS 1.3 and ALPN h3, while
/// accepting any configured ALPN (Go overrides `NextProtos = ["h3"]`).
pub(crate) fn masque_h3_settings(memory: &MemoryStreamConfig) -> Result<Config, TransportError> {
    let mut tls = masque_tls_config(memory)?;
    if tls.max_version == "1.2" {
        return Err(TransportError::InvalidConfig("QUIC requires TLS 1.3"));
    }
    tls.min_version = "1.3".into();
    tls.next_protocol = vec!["h3".into()];
    Ok(tls)
}

/// Build a MASQUE client TLS configuration with an optional WARP client
/// identity and SPKI-pinned WARP server verifier.
pub(crate) fn masque_client_config(
    ctx: &DialContext,
    mut tls: Config,
    h3: bool,
    identity: Option<ClientIdentity>,
    warp_spki: Option<Vec<u8>>,
) -> Result<(Arc<rustls::ClientConfig>, ServerName<'static>, String), TransportError> {
    if h3 {
        if tls.max_version == "1.2" {
            return Err(TransportError::InvalidConfig("QUIC requires TLS 1.3"));
        }
        tls.min_version = "1.3".into();
        tls.next_protocol = vec!["h3".into()];
    } else if tls.next_protocol.is_empty() {
        tls.next_protocol = vec!["h2".into()];
    }
    let policy = ctx.stream_config.tls.verification;
    let browser = profile::Browser::select(&tls, !h3)?;
    let (mut client, configured_name, _) =
        config::client_with(tls, policy, identity, warp_spki, browser)?;
    if let Some(browser) = browser {
        browser.apply(&mut client, false)?;
    }
    let name = match (&configured_name, &ctx.destination.address) {
        (Some(name), _) => name.clone(),
        (_, Address::Domain(name)) => config::server_name(name)?,
        (_, Address::Ipv4(ip)) => ServerName::from(*ip),
        (_, Address::Ipv6(ip)) => ServerName::from(*ip),
        (_, Address::Unix(_)) => {
            return Err(TransportError::InvalidConfig(
                "TLS on Unix requires serverName",
            ));
        }
    };
    let text = name.to_str().into_owned();
    Ok((Arc::new(client), name, text))
}

struct CachedClient {
    browser: Option<profile::Browser>,
    carrier: Option<String>,
    settings: TypedMessage,
    mitm: Option<Arc<config::Forwarded>>,
    verification: PeerVerification,
    connector: TlsConnector,
    name: Option<ServerName<'static>>,
    ech: Option<Arc<[u8]>>,
    discovered_ech: bool,
    require_h2: bool,
}

// Unlike Go's global ticket cache, rustls binds resumption to the exact
// verifier and client identity. Keep a bounded LRU of those configurations
// on this profile so alternating MITM names/ALPNs don't evict each other.
#[derive(Default)]
struct ClientCache(VecDeque<CachedClient>);

impl ClientCache {
    fn get(
        &mut self,
        settings: &TypedMessage,
        ctx: &DialContext,
        carrier: Option<&str>,
        resolved: Option<&Option<Arc<[u8]>>>,
    ) -> Option<&CachedClient> {
        let index = self
            .0
            .iter()
            .position(|c| c.matches(settings, ctx, carrier))?;
        let cached = &self.0[index];
        if let Some(ech) = resolved {
            if cached.ech != *ech {
                // A rotated ECH list supersedes the earlier session store.
                self.0.remove(index);
                return None;
            }
        } else if cached.discovered_ech {
            return None;
        }
        if index != 0 {
            let hit = self.0.remove(index)?;
            self.0.push_front(hit);
        }
        self.0.front()
    }

    fn insert(&mut self, client: CachedClient) -> &CachedClient {
        self.0.truncate(15);
        self.0.push_front(client);
        &self.0[0]
    }
}

impl CachedClient {
    #[allow(
        clippy::too_many_arguments,
        reason = "prepared cache fields are passed once to the blocking builder"
    )]
    async fn new(
        settings: TypedMessage,
        verification: PeerVerification,
        tls: Config,
        mitm: Option<config::Forwarded>,
        ech: Option<Arc<[u8]>>,
        discovered_ech: bool,
        browser: Option<profile::Browser>,
        carrier: Option<String>,
    ) -> Result<Self, TransportError> {
        spawn_blocking(move || {
            let ech_config = ech.as_deref().map(ech::client_config).transpose()?;
            let chimera_sessions =
                carrier.as_deref() == Some("chimera") && tls.enable_session_resumption;
            let (mut client, name, require_h2) =
                config::client(tls, verification, ech_config, mitm.as_ref(), browser)?;
            if chimera_sessions {
                client.resumption = rustls::client::Resumption::store(Arc::new(
                    profile::ChimeraSessions(rustls::client::ClientSessionMemoryCache::new(8)),
                ));
            }
            Ok(Self {
                browser,
                carrier,
                settings,
                mitm: mitm.map(Arc::new),
                verification,
                connector: TlsConnector::from(Arc::new(client)),
                name,
                ech,
                discovered_ech,
                require_h2,
            })
        })
        .await?
    }

    fn matches(&self, settings: &TypedMessage, ctx: &DialContext, carrier: Option<&str>) -> bool {
        // Bind verifiers and sessions to the forwarded name even when SNI is
        // static (domain fronting).
        self.settings == *settings
            && self.carrier.as_deref() == carrier
            && self.mitm.as_ref().map(|m| &m.session) == raw_session(ctx)
            && self.verification == ctx.stream_config.tls.verification
    }
}

fn raw_session(ctx: &DialContext) -> Option<&xrustcore_session::Mitm> {
    (crate::unified_protocol_name(&ctx.stream_config.protocol_name) == "raw").then_some(&ctx.mitm)
}

pub(crate) struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
    ech: bool,
    vision_direct: bool,
    require_h2: bool,
    mitm: Option<Arc<config::Forwarded>>,
    pub(crate) explicit_name: bool,
}

impl Client {
    pub(crate) fn http_host(&self) -> String {
        match &self.name {
            ServerName::IpAddress(rustls_pki_types::IpAddr::V6(_)) => {
                format!("[{}]", self.name.to_str())
            }
            name => name.to_str().into_owned(),
        }
    }

    /// Constrain ALPN per connection without cloning the TLS config or losing its cache.
    pub(crate) async fn connect_alpn(
        self,
        stream: BoxStream,
        protocol: &[u8],
    ) -> Result<BoxStream, TransportError> {
        self.handshake(stream, Some(protocol)).await
    }

    pub(crate) async fn prepare(ctx: &DialContext) -> Result<Self, TransportError> {
        let protocol = crate::unified_protocol_name(&ctx.stream_config.protocol_name);
        Self::prepare_settings(
            ctx,
            settings(&ctx.stream_config)?,
            (protocol != "mkcp").then_some(protocol),
        )
        .await
    }

    pub(crate) async fn standard(ctx: &DialContext) -> Result<Self, TransportError> {
        Self::prepare_settings(ctx, settings(&ctx.stream_config)?, None).await
    }

    pub(crate) async fn h3(
        ctx: &DialContext,
        tls: &Config,
    ) -> Result<(Arc<rustls::ClientConfig>, String), TransportError> {
        let settings = TypedMessage::pack(tls);
        let client = Self::prepare_settings(ctx, &settings, None).await?;
        Ok((
            client.connector.config().clone(),
            client.name.to_str().into_owned(),
        ))
    }

    async fn prepare_settings(
        ctx: &DialContext,
        settings: &TypedMessage,
        carrier: Option<&str>,
    ) -> Result<Self, TransportError> {
        let options = &ctx.stream_config.tls;
        let mut cache = options.client.lock().await;
        if let Some(cached) = cache.get(settings, ctx, carrier, None) {
            return Self::from_cached(cached, ctx, carrier);
        }

        let mut tls: Config = settings.unpack()?;
        let mitm = raw_session(ctx)
            .map(|session| config::forward_mitm(&mut tls, session))
            .transpose()?;
        let discovered_ech = tls.ech_config_list.contains("://");
        let lookup = ech::client_list(&mut tls, ctx);
        let (ech, mut cache) = if discovered_ech {
            // ECH DNS has its own per-record lock. A lookup for one name must
            // not hold the TLS connector cache while the resolver is busy.
            drop(cache);
            (lookup.await?, options.client.lock().await)
        } else {
            (lookup.await?, cache)
        };
        let browser = profile::Browser::select(&tls, carrier.is_some())?;
        let cached = match cache.get(settings, ctx, carrier, Some(&ech)) {
            Some(cached) => cached,
            None => {
                let client = CachedClient::new(
                    settings.clone(),
                    options.verification,
                    tls,
                    mitm,
                    ech,
                    discovered_ech,
                    browser,
                    carrier.map(str::to_owned),
                )
                .await?;
                if browser.is_some_and(|b| b.per_connection) {
                    return Self::from_cached(&client, ctx, carrier);
                }
                cache.insert(client)
            }
        };
        Self::from_cached(cached, ctx, carrier)
    }

    fn from_cached(
        cached: &CachedClient,
        ctx: &DialContext,
        carrier: Option<&str>,
    ) -> Result<Self, TransportError> {
        let name = match (&cached.name, &ctx.destination.address) {
            (Some(name), _) => name.clone(),
            (_, Address::Domain(name)) => config::server_name(name)?,
            (_, Address::Ipv4(ip)) => ServerName::from(*ip),
            (_, Address::Ipv6(ip)) => ServerName::from(*ip),
            (_, Address::Unix(_)) => {
                return Err(TransportError::InvalidConfig(
                    "TLS on Unix requires serverName",
                ));
            }
        };
        if cached.ech.is_some() && !matches!(name, ServerName::DnsName(_)) {
            return Err(TransportError::InvalidConfig(
                "ECH requires a DNS serverName",
            ));
        }
        let connector = if let Some(browser) = cached.browser {
            let mut client = cached.connector.config().as_ref().clone();
            let http11 = matches!(carrier, Some("websocket" | "httpupgrade"))
                || matches!(client.alpn_protocols.as_slice(), [one] if one == b"http/1.1");
            browser.apply(&mut client, http11)?;
            TlsConnector::from(Arc::new(client))
        } else {
            cached.connector.clone()
        };
        Ok(Self {
            connector,
            name,
            ech: cached.ech.is_some(),
            vision_direct: ctx.stream_config.tls.vision_direct,
            require_h2: cached.require_h2,
            mitm: cached.mitm.clone(),
            explicit_name: cached.name.is_some(),
        })
    }

    pub(crate) async fn connect(self, stream: BoxStream) -> Result<BoxStream, TransportError> {
        self.handshake(stream, None).await
    }

    async fn handshake(
        self,
        stream: BoxStream,
        protocol: Option<&[u8]>,
    ) -> Result<BoxStream, TransportError> {
        let require_h2 = self.require_h2 && protocol.is_none();
        let mitm = self.mitm.clone();
        let failure = |error: io::Error| {
            if let Some(mitm) = mitm.as_ref().filter(|m| m.verify) {
                return TransportError::TlsHandshake(io::Error::new(
                    error.kind(),
                    format!(
                        "MITM freedom RAW TLS: failed to verify Domain Fronting certificate from {}: {error}",
                        mitm.session.server_name
                    ),
                ));
            }
            TransportError::TlsHandshake(error)
        };
        let stream: BoxStream = if self.vision_direct {
            let tls = self
                .connect_io(vision::Gate::new(stream), protocol)
                .await
                .map_err(failure)?;
            Box::new(vision::Secured(tls))
        } else {
            Box::new(self.connect_io(stream, protocol).await.map_err(failure)?)
        };
        if require_h2 {
            let negotiated = stream.tls_info().and_then(|t| t.alpn).unwrap_or_default();
            if negotiated != b"h2" {
                let negotiated = String::from_utf8_lossy(negotiated);
                let name = mitm.as_ref().map_or("", |m| &m.session.server_name);
                return Err(TransportError::TlsHandshake(io::Error::other(format!(
                    "MITM freedom RAW TLS: unexpected Negotiated Protocol ({negotiated}) with {name}"
                ))));
            }
        }
        Ok(stream)
    }

    async fn connect_io<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        stream: S,
        protocol: Option<&[u8]>,
    ) -> io::Result<TlsStream<S>> {
        let stream = match protocol {
            Some(protocol) => self
                .connector
                .with_alpn(vec![protocol.to_vec()])
                .connect(self.name, stream),
            None => self.connector.connect(self.name, stream),
        }
        .await?;
        if self.ech && stream.get_ref().1.ech_status() != rustls::client::EchStatus::Accepted {
            return Err(io::Error::other("ECH was not accepted"));
        }
        Ok(TlsStream::Client(stream))
    }
}

#[derive(Clone)]
pub(crate) struct Server {
    acceptor: TlsAcceptor,
    ech: Option<Arc<ech::Server>>,
    vision_direct: bool,
    // Established rustls connections retain ServerConfig, not this guard.
    _refresh: Arc<tokio_util::sync::DropGuard>,
}

impl Server {
    pub(crate) async fn prepare(ctx: &ListenContext) -> Result<Self, TransportError> {
        let settings = settings(&ctx.stream_config)?.clone();
        let require = ctx.stream_config.tls.require_client_certificate;
        let vision_direct = ctx.stream_config.tls.vision_direct;
        let chimera = ctx.stream_config.protocol_name == "chimera";
        let cancel = ctx.cancel.child_token();
        spawn_blocking(move || {
            let mut tls = settings.unpack()?;
            let (server, ech) = if chimera {
                (config::chimera_server(tls, require)?, None)
            } else {
                preferences::resolve_ech_defaults(&mut tls);
                ech::server(tls, require, &cancel)?
            };
            Ok(Self {
                acceptor: TlsAcceptor::from(Arc::new(server)),
                ech,
                vision_direct,
                _refresh: Arc::new(cancel.drop_guard()),
            })
        })
        .await?
    }

    pub(crate) async fn accept(&self, stream: BoxStream) -> Result<BoxStream, TransportError> {
        if let Some(ech) = &self.ech {
            return ech.accept(self, stream).await;
        }
        self.accept_rustls(stream, &[]).await
    }

    async fn accept_rustls(
        &self,
        stream: BoxStream,
        hello: &[u8],
    ) -> Result<BoxStream, TransportError> {
        if self.vision_direct {
            let tls = self.accept_io(vision::Gate::new(stream), hello).await?;
            return Ok(Box::new(vision::Secured(tls)));
        }
        Ok(Box::new(self.accept_io(stream, hello).await?))
    }

    async fn accept_io<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        mut hello: &[u8],
    ) -> Result<TlsStream<S>, TransportError> {
        // A non-ECH or GREASE hello already read by the ECH adapter consists
        // of complete records only. Replay it before polling the gated socket.
        let mut replay = Ok(());
        let accept = self.acceptor.accept_with(stream, |session| {
            replay = (|| {
                while !hello.is_empty() {
                    if session.read_tls(&mut hello)? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    session.process_new_packets().map_err(io::Error::other)?;
                }
                Ok(())
            })();
        });
        replay.map_err(TransportError::TlsHandshake)?;
        Ok(TlsStream::Server(
            accept.await.map_err(TransportError::TlsHandshake)?,
        ))
    }
}
