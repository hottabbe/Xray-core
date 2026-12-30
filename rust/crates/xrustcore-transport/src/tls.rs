//! Standard TLS and the extension point for other stream handshakes.
//!
//! [`TlsSecurity`] and [`RealitySecurity`] consume their corresponding
//! security `TypedMessage` in the supplied context.
//! RAW prepares the same client/server before opening the socket. Reuse an
//! `Arc<MemoryStreamConfig>` to share client sessions across dials.

mod certificates;
mod config;
pub(crate) mod reality;
mod verify;

use std::{fmt, io, str::FromStr, sync::Arc};

use rustls::{HandshakeKind, ProtocolVersion};
use rustls_pki_types::ServerName;
use tokio::{sync::Mutex, task::spawn_blocking};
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SecurityType {
    #[default]
    None,
    Tls,
    Reality,
    /// ECH requests are rejected rather than sending an ordinary ClientHello.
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
    client: Mutex<Option<Box<CachedClient>>>,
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
            // A new configuration has its own trust and session lifetime.
            client: Mutex::default(),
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
}

impl AsyncStream for TlsStream<BoxStream> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().0.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().0.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        let (_, state) = self.get_ref();
        Some(TlsInfo {
            version: match state.protocol_version()? {
                ProtocolVersion::TLSv1_2 => TlsVersion::Tls12,
                ProtocolVersion::TLSv1_3 => TlsVersion::Tls13,
                _ => return None,
            },
            alpn: state.alpn_protocol(),
            server_name: match self {
                Self::Server(stream) => stream.get_ref().1.server_name(),
                Self::Client(_) => None,
            },
            resumed: state.handshake_kind() == Some(HandshakeKind::Resumed),
        })
    }
}

/// Wrap an existing [`BoxStream`] with [`SecurityLayer::connect`] or
/// [`SecurityLayer::accept`]. Fingerprint names do not change the rustls
/// ClientHello. Use RAW's listener for shared server state across accepts.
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
    let mut tls: Config = settings(memory)?.unpack()?;
    config::validate(&tls)?;
    if tls.max_version == "1.2" {
        return Err(TransportError::InvalidConfig("QUIC requires TLS 1.3"));
    }
    if !tls.next_protocol.is_empty() && !config::alpn(&tls)?.iter().any(|v| v == b"h3") {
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
    let (client, configured_name) = config::client_with(tls, policy, identity, warp_spki)?;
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
    settings: TypedMessage,
    verification: PeerVerification,
    connector: TlsConnector,
    name: Option<ServerName<'static>>,
}

impl CachedClient {
    fn new(settings: TypedMessage, verification: PeerVerification) -> Result<Self, TransportError> {
        let (client, name) = config::client(settings.unpack()?, verification)?;
        Ok(Self {
            settings,
            verification,
            connector: TlsConnector::from(Arc::new(client)),
            name,
        })
    }
}

pub(crate) struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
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
        let stream = self
            .connector
            .with_alpn(vec![protocol.to_vec()])
            .connect(self.name, stream)
            .await
            .map_err(TransportError::TlsHandshake)?;
        Ok(Box::new(TlsStream::Client(stream)))
    }

    pub(crate) async fn prepare(ctx: &DialContext) -> Result<Self, TransportError> {
        Self::prepare_settings(ctx, settings(&ctx.stream_config)?).await
    }

    pub(crate) async fn h3(
        ctx: &DialContext,
        tls: &Config,
    ) -> Result<(Arc<rustls::ClientConfig>, String), TransportError> {
        let settings = TypedMessage::pack(tls);
        let client = Self::prepare_settings(ctx, &settings).await?;
        Ok((
            client.connector.config().clone(),
            client.name.to_str().into_owned(),
        ))
    }

    async fn prepare_settings(
        ctx: &DialContext,
        settings: &TypedMessage,
    ) -> Result<Self, TransportError> {
        let config = &ctx.stream_config;
        let verification = config.tls.verification;
        let mut cache = config.tls.client.lock().await;
        // The protobuf and policy are public, so check both before reusing a
        // verifier or session. Never keep the lock during network I/O.
        let cached = match cache.as_ref() {
            Some(cached) if cached.settings == *settings && cached.verification == verification => {
                cached
            }
            _ => {
                let settings = settings.clone();
                let client =
                    spawn_blocking(move || CachedClient::new(settings, verification)).await??;
                cache.insert(Box::new(client))
            }
        };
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
        Ok(Self {
            connector: cached.connector.clone(),
            name,
            explicit_name: cached.name.is_some(),
        })
    }

    pub(crate) async fn connect(self, stream: BoxStream) -> Result<BoxStream, TransportError> {
        let stream = self
            .connector
            .connect(self.name, stream)
            .await
            .map_err(TransportError::TlsHandshake)?;
        Ok(Box::new(TlsStream::Client(stream)))
    }
}

#[derive(Clone)]
pub(crate) struct Server(TlsAcceptor);

impl Server {
    pub(crate) async fn prepare(ctx: &ListenContext) -> Result<Self, TransportError> {
        let settings = settings(&ctx.stream_config)?.clone();
        let require = ctx.stream_config.tls.require_client_certificate;
        let build = if ctx.stream_config.protocol_name == "chimera" {
            config::chimera_server
        } else {
            config::server
        };
        let server = spawn_blocking(move || build(settings.unpack()?, require)).await??;
        Ok(Self(TlsAcceptor::from(Arc::new(server))))
    }

    pub(crate) async fn accept(&self, stream: BoxStream) -> Result<BoxStream, TransportError> {
        let stream = self
            .0
            .accept(stream)
            .await
            .map_err(TransportError::TlsHandshake)?;
        Ok(Box::new(TlsStream::Server(stream)))
    }
}
