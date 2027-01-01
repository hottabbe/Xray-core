//! TLS 1.3 with Xray REALITY authentication, and a separate PKIX-verified
//! [`browser`] client for final, externally constructed TLS ClientHellos.
//!
//! Prepare one [`RealityServer`] per listener. [`RealityServer::accept_tcp`]
//! mirrors the authenticated ClientHello to the configured TCP Target and
//! uses its TLS 1.3 ServerHello and record layout. Failed admission, Target
//! retries, alerts and TLS 1.2 selections start a Dest relay; a completed
//! relay returns [`Error::Fallback`].
//! The caller owns handshake deadlines and concurrency limits. Target I/O
//! also has a ten-second limit. Dropping the future drops both transports.
//! A successful [`client`] requires a REALITY proof, never just a PKI chain.

pub mod browser;
mod compression;
mod crypto;
mod detect;
pub mod direct;
pub mod ech;
mod fallback;
mod handshake;
mod messages;
mod record;
mod retry;
mod stream;
mod target;

use rustls::server::danger::ClientCertVerifier;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, ToSocketAddrs},
};
use xrustcore_utls::{Error as UtlsError, reality::RealityIdentity};

pub use compression::{Brotli, Zlib, Zstd};
pub use crypto::CipherSuite;
pub use fallback::Fallback;
pub use stream::RealityStream;
pub use xrustcore_utls::{
    ClientHelloParams, P256, P384, X25519, X25519_MLKEM768,
    reality::{RealityClientConfig, RealityServerConfig},
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Reality(#[from] UtlsError),
    #[error("TLS: {0}")]
    Protocol(&'static str),
    #[error("TLS verification: {0}")]
    Verification(#[from] rustls::Error),
    #[error("TLS peer alert {0}")]
    Alert(u8),
    #[error("REALITY Dest I/O: {0}")]
    Dest(#[source] io::Error),
    #[error("REALITY Dest relay completed: {0}")]
    Fallback(UtlsError),
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(e) => e,
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

/// Authenticated metadata. The short ID is deliberately omitted from logs.
pub enum Peer {
    Client {
        version: [u8; 3],
        unix_seconds: u32,
        short_id: [u8; 8],
    },
    Server {
        ed25519: [u8; 32],
        mldsa65_verified: bool,
    },
}

pub struct Negotiated {
    pub suite: CipherSuite,
    pub group: u16,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub peer: Peer,
}

/// Preferences are in server order. Mirrored REALITY handshakes use the
/// Target's suite and group instead. An empty ALPN list (Xray default)
/// accepts any client offer and sends no ALPN response.
pub struct ServerOptions {
    pub suites: Vec<CipherSuite>,
    pub groups: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    /// Require or offer TLS 1.3 client certificate authentication.
    /// Currently used by the ECH inner handshake.
    pub client_cert_verifier: Option<Arc<dyn ClientCertVerifier>>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            suites: CipherSuite::ALL.to_vec(),
            groups: vec![X25519_MLKEM768, X25519, P256],
            alpn: Vec::new(),
            client_cert_verifier: None,
        }
    }
}

pub struct RealityServer {
    config: RealityServerConfig,
    identity: RealityIdentity,
    options: ServerOptions,
    application_settings: Option<Vec<u8>>,
    compress_certificates: bool,
    local_handshake: bool,
    profiles: detect::Profiles,
}

/// Only `Session` can be delivered to an application. A `Fallback` has
/// connected to Dest but has not started relaying client data yet.
pub enum Accepted<S> {
    Session(RealityStream<S>),
    Fallback {
        relay: Fallback<S>,
        reason: UtlsError,
    },
}

impl<S: AsyncRead + AsyncWrite + Unpin> Accepted<S> {
    /// Return the verified session, or run the relay inline and report
    /// [`Error::Fallback`] on completion.
    pub async fn finish(self) -> Result<RealityStream<S>> {
        match self {
            Self::Session(stream) => Ok(stream),
            Self::Fallback { relay, reason } => {
                relay.relay().await?;
                Err(Error::Fallback(reason))
            }
        }
    }
}

impl RealityServer {
    pub fn new(config: RealityServerConfig) -> Result<Self> {
        Self::with_options(config, ServerOptions::default())
    }

    /// Validate the complete server policy without generating a listener identity.
    pub fn validate_config(config: &RealityServerConfig) -> Result<()> {
        config.validate()?;
        if config.r#type != "tcp" {
            return Err(UtlsError::Config("REALITY Dest requires TCP").into());
        }
        Ok(())
    }

    pub fn with_options(config: RealityServerConfig, options: ServerOptions) -> Result<Self> {
        Self::validate_config(&config)?;
        if options.suites.is_empty()
            || options.groups.is_empty()
            || options
                .groups
                .iter()
                .any(|g| !matches!(*g, X25519_MLKEM768 | X25519 | P256 | P384))
            || options.alpn.iter().any(|p| !(1..=255).contains(&p.len()))
        {
            return Err(UtlsError::Config("invalid TLS 1.3 server preferences").into());
        }
        let identity = RealityIdentity::generate(&config)?;
        let profiles = detect::profiles(&config.server_names);
        Ok(Self {
            profiles,
            config,
            identity,
            options,
            application_settings: None,
            compress_certificates: false,
            local_handshake: false,
        })
    }

    /// Standalone mode: generate the server flight locally using `ServerOptions`
    /// (including P-256/P-384 and HelloRetryRequest). Dest is used only for
    /// fallback and explicit probes. Xray listeners always mirror the Target,
    /// which must select an offered X25519 or X25519MLKEM768 share without HRR.
    pub fn with_local_handshake(mut self) -> Self {
        self.local_handshake = true;
        self
    }

    /// Negotiate h2 ALPS only when explicitly configured and offered. The
    /// stock Xray server (like `new`) does not send application settings.
    pub fn with_application_settings(mut self, data: Vec<u8>) -> Result<Self> {
        if data.len() > 16_000 || !self.options.alpn.iter().any(|p| p == b"h2") {
            return Err(Error::Protocol("invalid h2 application settings"));
        }
        self.application_settings = Some(data);
        Ok(self)
    }

    pub fn with_certificate_compression(mut self) -> Self {
        self.compress_certificates = true;
        self
    }

    pub fn mldsa65_public_key(&self) -> Option<Vec<u8>> {
        self.identity.mldsa65_public_key()
    }

    pub async fn accept_tcp(&self, stream: TcpStream) -> Result<RealityStream<TcpStream>> {
        let peer = stream.peer_addr()?;
        let local = stream.local_addr()?;
        self.accept(stream, peer, local).await
    }

    /// For wrapped TCP streams, pass the original addresses for PROXY v1/v2.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<RealityStream<S>> {
        self.accept_or_fallback(stream, Some((peer, local)))
            .await?
            .finish()
            .await
    }

    /// Separate the handshake and Dest dial deadline from the lifetime and
    /// concurrency budget of a transparent relay. PROXY requires the original
    /// `(peer, local)` socket addresses.
    pub async fn accept_or_fallback<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<Accepted<S>> {
        if self.config.xver != 0 && addresses.is_none() {
            return Err(UtlsError::Config("PROXY requires peer and local addresses").into());
        }
        handshake::server(stream, self, addresses).await
    }
}

/// Generic transports without socket addresses (xver=0). For PROXY use
/// [`RealityServer::accept_tcp`] or [`RealityServer::accept`].
pub async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityServer,
) -> Result<RealityStream<S>> {
    config
        .accept_or_fallback(stream, None)
        .await?
        .finish()
        .await
}

pub async fn connect(
    addr: impl ToSocketAddrs,
    config: &RealityClientConfig,
) -> Result<RealityStream<TcpStream>> {
    config.validate()?;
    client(TcpStream::connect(addr).await?, config).await
}

pub async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityClientConfig,
) -> Result<RealityStream<S>> {
    let params = ClientHelloParams::new(config.spec()?, &config.server_name)?;
    client_with_params(stream, config, params).await
}

/// One fresh preset per connection. This also supports an explicit ALPN
/// override and a destination name when `config.server_name` is empty.
pub async fn client_with_params<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityClientConfig,
    params: ClientHelloParams<'_>,
) -> Result<RealityStream<S>> {
    match handshake::client(stream, config, params, None).await? {
        Connected::Session(stream) => Ok(stream),
        Connected::Redirect(_) => Err(Error::Protocol("missing REALITY proof")),
    }
}

/// Only `Session` proves the peer knows the REALITY secret. A public PKIX
/// certificate permits HTTP navigation on the same connection, never proxy data.
pub enum Connected<S> {
    Session(RealityStream<S>),
    Redirect(browser::ClientStream<S>),
}

/// Like [`client_with_params`], but also finish a PKIX-verified handshake
/// with the public site when redirected. No reconnect or insecure mode.
pub async fn client_or_redirect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityClientConfig,
    params: ClientHelloParams<'_>,
    verifier: &browser::Client,
) -> Result<Connected<S>> {
    handshake::client(stream, config, params, Some(verifier)).await
}
