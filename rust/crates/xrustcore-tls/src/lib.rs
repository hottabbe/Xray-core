//! TLS 1.3 with Xray REALITY authentication over an ordered byte stream.
//!
//! Prepare one [`RealityServer`] per listener. [`RealityServer::accept_tcp`]
//! handles both authenticated sessions and the complete TCP Dest relay; a
//! completed relay returns [`Error::Fallback`]. The caller owns deadlines
//! and concurrency limits. Dropping the handshake future drops its transport.
//! A successful [`client`] requires a REALITY proof, never just a PKI chain.

mod crypto;
mod fallback;
mod handshake;
mod messages;
mod record;
mod stream;

use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, ToSocketAddrs},
};
use xrustcore_utls::{Error as UtlsError, reality::RealityIdentity};

pub use crypto::CipherSuite;
pub use stream::RealityStream;
pub use xrustcore_utls::{
    ClientHelloParams, P256, X25519, X25519_MLKEM768,
    reality::{RealityClientConfig, RealityServerConfig},
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Reality(#[from] UtlsError),
    #[error("TLS 1.3: {0}")]
    Protocol(&'static str),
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

/// Preferences are in server order. An empty ALPN list (Xray default)
/// accepts any client offer and sends no ALPN response.
pub struct ServerOptions {
    pub suites: Vec<CipherSuite>,
    pub groups: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            suites: CipherSuite::ALL.to_vec(),
            groups: vec![X25519_MLKEM768, X25519, P256],
            alpn: Vec::new(),
        }
    }
}

pub struct RealityServer {
    config: RealityServerConfig,
    identity: RealityIdentity,
    options: ServerOptions,
}

impl RealityServer {
    pub fn new(config: RealityServerConfig) -> Result<Self> {
        Self::with_options(config, ServerOptions::default())
    }

    pub fn with_options(config: RealityServerConfig, options: ServerOptions) -> Result<Self> {
        config.validate()?;
        if config.r#type != "tcp" {
            return Err(UtlsError::Config("REALITY Dest requires TCP").into());
        }
        if config.limit_fallback_upload.bytes_per_sec != 0
            || config.limit_fallback_download.bytes_per_sec != 0
        {
            return Err(UtlsError::Config("fallback rate limits are unsupported").into());
        }
        if options.suites.is_empty()
            || options.groups.is_empty()
            || options
                .groups
                .iter()
                .any(|g| !matches!(*g, X25519_MLKEM768 | X25519 | P256))
            || options.alpn.iter().any(|p| !(1..=255).contains(&p.len()))
        {
            return Err(UtlsError::Config("invalid TLS 1.3 server preferences").into());
        }
        let identity = RealityIdentity::generate(&config)?;
        Ok(Self {
            config,
            identity,
            options,
        })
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
        handshake::server(stream, self, Some((peer, local))).await
    }
}

/// Generic transports without socket addresses (xver=0). For PROXY use
/// [`RealityServer::accept_tcp`] or [`RealityServer::accept`].
pub async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    config: &RealityServer,
) -> Result<RealityStream<S>> {
    if config.config.xver != 0 {
        return Err(UtlsError::Config("PROXY requires peer and local addresses").into());
    }
    handshake::server(stream, config, None).await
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
    handshake::client(stream, config, params).await
}
