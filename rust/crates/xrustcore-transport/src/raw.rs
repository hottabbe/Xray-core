//! RAW TCP and Unix stream sockets.

use std::sync::Arc;

use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination, DialOptions, ListenOptions, Network};
use xrustcore_proto::{
    Name,
    xray::transport::internet::{SocketConfig, headers::noop::ConnectionConfig},
};
use xrustcore_session::CancellationToken;

use crate::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamDialer, StreamListener, TransportError, TransportSettings,
};

/// Built-in RAW transport. Dial cancellation applies until a stream is returned.
/// A listener's socket closes on drop or cancellation; accepted streams remain
/// owned by the caller. Filesystem Unix socket nodes are caller-owned, as in
/// `xrustcore_net::listen_unix`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawTransport;

#[async_trait]
impl StreamDialer for RawTransport {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(TransportError::Cancelled),
            result = dial_raw(&ctx) => result,
        }
    }
}

async fn dial_raw(ctx: &DialContext) -> Result<BoxStream, TransportError> {
    validate_raw(&ctx.stream_config)?;
    if let Some(tag) = ctx
        .dialer_proxy
        .as_deref()
        .filter(|tag| !tag.is_empty())
        .or_else(|| ctx.stream_config.dialer_proxy())
    {
        return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
    }
    let dest = &ctx.destination;
    socket_options(&ctx.stream_config, dest.network == Network::Tcp)?;

    let resolved;
    let dest = match ctx.resolved_addr {
        Some(ip)
            if matches!(
                (dest.network, &dest.address),
                (Network::Tcp, Address::Domain(_))
            ) =>
        {
            resolved = Destination::new(Network::Tcp, Address::from(ip), dest.port)?;
            &resolved
        }
        Some(_) => {
            return Err(TransportError::InvalidConfig(
                "resolved_addr requires a TCP domain destination",
            ));
        }
        None => dest,
    };

    if ctx.timeout.is_zero() {
        return Err(TransportError::TimedOut(ctx.timeout));
    }
    match dest.network {
        Network::Tcp => {
            let options = DialOptions {
                connect_timeout: ctx.timeout,
                address_family: ctx.address_family,
                domain_strategy: ctx.resolve_strategy,
                ..DialOptions::default()
            };
            Ok(Box::new(options.dial_tcp(dest).await?))
        }
        #[cfg(unix)]
        Network::Unix => {
            let path = unix_path(dest)?;
            let timeout = ctx.timeout.min(DialOptions::default().connect_timeout);
            let stream = tokio::time::timeout(timeout, xrustcore_net::dial_unix(path))
                .await
                .map_err(|_| TransportError::TimedOut(timeout))?
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::TimedOut {
                        TransportError::TimedOut(timeout)
                    } else {
                        error.into()
                    }
                })?;
            Ok(Box::new(stream))
        }
        other => Err(TransportError::UnsupportedNetwork(other)),
    }
}

#[async_trait]
impl StreamListener for RawTransport {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let socket = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return Err(TransportError::Cancelled),
            result = bind_raw(&ctx) => result?,
        };
        Ok(Box::new(RawListener::new(socket, ctx.cancel)?))
    }
}

async fn bind_raw(ctx: &ListenContext) -> Result<BoundSocket, TransportError> {
    validate_raw(&ctx.stream_config)?;
    let options = socket_options(&ctx.stream_config, ctx.bind.network == Network::Tcp)?;
    match ctx.bind.network {
        Network::Tcp => Ok(BoundSocket::Tcp(options.listen_tcp(&ctx.bind).await?)),
        #[cfg(unix)]
        Network::Unix => Ok(BoundSocket::Unix(xrustcore_net::listen_unix(unix_path(
            &ctx.bind,
        )?)?)),
        other => Err(TransportError::UnsupportedNetwork(other)),
    }
}

#[cfg(unix)]
fn unix_path(dest: &Destination) -> Result<&str, TransportError> {
    match &dest.address {
        Address::Unix(path) if dest.port.get() == 0 => Ok(path),
        _ => Err(TransportError::InvalidConfig(
            "Unix sockets require a Unix address and port zero",
        )),
    }
}

fn validate_raw(config: &MemoryStreamConfig) -> Result<(), TransportError> {
    if config.security_type != SecurityType::None {
        return Err(TransportError::UnsupportedSecurity(config.security_type));
    }
    if config.security_settings.is_some() {
        return Err(TransportError::InvalidConfig(
            "security settings are present without a security type",
        ));
    }
    if !config.finalmask.tcp.is_empty() || !config.finalmask.udp.is_empty() {
        return Err(TransportError::UnsupportedSetting("finalmask"));
    }
    match &config.transport_settings {
        Some(TransportSettings::Raw(raw)) => {
            if raw.accept_proxy_protocol {
                return Err(TransportError::UnsupportedSetting("acceptProxyProtocol"));
            }
            if let Some(header) = &raw.header_settings {
                if header.r#type != ConnectionConfig::full_name() {
                    return Err(TransportError::UnsupportedSetting("raw header"));
                }
                header.unpack::<ConnectionConfig>()?;
            }
        }
        Some(TransportSettings::Typed(_)) => {
            return Err(TransportError::InvalidConfig(
                "expected parsed RAW settings",
            ));
        }
        None => {}
    }
    Ok(())
}

fn socket_options(config: &MemoryStreamConfig, tcp: bool) -> Result<ListenOptions, TransportError> {
    let mut options = ListenOptions::default();
    if let Some(sockopt) = &config.sockopt {
        options.ipv6_only = tcp && sockopt.v6only;
        let supported = SocketConfig {
            v6only: options.ipv6_only,
            dialer_proxy: sockopt.dialer_proxy.clone(),
            ..SocketConfig::default()
        };
        if sockopt != &supported {
            return Err(TransportError::UnsupportedSetting("sockopt"));
        }
    }
    Ok(options)
}

enum BoundSocket {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

impl BoundSocket {
    fn local_addr(&self) -> std::io::Result<StreamAddr> {
        match self {
            Self::Tcp(socket) => socket.local_addr().map(StreamAddr::Ip),
            #[cfg(unix)]
            Self::Unix(socket) => socket.local_addr().map(StreamAddr::Unix),
        }
    }

    async fn accept(&self) -> Result<BoxStream, TransportError> {
        match self {
            Self::Tcp(socket) => Ok(Box::new(socket.accept().await?.0)),
            #[cfg(unix)]
            Self::Unix(socket) => Ok(Box::new(socket.accept().await?.0)),
        }
    }
}

struct RawListener {
    socket: Arc<Mutex<Option<BoundSocket>>>,
    address: StreamAddr,
    cancel: CancellationToken,
    close_on_cancel: JoinHandle<()>,
}

impl RawListener {
    fn new(socket: BoundSocket, cancel: CancellationToken) -> Result<Self, TransportError> {
        let address = socket.local_addr()?;
        let socket = Arc::new(Mutex::new(Some(socket)));
        let weak_socket = Arc::downgrade(&socket);
        let token = cancel.clone();
        // Close idle listeners too, without an accept task or a connection queue.
        let close_on_cancel = tokio::spawn(async move {
            token.cancelled().await;
            if let Some(socket) = weak_socket.upgrade() {
                socket.lock().await.take();
            }
        });
        Ok(Self {
            socket,
            address,
            cancel,
            close_on_cancel,
        })
    }
}

impl Drop for RawListener {
    fn drop(&mut self) {
        self.close_on_cancel.abort();
        if let Ok(mut socket) = self.socket.try_lock() {
            socket.take();
        }
    }
}

#[async_trait]
impl Listener for RawListener {
    fn local_addr(&self) -> &StreamAddr {
        &self.address
    }

    async fn accept(&mut self) -> Result<BoxStream, TransportError> {
        let mut socket = self.socket.lock().await;
        let bound = socket.as_ref().ok_or(TransportError::Cancelled)?;
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                socket.take();
                Err(TransportError::Cancelled)
            }
            result = bound.accept() => result,
        }
    }
}
