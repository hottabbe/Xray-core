//! TLS/ECH transport adapter. Resolve the config before dialing, never
//! retry in cleartext. TLS 1.3 rejection authenticates retry_configs on
//! the public transcript; ordinary TLS uses the standard acceptor.

mod dns;

use std::{io, sync::Arc};

use rustls::{ServerConfig, client::EchConfig};
use tokio::time::Instant;
use xrustcore_net::{TcpKeepAliveConfig, hray_tcp_keepalive};
use xrustcore_proto::xray::transport::internet::{HappyEyeballsConfig, SocketConfig, tls::Config};
use xrustcore_tls::{P256, P384, ServerOptions, X25519, X25519_MLKEM768, ech};
use zeroize::Zeroizing;

use super::{TlsInfo, TlsVersion, certificates::ServerKeys, config};
use crate::{AsyncStream, BoxStream, DialContext, SecurityType, StreamAddr, TransportError};

const UNSUPPORTED: TransportError = TransportError::UnsupportedSecurity(SecurityType::Ech);

pub(super) struct Discovery {
    expires: Instant,
    destination: Option<String>,
}

impl Discovery {
    pub(super) fn valid(&self, ctx: &DialContext) -> bool {
        self.expires > Instant::now()
            && self
                .destination
                .as_ref()
                .is_none_or(|name| *name == ctx.destination.address.to_string())
    }
}

fn resolver_options(options: Option<SocketConfig>) -> Result<TcpKeepAliveConfig, TransportError> {
    let Some(mut options) = options else {
        return Ok(TcpKeepAliveConfig::default());
    };
    // The text config builder emits these defaults even for echSockopt: {}.
    if options.happy_eyeballs
        == Some(HappyEyeballsConfig {
            interleave: 1,
            max_concurrent_try: 4,
            ..Default::default()
        })
    {
        options.happy_eyeballs = None;
    }
    let idle = std::mem::take(&mut options.tcp_keep_alive_idle);
    let interval = std::mem::take(&mut options.tcp_keep_alive_interval);
    // The system dialer must not silently bypass a requested proxy or mark.
    if options != SocketConfig::default() {
        return Err(TransportError::UnsupportedSetting("ECH resolver sockopt"));
    }
    hray_tcp_keepalive(Some(idle), Some(interval))
        .map_err(|_| TransportError::InvalidConfig("invalid ECH resolver keepalive"))
}

pub(super) async fn client(
    tls: &mut Config,
    ctx: &DialContext,
) -> Result<(Option<EchConfig>, Option<Discovery>), TransportError> {
    if tls.ech_config_list.is_empty() {
        return Ok((None, None));
    }
    let source = std::mem::take(&mut tls.ech_config_list);
    let mut options = tls.ech_socket_settings.take();
    let proxy = options.as_mut().and_then(|opts| {
        ctx.proxy_dialer
            .as_ref()
            .filter(|_| !opts.dialer_proxy.is_empty())
            .map(|hook| (hook.as_ref(), std::mem::take(&mut opts.dialer_proxy)))
    });
    let keepalive = resolver_options(options)?;
    config::validate(tls)?;
    if tls.max_version == "1.2" || source.len() > 90_000 {
        return Err(UNSUPPORTED);
    }
    let (list, discovery) = if source.contains("://") {
        let destination = (tls.server_name.is_empty() && !source.contains('+'))
            .then(|| ctx.destination.address.to_string());
        let default = destination.as_deref().unwrap_or(&tls.server_name);
        let (name, server) = source.split_once('+').unwrap_or((default, &source));
        let (list, ttl) = dns::lookup(name, server, keepalive, proxy, &ctx.cancel).await?;
        (
            list,
            Some(Discovery {
                expires: Instant::now() + ttl,
                destination,
            }),
        )
    } else {
        (
            data_encoding::BASE64
                .decode(source.as_bytes())
                .map_err(|_| UNSUPPORTED)?,
            None,
        )
    };
    let ech = ech::client_config(&list).map_err(|_| UNSUPPORTED)?;
    Ok((Some(ech), discovery))
}

pub(super) struct Server {
    keys: ech::ServerKeys,
    identities: Arc<ServerKeys>,
    options: ServerOptions,
    tls13: bool,
}

pub(super) fn server(
    mut tls: Config,
    require_client_cert: bool,
    cancel: &xrustcore_session::CancellationToken,
) -> Result<(ServerConfig, Option<Arc<Server>>), TransportError> {
    let tls13 = tls.max_version != "1.2";
    let keys = if tls.ech_server_keys.is_empty() {
        None
    } else {
        let bytes = Zeroizing::new(std::mem::take(&mut tls.ech_server_keys));
        Some(ech::ServerKeys::parse(&bytes).map_err(|_| UNSUPPORTED)?)
    };
    let groups = if keys.is_some() {
        super::preferences::groups(&tls.curve_preferences)?
    } else {
        None
    };
    let (config, identities, client_verifier) = config::server(tls, require_client_cert, cancel)?;
    let ech = keys.map(|keys| {
        Arc::new(Server {
            keys,
            identities,
            tls13,
            options: ServerOptions {
                groups: groups.map_or_else(
                    || vec![X25519_MLKEM768, X25519, P256, P384],
                    |groups| groups.iter().map(|g| u16::from(g.name())).collect(),
                ),
                alpn: config.alpn_protocols.clone(),
                client_cert_verifier: client_verifier,
                ..Default::default()
            },
        })
    });
    Ok((config, ech))
}

fn handshake(error: xrustcore_tls::Error) -> TransportError {
    TransportError::TlsHandshake(error.into())
}

impl Server {
    pub(super) async fn accept(
        &self,
        tls: &super::Server,
        mut io: BoxStream,
    ) -> Result<BoxStream, TransportError> {
        let (raw, wire) = xrustcore_tls::browser::read_client_hello(&mut io)
            .await
            .map_err(handshake)?;
        if let Some(hello) = self
            .keys
            .prepare(&mut io, &raw, self.tls13)
            .await
            .map_err(handshake)?
        {
            let name = hello.server_name().map_err(handshake)?;
            let key = self.identities.for_name(name);
            return Ok(Box::new(
                hello
                    .accept(io, &self.options, key.as_deref())
                    .await
                    .map_err(handshake)?
                    .with_vision_direct(tls.vision_direct),
            ));
        }
        tls.accept_rustls(io, &wire).await
    }
}

impl AsyncStream for ech::ServerStream<BoxStream> {
    fn tcp_socket(&self) -> Option<&tokio::net::TcpStream> {
        self.get_ref().tcp_socket()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, direction: crate::SpliceDirection) -> Option<&tokio::net::TcpStream> {
        if direction == crate::SpliceDirection::Write && self.is_raw_writer() {
            return self.get_ref().splice_socket(direction);
        }
        None
    }

    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.get_ref().local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        Some(TlsInfo {
            version: TlsVersion::Tls13,
            alpn: self.negotiated().alpn.as_deref(),
            server_name: self.negotiated().server_name.as_deref(),
            resumed: false,
            cipher_suite: None,
        })
    }
}
