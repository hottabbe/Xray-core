//! TLS/ECH transport adapter. Resolve the config before dialing, never
//! retry in cleartext. TLS 1.3 rejection authenticates retry_configs on
//! the public transcript; ordinary TLS uses the standard acceptor.

mod cache;
mod dns;
pub(super) use cache::Cache;

use std::{io, sync::Arc};

use rustls::{ServerConfig, client::EchConfig};
use xrustcore_proto::xray::transport::internet::tls::Config;
use xrustcore_tls::{P256, P384, ServerOptions, X25519, X25519_MLKEM768, ech};
use zeroize::Zeroizing;

use super::{TlsInfo, TlsVersion, certificates::ServerKeys, config};
use crate::{AsyncStream, BoxStream, DialContext, SecurityType, StreamAddr, TransportError};

const UNSUPPORTED: TransportError = TransportError::UnsupportedSecurity(SecurityType::Ech);

pub(super) async fn client_list(
    tls: &mut Config,
    ctx: &DialContext,
) -> Result<Option<Arc<[u8]>>, TransportError> {
    let options = tls.ech_socket_settings.take();
    if tls.ech_config_list.is_empty() {
        return Ok(None);
    }
    let source = std::mem::take(&mut tls.ech_config_list);
    config::validate(tls)?;
    if tls.max_version == "1.2" || source.len() > 90_000 {
        return Err(UNSUPPORTED);
    }
    let list = if source.contains("://") {
        let default = match (&*tls.server_name, &ctx.destination.address) {
            ("", xrustcore_net::Address::Domain(name)) => name,
            (name, _) => name,
        };
        let (name, server) = source.split_once('+').unwrap_or((default, &source));
        let entry = ctx
            .stream_config
            .tls
            .ech
            .entry(server, name, options.as_ref());
        let (name, server) = (name.to_owned(), server.to_owned());
        let source_ip = ctx.source_ip;
        let hook = ctx.proxy_dialer.clone();
        entry
            .query(&ctx.cancel, move || {
                Box::pin(async move {
                    let dialer = dns::ResolverDialer::new(options.as_ref(), source_ip, hook)?;
                    dns::lookup(&name, &server, dialer).await
                })
            })
            .await?
    } else {
        data_encoding::BASE64
            .decode(source.as_bytes())
            .map_err(|_| UNSUPPORTED)?
            .into()
    };
    Ok(Some(list))
}

pub(super) fn client_config(list: &[u8]) -> Result<EchConfig, TransportError> {
    ech::client_config(list).map_err(|_| UNSUPPORTED)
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
    tls.ech_socket_settings = None;
    let keys = if tls.ech_server_keys.is_empty() {
        None
    } else {
        let bytes = Zeroizing::new(std::mem::take(&mut tls.ech_server_keys));
        let keys = ech::ServerKeys::parse(&bytes).map_err(|_| UNSUPPORTED)?;
        Some(if tls.enable_session_resumption {
            keys.with_resumption()
        } else {
            keys
        })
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
            resumed: self.negotiated().resumed,
            cipher_suite: Some(self.negotiated().suite as u16),
        })
    }
}
