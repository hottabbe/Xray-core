//! Adapter between Xray's decoded settings and the REALITY TLS 1.3 backend.

mod spider;

use std::{io, sync::Arc};

use xrustcore_core::async_trait;
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray::transport::internet::reality::{Config, LimitFallback};
use xrustcore_session::CancellationToken;
use xrustcore_tls::{
    Accepted, ClientHelloParams, Connected, RealityClientConfig, RealityServer,
    RealityServerConfig, RealityStream, ServerOptions,
};
use xrustcore_utls::reality::LimitFallback as Limit;
use zeroize::Zeroizing;

use super::{PeerVerification, SecurityLayer, SecurityType, TlsInfo, TlsVersion};
use crate::{
    AsyncStream, BoxStream, DialContext, ListenContext, MemoryStreamConfig, StreamAddr,
    TransportError::{self, InvalidConfig, RealityConfig, TlsHandshake, UnsupportedSecurity},
    stream::with_budget,
    unified_protocol_name,
};

/// Wrap an existing TCP stream. `accept` runs a fallback relay inline until
/// EOF or cancellation, outside the handshake timeout. Use the registry's
/// listener for a shared identity and concurrent, bounded relays.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealitySecurity;

#[async_trait]
impl SecurityLayer for RealitySecurity {
    fn security_type(&self) -> SecurityType {
        SecurityType::Reality
    }

    async fn connect(
        &self,
        stream: BoxStream,
        ctx: &DialContext,
    ) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            validate_transport(&ctx.stream_config)?;
            let config = client(ctx)?;
            let protocol = unified_protocol_name(&ctx.stream_config.protocol_name);
            connect(
                stream,
                &config,
                matches!(protocol, "websocket" | "httpupgrade"),
                ctx.stream_config.tls.vision_direct,
                &ctx.cancel,
            )
            .await
        })
        .await
    }

    async fn accept(
        &self,
        stream: BoxStream,
        ctx: &ListenContext,
    ) -> Result<BoxStream, TransportError> {
        let accepted = with_budget(&ctx.cancel, ctx.handshake_timeout, async {
            validate_transport(&ctx.stream_config)?;
            let server = server(ctx).await?;
            accept(&server, stream).await
        })
        .await?;
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(TransportError::Cancelled),
            result = accepted.finish() => Ok(Box::new(result.map_err(|e| TlsHandshake(e.into()))?
                .with_vision_direct(ctx.stream_config.tls.vision_direct)) as BoxStream),
        }
    }
}

pub(crate) fn validate_transport(memory: &MemoryStreamConfig) -> Result<(), TransportError> {
    if memory.security_type != SecurityType::Reality
        || !matches!(
            unified_protocol_name(&memory.protocol_name),
            "raw" | "websocket" | "httpupgrade" | "grpc" | "xhttp"
        )
    {
        return Err(UnsupportedSecurity(memory.security_type));
    }
    if memory.network != Network::Tcp {
        return Err(InvalidConfig("REALITY requires a TCP stream"));
    }
    if memory.tls.require_client_certificate || memory.tls.verification != PeerVerification::Xray {
        return Err(InvalidConfig("TLS trust options do not apply to REALITY"));
    }
    Ok(())
}

fn settings(memory: &MemoryStreamConfig) -> Result<Config, TransportError> {
    memory
        .security_settings
        .as_ref()
        .ok_or(UnsupportedSecurity(SecurityType::Reality))?
        .unpack()
        .map_err(Into::into)
}

fn array<const N: usize>(value: &[u8], error: &'static str) -> Result<[u8; N], TransportError> {
    value.try_into().map_err(|_| InvalidConfig(error))
}

fn client_config(c: Config) -> Result<RealityClientConfig, TransportError> {
    if !c.dest.is_empty()
        || !c.private_key.is_empty()
        || !c.server_names.is_empty()
        || !c.short_ids.is_empty()
    {
        return Err(InvalidConfig("REALITY server settings on outbound"));
    }
    let mut client = RealityClientConfig::new(
        c.server_name,
        array(&c.public_key, "REALITY publicKey must be 32 bytes")?,
        if c.short_id.is_empty() {
            [0; 8]
        } else {
            array(&c.short_id, "REALITY shortId must be 8 bytes")?
        },
    );
    client.show = c.show;
    client.fingerprint = c.fingerprint;
    client.master_key_log = c.master_key_log;
    if !c.mldsa65_verify.is_empty() {
        client.mldsa65_verify = Some(c.mldsa65_verify);
    }
    if !c.spider_x.is_empty() {
        client.spider_x = c.spider_x;
    }
    if !c.spider_y.is_empty() {
        client.spider_y = c
            .spider_y
            .try_into()
            .map_err(|_| InvalidConfig("REALITY spiderY must have 10 entries"))?;
    }
    client.validate().map_err(|e| RealityConfig(e.into()))?;
    Ok(client)
}

fn limit(value: Option<LimitFallback>) -> Limit {
    let value = value.unwrap_or_default();
    Limit {
        after_bytes: value.after_bytes,
        bytes_per_sec: value.bytes_per_sec,
        burst_bytes_per_sec: value.burst_bytes_per_sec,
    }
}

fn server_config(c: Config) -> Result<RealityServerConfig, TransportError> {
    let key = Zeroizing::new(c.private_key);
    let seed = Zeroizing::new(c.mldsa65_seed);
    // Parse the host and port without resolving DNS or accepting URI schemes.
    let dest: Destination = format!("tcp:{}", c.dest)
        .parse()
        .map_err(|_| InvalidConfig("invalid REALITY dest"))?;
    if dest.port.get() == 0
        || c.dest.starts_with([':', '/'])
        || c.dest.contains(char::is_whitespace)
    {
        return Err(InvalidConfig("REALITY dest must be host:port"));
    }
    let mut server = RealityServerConfig::new(
        c.dest,
        c.server_names,
        array(&key, "REALITY privateKey must be 32 bytes")?,
        c.short_ids
            .iter()
            .map(|id| array(id, "REALITY shortIds must be 8 bytes"))
            .collect::<Result<_, _>>()?,
    );
    if !c.r#type.is_empty() {
        server.r#type = c.r#type;
    }
    server.show = c.show;
    server.xver = c.xver;
    server.master_key_log = c.master_key_log;
    server.max_time_diff = c.max_time_diff;
    if !c.min_client_ver.is_empty() {
        server.min_client_ver = Some(array(&c.min_client_ver, "invalid REALITY minClientVer")?);
    }
    if !c.max_client_ver.is_empty() {
        server.max_client_ver = Some(array(&c.max_client_ver, "invalid REALITY maxClientVer")?);
    }
    if !seed.is_empty() {
        server.mldsa65_seed = Some(Zeroizing::new(array(
            &seed,
            "REALITY mldsa65Seed must be 32 bytes",
        )?));
    }
    server.limit_fallback_upload = limit(c.limit_fallback_upload);
    server.limit_fallback_download = limit(c.limit_fallback_download);
    Ok(server)
}

impl MemoryStreamConfig {
    /// Validate one endpoint before starting the runtime. No key generation,
    /// Target connection or DNS resolution happens at this stage.
    pub fn validate_reality_settings(&self, inbound: bool) -> Result<(), TransportError> {
        validate_transport(self)?;
        let config = settings(self)?;
        if inbound {
            RealityServer::validate_config(&server_config(config)?).map_err(RealityConfig)?;
        } else {
            client_config(config)?;
        }
        Ok(())
    }
}

pub(crate) fn client(ctx: &DialContext) -> Result<RealityClientConfig, TransportError> {
    if ctx.destination.network != Network::Tcp {
        return Err(TransportError::UnsupportedNetwork(ctx.destination.network));
    }
    let mut config = settings(&ctx.stream_config)?;
    if config.server_name.is_empty() {
        config.server_name = ctx.destination.address.to_string();
    }
    client_config(config)
}

pub(crate) async fn connect(
    stream: BoxStream,
    config: &RealityClientConfig,
    http1: bool,
    vision_direct: bool,
    cancel: &CancellationToken,
) -> Result<BoxStream, TransportError> {
    let verifier = super::config::site_verifier().await?;
    let stream = connect_with_verifier(stream, config, http1, cancel, verifier).await?;
    Ok(Box::new(stream.with_vision_direct(vision_direct)))
}

async fn connect_with_verifier(
    stream: BoxStream,
    config: &RealityClientConfig,
    http1: bool,
    cancel: &CancellationToken,
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
) -> Result<RealityStream<BoxStream>, TransportError> {
    // Keep the browser preset (including ALPN) for Go-compatible carriers.
    // Only the HTTP/1.1 upgrades need the WebSocket ALPN/ALPS adjustment.
    let spec = config.spec().map_err(|e| RealityConfig(e.into()))?;
    let mut params =
        ClientHelloParams::new(spec, &config.server_name).map_err(|e| RealityConfig(e.into()))?;
    params.websocket = http1;
    let site = xrustcore_tls::browser::Client::new(
        super::config::server_name(&config.server_name)?,
        verifier,
    );
    match xrustcore_tls::client_or_redirect(stream, config, params, &site)
        .await
        .map_err(|e| TlsHandshake(e.into()))?
    {
        Connected::Session(stream) => Ok(stream),
        Connected::Redirect(stream) => {
            tracing::warn!("REALITY: received real certificate (potential MITM or redirection)");
            spider::navigate(stream, config, spec, cancel).await;
            Err(TlsHandshake(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY: processed invalid connection",
            )))
        }
    }
}

pub(crate) async fn server(ctx: &ListenContext) -> Result<Arc<RealityServer>, TransportError> {
    if ctx.bind.network != Network::Tcp {
        return Err(TransportError::UnsupportedNetwork(ctx.bind.network));
    }
    let config = server_config(settings(&ctx.stream_config)?)?;
    let alpn = match unified_protocol_name(&ctx.stream_config.protocol_name) {
        "websocket" | "httpupgrade" => vec![b"http/1.1".to_vec()],
        "grpc" => vec![b"h2".to_vec()],
        "xhttp" => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        _ => vec![],
    };
    let options = ServerOptions {
        alpn,
        ..ServerOptions::default()
    };
    tokio::task::spawn_blocking(move || RealityServer::with_options(config, options))
        .await?
        .map(Arc::new)
        .map_err(RealityConfig)
}

pub(crate) async fn detect(server: Arc<RealityServer>) {
    if let Ok(verifier) = super::config::site_verifier().await {
        server.detect_post_handshake_records(verifier).await;
    }
}

pub(crate) async fn accept(
    server: &RealityServer,
    stream: BoxStream,
) -> Result<Accepted<BoxStream>, TransportError> {
    // PROXY v1/v2 to Target uses the inbound addresses for both mirrored
    // ClientHello and fallback, including addresses from an inbound PROXY
    // header. The Target dial and first flight share the handshake budget.
    let addresses = match (stream.peer_addr()?, stream.local_addr()?) {
        (Some(StreamAddr::Ip(peer)), Some(StreamAddr::Ip(local))) => Some((peer, local)),
        _ => None,
    };
    server
        .accept_or_fallback(stream, addresses)
        .await
        .map_err(|e| TlsHandshake(e.into()))
}

impl AsyncStream for RealityStream<BoxStream> {
    fn tcp_socket(&self) -> Option<&tokio::net::TcpStream> {
        self.get_ref().tcp_socket()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn splice_socket(&self, direction: crate::SpliceDirection) -> Option<&tokio::net::TcpStream> {
        if self.is_raw_reader() && self.is_raw_writer() {
            return self.get_ref().splice_socket(direction);
        }
        None
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_splice(
        &mut self,
        cx: &mut std::task::Context<'_>,
        pipe: &crate::SplicePipe,
        direction: crate::SpliceDirection,
        limit: usize,
    ) -> std::task::Poll<io::Result<usize>> {
        self.direct_io_mut()
            .ok_or(io::ErrorKind::Unsupported)?
            .poll_splice(cx, pipe, direction, limit)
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
            alpn: self.alpn_protocol(),
            server_name: self.server_name(),
            resumed: false,
            cipher_suite: Some(self.negotiated().suite as u16),
        })
    }
}
