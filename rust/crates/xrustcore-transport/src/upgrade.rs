//! HTTP/1.1 Upgrade over the same sockets, TLS layer and bounded accept loop as RAW.
//! The HTTP handshake is shared. Only WebSocket switches to RFC 6455 framing.

mod handshake;
mod headers;
pub(crate) mod websocket;

use std::{collections::HashMap, io, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{io::AsyncWriteExt, time::Instant};
use xrustcore_core::async_trait;
use xrustcore_proto::{
    Name,
    xray::transport::internet::{httpupgrade, websocket as ws},
};

use crate::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, StreamDialer,
    StreamListener, TransportError, TransportSettings, browser_dialer::BrowserDialer,
    http_common::take_xff, raw, stream::with_budget, unified_protocol_name,
};
use handshake::Socket;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(8);
const SERVER_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Upgrade {
    WebSocket,
    HttpUpgrade,
}

pub(crate) struct UpgradeTransport {
    protocol: Upgrade,
    browser: Arc<BrowserDialer>,
}

impl UpgradeTransport {
    pub(crate) fn new(protocol: Upgrade, browser: Arc<BrowserDialer>) -> Self {
        Self { protocol, browser }
    }
}

struct Settings {
    protocol: Upgrade,
    host: String,
    path: String,
    headers: HashMap<String, String>,
    ed: u32,
    heartbeat: u32,
    trusted_xff: Vec<String>,
    accept_proxy_protocol: bool,
}

fn unpack<T: Name + Default>(config: &MemoryStreamConfig) -> Result<T, TransportError> {
    match &config.transport_settings {
        Some(TransportSettings::Typed(message)) => Ok(message.unpack()?),
        None => Ok(T::default()),
        _ => Err(TransportError::InvalidConfig(
            "expected HTTP upgrade settings",
        )),
    }
}

impl MemoryStreamConfig {
    /// Validate the selected WebSocket or HTTPUpgrade payload without dialing or binding.
    pub fn validate_upgrade_settings(&self) -> Result<(), TransportError> {
        let upgrade = match unified_protocol_name(&self.protocol_name) {
            "websocket" => Upgrade::WebSocket,
            "httpupgrade" => Upgrade::HttpUpgrade,
            other => return Err(TransportError::UnsupportedTransport(other.to_owned())),
        };
        upgrade.settings(self).map(|_| ())
    }
}

impl Upgrade {
    fn header_limit(self) -> usize {
        match self {
            Self::WebSocket => 8192,
            Self::HttpUpgrade => 12288,
        }
    }

    fn settings(self, config: &MemoryStreamConfig) -> Result<Settings, TransportError> {
        let (host, mut path, headers, ed, heartbeat, proxy) = match self {
            Self::WebSocket => {
                let c: ws::Config = unpack(config)?;
                (
                    c.host,
                    c.path,
                    c.header,
                    c.ed,
                    c.heartbeat_period,
                    c.accept_proxy_protocol,
                )
            }
            Self::HttpUpgrade => {
                let c: httpupgrade::Config = unpack(config)?;
                (c.host, c.path, c.header, c.ed, 0, c.accept_proxy_protocol)
            }
        };
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        headers::validate(self, &host, &path, &headers)?;

        Ok(Settings {
            protocol: self,
            host,
            path,
            headers,
            ed,
            heartbeat,
            trusted_xff: Vec::new(),
            accept_proxy_protocol: proxy,
        })
    }
}

#[async_trait]
impl StreamDialer for UpgradeTransport {
    async fn dial(&self, mut ctx: DialContext) -> Result<BoxStream, TransportError> {
        ctx.timeout = ctx.timeout.min(CLIENT_TIMEOUT);
        with_budget(&ctx.cancel.clone(), ctx.timeout, async move {
            let settings = self.protocol.settings(&ctx.stream_config)?;
            let browser = if self.protocol == Upgrade::WebSocket {
                self.browser.client().await
            } else {
                None
            };
            if browser.is_none() {
                raw::validate_base(&ctx.stream_config)?;
            }
            Ok(match self.protocol {
                Upgrade::HttpUpgrade => {
                    Box::new(connect(&ctx, &settings, None).await?) as BoxStream
                }
                Upgrade::WebSocket if settings.ed > 0 => {
                    websocket::delayed(ctx, settings, self.browser.clone())
                }
                Upgrade::WebSocket => websocket::open(&ctx, &settings, browser).await?,
            })
        })
        .await
    }
}

async fn connect(
    ctx: &DialContext,
    settings: &Settings,
    early: Option<&[u8]>,
) -> Result<Socket, TransportError> {
    let started = Instant::now();
    let client = raw::Client::prepare(ctx).await?;
    let host = if !settings.host.is_empty() {
        settings.host.clone()
    } else {
        match &client {
            raw::Client::Plain => ctx.destination.address.to_string(),
            raw::Client::Tls(client) => client.http_host(),
            raw::Client::Reality(client) => client.server_name.clone(),
        }
    };
    let request = headers::request(settings, &host, early)?;
    // Keep the original Arc (including the TLS session cache) across dials.
    let mut sockopt = ctx.stream_config.sockopt.clone();
    if let Some(opts) = &mut sockopt {
        take_xff(opts);
    }
    let mut stream = client.dial(ctx, sockopt.as_ref()).await?;
    stream.write_all(request.bytes.as_bytes()).await?;
    stream.flush().await?;
    let mut socket = Socket::new(stream);
    if settings.protocol == Upgrade::HttpUpgrade && settings.ed != 0 {
        // ConnRF: send arbitrary unframed data immediately; the first Read checks 101.
        socket.defer_response(ctx.timeout.saturating_sub(started.elapsed()));
    } else {
        socket.response(settings.protocol, Some(&request)).await?;
    }
    Ok(socket)
}

#[async_trait]
impl StreamListener for UpgradeTransport {
    async fn listen(&self, mut ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let mut settings = self.protocol.settings(&ctx.stream_config)?;
        if settings.accept_proxy_protocol || ctx.stream_config.sockopt.is_some() {
            let memory = Arc::make_mut(&mut ctx.stream_config);
            let opts = memory.sockopt.get_or_insert_default();
            if settings.accept_proxy_protocol {
                opts.accept_proxy_protocol = true;
            }
            settings.trusted_xff = take_xff(opts);
        }
        ctx.handshake_timeout = ctx.handshake_timeout.min(SERVER_TIMEOUT);
        raw::listen(ctx, Some(Arc::new(settings))).await
    }
}

#[async_trait]
impl raw::Acceptor for Settings {
    async fn accept(&self, stream: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        if let Some(alpn) = stream.tls_info().and_then(|info| info.alpn)
            && alpn != b"http/1.1"
        {
            return Err(TransportError::Upgrade("expected HTTP/1.1 ALPN"));
        }
        let mut socket = Socket::new(stream);
        let early = socket.accept(self).await?;
        Ok(Some(match self.protocol {
            Upgrade::HttpUpgrade => Box::new(socket),
            Upgrade::WebSocket => {
                websocket::server(socket, self.heartbeat, Bytes::from(early)).await
            }
        }))
    }
}

fn io_error(error: TransportError) -> io::Error {
    let kind = match error {
        TransportError::Io(e) | TransportError::TlsHandshake(e) => return e,
        TransportError::TimedOut(_) => io::ErrorKind::TimedOut,
        TransportError::Cancelled => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error)
}
