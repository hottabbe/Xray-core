use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::Mutex as AsyncMutex,
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_apps::log::{Level, LogConfig, Logger};
use xrustcore_core::{CancellationToken, Component, ComponentResult, async_trait};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    http::server::{HttpServerConfig, handle_http},
    socks::server::{SocksServerConfig, handle_socks5},
    vless::{VlessServerConfig, handle_vless},
};
use xrustcore_session::Inbound;
use xrustcore_transport::{
    BoxStream, ListenContext, Listener, MemoryStreamConfig, StreamAddr, TransportError,
};

use crate::{
    BoundInbound,
    config::RuntimeConfig,
    dispatch::{Dispatcher, RoutedConnector},
    stats::Traffic,
};

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
const MAX_CONNECTIONS_PER_LISTENER: usize = 1024;

pub(crate) enum Protocol {
    Socks(SocksServerConfig),
    Http(HttpServerConfig),
    Vless(VlessServerConfig),
}

impl Protocol {
    fn handshake_timeout(&self) -> Duration {
        match self {
            Self::Socks(config) => config.handshake_timeout,
            Self::Http(config) => config.handshake_timeout,
            Self::Vless(config) => config.handshake_timeout,
        }
    }
}

pub(crate) struct InboundConfig {
    pub(crate) tag: String,
    pub(crate) protocol: Protocol,
    pub(crate) endpoints: Vec<Destination>,
    pub(crate) stream: Arc<MemoryStreamConfig>,
    pub(crate) traffic: Traffic,
}

pub(crate) struct Listeners {
    inbounds: Vec<Arc<InboundConfig>>,
    dispatcher: Mutex<Option<Arc<Dispatcher>>>,
    log: Mutex<Option<LogConfig>>,
    cancel: CancellationToken,
    addresses: Mutex<Vec<BoundInbound>>,
    tasks: AsyncMutex<JoinSet<ComponentResult>>,
}

impl Listeners {
    pub(crate) fn new(config: RuntimeConfig, cancel: CancellationToken) -> Self {
        Self {
            inbounds: config.inbounds,
            dispatcher: Mutex::new(Some(config.dispatcher)),
            log: Mutex::new(Some(config.log)),
            cancel,
            addresses: Mutex::default(),
            tasks: AsyncMutex::default(),
        }
    }

    pub(crate) fn local_addrs(&self) -> Vec<BoundInbound> {
        self.addresses
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

#[async_trait]
impl Component for Listeners {
    async fn start(&self) -> ComponentResult {
        // The running tasks own the dispatcher, including its outbound gRPC pool.
        let dispatcher = self
            .dispatcher
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
            .ok_or("proxy listeners already started")?;
        let mut listeners = Vec::new();
        let mut addresses = Vec::new();
        for inbound in &self.inbounds {
            for endpoint in &inbound.endpoints {
                let mut ctx = ListenContext::new(
                    endpoint.clone(),
                    inbound.stream.clone(),
                    self.cancel.clone(),
                );
                ctx.handshake_timeout = inbound.protocol.handshake_timeout();
                let listener = dispatcher.transports.listen(ctx).await.map_err(|error| {
                    format!(
                        "inbound {:?}: could not bind {endpoint}: {error}",
                        inbound.tag
                    )
                })?;
                let addr = match listener.local_addr() {
                    StreamAddr::Ip(addr) => *addr,
                    #[cfg(unix)]
                    StreamAddr::Unix(_) => return Err("expected a TCP listen address".into()),
                };
                addresses.push(BoundInbound {
                    tag: inbound.tag.clone(),
                    addr,
                });
                listeners.push((listener, inbound.clone()));
            }
        }
        let log = self
            .log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
            .unwrap_or_default();
        let logger =
            Arc::new(Logger::new(log).map_err(|error| format!("could not open log: {error}"))?);
        let mut tasks = self.tasks.lock().await;
        for (listener, inbound) in listeners {
            tasks.spawn(accept_loop(
                listener,
                inbound,
                dispatcher.clone(),
                logger.clone(),
                self.cancel.clone(),
            ));
        }
        *self
            .addresses
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = addresses;
        Ok(())
    }

    async fn shutdown(&self) -> ComponentResult {
        self.cancel.cancel();
        self.addresses
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        let mut tasks = self.tasks.lock().await;
        let mut outcome = Ok(());
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result.map_err(Into::into).and_then(|result| result) {
                outcome = Err(error);
            }
        }
        outcome
    }
}

async fn accept_loop(
    mut listener: Box<dyn Listener>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<Logger>,
    cancel: CancellationToken,
) -> ComponentResult {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    let _ = logger.log(Level::Error, format_args!("inbound {:?} task: {error}", inbound.tag));
                }
            }
            result = listener.accept(), if connections.len() < MAX_CONNECTIONS_PER_LISTENER => {
                match result {
                    Ok(stream) => {
                        connections.spawn(serve(stream, inbound.clone(), dispatcher.clone(), logger.clone(), cancel.clone()));
                    }
                    Err(TransportError::Cancelled) => break,
                    Err(error @ (TransportError::TlsHandshake(_)
                        | TransportError::TimedOut(_)
                        | TransportError::Upgrade(_)
                        | TransportError::HttpStatus(_)
                        | TransportError::Http2(_)
                        | TransportError::Grpc(_))) => {
                        let _ = logger.log(Level::Debug, format_args!("inbound {:?} accept: {error}", inbound.tag));
                    }
                    Err(error) => {
                        let _ = logger.log(Level::Warning, format_args!("inbound {:?} accept: {error}", inbound.tag));
                        tokio::select! {
                            () = cancel.cancelled() => break,
                            () = sleep(ACCEPT_RETRY) => {}
                        }
                    }
                }
            }
        }
    }
    listener.close().await;
    if timeout(SHUTDOWN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.shutdown().await;
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy connection shutdown timed out",
        )
        .into());
    }
    Ok(())
}

async fn serve(
    stream: BoxStream,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<Logger>,
    cancel: CancellationToken,
) {
    let peer = match stream.peer_addr() {
        Ok(Some(StreamAddr::Ip(addr))) => addr,
        _ => {
            let _ = logger.log(
                Level::Debug,
                format_args!("inbound {:?}: missing TCP peer address", inbound.tag),
            );
            return;
        }
    };
    let local = match stream.local_addr() {
        Ok(Some(StreamAddr::Ip(addr))) => Some(endpoint(addr)),
        _ => None,
    };
    let connector = Arc::new(RoutedConnector {
        dispatcher,
        inbound: Inbound {
            source: Some(endpoint(peer)),
            local: local.clone(),
            gateway: local,
            tag: inbound.tag.clone(),
            name: match &inbound.protocol {
                Protocol::Socks(_) => "socks",
                Protocol::Http(_) => "http",
                Protocol::Vless(_) => "vless",
            }
            .into(),
            ..Inbound::default()
        },
        logger: logger.clone(),
        cancel: cancel.clone(),
    });
    let stream = inbound.traffic.wrap(stream);
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = async {
            match &inbound.protocol {
                Protocol::Socks(config) => handle_socks5(stream, connector, config).await,
                Protocol::Http(config) => handle_http(stream, connector, config).await,
                Protocol::Vless(config) => handle_vless(stream, connector, config).await,
            }
        } => result,
    };
    if let Err(error) = result {
        let _ = logger.log(
            Level::Debug,
            format_args!("inbound {:?} client {peer}: {error}", inbound.tag),
        );
    }
}

fn endpoint(addr: SocketAddr) -> Destination {
    Destination {
        network: Network::Tcp,
        address: addr.ip().into(),
        port: Port::new(addr.port()),
    }
}
