use std::sync::Arc;

use tokio::{io::AsyncRead, time::timeout};
use xrustcore_core::{CancellationToken, async_trait};
use xrustcore_net::Destination;
use xrustcore_proto::xray::transport::internet::DomainStrategy;
use xrustcore_proxy::{
    BoxStream, Connector, ProxyError,
    vless::{
        encryption::Client,
        reverse::{IntranetConfig, IntranetDispatcher, IntranetWorker, ReverseRequest},
    },
};
use xrustcore_session::Inbound;
use xrustcore_transport::MemoryStreamConfig;

use crate::{
    dispatch::{Dispatcher, RoutedConnector},
    hray::FlowLog,
    log::RuntimeLogger,
    sniff::Sniffing,
    stats::Traffic,
};

pub(crate) struct ReverseWorker {
    pub(crate) config: IntranetConfig,
    pub(crate) sniffing: Arc<Sniffing>,
    pub(crate) encryption: Option<Arc<Client>>,
}

impl ReverseWorker {
    pub(crate) fn build(
        &self,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        stream: Arc<MemoryStreamConfig>,
        strategy: DomainStrategy,
        cancel: CancellationToken,
    ) -> IntranetWorker {
        let connector = RoutedConnector {
            dispatcher,
            logger,
            cancel,
            sniffing: self.sniffing.clone(),
            user: Arc::default(),
            inbound_traffic: crate::stats::Traffic::disabled(),
            inbound: Inbound {
                name: "vless-reverse".into(),
                ..Inbound::default()
            },
        };
        connector.authenticated(
            self.config.client.user.email.as_deref(),
            self.config.client.user.level,
            None,
        );
        let carrier = Arc::new(CarrierConnector {
            connector: connector.clone(),
            stream,
            strategy,
            encryption: self.encryption.clone(),
            handshake_timeout: self.config.client.handshake_timeout,
        });
        IntranetWorker::new(
            carrier,
            Arc::new(LocalDispatcher(connector)),
            self.config.clone(),
        )
    }
}

/// The carrier dials the VLESS server, independently of local target routing.
struct CarrierConnector {
    connector: RoutedConnector,
    stream: Arc<MemoryStreamConfig>,
    strategy: DomainStrategy,
    encryption: Option<Arc<Client>>,
    handshake_timeout: std::time::Duration,
}

#[async_trait]
impl Connector for CarrierConnector {
    async fn connect(&self, server: Destination) -> Result<BoxStream, ProxyError> {
        let flow = FlowLog::new(
            self.connector.logger.clone(),
            server.clone(),
            server.clone(),
        );
        let mut stream = self
            .connector
            .dial_vless_transport(&self.stream, &server, self.strategy)
            .await?;
        if let Some(encryption) = &self.encryption {
            stream = Box::new(
                timeout(self.handshake_timeout, encryption.handshake(stream))
                    .await
                    .map_err(|_| ProxyError::Timeout("VLESS encryption handshake"))?
                    .map_err(std::io::Error::from)?,
            );
        }
        // Reverse owns the carrier handshake and multiplexing. Count the
        // carrier stream, including its command/response and control frames.
        Ok(Traffic::disabled().wrap_flow(stream, Some(flow)))
    }
}

struct LocalDispatcher(RoutedConnector);

impl LocalDispatcher {
    fn connector(&self, request: &ReverseRequest) -> RoutedConnector {
        let mut connector = self.0.clone();
        connector.inbound.tag.clone_from(&request.tag);
        if let Some(endpoints) = &request.endpoints {
            connector.inbound.source.clone_from(&endpoints.source);
            connector.inbound.local.clone_from(&endpoints.local);
        }
        connector
    }
}

#[async_trait]
impl IntranetDispatcher for LocalDispatcher {
    async fn dispatch(&self, request: ReverseRequest) -> Result<BoxStream, ProxyError> {
        self.connector(&request).connect(request.target).await
    }

    async fn dispatch_with_payload(
        &self,
        request: ReverseRequest,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.connector(&request)
            .connect_with_payload(request.target, uplink, prefix)
            .await
    }
}
