use std::sync::Arc;

use xrustcore_core::{DuplicateName, FactoryRegistry};
use xrustcore_session::CancellationToken;

use crate::{
    BoxStream, DialContext, ListenContext, Listener, StreamDialer, StreamListener, TransportError,
    chimera::Chimera, grpc::Grpc, hysteria::Hysteria, mkcp::Mkcp, raw::RawTransport,
    unified_protocol_name, upgrade::Upgrade, xdrive::Xdrive, xhttp::Xhttp,
};

pub trait Transport: StreamDialer + StreamListener {}

impl<T: StreamDialer + StreamListener> Transport for T {}

/// Instance-local registry, including the per-profile HTTP connection pools.
pub struct TransportRegistry {
    raw: Arc<dyn Transport>,
    websocket: Arc<dyn Transport>,
    httpupgrade: Arc<dyn Transport>,
    grpc: Arc<dyn Transport>,
    xhttp: Arc<dyn Transport>,
    mkcp: Arc<dyn Transport>,
    hysteria: Arc<dyn Transport>,
    chimera: Arc<dyn Transport>,
    xdrive: Arc<dyn Transport>,
    extensions: FactoryRegistry<dyn Transport>,
}

impl Default for TransportRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportRegistry {
    pub fn new() -> Self {
        Self::with_owner(CancellationToken::new())
    }

    /// End background Chimera control sockets on runtime shutdown, even if
    /// another component still holds the registry and its outbound profiles.
    pub fn with_owner(owner: CancellationToken) -> Self {
        Self {
            raw: Arc::new(RawTransport),
            websocket: Arc::new(Upgrade::WebSocket),
            httpupgrade: Arc::new(Upgrade::HttpUpgrade),
            grpc: Arc::new(Grpc::default()),
            xhttp: Arc::new(Xhttp::default()),
            mkcp: Arc::new(Mkcp::default()),
            hysteria: Arc::new(Hysteria::default()),
            chimera: Arc::new(Chimera::new(owner)),
            xdrive: Arc::new(Xdrive),
            extensions: FactoryRegistry::new(),
        }
    }

    pub fn register(
        &self,
        name: &str,
        transport: Arc<dyn Transport>,
    ) -> Result<(), TransportError> {
        let name = unified_protocol_name(name);
        if self.get(name).is_some() {
            return Err(DuplicateName(name.to_owned()).into());
        }
        self.extensions.register(name, transport)?;
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Transport>> {
        match unified_protocol_name(name) {
            "raw" => Some(Arc::clone(&self.raw)),
            "websocket" => Some(Arc::clone(&self.websocket)),
            "httpupgrade" => Some(Arc::clone(&self.httpupgrade)),
            "grpc" => Some(Arc::clone(&self.grpc)),
            "xhttp" => Some(Arc::clone(&self.xhttp)),
            "mkcp" => Some(Arc::clone(&self.mkcp)),
            "hysteria" => Some(Arc::clone(&self.hysteria)),
            "chimera" => Some(Arc::clone(&self.chimera)),
            "xdrive" => Some(Arc::clone(&self.xdrive)),
            name => self.extensions.get(name),
        }
    }

    pub async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        self.require(&ctx.stream_config.protocol_name)?
            .dial(ctx)
            .await
    }

    pub async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        self.require(&ctx.stream_config.protocol_name)?
            .listen(ctx)
            .await
    }

    fn require(&self, name: &str) -> Result<Arc<dyn Transport>, TransportError> {
        self.get(name).ok_or_else(|| {
            TransportError::UnsupportedTransport(unified_protocol_name(name).to_owned())
        })
    }
}
