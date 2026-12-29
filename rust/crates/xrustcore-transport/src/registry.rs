use std::sync::Arc;

use xrustcore_core::{DuplicateName, FactoryRegistry};

use crate::{
    BoxStream, DialContext, ListenContext, Listener, StreamDialer, StreamListener, TransportError,
    raw::RawTransport, unified_protocol_name,
};

pub trait Transport: StreamDialer + StreamListener {}

impl<T: StreamDialer + StreamListener> Transport for T {}

/// Instance-local transport registry with RAW built in. Other protocols
/// (for example `websocket`, `grpc`, `xhttp` and `chimera`) can be registered
/// by callers; until then they return [`TransportError::UnsupportedTransport`].
pub struct TransportRegistry {
    raw: Arc<dyn Transport>,
    extensions: FactoryRegistry<dyn Transport>,
}

impl Default for TransportRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportRegistry {
    pub fn new() -> Self {
        Self {
            raw: Arc::new(RawTransport),
            extensions: FactoryRegistry::new(),
        }
    }

    pub fn register(
        &self,
        name: &str,
        transport: Arc<dyn Transport>,
    ) -> Result<(), TransportError> {
        let name = unified_protocol_name(name);
        if name == "raw" {
            return Err(DuplicateName(name.to_owned()).into());
        }
        self.extensions.register(name, transport)?;
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Transport>> {
        match unified_protocol_name(name) {
            "raw" => Some(Arc::clone(&self.raw)),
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
