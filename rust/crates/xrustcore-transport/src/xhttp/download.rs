//! The GET is a second HTTP client, not a second XHTTP dial. Cache the
//! profile separately from the sockets: TLS policy stays stable across
//! rotations, while DNS results and PROXY sources are per-connection keys.

use std::{io, net::IpAddr, sync::Arc};

use futures_util::future::BoxFuture;
use xrustcore_net::Destination;
use xrustcore_proto::{
    Name,
    xray::transport::internet::{DomainStrategy, finalmask::proxyprotocol},
};

use super::{InvalidConfig, Settings, Xhttp};
use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, StreamConfig, TransportError,
    TransportRegistry, http_common::take_xff, quic, unified_protocol_name,
};

type Lookup = Box<
    dyn Fn(
            Destination,
            DomainStrategy,
            Option<IpAddr>,
        ) -> BoxFuture<'static, io::Result<Vec<IpAddr>>>
        + Send
        + Sync,
>;

struct Resolver {
    lookup: Lookup,
    upload_strategy: Option<DomainStrategy>,
}

tokio::task_local! {
    // Neither pools nor background drivers retain the runtime resolver.
    static XHTTP_DNS: Resolver;
}

impl TransportRegistry {
    /// Resolve a separate XHTTP endpoint with its own socket domain strategy.
    /// The main destination keeps its existing resolved_addr override.
    pub async fn dial_with_xhttp_dns<F, Fut>(
        &self,
        ctx: DialContext,
        resolve: F,
    ) -> Result<BoxStream, TransportError>
    where
        F: Fn(Destination, DomainStrategy) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Option<IpAddr>>> + Send + 'static,
    {
        self.dial_with_xhttp_dns_bound(ctx, move |destination, strategy, _| {
            resolve(destination, strategy)
        })
        .await
    }

    /// Also pass the download socket's local source to the resolver.
    pub async fn dial_with_xhttp_dns_bound<F, Fut>(
        &self,
        ctx: DialContext,
        resolve: F,
    ) -> Result<BoxStream, TransportError>
    where
        F: Fn(Destination, DomainStrategy, Option<IpAddr>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Option<IpAddr>>> + Send + 'static,
    {
        self.dial_with_xhttp_dns_candidates(ctx, move |d, s, source| {
            let result = resolve(d, s, source);
            async move { Ok(result.await?.into_iter().collect()) }
        })
        .await
    }

    /// Resolve all candidates for the download's own Happy Eyeballs policy.
    pub async fn dial_with_xhttp_dns_candidates<F, Fut>(
        &self,
        ctx: DialContext,
        resolve: F,
    ) -> Result<BoxStream, TransportError>
    where
        F: Fn(Destination, DomainStrategy, Option<IpAddr>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        self.dial_with_xhttp_endpoint_resolver(ctx, None, resolve)
            .await
    }

    /// Also resolve the upload if it uses native HTTP. Choosing the HTTP
    /// backend and deciding whether to resolve use the same browser snapshot.
    pub async fn dial_with_xhttp_endpoint_resolver<F, Fut>(
        &self,
        ctx: DialContext,
        upload_strategy: Option<DomainStrategy>,
        resolve: F,
    ) -> Result<BoxStream, TransportError>
    where
        F: Fn(Destination, DomainStrategy, Option<IpAddr>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        let resolver = Resolver {
            lookup: Box::new(move |d, s, source| Box::pin(resolve(d, s, source))),
            upload_strategy,
        };
        XHTTP_DNS.scope(resolver, self.dial(ctx)).await
    }
}

pub(super) async fn resolve_upload(ctx: &mut DialContext) -> Result<(), TransportError> {
    if let Ok(Some(strategy)) = XHTTP_DNS.try_with(|resolver| resolver.upload_strategy) {
        resolve_endpoint(ctx, Some(strategy)).await?;
    }
    Ok(())
}

async fn resolve_endpoint(
    ctx: &mut DialContext,
    strategy: Option<DomainStrategy>,
) -> Result<(), TransportError> {
    ctx.prepare_socket_endpoint().await?;
    if let Some(strategy) = strategy
        && let Ok(result) = XHTTP_DNS.try_with(|resolver| {
            let source = ctx.source_ip.filter(|_| ctx.proxy_tag().is_none());
            (resolver.lookup)(ctx.socket_endpoint().clone(), strategy, source)
        })
    {
        ctx.set_socket_ips(result.await?);
    }
    Ok(())
}

pub(super) fn restrict_proxy_source(ctx: &mut DialContext) {
    if !ctx
        .stream_config
        .finalmask
        .tcp
        .iter()
        .any(|mask| mask.r#type == proxyprotocol::Config::full_name())
    {
        ctx.proxy_source = None;
    }
}

pub(super) struct Download {
    memory: Arc<MemoryStreamConfig>,
    destination: Destination,
    pub(super) settings: Settings,
    pub(super) browser: bool,
}

// Go dereferences Destination and type-asserts ProtocolSettings in Dial,
// not Build. Turn both failure cases into preflight errors.
fn endpoint(stream: StreamConfig) -> Result<(MemoryStreamConfig, Destination), TransportError> {
    if unified_protocol_name(&stream.protocol_name) != "xhttp" {
        return Err(InvalidConfig(
            "XHTTP downloadSettings requires network xhttp",
        ));
    }
    let memory = MemoryStreamConfig::try_from(stream)?;
    let destination = memory
        .destination()?
        .filter(|d| d.port.get() != 0)
        .ok_or(InvalidConfig(
            "XHTTP downloadSettings requires address and port",
        ))?;
    Ok((memory, destination))
}

impl Download {
    pub(super) fn validate(
        parent: &MemoryStreamConfig,
        stream: StreamConfig,
        browser_enabled: bool,
    ) -> Result<(), TransportError> {
        let (memory, destination) = endpoint(stream)?;
        let browser = browser_enabled && memory.security_type != SecurityType::Reality;
        Self::new(parent, memory, destination, browser)?;
        Ok(())
    }

    fn new(
        parent: &MemoryStreamConfig,
        mut memory: MemoryStreamConfig,
        destination: Destination,
        browser: bool,
    ) -> Result<Self, TransportError> {
        memory.finalmask.platform_env = parent.finalmask.platform_env.clone();
        memory.finalmask.geo_registry = parent.finalmask.geo_registry.clone();
        if parent.sockopt.as_ref().is_some_and(|s| s.penetrate) {
            memory.sockopt.clone_from(&parent.sockopt);
        }
        if !browser && let Some(opts) = &mut memory.sockopt {
            take_xff(opts);
            DomainStrategy::try_from(opts.domain_strategy)
                .map_err(|_| InvalidConfig("XHTTP downloadSettings domainStrategy"))?;
        }
        let mut settings = Settings::parse_client(&memory, browser)?;
        // getHTTPClient opens a GET, not a recursive SplitHTTP dial. In
        // particular the nested mode does not select the upload protocol.
        settings.download = None;
        if !browser {
            settings.validate_client(&memory)?;
        }
        Ok(Self {
            memory: Arc::new(memory),
            destination,
            settings,
            browser,
        })
    }

    pub(super) async fn context(
        &self,
        parent: &DialContext,
    ) -> Result<DialContext, TransportError> {
        // Never copy the uplink's resolved IP or TLS trust policy. Keep the
        // logical address for the Host/SNI fallback on this leg.
        let mut ctx = DialContext::new(
            self.destination.clone(),
            self.memory.clone(),
            parent.cancel.clone(),
        );
        ctx.timeout = parent.timeout;
        if self.browser {
            return Ok(ctx);
        }
        // The hook is shared; the tag belongs to this leg's effective sockopt.
        ctx.proxy_dialer.clone_from(&parent.proxy_dialer);
        if ctx.proxy_tag().is_none() {
            ctx.source_ip = parent.source_ip;
        }
        ctx.proxy_source = parent.proxy_source;
        restrict_proxy_source(&mut ctx);
        let strategy = self
            .memory
            .sockopt
            .as_ref()
            .map(|opts| opts.domain_strategy())
            .filter(|strategy| *strategy != DomainStrategy::AsIs);
        resolve_endpoint(&mut ctx, strategy).await?;
        if self.settings.h3 {
            ctx.destination = quic::udp(&ctx.destination)?;
        }
        Ok(ctx)
    }
}

impl Xhttp {
    pub(super) async fn download(
        &self,
        parent: &DialContext,
        stream: StreamConfig,
        browser_enabled: bool,
    ) -> Result<Arc<Download>, TransportError> {
        let (memory, destination) = endpoint(stream)?;
        let browser = browser_enabled && memory.security_type != SecurityType::Reality;
        let key = DialContext::new(
            destination,
            parent.stream_config.clone(),
            parent.cancel.clone(),
        );
        let slot = self.downloads.slot(&key).await;
        let mut cached = slot.lock().await;
        if let Some(profile) = &*cached
            && profile.browser == browser
        {
            return Ok(profile.clone());
        }
        let profile = Arc::new(Download::new(
            &parent.stream_config,
            memory,
            key.destination,
            browser,
        )?);
        *cached = Some(profile.clone());
        Ok(profile)
    }
}
