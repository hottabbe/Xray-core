//! HTTP tunnels share the same socket metadata and defaults.

pub(crate) mod headers;

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
};

use http::{HeaderMap, uri::Authority};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use xrustcore_core::async_trait;
use xrustcore_net::{AddressFamilyPreference, Destination, DomainStrategy};
use xrustcore_proto::xray::transport::internet::{HappyEyeballsConfig, SocketConfig};
use xrustcore_session::CancellationToken;

use crate::{
    AsyncStream, BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, StreamAddr,
    TransportError, raw,
    tls::{TlsInfo, TlsVersion},
};

pub(crate) fn authority(host: &str) -> Option<Authority> {
    let value = host.parse::<Authority>().ok()?;
    (!value.host().is_empty() && !host.contains('@')).then_some(value)
}

// Consume HTTP-only sockopts before asking RAW to validate the rest.
// Build emits this default HappyEyeballsConfig even for XFF alone.
pub(crate) fn take_xff(opts: &mut SocketConfig) -> Vec<String> {
    let default = HappyEyeballsConfig {
        interleave: 1,
        max_concurrent_try: 4,
        ..Default::default()
    };
    if opts.happy_eyeballs.as_ref() == Some(&default) {
        opts.happy_eyeballs = None;
    }
    std::mem::take(&mut opts.trusted_x_forwarded_for)
}

pub(crate) fn forwarded(headers: &HeaderMap, trusted: &[String]) -> Option<StreamAddr> {
    if !trusted.iter().any(|name| headers.contains_key(name)) {
        return None;
    }
    let value = headers.get("x-forwarded-for")?.to_str().ok()?;
    let ip = value.split(',').next()?.trim().parse().ok()?;
    Some(StreamAddr::Ip(SocketAddr::new(ip, 0)))
}

/// Snapshot before passing the socket to a connection driver.
pub(crate) struct Metadata {
    pub(crate) peer: Option<StreamAddr>,
    pub(crate) local: Option<StreamAddr>,
    pub(crate) original: Option<Destination>,
    tls: Option<Negotiated>,
}

struct Negotiated {
    version: TlsVersion,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    resumed: bool,
    cipher_suite: Option<u16>,
}

impl Metadata {
    pub(crate) fn from_quic(link: &crate::quic::Connected) -> Self {
        Self {
            peer: Some(StreamAddr::Ip(link.conn.remote_address())),
            local: Some(StreamAddr::Ip(link.local)),
            original: None,
            tls: Some(Negotiated {
                version: TlsVersion::Tls13,
                alpn: Some(b"h3".to_vec()),
                server_name: link.sni.clone(),
                resumed: false, // not reported by Quinn
                cipher_suite: None,
            }),
        }
    }

    pub(crate) fn from_socket(socket: &dyn AsyncStream) -> Self {
        Self {
            peer: socket.peer_addr().ok().flatten(),
            local: socket.local_addr().ok().flatten(),
            original: socket.original_destination(),
            tls: socket.tls_info().map(|info| Negotiated {
                version: info.version,
                alpn: info.alpn.map(<[u8]>::to_vec),
                server_name: info.server_name.map(str::to_owned),
                resumed: info.resumed,
                cipher_suite: info.cipher_suite,
            }),
        }
    }

    pub(crate) fn tls_info(&self) -> Option<TlsInfo<'_>> {
        let tls = self.tls.as_ref()?;
        Some(TlsInfo {
            version: tls.version,
            alpn: tls.alpn.as_deref(),
            server_name: tls.server_name.as_deref(),
            resumed: tls.resumed,
            cipher_suite: tls.cipher_suite,
        })
    }
}

struct Entry<T> {
    config: Weak<MemoryStreamConfig>,
    destination: Destination,
    socket_endpoint: Option<crate::stream::SocketEndpoint>,
    resolved: Option<IpAddr>,
    tcp_candidates: Arc<[IpAddr]>,
    source_ip: Option<IpAddr>,
    proxy_source: Option<SocketAddr>,
    proxy_tag: Option<String>,
    family: AddressFamilyPreference,
    strategy: DomainStrategy,
    slot: Arc<Mutex<T>>,
}

/// Bounded, registry-local lookup. A Weak key prevents sharing across
/// trust policies, even if Arc::make_mut changes a config.
#[derive(Default)]
pub(crate) struct Endpoints<T>(Mutex<VecDeque<Entry<T>>>);

impl<T: Default> Endpoints<T> {
    pub(crate) async fn slot(&self, ctx: &DialContext) -> Arc<Mutex<T>> {
        // A previous caller's cached carrier must not mask a missing
        // embedder hook. Let the physical dial report the configuration error.
        if ctx.proxy_tag().is_some() && ctx.proxy_dialer.is_none() {
            return Arc::default();
        }
        let config = Arc::downgrade(&ctx.stream_config);
        let mut entries = self.0.lock().await;
        entries.retain(|entry| entry.config.strong_count() != 0);
        let existing = entries
            .iter()
            .position(|entry| {
                entry.config.ptr_eq(&config)
                    && entry.destination == ctx.destination
                    && entry.socket_endpoint == ctx.socket_endpoint
                    && entry.resolved == ctx.resolved_addr
                    && entry.tcp_candidates == ctx.tcp_candidates
                    && entry.source_ip == ctx.source_ip
                    && entry.proxy_source == ctx.proxy_source
                    && entry.proxy_tag.as_deref() == ctx.proxy_tag()
                    && entry.family == ctx.address_family
                    && entry.strategy == ctx.resolve_strategy
            })
            .and_then(|i| entries.remove(i));
        if entries.len() == 64 {
            entries.pop_front(); // active streams retain their own h2 handles
        }
        let entry = existing.unwrap_or_else(|| Entry {
            config,
            destination: ctx.destination.clone(),
            socket_endpoint: ctx.socket_endpoint.clone(),
            resolved: ctx.resolved_addr,
            tcp_candidates: ctx.tcp_candidates.clone(),
            source_ip: ctx.source_ip,
            proxy_source: ctx.proxy_source,
            proxy_tag: ctx.proxy_tag().map(str::to_owned),
            family: ctx.address_family,
            strategy: ctx.resolve_strategy,
            slot: Arc::default(),
        });
        let slot = entry.slot.clone();
        entries.push_back(entry);
        slot
    }
}

pub(crate) type Accepted = Result<BoxStream, TransportError>;

struct Incoming {
    local: StreamAddr,
    cancel: CancellationToken,
    streams: Arc<Mutex<mpsc::Receiver<Accepted>>>,
    acceptor: JoinHandle<()>,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl Listener for Incoming {
    fn local_addr(&self) -> &StreamAddr {
        &self.local
    }

    async fn accept(&mut self) -> Accepted {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            item = async { self.streams.lock().await.recv().await } => item.unwrap_or(Err(TransportError::Cancelled)),
        }
    }

    async fn close(mut self: Box<Self>) {
        self.cancel.cancel();
        let _ = (&mut self.acceptor).await;
    }
}

/// Keep accepting physical connections even while the application is
/// servicing a logical stream (e.g. a second socket carrying its upload).
pub(crate) async fn multiplex(
    mut ctx: ListenContext,
    server: impl FnOnce(mpsc::Sender<Accepted>, CancellationToken) -> Arc<dyn raw::Acceptor>,
) -> Result<Box<dyn Listener>, TransportError> {
    let (tx, rx) = mpsc::channel(32);
    let streams = Arc::new(Mutex::new(rx));
    let cancel = ctx.cancel.child_token();
    ctx.cancel = cancel.clone();
    let mut raw = raw::listen(ctx, Some(server(tx.clone(), cancel.clone()))).await?;
    let local = raw.local_addr().clone();
    let cancelled = cancel.clone();
    let queue = streams.clone();
    let acceptor = tokio::spawn(async move {
        tokio::select! {
            () = cancelled.cancelled() => (),
            () = async {
                loop {
                    if tx.send(raw.accept().await).await.is_err() {
                        break;
                    }
                }
            } => (),
        }
        raw.close().await;
        // Drop queued streams even when the caller retains a cancelled listener.
        let mut queue = queue.lock().await;
        queue.close();
        while queue.try_recv().is_ok() {}
    });
    Ok(Box::new(Incoming {
        local,
        cancel,
        streams,
        acceptor,
    }))
}
